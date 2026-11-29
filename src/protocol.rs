//! Formato de los datagramas del túnel (protocolo v3, cifrado).
//!
//! Sesión (DATA, PING, PONG, PEERS, BYE):
//!     cabecera (16 B, autenticada) | carga cifrada | etiqueta Poly1305 (16 B)
//!     ChaCha20-Poly1305 con una clave por jugador y por sentido; nonce = 0^4 ‖ seq (único por clave).
//! Saludo (HELLO, WELCOME, REJECT, PUNCH):
//!     cabecera (16 B) | nonce aleatorio (24 B) | carga cifrada | etiqueta (16 B)
//!     XChaCha20-Poly1305 con la clave de saludo de la sala (la comparten todos: por eso el nonce
//!     es aleatorio de 192 bits y nunca un contador).
//!
//! Cabecera: magic "NDL3" | tipo u8 | flags u8 | src u8 | dst u8 | seq u64 (big endian).
//!
//! Intercambio de claves: X25519 efímero en cada conexión. De HKDF-SHA256(sal = clave de sala,
//! ikm = secreto X25519, info = cid ‖ A ‖ B) salen c2h, h2c y la clave de reanudación.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use x25519_dalek::{PublicKey, StaticSecret};

pub const MAGIC: &[u8; 4] = b"NDL3";
pub const HEADER_LEN: usize = 16;
pub const TAG_LEN: usize = 16;
pub const XNONCE_LEN: usize = 24;
pub const MAX_PAYLOAD: usize = 4096;
pub const MAX_DATAGRAM: usize = HEADER_LEN + XNONCE_LEN + MAX_PAYLOAD + TAG_LEN;
pub const ROOM_KEY_LEN: usize = 16;
pub const CLIENT_ID_LEN: usize = 8;
pub const PUB_LEN: usize = 32;
pub const PROOF_LEN: usize = 16;
pub const HOST_VID: u8 = 1;
pub const MAX_VID: u8 = 16;

pub mod t {
    pub const HELLO: u8 = 1; // cid(8) | A(32) | prueba de reanudación(16) | nombre
    pub const WELCOME: u8 = 2; // vid(1) | B(32) | prueba(16)
    pub const PEERS: u8 = 3; // (vid, len, nombre)*
    pub const DATA: u8 = 4;
    pub const PING: u8 = 5;
    pub const PONG: u8 = 6;
    pub const BYE: u8 = 7;
    pub const PUNCH: u8 = 8;
    pub const REJECT: u8 = 9; // sha256(A)[..8] | motivo
}

pub fn is_handshake(ty: u8) -> bool {
    matches!(ty, t::HELLO | t::WELCOME | t::REJECT | t::PUNCH)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub ty: u8,
    pub src: u8,
    pub dst: u8,
    pub seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub ty: u8,
    pub src: u8,
    pub dst: u8,
    pub seq: u64,
    pub payload: Vec<u8>,
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("el sistema no da números aleatorios");
    b
}

fn header_bytes(ty: u8, src: u8, dst: u8, seq: u64) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[..4].copy_from_slice(MAGIC);
    h[4] = ty;
    h[6] = src;
    h[7] = dst;
    h[8..].copy_from_slice(&seq.to_be_bytes());
    h
}

/// Comprobación barata, sin criptografía, para decidir qué clave usar.
pub fn parse_header(data: &[u8]) -> Option<Header> {
    if data.len() < HEADER_LEN + TAG_LEN || data.len() > MAX_DATAGRAM || &data[..4] != MAGIC {
        return None;
    }
    let ty = data[4];
    if !(t::HELLO..=t::REJECT).contains(&ty) || data[6] > MAX_VID || data[7] > MAX_VID {
        return None;
    }
    let seq = u64::from_be_bytes(data[8..16].try_into().unwrap());
    Some(Header { ty, src: data[6], dst: data[7], seq })
}

/// Clave de una sesión y un sentido.
#[derive(Clone)]
pub struct SessionCipher(ChaCha20Poly1305);

impl SessionCipher {
    pub fn new(key: &[u8; 32]) -> Self {
        Self(ChaCha20Poly1305::new(&Key::from(*key)))
    }

    fn nonce(seq: u64) -> Nonce {
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&seq.to_be_bytes());
        Nonce::from(n)
    }

    pub fn seal(&self, ty: u8, src: u8, dst: u8, seq: u64, payload: &[u8]) -> Vec<u8> {
        assert!(payload.len() <= MAX_PAYLOAD && !is_handshake(ty));
        let head = header_bytes(ty, src, dst, seq);
        let ct = self.0.encrypt(&Self::nonce(seq), Payload { msg: payload, aad: &head }).expect("cifrado");
        let mut out = Vec::with_capacity(HEADER_LEN + ct.len());
        out.extend_from_slice(&head);
        out.extend_from_slice(&ct);
        out
    }

    pub fn open(&self, data: &[u8]) -> Option<Packet> {
        let h = parse_header(data)?;
        if is_handshake(h.ty) || data.len() - HEADER_LEN - TAG_LEN > MAX_PAYLOAD {
            return None;
        }
        let pt = self
            .0
            .decrypt(&Self::nonce(h.seq), Payload { msg: &data[HEADER_LEN..], aad: &data[..HEADER_LEN] })
            .ok()?;
        Some(Packet { ty: h.ty, src: h.src, dst: h.dst, seq: h.seq, payload: pt })
    }
}

/// Clave de saludo, común a la sala.
#[derive(Clone)]
pub struct HandshakeCipher(XChaCha20Poly1305);

impl HandshakeCipher {
    pub fn from_room_key(room_key: &[u8; ROOM_KEY_LEN]) -> Self {
        let mut k = [0u8; 32];
        Hkdf::<Sha256>::new(Some(b"ndslink-v3"), room_key).expand(b"handshake", &mut k).unwrap();
        Self(XChaCha20Poly1305::new(&Key::from(k)))
    }

    pub fn seal(&self, ty: u8, src: u8, dst: u8, seq: u64, payload: &[u8]) -> Vec<u8> {
        assert!(payload.len() <= MAX_PAYLOAD && is_handshake(ty));
        let head = header_bytes(ty, src, dst, seq);
        let nonce: [u8; XNONCE_LEN] = random_bytes();
        let ct = self.0.encrypt(&XNonce::from(nonce), Payload { msg: payload, aad: &head }).expect("cifrado");
        let mut out = Vec::with_capacity(HEADER_LEN + XNONCE_LEN + ct.len());
        out.extend_from_slice(&head);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        out
    }

    pub fn open(&self, data: &[u8]) -> Option<Packet> {
        let h = parse_header(data)?;
        if !is_handshake(h.ty) || data.len() < HEADER_LEN + XNONCE_LEN + TAG_LEN {
            return None;
        }
        let nonce: [u8; XNONCE_LEN] = data[HEADER_LEN..HEADER_LEN + XNONCE_LEN].try_into().unwrap();
        let pt = self
            .0
            .decrypt(
                &XNonce::from(nonce),
                Payload { msg: &data[HEADER_LEN + XNONCE_LEN..], aad: &data[..HEADER_LEN] },
            )
            .ok()?;
        Some(Packet { ty: h.ty, src: h.src, dst: h.dst, seq: h.seq, payload: pt })
    }
}

/// Par X25519 efímero (uno por intento de conexión).
pub struct DhKey {
    secret: StaticSecret,
    pub public: [u8; PUB_LEN],
}

impl DhKey {
    pub fn generate() -> Self {
        let secret = StaticSecret::from(random_bytes::<32>());
        let public = PublicKey::from(&secret).to_bytes();
        Self { secret, public }
    }

    /// Secreto compartido, o None si la clave del otro es de orden bajo (secreto no contributivo).
    pub fn shared(&self, peer: &[u8; PUB_LEN]) -> Option<[u8; 32]> {
        let s = self.secret.diffie_hellman(&PublicKey::from(*peer));
        s.was_contributory().then(|| s.to_bytes())
    }
}

pub struct SessionKeys {
    pub c2h: [u8; 32],
    pub h2c: [u8; 32],
    pub resume: [u8; 32],
}

pub fn session_keys(
    room_key: &[u8; ROOM_KEY_LEN],
    cid: &[u8; CLIENT_ID_LEN],
    pub_a: &[u8; PUB_LEN],
    pub_b: &[u8; PUB_LEN],
    shared: &[u8; 32],
) -> SessionKeys {
    let mut info = Vec::with_capacity(20 + CLIENT_ID_LEN + 2 * PUB_LEN);
    info.extend_from_slice(b"ndslink-v3-session");
    info.extend_from_slice(cid);
    info.extend_from_slice(pub_a);
    info.extend_from_slice(pub_b);
    let mut okm = [0u8; 96];
    Hkdf::<Sha256>::new(Some(room_key), shared).expand(&info, &mut okm).unwrap();
    SessionKeys {
        c2h: okm[..32].try_into().unwrap(),
        h2c: okm[32..64].try_into().unwrap(),
        resume: okm[64..].try_into().unwrap(),
    }
}

fn hmac16(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut m = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key).unwrap();
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes()[..16].try_into().unwrap()
}

pub fn welcome_proof(h2c: &[u8; 32], pub_a: &[u8], pub_b: &[u8], vid: u8) -> [u8; PROOF_LEN] {
    hmac16(h2c, &[b"welcome", pub_a, pub_b, &[vid]])
}

pub fn resume_proof(resume: &[u8; 32], pub_a: &[u8]) -> [u8; PROOF_LEN] {
    hmac16(resume, &[b"resume", pub_a])
}

pub fn reject_tag(pub_a: &[u8]) -> [u8; 8] {
    Sha256::digest(pub_a)[..8].try_into().unwrap()
}

/// Comparación en tiempo constante.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Acepta cada número de secuencia una sola vez, dentro de una ventana deslizante.
pub struct ReplayWindow {
    size: u64,
    highest: Option<u64>,
    seen: HashSet<u64>,
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new(4096)
    }
}

impl ReplayWindow {
    pub fn new(size: u64) -> Self {
        Self { size, highest: None, seen: HashSet::new() }
    }

    pub fn accept(&mut self, seq: u64) -> bool {
        if let Some(h) = self.highest {
            if seq.saturating_add(self.size) <= h {
                return false;
            }
        }
        if !self.seen.insert(seq) {
            return false;
        }
        if self.highest.is_none_or(|h| seq > h) {
            self.highest = Some(seq);
            if self.seen.len() as u64 > 2 * self.size {
                let floor = seq.saturating_sub(self.size);
                self.seen.retain(|s| *s > floor);
            }
        }
        true
    }

    pub fn highest(&self) -> Option<u64> {
        self.highest
    }
}

pub struct TokenBucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    stamp: Option<std::time::Instant>,
}

impl TokenBucket {
    pub fn new(rate: f64, burst: f64) -> Self {
        Self { rate, burst, tokens: burst, stamp: None }
    }

    pub fn has(&mut self, now: std::time::Instant) -> bool {
        if let Some(s) = self.stamp {
            self.tokens = (self.tokens + now.duration_since(s).as_secs_f64() * self.rate).min(self.burst);
        }
        self.stamp = Some(now);
        self.tokens >= 1.0
    }

    pub fn take(&mut self, now: std::time::Instant) -> bool {
        if self.has(now) {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Nombre apto para mostrar: sin controles ni caracteres invisibles o de dirección de texto.
pub fn sanitize_name(raw: &[u8], limit: usize) -> String {
    let text = String::from_utf8_lossy(raw);
    let clean: String = text
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(*c as u32, 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2069 | 0xFEFF)
        })
        .collect();
    let clean: String = clean.trim().chars().take(limit).collect();
    if clean.is_empty() { "jugador".into() } else { clean }
}

/// Nombre codificado en UTF-8 con como máximo `limit` bytes, sin partir caracteres.
pub fn encode_name(name: &str, limit: usize) -> Vec<u8> {
    let clean = sanitize_name(name.as_bytes(), limit);
    let mut out = String::new();
    for c in clean.chars() {
        if out.len() + c.len_utf8() > limit {
            break;
        }
        out.push(c);
    }
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_roundtrip_and_tamper() {
        let c = SessionCipher::new(&[7; 32]);
        let mut d = c.seal(t::DATA, 2, 3, 1 << 40, b"hola");
        assert_eq!(c.open(&d).unwrap().payload, b"hola");
        assert!(SessionCipher::new(&[8; 32]).open(&d).is_none());
        d[7] ^= 1; // dst en la cabecera: está autenticado
        assert!(c.open(&d).is_none());
    }

    #[test]
    fn payload_is_encrypted() {
        let c = SessionCipher::new(&[7; 32]);
        let d = c.seal(t::DATA, 2, 3, 1, b"secreto-del-juego");
        assert!(!d.windows(7).any(|w| w == b"secreto"));
    }

    #[test]
    fn handshake_roundtrip_random_nonce() {
        let h = HandshakeCipher::from_room_key(&[1; 16]);
        let a = h.seal(t::HELLO, 0, 1, 5, b"x");
        let b = h.seal(t::HELLO, 0, 1, 5, b"x");
        assert_ne!(a, b);
        assert_eq!(h.open(&a).unwrap().payload, b"x");
        assert!(HandshakeCipher::from_room_key(&[2; 16]).open(&a).is_none());
    }

    #[test]
    fn kinds_cannot_be_mixed() {
        let s = SessionCipher::new(&[7; 32]);
        let h = HandshakeCipher::from_room_key(&[1; 16]);
        assert!(h.open(&s.seal(t::DATA, 2, 1, 1, b"x")).is_none());
        assert!(s.open(&h.seal(t::HELLO, 0, 1, 1, b"x")).is_none());
    }

    #[test]
    fn garbage_rejected() {
        for raw in [&b""[..], b"NDL3", &[0u8; 40], b"NDL2AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"] {
            assert!(parse_header(raw).is_none());
        }
    }

    #[test]
    fn dh_agreement_and_low_order_rejected() {
        let (a, b) = (DhKey::generate(), DhKey::generate());
        assert_eq!(a.shared(&b.public), b.shared(&a.public));
        assert!(a.shared(&[0u8; 32]).is_none());
        let k = session_keys(&[1; 16], &[2; 8], &a.public, &b.public, &a.shared(&b.public).unwrap());
        assert_ne!(k.c2h, k.h2c);
    }

    #[test]
    fn replay_window() {
        let mut w = ReplayWindow::new(8);
        assert!(w.accept(5) && !w.accept(5));
        assert!(w.accept(3) && w.accept(100) && !w.accept(50));
        for s in 101..200 {
            assert!(w.accept(s));
        }
        assert!(w.seen.len() <= 17);
    }

    #[test]
    fn names_are_sanitized() {
        assert_eq!(sanitize_name("\x1b[2J\nFAKE".as_bytes(), 32), "[2JFAKE");
        assert_eq!(sanitize_name("a\u{202E}b".as_bytes(), 32), "ab");
        assert_eq!(sanitize_name(b"", 32), "jugador");
        assert!(encode_name(&"ñ".repeat(40), 32).len() <= 32);
    }
}
