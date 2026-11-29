//! Códigos que los jugadores se pasan para conectarse sin servidor.
//!
//! Código de sala  (anfitrión -> jugadores): "NDS-"  + base32(ver | clave16 | n | n*(ip4, puerto))
//! Código de unión (jugador -> anfitrión):   "NDSJ-" + base32(ver | n | n*(ip4, puerto))

use crate::protocol::ROOM_KEY_LEN;
use std::net::{Ipv4Addr, SocketAddrV4};

pub const VERSION: u8 = 3;
pub const MAX_ENDPOINTS: usize = 4;
pub const ROOM_PREFIX: &str = "NDS-";
pub const JOIN_PREFIX: &str = "NDSJ-";
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Rechaza direcciones que nunca son un PC remoto válido.
pub fn check_endpoint(ep: SocketAddrV4) -> Result<SocketAddrV4, String> {
    let ip = *ep.ip();
    if ip.is_loopback() || ip.is_multicast() || ip.is_unspecified() || ip.is_broadcast()
        || ip.is_link_local() || ip.octets()[0] >= 240 {
        return Err(format!("dirección no válida en el código: {ip}"));
    }
    if ep.port() == 0 {
        return Err("puerto inválido".into());
    }
    Ok(ep)
}

fn b32_encode(raw: &[u8]) -> String {
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in raw {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buf << (5 - bits)) & 31) as usize] as char);
    }
    let chunks: Vec<String> = out.as_bytes().chunks(5).map(|c| String::from_utf8_lossy(c).into_owned()).collect();
    chunks.join("-")
}

fn b32_decode(text: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in text.chars().filter(|c| !c.is_whitespace() && *c != '-') {
        let c = c.to_ascii_uppercase() as u8;
        let v = ALPHABET.iter().position(|&a| a == c).ok_or("código inválido")? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
        buf &= (1 << bits) - 1;
    }
    Ok(out)
}

fn pack(endpoints: &[SocketAddrV4]) -> Result<Vec<u8>, String> {
    let mut uniq: Vec<SocketAddrV4> = Vec::new();
    for ep in endpoints {
        if !uniq.contains(ep) {
            uniq.push(check_endpoint(*ep)?);
        }
    }
    uniq.truncate(MAX_ENDPOINTS);
    if uniq.is_empty() {
        return Err("no hay direcciones".into());
    }
    let mut out = vec![uniq.len() as u8];
    for ep in uniq {
        out.extend_from_slice(&ep.ip().octets());
        out.extend_from_slice(&ep.port().to_be_bytes());
    }
    Ok(out)
}

fn unpack(raw: &[u8]) -> Result<Vec<SocketAddrV4>, String> {
    let n = *raw.first().ok_or("código incompleto")? as usize;
    if n == 0 || n > MAX_ENDPOINTS || raw.len() != 1 + 6 * n {
        return Err("código inválido".into());
    }
    raw[1..]
        .chunks(6)
        .map(|c| {
            check_endpoint(SocketAddrV4::new(Ipv4Addr::new(c[0], c[1], c[2], c[3]), u16::from_be_bytes([c[4], c[5]])))
        })
        .collect()
}

/// Los chats cambian «-» por guiones tipográficos (‐ ‑ ‒ – — ― − － …): se normalizan.
fn normalize(code: &str) -> String {
    code.trim()
        .chars()
        .map(|c| match c {
            '\u{2010}'..='\u{2015}' | '\u{2212}' | '\u{FE58}' | '\u{FE63}' | '\u{FF0D}' => '-',
            c => c,
        })
        .collect()
}

/// Quita el prefijo sin cortar nunca un carácter UTF-8 por la mitad.
fn strip(code: &str, prefix: &str) -> Option<String> {
    let code = normalize(code);
    let head = code.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| code[prefix.len()..].to_string())
}

pub fn make_room_code(key: &[u8; ROOM_KEY_LEN], endpoints: &[SocketAddrV4]) -> Result<String, String> {
    let mut raw = vec![VERSION];
    raw.extend_from_slice(key);
    raw.extend(pack(endpoints)?);
    Ok(format!("{ROOM_PREFIX}{}", b32_encode(&raw)))
}

pub fn parse_room_code(code: &str) -> Result<([u8; ROOM_KEY_LEN], Vec<SocketAddrV4>), String> {
    if strip(code, JOIN_PREFIX).is_some() {
        return Err("eso es un código de unión (NDSJ-); necesitas el código de sala (NDS-)".into());
    }
    let body = strip(code, ROOM_PREFIX).ok_or("no es un código de sala (debe empezar por NDS-)")?;
    let raw = b32_decode(&body)?;
    if raw.len() < 1 + ROOM_KEY_LEN || raw[0] != VERSION {
        return Err("código de otra versión de NDS Link".into());
    }
    let key: [u8; ROOM_KEY_LEN] = raw[1..1 + ROOM_KEY_LEN].try_into().unwrap();
    Ok((key, unpack(&raw[1 + ROOM_KEY_LEN..])?))
}

pub fn make_join_code(endpoints: &[SocketAddrV4]) -> Result<String, String> {
    let mut raw = vec![VERSION];
    raw.extend(pack(endpoints)?);
    Ok(format!("{JOIN_PREFIX}{}", b32_encode(&raw)))
}

pub fn parse_join_code(code: &str) -> Result<Vec<SocketAddrV4>, String> {
    let body = strip(code, JOIN_PREFIX).ok_or("no es un código de unión (debe empezar por NDSJ-)")?;
    let raw = b32_decode(&body)?;
    if raw.first() != Some(&VERSION) {
        return Err("código de otra versión de NDS Link".into());
    }
    unpack(&raw[1..])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ep(s: &str) -> SocketAddrV4 {
        s.parse().unwrap()
    }

    #[test]
    fn room_code_roundtrip() {
        let eps = [ep("203.0.113.7:47064"), ep("192.168.1.20:47064")];
        let code = make_room_code(&[1; 16], &eps).unwrap();
        assert!(code.starts_with("NDS-"));
        let (k, got) = parse_room_code(&code.to_lowercase()).unwrap();
        assert_eq!(k, [1; 16]);
        assert_eq!(got, eps);
    }

    #[test]
    fn join_code_roundtrip_and_confusion() {
        let eps = [ep("198.51.100.2:50000")];
        let code = make_join_code(&eps).unwrap();
        assert_eq!(parse_join_code(&code).unwrap(), eps);
        assert!(parse_room_code(&code).is_err());
        assert!(parse_join_code(&make_room_code(&[1; 16], &eps).unwrap()).is_err());
    }

    #[test]
    fn bad_codes() {
        for bad in ["", "NDS-", "NDS-!!!!", "NDS-AAAAA", "hola"] {
            assert!(parse_room_code(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn typographic_dashes_and_unicode_never_panic() {
        let eps = [ep("198.51.100.2:50000")];
        let room = make_room_code(&[3; 16], &eps).unwrap();
        let join = make_join_code(&eps).unwrap();
        assert_eq!(parse_room_code(&room.replacen('-', "–", 1)).unwrap().1, eps);
        assert_eq!(parse_join_code(&join.replace('-', "\u{2011}")).unwrap(), eps);
        for bad in ["NDS–", "NDSJ‑", "NDS-ñ", "ñ", "ÑDSJ-AAAA", "N\u{301}DS-"] {
            assert!(parse_room_code(bad).is_err(), "{bad}");
            assert!(parse_join_code(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn non_routable_rejected() {
        for ip in ["127.0.0.1", "0.0.0.0", "255.255.255.255", "224.0.0.1", "240.0.0.1", "169.254.1.1"] {
            assert!(make_join_code(&[ep(&format!("{ip}:5000"))]).is_err(), "{ip}");
            let mut raw = vec![VERSION, 1];
            raw.extend(ip.split('.').map(|x| x.parse::<u8>().unwrap()));
            raw.extend(5000u16.to_be_bytes());
            assert!(parse_join_code(&format!("NDSJ-{}", b32_encode(&raw))).is_err(), "{ip}");
        }
    }
}
