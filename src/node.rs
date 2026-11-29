//! Nodos del túnel (anfitrión y cliente).
//!
//! Por qué IPs virtuales: el modo LAN de melonDS (src/net/LAN.cpp) usa ENet en el puerto fijo 7064.
//! Con 3 o más jugadores, los clientes se conectan también entre sí usando la IP que el anfitrión
//! envía de cada jugador (Player.Address), y validan la IP de origen. Cada jugador recibe un id
//! virtual (vid) y una IP de loopback vip(vid) = 127.77.0.<vid>, la misma en todos los PC:
//!   * en cada PC hay un puente UDP por jugador remoto en vip(remoto):7064;
//!   * lo que melonDS envía a vip(R):7064 viaja cifrado hasta el PC de R, y allí se entrega a
//!     127.0.0.1:7064 desde vip(emisor):7064.
//!
//! Topología: estrella. Los clientes solo hablan con el anfitrión, que reenvía el tráfico entre clientes.
//! Sesiones: HELLO(X25519 A) -> WELCOME(vid, B, prueba). El anfitrión mantiene la sesión pendiente
//! hasta recibir el primer paquete con la clave nueva. Las reconexiones exigen una prueba de
//! reanudación, nunca se acepta una clave A ya vista y una dirección nueva solo se adopta si responde.
//!
//! Hilos: uno para el socket del túnel, uno por puente y un temporizador. El estado está bajo un Mutex.

use crate::protocol::{self as p, t, HandshakeCipher, ReplayWindow, SessionCipher, TokenBucket, HOST_VID, MAX_VID};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const PING_INTERVAL: Duration = Duration::from_secs(1);
pub const PEERS_INTERVAL: Duration = Duration::from_secs(2);
pub const PEER_TIMEOUT: Duration = Duration::from_secs(10);
pub const PENDING_TIMEOUT: Duration = Duration::from_secs(5);
pub const HELLO_INTERVAL: Duration = Duration::from_millis(500);
pub const PUNCH_DURATION: Duration = Duration::from_secs(20);
const TICK: Duration = Duration::from_millis(200);
const RECV_TIMEOUT: Duration = Duration::from_millis(200);
const MAX_PENDING: usize = 8;
const NAME_MAX: usize = 32;
const MAX_HANDSHAKE_DATAGRAM: usize = 512;
const FAIL_RATE: (f64, f64) = (50.0, 200.0);
const DH_RATE_GLOBAL: (f64, f64) = (20.0, 20.0);
pub const DH_RATE_IP: (f64, f64) = (3.0, 5.0);
const SEEN_PUBS_MAX: usize = 8192;
const MAX_BUCKETS: usize = 1024;
const LOG_MAX: usize = 300;

#[derive(Clone)]
pub struct Config {
    pub room_key: [u8; p::ROOM_KEY_LEN],
    pub tunnel_bind: SocketAddrV4,
    pub game_port: u16,
    pub game_host: Ipv4Addr,
    pub vip_prefix: [u8; 3],
    pub redundancy: u8,
    pub name: String,
}

impl std::fmt::Debug for Config {
    // Manual para no imprimir nunca la clave de la sala.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("room_key", &"<oculta>")
            .field("tunnel_bind", &self.tunnel_bind)
            .field("game_port", &self.game_port)
            .field("vip_prefix", &self.vip_prefix)
            .field("redundancy", &self.redundancy)
            .finish_non_exhaustive()
    }
}

impl Config {
    pub fn new(room_key: [u8; p::ROOM_KEY_LEN]) -> Self {
        Self {
            room_key,
            tunnel_bind: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
            game_port: 7064,
            game_host: Ipv4Addr::LOCALHOST,
            vip_prefix: [127, 77, 0],
            redundancy: 2,
            name: "jugador".into(),
        }
    }

    pub fn vip(&self, vid: u8) -> Ipv4Addr {
        let [a, b, c] = self.vip_prefix;
        Ipv4Addr::new(a, b, c, vid)
    }

    fn game_addr(&self) -> SocketAddrV4 {
        SocketAddrV4::new(self.game_host, self.game_port)
    }
}

/// Socket UDP con las opciones que necesita el túnel (en Windows: puerto exclusivo e ICMP ignorado).
pub fn udp_socket(addr: SocketAddrV4) -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = s.set_recv_buffer_size(1 << 20);
    let _ = s.set_send_buffer_size(1 << 20);
    #[cfg(windows)]
    win_tweaks(&s);
    s.bind(&SocketAddr::V4(addr).into())?;
    let u: UdpSocket = s.into();
    u.set_read_timeout(Some(RECV_TIMEOUT))?;
    Ok(u)
}

#[cfg(windows)]
fn win_tweaks(s: &socket2::Socket) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{SIO_UDP_CONNRESET, SO_EXCLUSIVEADDRUSE, SOL_SOCKET, WSAIoctl, setsockopt};
    let raw = s.as_raw_socket() as usize;
    let one: i32 = 1;
    let off: u32 = 0;
    let mut ret: u32 = 0;
    // SAFETY: el socket es válido durante la llamada y los punteros apuntan a variables locales vivas.
    unsafe {
        // Nadie más puede «robar» el puerto con SO_REUSEADDR (convive con el 0.0.0.0:7064 de melonDS).
        setsockopt(raw, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, &one as *const i32 as *const u8, 4);
        // Un ICMP «puerto inalcanzable» no debe romper las recepciones (p. ej., melonDS aún cerrado).
        WSAIoctl(raw, SIO_UDP_CONNRESET, &off as *const u32 as *const _, 4, std::ptr::null_mut(), 0, &mut ret,
                 std::ptr::null_mut(), None);
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct PlayerInfo {
    pub vid: u8,
    pub name: String,
    pub rtt_ms: Option<f64>,
    pub rx: u64,
    pub tx: u64,
}

#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub is_host: bool,
    pub connected: bool,
    pub my_vid: Option<u8>,
    pub rtt_ms: Option<f64>,
    pub rx: u64,
    pub tx: u64,
    pub players: Vec<PlayerInfo>,
    pub rejected: Option<String>,
    pub dropped: u64,
    pub local_port: u16,
}

// ------------------------------------------------------------------------------------------
struct Session {
    c2h: SessionCipher,
    h2c: SessionCipher,
    resume: [u8; 32],
    pub_a: [u8; p::PUB_LEN],
    welcome: Vec<u8>,
    name: String,
    addr: SocketAddrV4,
    created: Instant,
    window: ReplayWindow,
    probe: Option<(SocketAddrV4, Vec<u8>, Instant)>,
}

struct ClientPeer {
    cid: [u8; p::CLIENT_ID_LEN],
    vid: u8,
    active: Option<Session>,
    pending: Option<Session>,
    prev_resume: Option<[u8; 32]>,
    last_seen: Instant,
    rtt_ms: Option<f64>,
    rx: u64,
    tx: u64,
}

impl ClientPeer {
    fn name(&self) -> &str {
        self.active.as_ref().or(self.pending.as_ref()).map(|s| s.name.as_str()).unwrap_or("jugador")
    }
}

struct Host {
    by_vid: BTreeMap<u8, ClientPeer>,
    by_cid: HashMap<[u8; p::CLIENT_ID_LEN], u8>,
    punch: HashMap<SocketAddrV4, Instant>,
    seen_pubs: HashSet<[u8; 32]>,
    seen_order: VecDeque<[u8; 32]>,
    dh_global: TokenBucket,
    dh_ip: HashMap<Ipv4Addr, TokenBucket>,
    last_ping: Option<Instant>,
    last_peers: Option<Instant>,
}

struct Client {
    cid: [u8; p::CLIENT_ID_LEN],
    endpoints: Vec<SocketAddrV4>,
    host_addr: Option<SocketAddrV4>,
    keys: Option<(SessionCipher, SessionCipher, [u8; 32])>, // (c2h, h2c, resume)
    window: ReplayWindow,
    dh: p::DhKey,
    resume_key: Option<[u8; 32]>,
    confirmed: bool,
    my_vid: Option<u8>,
    peers: BTreeMap<u8, String>,
    rejected: Option<String>,
    last_host_seen: Instant,
    last_hello: Option<Instant>,
    attempt_started: Instant,
    last_ping: Instant,
    rtt_ms: Option<f64>,
    rx: u64,
    tx: u64,
}

enum Role {
    Host(Box<Host>),
    Client(Box<Client>),
}

#[derive(Default)]
struct Bridges {
    map: HashMap<u8, Arc<UdpSocket>>,
    threads: Vec<JoinHandle<()>>,
}

struct State {
    role: Role,
    bridges: Bridges,
    fail_buckets: HashMap<SocketAddrV4, TokenBucket>,
}

struct Inner {
    cfg: Config,
    hs: HandshakeCipher,
    tunnel: UdpSocket,
    seq: AtomicU64,
    stop: AtomicBool,
    dropped: AtomicU64,
    epoch: Instant,
    state: Mutex<State>,
    log: Mutex<VecDeque<String>>,
}

pub struct Node {
    inner: Arc<Inner>,
    threads: Vec<JoinHandle<()>>,
}

fn v4(a: SocketAddr) -> Option<SocketAddrV4> {
    match a {
        SocketAddr::V4(v) => Some(v),
        SocketAddr::V6(_) => None,
    }
}

fn bucket<K: std::hash::Hash + Eq + Copy>(table: &mut HashMap<K, TokenBucket>, key: K, (rate, burst): (f64, f64)) -> &mut TokenBucket {
    if !table.contains_key(&key) && table.len() >= MAX_BUCKETS {
        // Se expulsa una sola entrada (no se vacía la tabla: eso reiniciaría los límites de todos).
        if let Some(k) = table.keys().next().copied() {
            table.remove(&k);
        }
    }
    table.entry(key).or_insert_with(|| TokenBucket::new(rate, burst))
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn log(&self, msg: String) {
        // writeln! sin unwrap: si stderr está cerrado (tubería rota), no debe hacer caer el hilo.
        let _ = std::io::Write::write_fmt(&mut std::io::stderr(), format_args!("{msg}\n"));
        let mut l = self.log.lock().unwrap_or_else(|e| e.into_inner());
        if l.len() >= LOG_MAX {
            l.pop_front();
        }
        l.push_back(msg);
    }

    fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn send(&self, to: SocketAddrV4, data: &[u8], copies: u8) {
        for _ in 0..copies.max(1) {
            let _ = self.tunnel.send_to(data, to);
        }
    }

    fn send_session(&self, to: SocketAddrV4, key: &SessionCipher, ty: u8, src: u8, dst: u8, payload: &[u8], copies: u8) {
        let d = key.seal(ty, src, dst, self.next_seq(), payload);
        self.send(to, &d, copies);
    }

    fn send_handshake(&self, to: SocketAddrV4, ty: u8, src: u8, dst: u8, payload: &[u8]) {
        let d = self.hs.seal(ty, src, dst, self.next_seq(), payload);
        self.send(to, &d, 1);
    }

    fn ping_payload(&self) -> [u8; 8] {
        (self.epoch.elapsed().as_micros() as u64).to_be_bytes()
    }

    fn rtt_ms(&self, payload: &[u8]) -> Option<f64> {
        let ts = u64::from_be_bytes(payload.try_into().ok()?);
        let now = self.epoch.elapsed().as_micros() as u64;
        (ts <= now && now - ts < 60_000_000).then(|| (now - ts) as f64 / 1000.0)
    }

    // --- puentes ---------------------------------------------------------------------------
    fn ensure_bridge(self: &Arc<Self>, br: &mut Bridges, vid: u8, my_vid: Option<u8>) {
        if br.map.contains_key(&vid) || Some(vid) == my_vid || vid == 0 || vid > MAX_VID {
            return;
        }
        let addr = SocketAddrV4::new(self.cfg.vip(vid), self.cfg.game_port);
        let sock = match udp_socket(addr) {
            Ok(s) => Arc::new(s),
            Err(e) => {
                self.log(format!("No se pudo abrir el puente {addr} ({e})"));
                return;
            }
        };
        br.map.insert(vid, sock.clone());
        let me = self.clone();
        br.threads.push(std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            let game = me.cfg.game_addr();
            while !me.stop.load(Ordering::Relaxed) {
                match sock.recv_from(&mut buf) {
                    // Solo lo que envía el emulador local (127.0.0.1:7064) y que quepa en el túnel.
                    Ok((n, from)) if v4(from) == Some(game) && n <= p::MAX_PAYLOAD => {
                        let mut st = me.lock();
                        me.on_local(&mut st, vid, &buf[..n]);
                    }
                    _ => {}
                }
            }
        }));
    }

    fn deliver(&self, br: &Bridges, src_vid: u8, payload: &[u8]) {
        if let Some(s) = br.map.get(&src_vid) {
            let _ = s.send_to(payload, self.cfg.game_addr());
        }
    }

    fn on_local(self: &Arc<Self>, st: &mut State, dst: u8, data: &[u8]) {
        let r = self.cfg.redundancy;
        match &mut st.role {
            Role::Host(h) => {
                if let Some(peer) = h.by_vid.get_mut(&dst)
                    && let Some(s) = &peer.active
                {
                    peer.tx += 1;
                    self.send_session(s.addr, &s.h2c, t::DATA, HOST_VID, dst, data, r);
                }
            }
            Role::Client(c) => {
                if let (Some((c2h, _, _)), Some(addr), Some(me)) = (&c.keys, c.host_addr, c.my_vid) {
                    c.tx += 1;
                    self.send_session(addr, c2h, t::DATA, me, dst, data, r);
                }
            }
        }
    }

    // --- túnel -----------------------------------------------------------------------------
    fn on_tunnel(self: &Arc<Self>, data: &[u8], from: SocketAddrV4) {
        if crate::stun::is_stun(data) {
            return;
        }
        let now = Instant::now();
        let mut st = self.lock();
        let hdr = p::parse_header(data);
        // Lo que llega desde la dirección de una sesión conocida siempre se intenta descifrar: así
        // nadie puede agotar el límite de una víctima falsificando su IP (ni el tráfico atrasado de
        // una sesión anterior penaliza a la nueva).
        let trusted = hdr.is_some_and(|h| match &st.role {
            Role::Host(host) => host.by_vid.get(&h.src).is_some_and(|peer| {
                peer.active.as_ref().is_some_and(|s| s.addr == from) || peer.pending.as_ref().is_some_and(|s| s.addr == from)
            }),
            Role::Client(c) => c.host_addr == Some(from),
        });
        if !trusted
            && let Some(b) = st.fail_buckets.get_mut(&from)
            && !b.has(now)
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return; // este origen envía demasiado tráfico no autenticado: ni se intenta descifrar
        }
        let ok = match hdr {
            None => false,
            Some(hdr) => {
                let State { role, bridges, .. } = &mut *st;
                match role {
                    Role::Host(h) => self.host_datagram(h, bridges, hdr, data, from, now),
                    Role::Client(c) => self.client_datagram(c, bridges, hdr, data, from, now),
                }
            }
        };
        if !ok {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            if !trusted {
                bucket(&mut st.fail_buckets, from, FAIL_RATE).take(now);
            }
        }
    }

    // ===================================== anfitrión =======================================
    fn peers_payload(&self, h: &Host) -> Vec<u8> {
        let mut entries = vec![(HOST_VID, self.cfg.name.clone())];
        entries.extend(h.by_vid.values().filter(|p| p.active.is_some()).map(|p| (p.vid, p.name().to_string())));
        entries.sort();
        let mut out = Vec::new();
        for (vid, name) in entries {
            let raw = p::encode_name(&name, NAME_MAX);
            out.push(vid);
            out.push(raw.len() as u8);
            out.extend(raw);
        }
        out
    }

    fn broadcast_peers(&self, h: &Host) {
        let payload = self.peers_payload(h);
        for peer in h.by_vid.values() {
            if let Some(s) = &peer.active {
                self.send_session(s.addr, &s.h2c, t::PEERS, HOST_VID, peer.vid, &payload, 2);
            }
        }
    }

    fn remove_peer(&self, h: &mut Host, vid: u8, reason: &str) {
        if let Some(peer) = h.by_vid.remove(&vid) {
            h.by_cid.remove(&peer.cid);
            if peer.active.is_some() {
                self.log(format!("{} ({}) ha salido: {reason}", peer.name(), self.cfg.vip(vid)));
                self.broadcast_peers(h);
            }
        }
    }

    fn host_datagram(self: &Arc<Self>, h: &mut Host, br: &mut Bridges, hdr: p::Header, data: &[u8],
                     from: SocketAddrV4, now: Instant) -> bool {
        if hdr.ty == t::HELLO {
            if data.len() > MAX_HANDSHAKE_DATAGRAM {
                return false;
            }
            return match self.hs.open(data) {
                Some(pkt) => self.host_hello(h, pkt, from, now),
                None => false,
            };
        }
        if p::is_handshake(hdr.ty) {
            return false;
        }
        let vid = hdr.src;
        let Some(peer) = h.by_vid.get_mut(&vid) else { return false };
        let mut pkt = peer.active.as_ref().and_then(|s| s.c2h.open(data));
        let mut promoted = None;
        if pkt.is_none()
            && let Some(p2) = peer.pending.as_ref().and_then(|s| s.c2h.open(data))
        {
            let mut sess = peer.pending.take().unwrap();
            sess.addr = from;
            let is_new = peer.active.is_none();
            if let Some(old) = peer.active.take() {
                peer.prev_resume = Some(old.resume);
            }
            peer.active = Some(sess);
            pkt = Some(p2);
            promoted = Some(is_new);
        }
        let Some(pkt) = pkt else { return false };
        if let Some(is_new) = promoted {
            h.punch.remove(&from);
            let name = h.by_vid[&vid].name().to_string();
            if is_new {
                self.ensure_bridge(br, vid, Some(HOST_VID));
                self.log(format!("{name} se ha unido como jugador {vid} ({})", self.cfg.vip(vid)));
            } else {
                self.log(format!("{name} se ha reconectado"));
            }
            self.broadcast_peers(h);
        }
        let peer = h.by_vid.get_mut(&vid).unwrap();
        let sess = peer.active.as_mut().unwrap();
        if !sess.window.accept(pkt.seq) {
            return true; // duplicado de la redundancia o reenvío
        }
        if from != sess.addr {
            // La NAT puede cambiar el puerto: se migra solo si la dirección nueva responde a un nonce.
            let fresh = sess.probe.as_ref().is_none_or(|(a, _, at)| *a != from || now.duration_since(*at) >= Duration::from_secs(1));
            if fresh {
                let mut nonce = b"M".to_vec();
                nonce.extend(p::random_bytes::<8>());
                self.send_session(from, &sess.h2c, t::PING, HOST_VID, vid, &nonce, 1);
                sess.probe = Some((from, nonce, now));
            }
        }
        peer.last_seen = now;
        match pkt.ty {
            t::DATA => {
                peer.rx += 1;
                if pkt.dst == HOST_VID {
                    self.deliver(br, vid, &pkt.payload);
                } else if pkt.dst != vid
                    && let Some(dst) = h.by_vid.get_mut(&pkt.dst)
                    && let Some(ds) = &dst.active
                {
                    dst.tx += 1;
                    self.send_session(ds.addr, &ds.h2c, t::DATA, vid, pkt.dst, &pkt.payload, self.cfg.redundancy);
                }
            }
            t::PING => self.send_session(sess.addr, &sess.h2c, t::PONG, HOST_VID, vid, &pkt.payload, 1),
            t::PONG => {
                if let Some((a, nonce, _)) = &sess.probe
                    && *a == from
                    && p::ct_eq(nonce, &pkt.payload)
                {
                    sess.addr = from;
                    sess.probe = None;
                } else if let Some(r) = self.rtt_ms(&pkt.payload) {
                    peer.rtt_ms = Some(r);
                }
            }
            t::BYE => self.remove_peer(h, vid, "desconexión"),
            _ => {}
        }
        true
    }

    fn host_hello(&self, h: &mut Host, pkt: p::Packet, from: SocketAddrV4, now: Instant) -> bool {
        let body = &pkt.payload;
        let head = p::CLIENT_ID_LEN + p::PUB_LEN + p::PROOF_LEN;
        if body.len() < head {
            return false;
        }
        let cid: [u8; p::CLIENT_ID_LEN] = body[..p::CLIENT_ID_LEN].try_into().unwrap();
        let pub_a: [u8; p::PUB_LEN] = body[p::CLIENT_ID_LEN..p::CLIENT_ID_LEN + p::PUB_LEN].try_into().unwrap();
        let proof = &body[p::CLIENT_ID_LEN + p::PUB_LEN..head];
        let name = p::sanitize_name(&body[head..], NAME_MAX);
        let known = h.by_cid.get(&cid).copied();
        if let Some(vid) = known {
            let peer = &h.by_vid[&vid];
            if let Some(pend) = &peer.pending
                && pend.pub_a == pub_a
            {
                self.send(from, &pend.welcome, 1); // mismo WELCOME, sin coste extra
                return true;
            }
            if peer.active.as_ref().is_some_and(|s| s.pub_a == pub_a) {
                return true;
            }
        }
        let fp: [u8; 32] = sha2::Digest::finalize(<sha2::Sha256 as sha2::Digest>::new_with_prefix(pub_a)).into();
        if h.seen_pubs.contains(&fp) {
            return true; // HELLO antiguo reenviado: nunca vuelve a abrir una sesión
        }
        if let Some(vid) = known {
            let peer = &h.by_vid[&vid];
            if let Some(act) = &peer.active {
                // Reconexión a una sesión activa: solo si demuestra que es el mismo cliente.
                let ok = std::iter::once(act.resume)
                    .chain(peer.prev_resume)
                    .any(|k| p::ct_eq(&p::resume_proof(&k, &pub_a), proof));
                if !ok {
                    return true;
                }
            }
        }
        if !bucket(&mut h.dh_ip, *from.ip(), DH_RATE_IP).take(now) || !h.dh_global.take(now) {
            return true; // límite de saludos por segundo; el cliente lo reintentará
        }
        let vid = match known {
            Some(v) => v,
            None => {
                let pending = h.by_vid.values().filter(|p| p.active.is_none()).count();
                let free = (HOST_VID + 1..=MAX_VID).find(|v| !h.by_vid.contains_key(v));
                let (Some(v), true) = (free, pending < MAX_PENDING) else {
                    let mut pl = p::reject_tag(&pub_a).to_vec();
                    pl.extend_from_slice("sala llena".as_bytes());
                    self.send_handshake(from, t::REJECT, HOST_VID, 0, &pl);
                    return true;
                };
                h.by_cid.insert(cid, v);
                h.by_vid.insert(v, ClientPeer {
                    cid, vid: v, active: None, pending: None, prev_resume: None,
                    last_seen: now, rtt_ms: None, rx: 0, tx: 0,
                });
                v
            }
        };
        // Solo se marca la clave A como usada cuando de verdad abre una sesión (con hueco): si se
        // marcara antes de un REJECT, ese cliente no podría volver a entrar con ella.
        h.seen_pubs.insert(fp);
        h.seen_order.push_back(fp);
        if h.seen_order.len() > SEEN_PUBS_MAX
            && let Some(old) = h.seen_order.pop_front()
        {
            h.seen_pubs.remove(&old);
        }
        let dh = p::DhKey::generate();
        let Some(shared) = dh.shared(&pub_a) else {
            if h.by_vid[&vid].active.is_none() && h.by_vid[&vid].pending.is_none() {
                self.remove_peer(h, vid, "saludo inválido");
            }
            return false;
        };
        let keys = p::session_keys(&self.cfg.room_key, &cid, &pub_a, &dh.public, &shared);
        let mut payload = vec![vid];
        payload.extend_from_slice(&dh.public);
        payload.extend_from_slice(&p::welcome_proof(&keys.h2c, &pub_a, &dh.public, vid));
        let welcome = self.hs.seal(t::WELCOME, HOST_VID, vid, self.next_seq(), &payload);
        self.send(from, &welcome, 1);
        h.by_vid.get_mut(&vid).unwrap().pending = Some(Session {
            c2h: SessionCipher::new(&keys.c2h),
            h2c: SessionCipher::new(&keys.h2c),
            resume: keys.resume,
            pub_a,
            welcome,
            name,
            addr: from,
            created: now,
            window: ReplayWindow::default(),
            probe: None,
        });
        true
    }

    fn host_tick(&self, h: &mut Host, now: Instant) {
        h.punch.retain(|_, deadline| now < *deadline);
        for ep in h.punch.keys() {
            self.send_handshake(*ep, t::PUNCH, HOST_VID, 0, b"");
        }
        let expired: Vec<u8> = h
            .by_vid
            .values_mut()
            .filter_map(|peer| {
                if peer.pending.as_ref().is_some_and(|s| now.duration_since(s.created) > PENDING_TIMEOUT) {
                    peer.pending = None;
                }
                (peer.active.is_none() && peer.pending.is_none()).then_some(peer.vid)
            })
            .collect();
        for vid in expired {
            self.remove_peer(h, vid, "saludo sin confirmar");
        }
        if h.last_ping.is_none_or(|t0| now.duration_since(t0) >= PING_INTERVAL) {
            h.last_ping = Some(now);
            let stale: Vec<u8> = h
                .by_vid
                .values()
                .filter(|p| p.active.is_some() && now.duration_since(p.last_seen) > PEER_TIMEOUT)
                .map(|p| p.vid)
                .collect();
            for vid in stale {
                self.remove_peer(h, vid, "sin respuesta");
            }
            for peer in h.by_vid.values() {
                if let Some(s) = &peer.active {
                    self.send_session(s.addr, &s.h2c, t::PING, HOST_VID, peer.vid, &self.ping_payload(), 1);
                }
            }
        }
        if h.last_peers.is_none_or(|t0| now.duration_since(t0) >= PEERS_INTERVAL) {
            h.last_peers = Some(now);
            self.broadcast_peers(h);
        }
    }

    // ====================================== cliente ========================================
    fn client_hello(&self, c: &Client) {
        let mut pl = c.cid.to_vec();
        pl.extend_from_slice(&c.dh.public);
        match &c.resume_key {
            Some(k) => pl.extend_from_slice(&p::resume_proof(k, &c.dh.public)),
            None => pl.extend_from_slice(&[0u8; p::PROOF_LEN]),
        }
        pl.extend(p::encode_name(&self.cfg.name, NAME_MAX));
        for ep in &c.endpoints {
            self.send_handshake(*ep, t::HELLO, 0, HOST_VID, &pl);
        }
    }

    fn client_disconnect(c: &mut Client) {
        c.host_addr = None;
        c.keys = None;
        c.confirmed = false;
        Self::client_new_attempt(c, Instant::now());
    }

    /// Clave DH nueva: en cada reconexión, tras un rechazo y si un intento no recibe WELCOME a
    /// tiempo (una clave ya vista por el anfitrión nunca vuelve a abrir sesión).
    fn client_new_attempt(c: &mut Client, now: Instant) {
        c.dh = p::DhKey::generate();
        c.attempt_started = now;
    }

    fn client_datagram(self: &Arc<Self>, c: &mut Client, br: &mut Bridges, hdr: p::Header, data: &[u8],
                       from: SocketAddrV4, now: Instant) -> bool {
        // El anfitrión puede responder por cualquiera de las direcciones del código de sala.
        if Some(from) != c.host_addr && !c.endpoints.contains(&from) {
            return false;
        }
        if p::is_handshake(hdr.ty) {
            let Some(pkt) = self.hs.open(data) else { return false };
            if c.keys.is_some() {
                return true;
            }
            match pkt.ty {
                t::WELCOME => return self.client_welcome(c, pkt, from, now),
                t::REJECT if pkt.payload.len() >= 8 && pkt.payload[..8] == p::reject_tag(&c.dh.public) => {
                    // Texto fijo: el motivo que viene en el paquete no se muestra (lo podría
                    // falsificar cualquier miembro que viera el saludo). Se sigue reintentando.
                    if c.rejected.is_none() {
                        self.log("La sala está llena; se seguirá intentando entrar".into());
                    }
                    c.rejected = Some("la sala está llena; se sigue intentando".into());
                    Self::client_new_attempt(c, now);
                }
                _ => {}
            }
            return true;
        }
        let Some((_, h2c, resume)) = &c.keys else { return false };
        if hdr.src != HOST_VID && hdr.ty != t::DATA {
            return false;
        }
        let Some(pkt) = h2c.open(data) else { return false };
        let resume = *resume;
        if !c.window.accept(pkt.seq) {
            return true;
        }
        if !c.confirmed {
            c.confirmed = true; // el anfitrión ya usa la sesión nueva: sirve para reanudar
            c.resume_key = Some(resume);
        }
        c.host_addr = Some(from);
        c.last_host_seen = now;
        let me = c.my_vid.unwrap_or(0);
        match pkt.ty {
            t::DATA if pkt.dst == me && pkt.src != me && (1..=MAX_VID).contains(&pkt.src) => {
                c.rx += 1;
                self.deliver(br, pkt.src, &pkt.payload);
            }
            t::PEERS => {
                let mut peers = BTreeMap::new();
                let mut i = 0;
                let pl = &pkt.payload;
                while i + 2 <= pl.len() {
                    let (vid, n) = (pl[i], pl[i + 1] as usize);
                    let end = (i + 2 + n).min(pl.len());
                    if (1..=MAX_VID).contains(&vid) {
                        peers.insert(vid, p::sanitize_name(&pl[i + 2..end], NAME_MAX));
                    }
                    i += 2 + n;
                }
                if peers.keys().ne(c.peers.keys()) {
                    let list: Vec<String> = peers.iter().map(|(v, n)| format!("{v}:{n}")).collect();
                    self.log(format!("Jugadores: {}", list.join(", ")));
                }
                for vid in peers.keys() {
                    self.ensure_bridge(br, *vid, c.my_vid);
                }
                c.peers = peers;
            }
            t::PING => {
                let (c2h, _, _) = c.keys.as_ref().unwrap();
                self.send_session(from, c2h, t::PONG, me, HOST_VID, &pkt.payload, 1);
            }
            t::PONG => {
                if let Some(r) = self.rtt_ms(&pkt.payload) {
                    c.rtt_ms = Some(r);
                }
            }
            t::BYE => {
                self.log("El anfitrión ha cerrado la sala".into());
                Self::client_disconnect(c);
            }
            _ => {}
        }
        true
    }

    fn client_welcome(&self, c: &mut Client, pkt: p::Packet, from: SocketAddrV4, now: Instant) -> bool {
        let b = &pkt.payload;
        if b.len() != 1 + p::PUB_LEN + p::PROOF_LEN || !(HOST_VID + 1..=MAX_VID).contains(&b[0]) {
            return false;
        }
        let vid = b[0];
        let pub_b: [u8; p::PUB_LEN] = b[1..1 + p::PUB_LEN].try_into().unwrap();
        let Some(shared) = c.dh.shared(&pub_b) else { return false };
        let keys = p::session_keys(&self.cfg.room_key, &c.cid, &c.dh.public, &pub_b, &shared);
        if !p::ct_eq(&p::welcome_proof(&keys.h2c, &c.dh.public, &pub_b, vid), &b[1 + p::PUB_LEN..]) {
            return false; // WELCOME de otra sesión (p. ej. reenviado)
        }
        let c2h = SessionCipher::new(&keys.c2h);
        // Confirma la sesión enseguida: cualquier paquete con la clave nueva sirve.
        self.send_session(from, &c2h, t::PING, vid, HOST_VID, &self.ping_payload(), 2);
        c.keys = Some((c2h, SessionCipher::new(&keys.h2c), keys.resume));
        c.window = ReplayWindow::default();
        c.host_addr = Some(from);
        c.last_host_seen = now;
        c.last_ping = now;
        c.my_vid = Some(vid);
        c.rejected = None;
        self.log(format!("Conectado como jugador {vid}. En melonDS conéctate a {}", self.cfg.vip(HOST_VID)));
        true
    }

    fn client_tick(&self, c: &mut Client, now: Instant) {
        if c.keys.is_none() {
            if now.duration_since(c.attempt_started) > PENDING_TIMEOUT + Duration::from_secs(1) {
                Self::client_new_attempt(c, now); // los WELCOME de este intento se perdieron
            }
            if c.last_hello.is_none_or(|t0| now.duration_since(t0) >= HELLO_INTERVAL) {
                c.last_hello = Some(now);
                self.client_hello(c);
            }
            return;
        }
        if now.duration_since(c.last_host_seen) > PEER_TIMEOUT {
            self.log("Se ha perdido la conexión con el anfitrión; reconectando...".into());
            Self::client_disconnect(c);
            return;
        }
        if now.duration_since(c.last_ping) >= PING_INTERVAL {
            c.last_ping = now;
            let (c2h, _, _) = c.keys.as_ref().unwrap();
            self.send_session(c.host_addr.unwrap(), c2h, t::PING, c.my_vid.unwrap(), HOST_VID, &self.ping_payload(), 1);
        }
    }
}

// ==========================================================================================
pub enum Mode {
    Host,
    Client(Vec<SocketAddrV4>),
}

impl Node {
    /// Arranca un nodo sobre un socket ya abierto con `udp_socket` (así antes se puede consultar STUN).
    pub fn start(cfg: Config, tunnel: UdpSocket, mode: Mode) -> io::Result<Node> {
        if !(1..=4).contains(&cfg.redundancy) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "la redundancia debe estar entre 1 y 4"));
        }
        tunnel.set_read_timeout(Some(RECV_TIMEOUT))?;
        let now = Instant::now();
        let role = match mode {
            Mode::Host => Role::Host(Box::new(Host {
                by_vid: BTreeMap::new(),
                by_cid: HashMap::new(),
                punch: HashMap::new(),
                seen_pubs: HashSet::new(),
                seen_order: VecDeque::new(),
                dh_global: TokenBucket::new(DH_RATE_GLOBAL.0, DH_RATE_GLOBAL.1),
                dh_ip: HashMap::new(),
                last_ping: None,
                last_peers: None,
            })),
            Mode::Client(endpoints) => {
                if endpoints.is_empty() {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "faltan direcciones del anfitrión"));
                }
                Role::Client(Box::new(Client {
                    cid: p::random_bytes(),
                    endpoints,
                    host_addr: None,
                    keys: None,
                    window: ReplayWindow::default(),
                    dh: p::DhKey::generate(),
                    resume_key: None,
                    confirmed: false,
                    my_vid: None,
                    peers: BTreeMap::new(),
                    rejected: None,
                    last_host_seen: now,
                    last_hello: None,
                    attempt_started: now,
                    last_ping: now,
                    rtt_ms: None,
                    rx: 0,
                    tx: 0,
                }))
            }
        };
        let inner = Arc::new(Inner {
            hs: HandshakeCipher::from_room_key(&cfg.room_key),
            cfg,
            tunnel,
            seq: AtomicU64::new(0),
            stop: AtomicBool::new(false),
            dropped: AtomicU64::new(0),
            epoch: now,
            state: Mutex::new(State { role, bridges: Bridges::default(), fail_buckets: HashMap::new() }),
            log: Mutex::new(VecDeque::new()),
        });
        let rx = inner.clone();
        let tk = inner.clone();
        let threads = vec![
            std::thread::spawn(move || {
                let mut buf = vec![0u8; 65536];
                while !rx.stop.load(Ordering::Relaxed) {
                    match rx.tunnel.recv_from(&mut buf) {
                        Ok((n, from)) => {
                            if let Some(from) = v4(from) {
                                rx.on_tunnel(&buf[..n], from);
                            }
                        }
                        Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
                        Err(_) => std::thread::sleep(Duration::from_millis(10)), // sin bucle activo
                    }
                }
            }),
            std::thread::spawn(move || {
                while !tk.stop.load(Ordering::Relaxed) {
                    {
                        let now = Instant::now();
                        let mut st = tk.lock();
                        match &mut st.role {
                            Role::Host(h) => tk.host_tick(h, now),
                            Role::Client(c) => tk.client_tick(c, now),
                        }
                    }
                    std::thread::sleep(TICK);
                }
            }),
        ];
        Ok(Node { inner, threads })
    }

    pub fn local_port(&self) -> u16 {
        self.inner.tunnel.local_addr().map(|a| a.port()).unwrap_or(0)
    }

    pub fn config(&self) -> &Config {
        &self.inner.cfg
    }

    pub fn add_punch_targets(&self, endpoints: &[SocketAddrV4]) {
        let mut st = self.inner.lock();
        if let Role::Host(h) = &mut st.role {
            let deadline = Instant::now() + PUNCH_DURATION;
            for ep in endpoints {
                h.punch.insert(*ep, deadline);
            }
        }
    }

    /// Mensajes nuevos del registro desde la última llamada.
    pub fn take_log(&self) -> Vec<String> {
        self.inner.log.lock().unwrap_or_else(|e| e.into_inner()).drain(..).collect()
    }

    pub fn snapshot(&self) -> Snapshot {
        let st = self.inner.lock();
        let mut s = Snapshot {
            dropped: self.inner.dropped.load(Ordering::Relaxed),
            local_port: self.local_port(),
            ..Default::default()
        };
        match &st.role {
            Role::Host(h) => {
                s.is_host = true;
                s.connected = true;
                s.my_vid = Some(HOST_VID);
                s.players = h
                    .by_vid
                    .values()
                    .filter(|p| p.active.is_some())
                    .map(|p| PlayerInfo { vid: p.vid, name: p.name().into(), rtt_ms: p.rtt_ms, rx: p.rx, tx: p.tx })
                    .collect();
            }
            Role::Client(c) => {
                s.connected = c.keys.is_some();
                s.my_vid = c.my_vid;
                s.rtt_ms = c.rtt_ms;
                s.rx = c.rx;
                s.tx = c.tx;
                s.rejected = c.rejected.clone();
                s.players = c
                    .peers
                    .iter()
                    .map(|(v, n)| PlayerInfo { vid: *v, name: n.clone(), rtt_ms: None, rx: 0, tx: 0 })
                    .collect();
            }
        }
        s
    }

    /// Cierra la sala o sale de ella de forma ordenada.
    pub fn stop(&mut self) {
        if self.inner.stop.swap(true, Ordering::Relaxed) {
            return;
        }
        {
            let st = self.inner.lock();
            match &st.role {
                Role::Host(h) => {
                    for peer in h.by_vid.values() {
                        if let Some(s) = &peer.active {
                            self.inner.send_session(s.addr, &s.h2c, t::BYE, HOST_VID, peer.vid, b"", 3);
                        }
                    }
                }
                Role::Client(c) => {
                    if let (Some((c2h, _, _)), Some(a), Some(me)) = (&c.keys, c.host_addr, c.my_vid) {
                        self.inner.send_session(a, c2h, t::BYE, me, HOST_VID, b"", 3);
                    }
                }
            }
        }
        for th in self.threads.drain(..) {
            let _ = th.join();
        }
        let bridge_threads: Vec<_> = self.inner.lock().bridges.threads.drain(..).collect();
        for th in bridge_threads {
            let _ = th.join();
        }
        self.inner.lock().bridges.map.clear();
    }

    // --- ganchos para los tests de seguridad ------------------------------------------------
    #[doc(hidden)]
    pub fn debug_inject(&self, data: &[u8], from: SocketAddrV4) {
        self.inner.on_tunnel(data, from);
    }

    #[doc(hidden)]
    pub fn debug_client_keys(&self) -> Option<([u8; p::CLIENT_ID_LEN], u8)> {
        let st = self.inner.lock();
        match &st.role {
            Role::Client(c) => c.my_vid.map(|v| (c.cid, v)),
            Role::Host(_) => None,
        }
    }

    #[doc(hidden)]
    pub fn debug_force_reconnect(&self) {
        let mut st = self.inner.lock();
        if let Role::Client(c) = &mut st.role {
            Inner::client_disconnect(c);
        }
    }

    #[doc(hidden)]
    pub fn debug_confirmed(&self) -> bool {
        let st = self.inner.lock();
        matches!(&st.role, Role::Client(c) if c.confirmed)
    }

    #[doc(hidden)]
    pub fn debug_peer_addr(&self, vid: u8) -> Option<SocketAddrV4> {
        let st = self.inner.lock();
        match &st.role {
            Role::Host(h) => h.by_vid.get(&vid).and_then(|p| p.active.as_ref()).map(|s| s.addr),
            Role::Client(_) => None,
        }
    }

    #[doc(hidden)]
    pub fn debug_host_counts(&self) -> (usize, usize) {
        let st = self.inner.lock();
        match &st.role {
            Role::Host(h) => (h.by_vid.len(), h.seen_pubs.len()),
            Role::Client(_) => (0, 0),
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop();
    }
}
