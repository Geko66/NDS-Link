//! Pruebas extremo a extremo en un solo PC: cada "máquina" usa su propio rango de IPs virtuales
//! y su propio puerto de juego, y un "juego falso" en 127.0.0.1:<puerto> hace de melonDS.

use ndslink::node::{self, Config, Mode, Node, DH_RATE_IP, PENDING_TIMEOUT};
use ndslink::protocol::{self as p, t, DhKey, HandshakeCipher};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

static NEXT_PORT: AtomicU16 = AtomicU16::new(0);

fn base_port() -> u16 {
    if NEXT_PORT.load(Ordering::SeqCst) == 0 {
        let _ = NEXT_PORT.compare_exchange(0, 20000 + (std::process::id() % 3000) as u16 * 10, Ordering::SeqCst, Ordering::SeqCst);
    }
    NEXT_PORT.fetch_add(10, Ordering::SeqCst)
}

fn loopback(port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)
}

fn cfg(key: [u8; 16], third: u8, game_port: u16, name: &str) -> Config {
    let mut c = Config::new(key);
    c.tunnel_bind = loopback(0);
    c.vip_prefix = [127, 78, third];
    c.game_port = game_port;
    c.name = name.into();
    c
}

fn start(c: Config, mode: Mode) -> Node {
    let s = node::udp_socket(c.tunnel_bind).unwrap();
    Node::start(c, s, mode).unwrap()
}

fn wait(what: &str, secs: u64, mut cond: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(secs);
    while !cond() {
        assert!(Instant::now() < end, "no se alcanzó: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn game(port: u16) -> UdpSocket {
    let s = UdpSocket::bind(loopback(port)).unwrap();
    s.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    s
}

fn recv(s: &UdpSocket) -> Option<(Vec<u8>, SocketAddrV4)> {
    let mut b = [0u8; 2048];
    match s.recv_from(&mut b) {
        Ok((n, std::net::SocketAddr::V4(a))) => Some((b[..n].to_vec(), a)),
        _ => None,
    }
}

/// Envía hasta que llegue (los puentes se abren unos milisegundos después de conectar).
fn send_until(from: &UdpSocket, to: SocketAddrV4, data: &[u8], sink: &UdpSocket) -> SocketAddrV4 {
    for _ in 0..20 {
        from.send_to(data, to).unwrap();
        if let Some((d, src)) = recv(sink) {
            assert_eq!(d, data);
            while recv(sink).is_some() {} // vacía duplicados de reintentos anteriores
            return src;
        }
    }
    panic!("no llegó {to}");
}

#[test]
fn three_player_mesh_via_host() {
    let bp = base_port();
    let (gh, ga, gb) = (bp, bp + 1, bp + 2);
    let key = p::random_bytes();
    let host = start(cfg(key, 1, gh, "Host"), Mode::Host);
    let hep = vec![loopback(host.local_port())];
    let a = start(cfg(key, 2, ga, "Ana"), Mode::Client(hep.clone()));
    let b = start(cfg(key, 3, gb, "Bea"), Mode::Client(vec![SocketAddrV4::new(Ipv4Addr::new(10, 255, 255, 1), 9), hep[0]]));
    wait("conexión", 5, || a.snapshot().connected && b.snapshot().connected && host.snapshot().players.len() == 2);
    let (va, vb) = (a.snapshot().my_vid.unwrap(), b.snapshot().my_vid.unwrap());
    assert_ne!(va, vb);
    let (sh, sa, sb) = (game(gh), game(ga), game(gb));

    // A -> anfitrión: el anfitrión ve a A en su IP virtual.
    let src = send_until(&sa, SocketAddrV4::new(Ipv4Addr::new(127, 78, 2, 1), ga), b"a->h", &sh);
    assert_eq!(src, SocketAddrV4::new(Ipv4Addr::new(127, 78, 1, va), gh));
    // El anfitrión responde a esa dirección y A lo ve desde la IP virtual del anfitrión.
    let src = send_until(&sh, src, b"h->a", &sa);
    assert_eq!(src, SocketAddrV4::new(Ipv4Addr::new(127, 78, 2, 1), ga));
    // Malla: A -> B con la IP virtual de B (la que melonDS recibe en la lista de jugadores).
    let src = send_until(&sa, SocketAddrV4::new(Ipv4Addr::new(127, 78, 2, vb), ga), b"a->b", &sb);
    assert_eq!(src, SocketAddrV4::new(Ipv4Addr::new(127, 78, 3, va), gb));

    // La redundancia no duplica entregas.
    sa.send_to(b"una", SocketAddrV4::new(Ipv4Addr::new(127, 78, 2, 1), ga)).unwrap();
    assert_eq!(recv(&sh).unwrap().0, b"una");
    assert!(recv(&sh).is_none());

    // Un cliente con otra clave no entra, y la basura se descarta.
    let evil = start(cfg(p::random_bytes(), 9, bp + 3, "x"), Mode::Client(hep.clone()));
    UdpSocket::bind(loopback(0)).unwrap().send_to(&[0u8; 64], hep[0]).unwrap();
    std::thread::sleep(Duration::from_millis(800));
    assert!(!evil.snapshot().connected);
    assert_eq!(host.snapshot().players.len(), 2);
    assert!(host.snapshot().dropped > 0);

    // El ping se mide en los dos lados.
    wait("ping", 4, || a.snapshot().rtt_ms.is_some() && host.snapshot().players.iter().all(|p| p.rtt_ms.is_some()));

    // Salida ordenada de B.
    drop(b);
    wait("salida de B", 3, || host.snapshot().players.len() == 1 && a.snapshot().players.len() == 2);
}

#[test]
fn reconnect_keeps_player_slot() {
    let bp = base_port();
    let key = p::random_bytes();
    let host = start(cfg(key, 1, bp, "Host"), Mode::Host);
    let a = start(cfg(key, 2, bp + 1, "Ana"), Mode::Client(vec![loopback(host.local_port())]));
    wait("conexión", 5, || a.debug_confirmed());
    let vid = a.snapshot().my_vid;
    for _ in 0..2 {
        a.debug_force_reconnect();
        wait("reconexión", 5, || a.debug_confirmed());
        assert_eq!(a.snapshot().my_vid, vid); // melonDS no nota el cambio
        assert_eq!(host.snapshot().players.len(), 1);
    }
}

fn hello(key: &[u8; 16], cid: [u8; 8], dh: &DhKey, seq: u64) -> Vec<u8> {
    let mut pl = cid.to_vec();
    pl.extend_from_slice(&dh.public);
    pl.extend_from_slice(&[0u8; p::PROOF_LEN]);
    pl.extend_from_slice(b"malo");
    HandshakeCipher::from_room_key(key).seal(t::HELLO, 0, 1, seq, &pl)
}

#[test]
fn member_cannot_take_over_active_session_by_cid() {
    let bp = base_port();
    let key = p::random_bytes();
    let host = start(cfg(key, 1, bp, "Host"), Mode::Host);
    let a = start(cfg(key, 2, bp + 1, "Ana"), Mode::Client(vec![loopback(host.local_port())]));
    wait("conexión", 5, || a.debug_confirmed());
    let (cid, vid) = a.debug_client_keys().unwrap();
    let before = host.debug_peer_addr(vid);
    let atk = UdpSocket::bind(loopback(0)).unwrap();
    atk.send_to(&hello(&key, cid, &DhKey::generate(), 99), loopback(host.local_port())).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(host.debug_peer_addr(vid), before);
    assert_eq!(host.snapshot().players.len(), 1);
    assert!(a.snapshot().connected);
}

#[test]
fn replayed_hello_never_reopens_a_session() {
    let bp = base_port();
    let key = p::random_bytes();
    let host = start(cfg(key, 1, bp, "Host"), Mode::Host);
    let atk = UdpSocket::bind(loopback(0)).unwrap();
    let pkt = hello(&key, p::random_bytes(), &DhKey::generate(), 1);
    atk.send_to(&pkt, loopback(host.local_port())).unwrap();
    wait("pendiente", 2, || host.debug_host_counts() == (1, 1));
    std::thread::sleep(PENDING_TIMEOUT + Duration::from_millis(700));
    assert_eq!(host.debug_host_counts().0, 0, "la sesión pendiente caduca y libera el hueco");
    atk.send_to(&pkt, loopback(host.local_port())).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(host.debug_host_counts().0, 0, "el HELLO reenviado se ignora");
    assert!(host.snapshot().players.is_empty());
}

#[test]
fn dh_handshakes_are_rate_limited() {
    let bp = base_port();
    let key = p::random_bytes();
    let host = start(cfg(key, 1, bp, "Host"), Mode::Host);
    let atk = UdpSocket::bind(loopback(0)).unwrap();
    for i in 0..40 {
        atk.send_to(&hello(&key, p::random_bytes(), &DhKey::generate(), i), loopback(host.local_port())).unwrap();
    }
    std::thread::sleep(Duration::from_millis(400));
    assert!(host.debug_host_counts().1 <= DH_RATE_IP.1 as usize + 2);
}

#[test]
fn unauthenticated_traffic_gets_no_answer() {
    let bp = base_port();
    let host = start(cfg(p::random_bytes(), 1, bp, "Host"), Mode::Host);
    let atk = UdpSocket::bind(loopback(0)).unwrap();
    atk.set_read_timeout(Some(Duration::from_millis(400))).unwrap();
    atk.send_to(&hello(&p::random_bytes(), p::random_bytes(), &DhKey::generate(), 1), loopback(host.local_port())).unwrap();
    let mut big = hello(&p::random_bytes(), p::random_bytes(), &DhKey::generate(), 2);
    big.resize(1000, 0);
    atk.send_to(&big, loopback(host.local_port())).unwrap();
    let mut buf = [0u8; 100];
    assert!(atk.recv_from(&mut buf).is_err());
    assert_eq!(host.debug_host_counts(), (0, 0));
    assert_eq!(host.snapshot().dropped, 2);
}

#[test]
fn rejected_player_can_join_once_a_slot_frees() {
    // M3: con la sala llena el jugador recibe REJECT; al liberarse un hueco debe poder entrar
    // (antes su clave quedaba marcada como «ya vista» y se quedaba fuera para siempre).
    let bp = base_port();
    let key = p::random_bytes();
    let host = start(cfg(key, 1, bp, "Host"), Mode::Host);
    let hep = vec![loopback(host.local_port())];
    let mut full: Vec<Node> = Vec::new();
    for i in 0..15u8 {
        full.push(start(cfg(key, 10 + i, bp + 100 + i as u16, "lleno"), Mode::Client(hep.clone())));
    }
    wait("sala llena", 30, || host.snapshot().players.len() == 15);
    let late = start(cfg(key, 40, bp + 200, "tarde"), Mode::Client(hep.clone()));
    wait("rechazo", 10, || late.snapshot().rejected.is_some());
    assert!(!late.snapshot().connected);
    drop(full.pop()); // un jugador sale y deja hueco
    wait("entrada tras liberarse un hueco", 15, || late.snapshot().connected);
    assert!(late.snapshot().rejected.is_none());
}

#[test]
fn spoofed_garbage_cannot_lock_out_a_player() {
    // M1: basura enviada «desde» otro origen no agota el límite del jugador legítimo.
    let bp = base_port();
    let key = p::random_bytes();
    let host = start(cfg(key, 1, bp, "Host"), Mode::Host);
    let a = start(cfg(key, 2, bp + 1, "Ana"), Mode::Client(vec![loopback(host.local_port())]));
    wait("conexión", 5, || a.debug_confirmed());
    let (_, vid) = a.debug_client_keys().unwrap();
    let a_addr = host.debug_peer_addr(vid).unwrap();
    // Simula un atacante que falsifica la dirección de A (misma IP y puerto) con basura.
    let junk = HandshakeCipher::from_room_key(&p::random_bytes()).seal(t::HELLO, 0, 1, 1, &[0u8; 64]);
    for _ in 0..1000 {
        host.debug_inject(&junk, a_addr);
    }
    // ...y desde la misma IP con otro puerto (CGNAT): solo penaliza ese origen.
    for _ in 0..1000 {
        host.debug_inject(&junk, SocketAddrV4::new(*a_addr.ip(), 1));
    }
    std::thread::sleep(Duration::from_millis(2500));
    let rx_before = host.snapshot().players[0].rx;
    let (sh, sa) = (game(bp), game(bp + 1));
    send_until(&sa, SocketAddrV4::new(Ipv4Addr::new(127, 78, 2, 1), bp + 1), b"sigo-vivo", &sh);
    assert!(host.snapshot().players[0].rx > rx_before);
    assert!(a.snapshot().connected);
}
