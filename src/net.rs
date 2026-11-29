//! Arranque de salas (anfitrión y cliente) con descubrimiento de direcciones: lo comparten la GUI y la consola.

use crate::node::{self, Config, Mode, Node};
use crate::protocol::{random_bytes, ROOM_KEY_LEN};
use crate::roomcode::{check_endpoint, make_join_code, make_room_code, parse_room_code};
use crate::stun;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::time::Duration;

pub const DEFAULT_HOST_PORT: u16 = 47064;

#[derive(Clone, Debug)]
pub struct Options {
    pub name: String,
    pub port: u16,
    pub redundancy: u8,
    pub game_port: u16,
    pub stun_server: Option<String>,
    pub public: Option<SocketAddrV4>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            name: "jugador".into(),
            port: DEFAULT_HOST_PORT,
            redundancy: 2,
            game_port: 7064,
            stun_server: Some(stun::DEFAULT_SERVER.into()),
            public: None,
        }
    }
}

/// IPv4 de las interfaces locales que valen para un código (sin loopback ni autoconfiguradas).
pub fn local_ipv4s() -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    // connect() en UDP solo elige la interfaz de salida; no envía nada.
    if let Ok(s) = UdpSocket::bind("0.0.0.0:0")
        && s.connect("192.0.2.1:9").is_ok()
        && let Ok(std::net::SocketAddr::V4(a)) = s.local_addr()
    {
        out.push(*a.ip());
    }
    out.retain(|ip| check_endpoint(SocketAddrV4::new(*ip, 1)).is_ok());
    out
}

fn endpoints(sock: &UdpSocket, opts: &Options, port: u16) -> (Vec<SocketAddrV4>, bool) {
    let mut eps = Vec::new();
    if let Some(p) = opts.public {
        eps.push(p);
    }
    let mut stun_ok = opts.stun_server.is_none();
    if let Some(server) = &opts.stun_server
        && let Some(p) = stun::query(sock, server, 3, Duration::from_millis(1200))
    {
        eps.push(p);
        stun_ok = true;
    }
    eps.extend(local_ipv4s().into_iter().map(|ip| SocketAddrV4::new(ip, port)));
    eps.retain(|e| check_endpoint(*e).is_ok());
    eps.dedup();
    (eps, stun_ok)
}

pub struct HostRoom {
    pub node: Node,
    pub code: String,
    pub stun_ok: bool,
}

pub fn open_host(opts: &Options) -> Result<HostRoom, String> {
    let key: [u8; ROOM_KEY_LEN] = random_bytes();
    let mut cfg = Config::new(key);
    cfg.tunnel_bind = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, opts.port);
    cfg.name = opts.name.clone();
    cfg.redundancy = opts.redundancy;
    cfg.game_port = opts.game_port;
    let sock = node::udp_socket(cfg.tunnel_bind)
        .map_err(|e| format!("No se pudo abrir el puerto UDP {} ({e}). Prueba con otro.", opts.port))?;
    let port = sock.local_addr().map(|a| a.port()).unwrap_or(opts.port);
    let (eps, stun_ok) = endpoints(&sock, opts, port);
    let code = make_room_code(&key, &eps).map_err(|e| format!("No se pudo crear el código: {e}"))?;
    let node = Node::start(cfg, sock, Mode::Host).map_err(|e| e.to_string())?;
    Ok(HostRoom { node, code, stun_ok })
}

pub struct ClientRoom {
    pub node: Node,
    /// Código NDSJ- para que el anfitrión perfore su NAT si la conexión directa no funciona.
    pub join_code: Option<String>,
}

pub fn open_client(code: &str, opts: &Options) -> Result<ClientRoom, String> {
    let (key, host_eps) = parse_room_code(code)?;
    let mut cfg = Config::new(key);
    cfg.tunnel_bind = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
    cfg.name = opts.name.clone();
    cfg.redundancy = opts.redundancy;
    cfg.game_port = opts.game_port;
    let sock = node::udp_socket(cfg.tunnel_bind).map_err(|e| format!("No se pudo abrir un puerto UDP ({e})"))?;
    let port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
    let (mine, _) = endpoints(&sock, &Options { public: None, ..opts.clone() }, port);
    let join_code = make_join_code(&mine).ok();
    let node = Node::start(cfg, sock, Mode::Client(host_eps)).map_err(|e| e.to_string())?;
    Ok(ClientRoom { node, join_code })
}
