//! Cliente STUN mínimo (RFC 5389, Binding) para averiguar la IP y el puerto públicos.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

pub const MAGIC_COOKIE: u32 = 0x2112_A442;
pub const DEFAULT_SERVER: &str = "stun.l.google.com:19302";

pub fn build_request(txid: &[u8; 12]) -> [u8; 20] {
    let mut r = [0u8; 20];
    r[..2].copy_from_slice(&1u16.to_be_bytes());
    r[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    r[8..].copy_from_slice(txid);
    r
}

pub fn is_stun(d: &[u8]) -> bool {
    d.len() >= 20 && d[0] & 0xC0 == 0 && d[4..8] == MAGIC_COOKIE.to_be_bytes()
}

pub fn parse_response(d: &[u8], txid: &[u8; 12]) -> Option<SocketAddrV4> {
    if !is_stun(d) || u16::from_be_bytes([d[0], d[1]]) != 0x0101 || &d[8..20] != txid {
        return None;
    }
    let len = u16::from_be_bytes([d[2], d[3]]) as usize;
    let end = 20 + len;
    if d.len() < end {
        return None;
    }
    let (mut pos, mut mapped) = (20, None);
    while pos + 4 <= end {
        let atype = u16::from_be_bytes([d[pos], d[pos + 1]]);
        let alen = u16::from_be_bytes([d[pos + 2], d[pos + 3]]) as usize;
        let val = d.get(pos + 4..pos + 4 + alen)?;
        pos += 4 + alen + (4 - alen % 4) % 4;
        if val.len() < 8 || val[1] != 1 {
            continue;
        }
        let port = u16::from_be_bytes([val[2], val[3]]);
        let ip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]);
        match atype {
            0x0020 => {
                return Some(SocketAddrV4::new(Ipv4Addr::from(ip ^ MAGIC_COOKIE), port ^ (MAGIC_COOKIE >> 16) as u16));
            }
            0x0001 => mapped = Some(SocketAddrV4::new(Ipv4Addr::from(ip), port)),
            _ => {}
        }
    }
    mapped
}

/// Consulta STUN desde `sock` (antes de arrancar el nodo). Solo acepta la respuesta del servidor consultado.
pub fn query(sock: &UdpSocket, server: &str, attempts: u32, timeout: Duration) -> Option<SocketAddrV4> {
    let target = server.to_socket_addrs().ok()?.find(SocketAddr::is_ipv4)?;
    let old = sock.read_timeout().ok().flatten();
    let mut buf = [0u8; 1500];
    let mut result = None;
    'outer: for _ in 0..attempts {
        let txid: [u8; 12] = crate::protocol::random_bytes();
        if sock.send_to(&build_request(&txid), target).is_err() {
            break;
        }
        let deadline = Instant::now() + timeout;
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            let _ = sock.set_read_timeout(Some(left.max(Duration::from_millis(1))));
            match sock.recv_from(&mut buf) {
                Ok((n, from)) if from == target => {
                    if let Some(ep) = parse_response(&buf[..n], &txid) {
                        result = Some(ep);
                        break 'outer;
                    }
                }
                Ok(_) => {}
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => break,
                Err(_) => {}
            }
        }
    }
    let _ = sock.set_read_timeout(old);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_xor_mapped() {
        let txid = [9u8; 12];
        let ip = u32::from(Ipv4Addr::new(203, 0, 113, 9)) ^ MAGIC_COOKIE;
        let port = 40000u16 ^ (MAGIC_COOKIE >> 16) as u16;
        let mut r = vec![0x01, 0x01, 0, 12];
        r.extend(MAGIC_COOKIE.to_be_bytes());
        r.extend(txid);
        r.extend([0x00, 0x20, 0, 8, 0, 1]);
        r.extend(port.to_be_bytes());
        r.extend(ip.to_be_bytes());
        assert_eq!(parse_response(&r, &txid), Some("203.0.113.9:40000".parse().unwrap()));
        assert_eq!(parse_response(&r, &[0; 12]), None);
        assert_eq!(parse_response(&r[..25], &txid), None);
    }
}
