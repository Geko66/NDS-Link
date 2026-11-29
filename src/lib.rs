//! NDS Link: túnel cifrado para jugar al modo LAN de melonDS entre PC de redes distintas.
pub mod net;
pub mod node;
pub mod protocol;
pub mod roomcode;
pub mod stun;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
