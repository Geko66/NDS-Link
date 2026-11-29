"""Nodos del túnel: anfitrión (HostNode) y cliente (ClientNode).

Por qué IPs virtuales: el modo LAN de melonDS (src/net/LAN.cpp) usa ENet en el puerto fijo 7064.
Con 3 o más jugadores, los clientes se conectan también entre sí usando la IP de cada jugador que
el anfitrión envía en la lista de jugadores (Player.Address), y aceptan una conexión solo si su IP
de origen coincide con esa lista. Por eso cada jugador recibe un id virtual (vid) y una IP de
loopback, vip(vid) = 127.77.0.<vid>, que es la misma en todos los PC de la sala:

  * en cada PC hay un "puente" por jugador remoto: un socket UDP en vip(remoto):7064;
  * lo que el melonDS local envía a vip(R):7064 viaja por el túnel hasta el PC de R;
  * en el PC de R se entrega a 127.0.0.1:7064 desde el puente vip(emisor):7064, así que el
    melonDS de R ve como origen la misma IP virtual que figura en la lista de jugadores.

Topología del túnel: estrella. Los clientes solo hablan con el anfitrión, que reenvía el
tráfico entre clientes. Así basta con que cada cliente alcance al anfitrión (una sola NAT que atravesar).

Sesiones (ver protocol.py): HELLO(DH_A) -> WELCOME(vid, DH_B, prueba). La sesión del anfitrión
queda pendiente hasta que llega el primer paquete autenticado con la clave c2h nueva. Solo
entonces el jugador entra en la sala o cambia de dirección. Así, un HELLO reenviado por un
tercero no crea jugadores fantasma ni redirige tráfico.
"""
from __future__ import annotations

import asyncio
import hmac
import logging
import os
import socket
import struct
import sys
import time
from dataclasses import dataclass, field

from . import protocol as P
from . import stun
from .protocol import HOST_VID, MAX_VID, T

log = logging.getLogger("ndslink")

PING_INTERVAL = 1.0
PEERS_INTERVAL = 2.0
PEER_TIMEOUT = 10.0
PENDING_TIMEOUT = 5.0
MAX_PENDING = 8
TICK = 0.2
PUNCH_DURATION = 20.0
HELLO_INTERVAL = 0.5
NAME_MAX = 32
MAX_HANDSHAKE_DATAGRAM = 512
FAIL_RATE, FAIL_BURST = 50.0, 200.0           # datagramas sin autenticar por IP (N5)
DH_RATE_GLOBAL, DH_BURST_GLOBAL = 20.0, 20.0  # saludos con DH por segundo (N3)
DH_RATE_IP, DH_BURST_IP = 3.0, 5.0
SEEN_PUBS_MAX = 8192
MAX_BUCKETS = 1024


def _bucket(table: dict[str, P.TokenBucket], ip: str, rate: float, burst: float) -> P.TokenBucket:
    b = table.get(ip)
    if b is None:
        if len(table) >= MAX_BUCKETS:
            table.clear()
        b = table[ip] = P.TokenBucket(rate, burst)
    return b

Addr = tuple[str, int]


def _udp_socket(host: str, port: int, bufsize: int = 1 << 20) -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
            try:
                s.setsockopt(socket.SOL_SOCKET, opt, bufsize)
            except OSError:
                pass
        if sys.platform == "win32":
            # Nadie más puede «robar» este puerto con SO_REUSEADDR. Está comprobado que convive
            # con el socket 0.0.0.0:7064 de melonDS.
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            # Un ICMP «puerto inalcanzable» haría fallar las siguientes recepciones UDP
            # (WSAECONNRESET); pasa, por ejemplo, si melonDS aún no está abierto.
            if hasattr(socket, "SIO_UDP_CONNRESET"):
                s.ioctl(socket.SIO_UDP_CONNRESET, False)
        s.setblocking(False)
        s.bind((host, port))
    except BaseException:
        s.close()
        raise
    return s


class _Proto(asyncio.DatagramProtocol):
    def __init__(self, on_data):
        self.on_data = on_data

    def datagram_received(self, data: bytes, addr: Addr) -> None:
        try:
            self.on_data(data, addr[:2])
        except Exception:  # un paquete raro nunca debe tumbar el nodo
            log.exception("error procesando un datagrama")

    def error_received(self, exc: Exception) -> None:
        log.debug("error UDP ignorado: %s", exc)


@dataclass
class Config:
    room_key: bytes
    tunnel_port: int = 0
    bind_host: str = "0.0.0.0"
    game_port: int = 7064
    game_host: str = "127.0.0.1"
    vip_prefix: str = "127.77.0"
    redundancy: int = 2
    name: str = "jugador"


@dataclass
class Stats:
    rtt_ms: float | None = None
    rx: int = 0
    tx: int = 0


def _encode_name(name: str) -> bytes:
    raw = P.sanitize_name(name, NAME_MAX).encode("utf-8")[:NAME_MAX]
    return raw.decode("utf-8", "ignore").encode("utf-8")  # sin partir un carácter UTF-8


def _ping_payload() -> bytes:
    return struct.pack("!d", time.monotonic())


def _rtt_ms(payload: bytes) -> float | None:
    if len(payload) != 8:
        return None
    rtt = (time.monotonic() - struct.unpack("!d", payload)[0]) * 1000
    return rtt if 0 <= rtt < 60_000 else None


class Node:
    my_vid: int | None = None

    def __init__(self, cfg: Config):
        if not 1 <= cfg.redundancy <= 4:
            raise ValueError("redundancy debe estar entre 1 y 4")
        self.cfg = cfg
        self.hs_key = P.handshake_key(cfg.room_key)
        self._seq = 0
        self.tunnel: asyncio.DatagramTransport | None = None
        self.bridges: dict[int, asyncio.DatagramTransport] = {}
        self._bridge_tasks: dict[int, asyncio.Task] = {}
        self._tasks: list[asyncio.Task] = []
        self._stun_waiters: dict[bytes, tuple[Addr, asyncio.Future]] = {}
        self.dropped = 0
        self.closed = False
        self._fail_buckets: dict[str, P.TokenBucket] = {}

    # --- ciclo de vida ---------------------------------------------------------------
    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        sock = _udp_socket(self.cfg.bind_host, self.cfg.tunnel_port)
        self.tunnel, _ = await loop.create_datagram_endpoint(lambda: _Proto(self._on_tunnel_raw), sock=sock)
        self._tasks.append(asyncio.create_task(self._ticker()))

    async def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        self._on_close()
        for t in self._tasks + list(self._bridge_tasks.values()):
            t.cancel()
        for t in self._tasks:
            try:
                await t
            except (asyncio.CancelledError, Exception):
                pass
        for tr in self.bridges.values():
            tr.close()
        self.bridges.clear()
        if self.tunnel:
            self.tunnel.close()

    @property
    def local_port(self) -> int:
        return self.tunnel.get_extra_info("sockname")[1]

    def vip(self, vid: int) -> str:
        return f"{self.cfg.vip_prefix}.{vid}"

    # --- envío -------------------------------------------------------------------------
    def _send(self, addr: Addr, key: bytes, type_: int, src: int, dst: int, payload: bytes = b"",
              copies: int = 1) -> None:
        if self.tunnel is None or self.tunnel.is_closing():
            return
        self._seq += 1
        data = P.encode(key, type_, src, dst, self._seq, payload)
        for _ in range(copies):
            self.tunnel.sendto(data, addr)

    # --- recepción del túnel -------------------------------------------------------
    def _on_tunnel_raw(self, data: bytes, addr: Addr) -> None:
        if stun.is_stun(data):
            for txid, (server, fut) in list(self._stun_waiters.items()):
                if addr != server or fut.done():
                    continue
                res = stun.parse_response(data, txid)
                if res:
                    fut.set_result(res)
            return
        now = time.monotonic()
        bucket = self._fail_buckets.get(addr[0])
        if bucket is not None and not bucket.has(now):
            self.dropped += 1  # esta IP envía demasiado tráfico no autenticado: sin criptografía
            return
        hdr = P.parse_header(data)
        if hdr is None or not self._on_datagram(hdr, data, addr):
            self.dropped += 1
            _bucket(self._fail_buckets, addr[0], FAIL_RATE, FAIL_BURST).take(now)

    async def stun_query(self, server: Addr = stun.DEFAULT_SERVER, timeout: float = 1.5,
                         attempts: int = 3) -> Addr | None:
        """IP:puerto públicos de este socket según el servidor STUN, o None."""
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(server[0], server[1], family=socket.AF_INET, type=socket.SOCK_DGRAM)
        except OSError as exc:
            log.warning("no se pudo resolver el servidor STUN %s: %s", server[0], exc)
            return None
        target = infos[0][4][:2]
        for _ in range(attempts):
            txid = stun.new_transaction_id()
            fut = loop.create_future()
            self._stun_waiters[txid] = (target, fut)
            self.tunnel.sendto(stun.build_request(txid), target)
            try:
                return await asyncio.wait_for(fut, timeout)
            except asyncio.TimeoutError:
                continue
            finally:
                self._stun_waiters.pop(txid, None)
        return None

    # --- puentes locales hacia el emulador ---------------------------------------------
    def _ensure_bridge(self, vid: int) -> None:
        if vid in self.bridges or vid in self._bridge_tasks or vid == self.my_vid:
            return
        self._bridge_tasks[vid] = asyncio.create_task(self._open_bridge(vid))

    async def _open_bridge(self, vid: int) -> None:
        loop = asyncio.get_running_loop()
        try:
            sock = _udp_socket(self.vip(vid), self.cfg.game_port)
            tr, _ = await loop.create_datagram_endpoint(
                lambda: _Proto(lambda d, a: self._on_bridge(vid, d, a)), sock=sock)
            if self.closed:
                tr.close()
                return
            self.bridges[vid] = tr
            log.debug("puente abierto %s:%d", self.vip(vid), self.cfg.game_port)
        except OSError as exc:
            log.error("no se pudo abrir el puente %s:%d (%s)", self.vip(vid), self.cfg.game_port, exc)
        finally:
            self._bridge_tasks.pop(vid, None)

    def _close_bridge(self, vid: int) -> None:
        task = self._bridge_tasks.pop(vid, None)
        if task:
            task.cancel()
        tr = self.bridges.pop(vid, None)
        if tr:
            tr.close()

    def _on_bridge(self, vid: int, data: bytes, addr: Addr) -> None:
        # Solo lo que envía el emulador local (127.0.0.1:7064, comprobado en Windows) y quepa en el túnel.
        if addr != (self.cfg.game_host, self.cfg.game_port) or len(data) > P.MAX_PAYLOAD:
            return
        self._on_local(vid, data)

    def _deliver_local(self, src_vid: int, payload: bytes) -> None:
        tr = self.bridges.get(src_vid)
        if tr is not None and not tr.is_closing():
            tr.sendto(payload, (self.cfg.game_host, self.cfg.game_port))

    # --- a implementar por cada rol ---------------------------------------------------
    def _on_datagram(self, hdr: P.Header, data: bytes, addr: Addr) -> bool:
        """Procesa un datagrama del túnel. Devuelve False solo si no se autentica: los duplicados
        de la redundancia y lo que se descarta por política cuentan como válidos (True)."""
        raise NotImplementedError

    def _on_local(self, dst_vid: int, data: bytes) -> None:
        raise NotImplementedError

    def _tick(self, now: float) -> None:
        raise NotImplementedError

    def _on_close(self) -> None:
        pass

    async def _ticker(self) -> None:
        last_error = 0.0
        while not self.closed:
            try:
                self._tick(time.monotonic())
            except Exception:
                if time.monotonic() - last_error > 10:
                    log.exception("error en el temporizador del nodo")
                last_error = time.monotonic()
            await asyncio.sleep(TICK)


# ======================================================================================
@dataclass
class Session:
    keys: P.SessionKeys
    pub_a: bytes
    welcome: bytes  # datagrama WELCOME ya codificado, para reenviarlo ante HELLO repetidos
    name: str
    addr: Addr
    created: float = field(default_factory=time.monotonic)
    window: P.ReplayWindow = field(default_factory=P.ReplayWindow)
    probe_addr: Addr | None = None  # dirección nueva pendiente de comprobar (N4)
    probe_payload: bytes = b""
    probe_sent: float = 0.0


@dataclass
class ClientPeer:
    client_id: bytes
    vid: int
    active: Session | None = None
    pending: Session | None = None
    prev_resume: bytes | None = None  # clave de reanudación de la sesión anterior
    last_seen: float = field(default_factory=time.monotonic)
    stats: Stats = field(default_factory=Stats)

    @property
    def addr(self) -> Addr | None:
        return self.active.addr if self.active else None

    @property
    def name(self) -> str:
        return (self.active or self.pending).name


class HostNode(Node):
    my_vid = HOST_VID

    def __init__(self, cfg: Config):
        super().__init__(cfg)
        self.by_id: dict[bytes, ClientPeer] = {}
        self.by_vid: dict[int, ClientPeer] = {}
        self.punch_targets: dict[Addr, float] = {}
        self._last_ping = 0.0
        self._last_peers = 0.0
        self.seen_pubs: dict[bytes, None] = {}
        self._dh_global = P.TokenBucket(DH_RATE_GLOBAL, DH_BURST_GLOBAL)
        self._dh_ip: dict[str, P.TokenBucket] = {}

    @property
    def players(self) -> list[ClientPeer]:
        return [p for p in self.by_vid.values() if p.active is not None]

    def add_punch_targets(self, endpoints: list[Addr]) -> None:
        deadline = time.monotonic() + PUNCH_DURATION
        for ep in endpoints:
            self.punch_targets[ep] = deadline

    def _free_vid(self) -> int | None:
        for vid in range(HOST_VID + 1, MAX_VID + 1):
            if vid not in self.by_vid:
                return vid
        return None

    def _peers_payload(self) -> bytes:
        out = bytearray()
        entries = [(HOST_VID, self.cfg.name)] + [(p.vid, p.name) for p in self.players]
        for vid, name in sorted(entries):
            raw = _encode_name(name)
            out += bytes([vid, len(raw)]) + raw
        return bytes(out)

    def _send_peer(self, peer: ClientPeer, type_: int, src: int, payload: bytes = b"", copies: int = 1) -> None:
        if peer.active is not None:
            self._send(peer.active.addr, peer.active.keys.h2c, type_, src, peer.vid, payload, copies)

    def _broadcast_peers(self) -> None:
        payload = self._peers_payload()
        for p in self.players:
            self._send_peer(p, T.PEERS, HOST_VID, payload, copies=2)

    def _remove(self, peer: ClientPeer, reason: str) -> None:
        self.by_id.pop(peer.client_id, None)
        self.by_vid.pop(peer.vid, None)
        self._close_bridge(peer.vid)
        if peer.active is not None:
            log.info("%s (%s) ha salido: %s", peer.name, self.vip(peer.vid), reason)
            self._broadcast_peers()

    # --- recepción ---------------------------------------------------------------------
    def _on_datagram(self, hdr: P.Header, data: bytes, addr: Addr) -> bool:
        if hdr.type == T.HELLO:
            if len(data) > MAX_HANDSHAKE_DATAGRAM:
                return False
            pkt = P.verify(self.hs_key, data)
            return pkt is not None and self._on_hello(pkt, addr)
        if hdr.type in P.HANDSHAKE_TYPES:
            return False
        peer = self.by_vid.get(hdr.src)
        if peer is None:
            return False
        now = time.monotonic()
        sess, pkt = None, None
        if peer.active is not None:
            pkt = P.verify(peer.active.keys.c2h, data)
            sess = peer.active if pkt else None
        if pkt is None and peer.pending is not None:
            pkt = P.verify(peer.pending.keys.c2h, data)
            if pkt is not None:
                sess = self._promote(peer, addr)
        if pkt is None:
            return False
        if not sess.window.accept(pkt.seq):
            return True  # duplicado (redundancia) o reenvío
        if addr != sess.addr:
            self._probe(peer, sess, addr, now)
        peer.last_seen = now
        self._handle(peer, sess, pkt, addr)
        return True

    def _probe(self, peer: ClientPeer, sess: Session, addr: Addr, now: float) -> None:
        """La NAT puede cambiar el puerto del cliente. Antes de migrar se comprueba que la
        dirección nueva responde (un PING con nonce), para que nadie pueda desviar el tráfico
        hacia una víctima con un solo paquete (N4)."""
        if sess.probe_addr == addr and now - sess.probe_sent < 1.0:
            return
        sess.probe_addr, sess.probe_sent = addr, now
        sess.probe_payload = b"M" + os.urandom(8)
        self._send(addr, sess.keys.h2c, T.PING, HOST_VID, peer.vid, sess.probe_payload)

    def _on_hello(self, pkt: P.Packet, addr: Addr) -> bool:
        body = pkt.payload
        head = P.CLIENT_ID_LEN + P.DH_LEN + P.PROOF_LEN
        if len(body) < head:
            return False
        cid = body[:P.CLIENT_ID_LEN]
        pub_a = body[P.CLIENT_ID_LEN:P.CLIENT_ID_LEN + P.DH_LEN]
        proof = body[P.CLIENT_ID_LEN + P.DH_LEN:head]
        name = P.sanitize_name(body[head:], NAME_MAX)
        peer = self.by_id.get(cid)
        if peer is not None:
            if peer.pending is not None and peer.pending.pub_a == pub_a:
                self.tunnel.sendto(peer.pending.welcome, addr)  # mismo WELCOME, sin coste extra
                return True
            if peer.active is not None and peer.active.pub_a == pub_a:
                return True  # reintento atrasado de una sesión ya confirmada
        fp = P.pub_fingerprint(pub_a)
        if fp in self.seen_pubs:
            return True  # HELLO antiguo reenviado: nunca vuelve a abrir una sesión (N1)
        if peer is not None and peer.active is not None:
            # Reconexión: solo si demuestra que es el mismo cliente (N2).
            keys = [peer.active.keys.resume] + ([peer.prev_resume] if peer.prev_resume else [])
            if not any(hmac.compare_digest(P.resume_proof(k, pub_a), proof) for k in keys):
                return True
        now = time.monotonic()
        if not (_bucket(self._dh_ip, addr[0], DH_RATE_IP, DH_BURST_IP).take(now)
                and self._dh_global.take(now)):
            return True  # límite de DH por segundo (N3); el cliente lo reintentará
        self.seen_pubs[fp] = None
        if len(self.seen_pubs) > SEEN_PUBS_MAX:
            self.seen_pubs.pop(next(iter(self.seen_pubs)))
        if peer is None:
            vid = self._free_vid()
            pending = sum(1 for p in self.by_vid.values() if p.active is None)
            if vid is None or pending >= MAX_PENDING:
                self._send(addr, self.hs_key, T.REJECT, HOST_VID, 0, P.reject_tag(pub_a) + "sala llena".encode())
                return True
            peer = ClientPeer(cid, vid)
            self.by_id[cid] = peer
            self.by_vid[vid] = peer
        priv, pub_b = P.dh_keypair()
        try:
            shared = P.dh_shared(priv, pub_a)
        except ValueError:
            if peer.active is None and peer.pending is None:
                self._remove(peer, "saludo inválido")
            return False
        keys = P.session_keys(self.cfg.room_key, cid, pub_a, pub_b, shared)
        payload = bytes([peer.vid]) + pub_b + P.welcome_proof(keys, pub_a, pub_b, peer.vid)
        self._seq += 1
        welcome = P.encode(self.hs_key, T.WELCOME, HOST_VID, peer.vid, self._seq, payload)
        peer.pending = Session(keys, pub_a, welcome, name, addr)
        self.tunnel.sendto(welcome, addr)
        return True

    def _promote(self, peer: ClientPeer, addr: Addr) -> Session:
        sess = peer.pending
        peer.pending = None
        is_new = peer.active is None
        if not is_new:
            peer.prev_resume = peer.active.keys.resume
        sess.addr = addr
        peer.active = sess
        self.punch_targets.pop(addr, None)
        if is_new:
            self._ensure_bridge(peer.vid)
            log.info("%s se ha unido como jugador %d (%s)", peer.name, peer.vid, self.vip(peer.vid))
        else:
            log.info("%s se ha reconectado", peer.name)
        self._broadcast_peers()
        return sess

    def _handle(self, peer: ClientPeer, sess: Session, pkt: P.Packet, addr: Addr) -> None:
        if pkt.type == T.DATA:
            peer.stats.rx += 1
            if pkt.dst == HOST_VID:
                self._deliver_local(peer.vid, pkt.payload)
            elif pkt.dst != peer.vid:
                dst = self.by_vid.get(pkt.dst)
                if dst is not None and dst.active is not None:
                    dst.stats.tx += 1
                    self._send_peer(dst, T.DATA, peer.vid, pkt.payload, copies=self.cfg.redundancy)
        elif pkt.type == T.PING:
            self._send(sess.addr, sess.keys.h2c, T.PONG, HOST_VID, peer.vid, pkt.payload)
        elif pkt.type == T.PONG:
            if sess.probe_payload and pkt.payload == sess.probe_payload and addr == sess.probe_addr:
                log.debug("%s cambia de dirección", peer.name)
                sess.addr, sess.probe_addr, sess.probe_payload = addr, None, b""
                return
            rtt = _rtt_ms(pkt.payload)
            if rtt is not None:
                peer.stats.rtt_ms = rtt
        elif pkt.type == T.BYE:
            self._remove(peer, "desconexión")

    def _on_local(self, dst_vid: int, data: bytes) -> None:
        peer = self.by_vid.get(dst_vid)
        if peer is not None and peer.active is not None:
            peer.stats.tx += 1
            self._send_peer(peer, T.DATA, HOST_VID, data, copies=self.cfg.redundancy)

    def _tick(self, now: float) -> None:
        for ep, deadline in list(self.punch_targets.items()):
            if now > deadline:
                del self.punch_targets[ep]
            else:
                self._send(ep, self.hs_key, T.PUNCH, HOST_VID, 0)
        for peer in list(self.by_vid.values()):
            if peer.pending is not None and now - peer.pending.created > PENDING_TIMEOUT:
                peer.pending = None
                if peer.active is None:
                    self._remove(peer, "saludo sin confirmar")
        if now - self._last_ping >= PING_INTERVAL:
            self._last_ping = now
            for peer in self.players:
                if now - peer.last_seen > PEER_TIMEOUT:
                    self._remove(peer, "sin respuesta")
                else:
                    self._send_peer(peer, T.PING, HOST_VID, _ping_payload())
        if now - self._last_peers >= PEERS_INTERVAL:
            self._last_peers = now
            self._broadcast_peers()

    def _on_close(self) -> None:
        for p in self.players:
            self._send_peer(p, T.BYE, HOST_VID, copies=3)

    def status(self) -> list[dict]:
        return [{"vid": p.vid, "vip": self.vip(p.vid), "name": p.name, "rtt_ms": p.stats.rtt_ms,
                 "rx": p.stats.rx, "tx": p.stats.tx} for p in sorted(self.players, key=lambda p: p.vid)]


# ======================================================================================
class ClientNode(Node):
    def __init__(self, cfg: Config, host_endpoints: list[Addr]):
        super().__init__(cfg)
        if not host_endpoints:
            raise ValueError("faltan direcciones del anfitrión")
        self.client_id = os.urandom(P.CLIENT_ID_LEN)
        self.host_endpoints = list(host_endpoints)
        self.host_addr: Addr | None = None
        self.keys: P.SessionKeys | None = None
        self.window: P.ReplayWindow | None = None
        self.last_host_seen = 0.0
        self.peers: dict[int, str] = {}
        self.stats = Stats()
        self.connected = asyncio.Event()
        self.rejected: str | None = None
        self._dh_priv, self._dh_pub = P.dh_keypair()
        self._resume_key: bytes | None = None  # de la última sesión confirmada por el anfitrión
        self._confirmed = False
        self._last_hello = 0.0
        self._last_ping = 0.0

    def _hello(self) -> None:
        proof = P.resume_proof(self._resume_key, self._dh_pub) if self._resume_key else P.NO_PROOF
        payload = self.client_id + self._dh_pub + proof + _encode_name(self.cfg.name)
        for ep in self.host_endpoints:
            self._send(ep, self.hs_key, T.HELLO, 0, HOST_VID, payload)

    def _from_host(self, addr: Addr) -> bool:
        return addr == self.host_addr or addr in self.host_endpoints

    def _on_datagram(self, hdr: P.Header, data: bytes, addr: Addr) -> bool:
        # El anfitrión puede responder por cualquiera de sus direcciones (pública, LAN): se acepta
        # cualquiera de las del código de sala y se sigue la última que usa.
        if not self._from_host(addr):
            return False
        if hdr.type in P.HANDSHAKE_TYPES:
            pkt = P.verify(self.hs_key, data)
            if pkt is None:
                return False
            if pkt.type == T.WELCOME and self.keys is None:
                return self._on_welcome(pkt, addr)
            if pkt.type == T.REJECT and self.keys is None and pkt.payload[:8] == P.reject_tag(self._dh_pub):
                if self.rejected is None:
                    self.rejected = P.sanitize_name(pkt.payload[8:], 64)
                    log.error("el anfitrión ha rechazado la conexión: %s", self.rejected)
                return True
            return pkt.type in (T.PUNCH, T.WELCOME)
        if self.keys is None or hdr.src != HOST_VID and hdr.type != T.DATA:
            return False
        pkt = P.verify(self.keys.h2c, data)
        if pkt is None:
            return False
        if not self.window.accept(pkt.seq):
            return True
        if not self._confirmed:  # el anfitrión ya usa la sesión nueva: sirve para reanudar
            self._confirmed = True
            self._resume_key = self.keys.resume
        if addr != self.host_addr:
            log.debug("el anfitrión usa ahora %s:%d", *addr)
            self.host_addr = addr
        self.last_host_seen = time.monotonic()
        self._handle(pkt, addr)
        return True

    def _on_welcome(self, pkt: P.Packet, addr: Addr) -> bool:
        body = pkt.payload
        if len(body) != 1 + P.DH_LEN + 16 or not HOST_VID < body[0] <= MAX_VID:
            return False
        vid, pub_b, proof = body[0], body[1:1 + P.DH_LEN], body[1 + P.DH_LEN:]
        try:
            shared = P.dh_shared(self._dh_priv, pub_b)
        except ValueError:
            return False
        keys = P.session_keys(self.cfg.room_key, self.client_id, self._dh_pub, pub_b, shared)
        if not hmac.compare_digest(P.welcome_proof(keys, self._dh_pub, pub_b, vid), proof):
            return False  # WELCOME de otra sesión (p. ej. reenviado): se ignora
        self.keys, self.window, self._confirmed = keys, P.ReplayWindow(), False
        self.host_addr, self.last_host_seen = addr, time.monotonic()
        if self.my_vid != vid:
            for v in list(self.bridges):
                self._close_bridge(v)
        self.my_vid = vid
        # Confirma la sesión al anfitrión enseguida (cualquier paquete con la clave nueva sirve).
        self._last_ping = time.monotonic()
        self._send(addr, keys.c2h, T.PING, vid, HOST_VID, _ping_payload(), copies=2)
        self.connected.set()
        log.info("conectado como jugador %d; en melonDS conéctate a %s", vid, self.vip(HOST_VID))
        return True

    def _handle(self, pkt: P.Packet, addr: Addr) -> None:
        if pkt.type == T.DATA:
            if pkt.dst == self.my_vid and pkt.src != self.my_vid and 1 <= pkt.src <= MAX_VID:
                self.stats.rx += 1
                self._deliver_local(pkt.src, pkt.payload)
        elif pkt.type == T.PEERS:
            self._on_peers(pkt.payload)
        elif pkt.type == T.PING:
            self._send(addr, self.keys.c2h, T.PONG, self.my_vid, HOST_VID, pkt.payload)
        elif pkt.type == T.PONG:
            rtt = _rtt_ms(pkt.payload)
            if rtt is not None:
                self.stats.rtt_ms = rtt
        elif pkt.type == T.BYE:
            log.warning("el anfitrión ha cerrado la sala")
            self._disconnect()

    def _on_peers(self, payload: bytes) -> None:
        peers: dict[int, str] = {}
        i = 0
        while i + 2 <= len(payload):
            vid, n = payload[i], payload[i + 1]
            name = P.sanitize_name(payload[i + 2:i + 2 + n], NAME_MAX)
            i += 2 + n
            if 1 <= vid <= MAX_VID:
                peers[vid] = name
        if peers.keys() != self.peers.keys():
            log.info("jugadores: %s", ", ".join(f"{v}:{n}" for v, n in sorted(peers.items())))
        for vid in set(self.peers) - set(peers):
            self._close_bridge(vid)
        self.peers = peers
        for vid in peers:
            if vid != self.my_vid:
                self._ensure_bridge(vid)

    def _disconnect(self) -> None:
        self.host_addr = None
        self.keys = None
        self.window = None
        self.connected.clear()
        self._dh_priv, self._dh_pub = P.dh_keypair()  # sesión nueva en cada reconexión

    def _on_local(self, dst_vid: int, data: bytes) -> None:
        if self.keys is not None and self.my_vid is not None:
            self.stats.tx += 1
            self._send(self.host_addr, self.keys.c2h, T.DATA, self.my_vid, dst_vid, data,
                       copies=self.cfg.redundancy)

    def _tick(self, now: float) -> None:
        if self.keys is None:
            if now - self._last_hello >= HELLO_INTERVAL:
                self._last_hello = now
                self._hello()
            return
        if now - self.last_host_seen > PEER_TIMEOUT:
            log.warning("se ha perdido la conexión con el anfitrión; reconectando...")
            self._disconnect()
            return
        if now - self._last_ping >= PING_INTERVAL:
            self._last_ping = now
            self._send(self.host_addr, self.keys.c2h, T.PING, self.my_vid, HOST_VID, _ping_payload())

    def _on_close(self) -> None:
        if self.keys is not None:
            self._send(self.host_addr, self.keys.c2h, T.BYE, self.my_vid, HOST_VID, copies=3)
