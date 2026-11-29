"""Formato de los datagramas del túnel NDS Link (protocolo v2).

Cada datagrama:  cabecera (16 B) | carga | etiqueta HMAC-SHA256 truncada (16 B)

    magic  4s  b"NDL2" (incluye la versión del protocolo)
    type   B   tipo de mensaje (T.*)
    flags  B   reservado (0)
    src    B   id virtual del emisor original (1 = anfitrión, 2..16 = clientes)
    dst    B   id virtual del destinatario
    seq    Q   número de secuencia del emisor de ESTE datagrama (64 bits, no da la vuelta)

Claves:
  * Saludo (HELLO, WELCOME, REJECT, PUNCH): clave derivada del secreto de la sala. Sin el código
    de sala no se puede ni empezar.
  * Sesión (DATA, PING, PONG, PEERS, BYE): cada cliente negocia con el anfitrión un Diffie-Hellman
    efímero (MODP de 2048 bits, RFC 3526) y de ahí salen dos claves, una por sentido. Un paquete
    capturado no se puede reflejar en el sentido contrario ni reutilizar en otra sesión, y un
    miembro que no esté en la ruta no puede suplantar a otro. Para reconectarse a una sesión activa
    hace falta una prueba con la clave de reanudación de esa sesión. Límite conocido: el primer
    saludo solo lo protege la clave común de la sala, así que un miembro malicioso que esté en la
    ruta podría interceptar la entrada de otro (la solución de fondo son invitaciones por jugador).
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
from dataclasses import dataclass

MAGIC = b"NDL2"
HEADER = struct.Struct("!4sBBBBQ")
TAG_LEN = 16
MAX_PAYLOAD = 4096
MAX_DATAGRAM = HEADER.size + MAX_PAYLOAD + TAG_LEN
ROOM_KEY_LEN = 16
CLIENT_ID_LEN = 8
HOST_VID = 1
MAX_VID = 16


class T:
    HELLO = 1    # cliente -> anfitrión (clave de saludo): client_id(8) + DH_A(256) + prueba(16) + nombre
    WELCOME = 2  # anfitrión -> cliente (clave de saludo): vid(1) + DH_B(256) + prueba(16)
    PEERS = 3    # anfitrión -> clientes: lista de (vid, nombre)
    DATA = 4     # datagrama del juego de src a dst
    PING = 5     # carga: marca de tiempo opaca
    PONG = 6     # eco de la carga del PING
    BYE = 7      # salida ordenada
    PUNCH = 8    # abre la NAT (clave de saludo); se ignora al recibirlo
    REJECT = 9   # (clave de saludo): sha256(DH_A)[:8] + motivo


VALID_TYPES = frozenset(v for k, v in vars(T).items() if k.isupper())
HANDSHAKE_TYPES = frozenset({T.HELLO, T.WELCOME, T.REJECT, T.PUNCH})


@dataclass(frozen=True)
class Header:
    type: int
    src: int
    dst: int
    seq: int


@dataclass(frozen=True)
class Packet:
    type: int
    src: int
    dst: int
    seq: int
    payload: bytes


def _h(key: bytes, *parts: bytes) -> bytes:
    return hmac.new(key, b"".join(parts), hashlib.sha256).digest()


def handshake_key(room_key: bytes) -> bytes:
    if len(room_key) != ROOM_KEY_LEN:
        raise ValueError("clave de sala inválida")
    return _h(room_key, b"ndslink-v2-handshake")


def encode(key: bytes, type_: int, src: int, dst: int, seq: int, payload: bytes = b"") -> bytes:
    if len(payload) > MAX_PAYLOAD:
        raise ValueError("carga demasiado grande")
    body = HEADER.pack(MAGIC, type_, 0, src, dst, seq) + payload
    return body + _h(key, body)[:TAG_LEN]


def parse_header(data: bytes) -> Header | None:
    """Comprobación barata, sin criptografía, para decidir con qué clave verificar."""
    if len(data) < HEADER.size + TAG_LEN or len(data) > MAX_DATAGRAM or data[:4] != MAGIC:
        return None
    _, type_, _flags, src, dst, seq = HEADER.unpack_from(data)
    if type_ not in VALID_TYPES or src > MAX_VID or dst > MAX_VID:
        return None
    return Header(type_, src, dst, seq)


def verify(key: bytes, data: bytes) -> Packet | None:
    hdr = parse_header(data)
    if hdr is None:
        return None
    body, tag = data[:-TAG_LEN], data[-TAG_LEN:]
    if not hmac.compare_digest(_h(key, body)[:TAG_LEN], tag):
        return None
    return Packet(hdr.type, hdr.src, hdr.dst, hdr.seq, body[HEADER.size:])


# --- Diffie-Hellman (RFC 3526, grupo 14: MODP de 2048 bits, generador 2) -------------------
DH_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
DH_G = 2
DH_LEN = 256
DH_PRIV_BITS = 320


def dh_keypair() -> tuple[int, bytes]:
    priv = secrets.randbits(DH_PRIV_BITS) | (1 << (DH_PRIV_BITS - 1))
    return priv, pow(DH_G, priv, DH_P).to_bytes(DH_LEN, "big")


def dh_shared(priv: int, peer_pub: bytes) -> bytes:
    if len(peer_pub) != DH_LEN:
        raise ValueError("clave pública DH inválida")
    y = int.from_bytes(peer_pub, "big")
    if not 2 <= y <= DH_P - 2:
        raise ValueError("clave pública DH inválida")
    return pow(y, priv, DH_P).to_bytes(DH_LEN, "big")


@dataclass(frozen=True)
class SessionKeys:
    c2h: bytes     # cliente -> anfitrión
    h2c: bytes     # anfitrión -> cliente
    resume: bytes  # prueba de que un nuevo saludo viene del mismo cliente


def session_keys(room_key: bytes, client_id: bytes, pub_a: bytes, pub_b: bytes, shared: bytes) -> SessionKeys:
    master = _h(room_key, b"ndslink-v2-session", client_id, pub_a, pub_b, shared)
    return SessionKeys(_h(master, b"c2h"), _h(master, b"h2c"), _h(master, b"resume"))


PROOF_LEN = 16
NO_PROOF = bytes(PROOF_LEN)


def resume_proof(resume_key: bytes, pub_a: bytes) -> bytes:
    return _h(resume_key, b"resume", pub_a)[:PROOF_LEN]


def pub_fingerprint(pub: bytes) -> bytes:
    return hashlib.sha256(pub).digest()[:16]


class TokenBucket:
    def __init__(self, rate: float, burst: float):
        self.rate, self.burst = rate, burst
        self.tokens = burst
        self.stamp = 0.0

    def has(self, now: float) -> bool:
        self.tokens = min(self.burst, self.tokens + (now - self.stamp) * self.rate)
        self.stamp = now
        return self.tokens >= 1

    def take(self, now: float) -> bool:
        if self.has(now):
            self.tokens -= 1
            return True
        return False


def welcome_proof(keys: SessionKeys, pub_a: bytes, pub_b: bytes, vid: int) -> bytes:
    return _h(keys.h2c, b"welcome", pub_a, pub_b, bytes([vid]))[:16]


def reject_tag(pub_a: bytes) -> bytes:
    return hashlib.sha256(pub_a).digest()[:8]


class ReplayWindow:
    """Acepta cada número de secuencia una sola vez, dentro de una ventana deslizante."""

    def __init__(self, size: int = 4096):
        self.size = size
        self.highest = -1
        self.seen: set[int] = set()

    def accept(self, seq: int) -> bool:
        if self.highest >= 0 and seq <= self.highest - self.size:
            return False
        if seq in self.seen:
            return False
        self.seen.add(seq)
        if seq > self.highest:
            self.highest = seq
            if len(self.seen) > 2 * self.size:
                floor = self.highest - self.size
                self.seen = {s for s in self.seen if s > floor}
        return True


def sanitize_name(raw: bytes | str, limit: int = 32) -> str:
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    clean = "".join(ch for ch in text if ch.isprintable()).strip()
    return clean[:limit] or "jugador"
