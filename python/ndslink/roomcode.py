"""Códigos que los jugadores se pasan (por Discord, WhatsApp...) para conectarse sin servidor.

Código de sala   (anfitrión -> clientes): "NDS-"  + base32(ver | clave16 | n | n*(ip4, puerto))
Código de unión  (cliente -> anfitrión):  "NDSJ-" + base32(ver | n | n*(ip4, puerto))

El código de sala contiene el secreto de la sala: se comparte solo con los jugadores.
El de unión solo lleva direcciones; el anfitrión lo usa para perforar su NAT hacia el cliente.
"""
from __future__ import annotations

import base64
import ipaddress
import struct

from .protocol import ROOM_KEY_LEN

VERSION = 2  # acompaña al protocolo del túnel (NDL2)
MAX_ENDPOINTS = 4
ROOM_PREFIX = "NDS-"
JOIN_PREFIX = "NDSJ-"

Endpoint = tuple[str, int]


def check_endpoint(ip: str, port: int) -> Endpoint:
    """Rechaza direcciones que nunca son un PC remoto válido (evita usar el programa para enviar
    tráfico a loopback, multicast, broadcast o rangos reservados)."""
    addr = ipaddress.IPv4Address(ip)
    if (addr.is_loopback or addr.is_multicast or addr.is_unspecified or addr.is_reserved
            or addr.is_link_local or addr == ipaddress.IPv4Address("255.255.255.255")):
        raise ValueError(f"dirección no válida en el código: {ip}")
    if not 0 < port < 65536:
        raise ValueError(f"puerto inválido: {port}")
    return str(addr), port


def _pack_endpoints(endpoints: list[Endpoint]) -> bytes:
    uniq: list[Endpoint] = []
    for ep in endpoints:
        if ep not in uniq:
            uniq.append(ep)
    uniq = uniq[:MAX_ENDPOINTS]
    out = bytes([len(uniq)])
    for ip, port in uniq:
        check_endpoint(ip, port)
        out += ipaddress.IPv4Address(ip).packed + struct.pack("!H", port)
    return out


def _unpack_endpoints(raw: bytes) -> list[Endpoint]:
    if not raw:
        raise ValueError("código incompleto")
    n = raw[0]
    if n == 0 or n > MAX_ENDPOINTS or len(raw) != 1 + 6 * n:
        raise ValueError("código inválido")
    eps = []
    for i in range(n):
        chunk = raw[1 + 6 * i: 7 + 6 * i]
        port = struct.unpack("!H", chunk[4:])[0]
        eps.append(check_endpoint(str(ipaddress.IPv4Address(chunk[:4])), port))
    return eps


def _b32(raw: bytes) -> str:
    s = base64.b32encode(raw).decode().rstrip("=")
    return "-".join(s[i:i + 5] for i in range(0, len(s), 5))


def _unb32(text: str) -> bytes:
    s = "".join(text.split()).replace("-", "").upper()
    s += "=" * (-len(s) % 8)
    try:
        return base64.b32decode(s)
    except Exception as exc:  # binascii.Error
        raise ValueError("código inválido") from exc


def make_room_code(room_key: bytes, endpoints: list[Endpoint]) -> str:
    if len(room_key) != ROOM_KEY_LEN:
        raise ValueError("clave de sala inválida")
    return ROOM_PREFIX + _b32(bytes([VERSION]) + room_key + _pack_endpoints(endpoints))


def parse_room_code(code: str) -> tuple[bytes, list[Endpoint]]:
    code = code.strip()
    if not code.upper().startswith(ROOM_PREFIX) or code.upper().startswith(JOIN_PREFIX):
        raise ValueError("no es un código de sala (debe empezar por NDS-)")
    raw = _unb32(code[len(ROOM_PREFIX):])
    if len(raw) < 1 + ROOM_KEY_LEN or raw[0] != VERSION:
        raise ValueError("versión de código no compatible")
    return raw[1:1 + ROOM_KEY_LEN], _unpack_endpoints(raw[1 + ROOM_KEY_LEN:])


def make_join_code(endpoints: list[Endpoint]) -> str:
    return JOIN_PREFIX + _b32(bytes([VERSION]) + _pack_endpoints(endpoints))


def parse_join_code(code: str) -> list[Endpoint]:
    code = code.strip()
    if not code.upper().startswith(JOIN_PREFIX):
        raise ValueError("no es un código de unión (debe empezar por NDSJ-)")
    raw = _unb32(code[len(JOIN_PREFIX):])
    if not raw or raw[0] != VERSION:
        raise ValueError("versión de código no compatible")
    return _unpack_endpoints(raw[1:])
