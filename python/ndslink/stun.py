"""Cliente STUN mínimo (RFC 5389, Binding) para descubrir la IP y el puerto públicos.

La consulta se hace desde el mismo socket del túnel para conocer el mapeo NAT real.
"""
from __future__ import annotations

import ipaddress
import os
import struct

MAGIC_COOKIE = 0x2112A442
BINDING_REQUEST = 0x0001
BINDING_SUCCESS = 0x0101
ATTR_MAPPED = 0x0001
ATTR_XOR_MAPPED = 0x0020
DEFAULT_SERVER = ("stun.l.google.com", 19302)


def new_transaction_id() -> bytes:
    return os.urandom(12)


def build_request(txid: bytes) -> bytes:
    return struct.pack("!HHI", BINDING_REQUEST, 0, MAGIC_COOKIE) + txid


def is_stun(data: bytes) -> bool:
    return (len(data) >= 20 and data[0] & 0xC0 == 0
            and struct.unpack_from("!I", data, 4)[0] == MAGIC_COOKIE)


def parse_response(data: bytes, txid: bytes) -> tuple[str, int] | None:
    if not is_stun(data):
        return None
    msg_type, length = struct.unpack_from("!HH", data)
    if msg_type != BINDING_SUCCESS or data[8:20] != txid or len(data) < 20 + length:
        return None
    pos, end = 20, 20 + length
    mapped = None
    while pos + 4 <= end:
        atype, alen = struct.unpack_from("!HH", data, pos)
        val = data[pos + 4: pos + 4 + alen]
        pos += 4 + alen + (-alen % 4)
        if len(val) < 8 or val[1] != 0x01:  # solo IPv4
            continue
        port = struct.unpack_from("!H", val, 2)[0]
        ip = int.from_bytes(val[4:8], "big")
        if atype == ATTR_XOR_MAPPED:
            return str(ipaddress.IPv4Address(ip ^ MAGIC_COOKIE)), port ^ (MAGIC_COOKIE >> 16)
        if atype == ATTR_MAPPED:
            mapped = (str(ipaddress.IPv4Address(ip)), port)
    return mapped
