import random
import struct

import pytest

from ndslink import protocol as P
from ndslink import roomcode, stun

KEY = P.handshake_key(b"k" * 16)


def test_encode_verify_roundtrip():
    data = P.encode(KEY, P.T.DATA, 2, 3, 2**40, b"hola")
    assert P.verify(KEY, data) == P.Packet(P.T.DATA, 2, 3, 2**40, b"hola")


def test_tampered_or_wrong_key_rejected():
    data = bytearray(P.encode(KEY, P.T.DATA, 2, 3, 1, b"payload"))
    assert P.verify(P.handshake_key(b"x" * 16), bytes(data)) is None
    data[17] ^= 1
    assert P.verify(KEY, bytes(data)) is None


@pytest.mark.parametrize("raw", [b"", b"NDL2", b"\x00" * 40, b"XXXX" + b"\x00" * 40,
                                 b"NDL1" + b"\x00" * 40])
def test_garbage_rejected(raw):
    assert P.parse_header(raw) is None and P.verify(KEY, raw) is None


def test_oversized_payload_refused():
    with pytest.raises(ValueError):
        P.encode(KEY, P.T.DATA, 1, 2, 1, b"x" * (P.MAX_PAYLOAD + 1))


def _probable_prime(n: int, rounds: int = 16) -> bool:
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    rng = random.Random(1234)
    for _ in range(rounds):
        x = pow(rng.randrange(2, n - 2), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def test_dh_group_is_rfc3526_safe_prime():
    # Una errata en la constante casi seguro haría que p o (p-1)/2 no fueran primos.
    assert P.DH_P.bit_length() == 2048
    assert _probable_prime(P.DH_P) and _probable_prime((P.DH_P - 1) // 2)


def test_dh_agreement_and_session_keys():
    a, pa = P.dh_keypair()
    b, pb = P.dh_keypair()
    assert P.dh_shared(a, pb) == P.dh_shared(b, pa)
    k = P.session_keys(b"r" * 16, b"c" * 8, pa, pb, P.dh_shared(a, pb))
    assert k.c2h != k.h2c


@pytest.mark.parametrize("bad", [b"\x00" * 256, (1).to_bytes(256, "big"), (P.DH_P - 1).to_bytes(256, "big"),
                                 b"\xff" * 256, b"\x02" * 10])
def test_dh_rejects_weak_public_values(bad):
    priv, _ = P.dh_keypair()
    with pytest.raises(ValueError):
        P.dh_shared(priv, bad)


def test_replay_window():
    w = P.ReplayWindow(size=8)
    assert w.accept(5) and not w.accept(5)
    assert w.accept(3)
    assert w.accept(100)
    assert not w.accept(50)
    for s in range(101, 200):
        assert w.accept(s)
    assert len(w.seen) <= 2 * 8 + 1


def test_sanitize_name_strips_control_and_ansi():
    assert P.sanitize_name("\x1b[2J\nFAKE LOG") == "[2JFAKE LOG"
    assert P.sanitize_name("") == "jugador" and P.sanitize_name(b"\xff\xfe") == "��"
    assert len(P.sanitize_name("x" * 100)) == 32


def test_room_code_roundtrip():
    eps = [("203.0.113.7", 47064), ("192.168.1.20", 47064)]
    code = roomcode.make_room_code(b"\x01" * 16, eps)
    assert code.startswith("NDS-")
    key, got = roomcode.parse_room_code(code.lower())
    assert key == b"\x01" * 16 and got == eps


def test_join_code_roundtrip_and_confusion():
    eps = [("198.51.100.2", 50000)]
    code = roomcode.make_join_code(eps)
    assert roomcode.parse_join_code(code) == eps
    with pytest.raises(ValueError):
        roomcode.parse_room_code(code)
    with pytest.raises(ValueError):
        roomcode.parse_join_code(roomcode.make_room_code(b"\x01" * 16, eps))


@pytest.mark.parametrize("bad", ["", "NDS-", "NDS-!!!!", "NDS-AAAAA", "hola"])
def test_bad_room_codes(bad):
    with pytest.raises(ValueError):
        roomcode.parse_room_code(bad)


@pytest.mark.parametrize("ip", ["127.0.0.1", "0.0.0.0", "255.255.255.255", "224.0.0.1", "240.0.0.1", "169.254.1.1"])
def test_codes_reject_non_routable_endpoints(ip):
    with pytest.raises(ValueError):
        roomcode.make_join_code([(ip, 5000)])
    raw = bytes([roomcode.VERSION, 1]) + bytes(int(x) for x in ip.split(".")) + struct.pack("!H", 5000)
    forged = roomcode.JOIN_PREFIX + roomcode._b32(raw)
    with pytest.raises(ValueError):
        roomcode.parse_join_code(forged)


def test_stun_xor_mapped_parse():
    txid = stun.new_transaction_id()
    ip = int.from_bytes(bytes([203, 0, 113, 9]), "big") ^ stun.MAGIC_COOKIE
    port = 40000 ^ (stun.MAGIC_COOKIE >> 16)
    attr = struct.pack("!HHBBHI", stun.ATTR_XOR_MAPPED, 8, 0, 1, port, ip)
    resp = struct.pack("!HHI", stun.BINDING_SUCCESS, len(attr), stun.MAGIC_COOKIE) + txid + attr
    assert stun.is_stun(resp)
    assert stun.parse_response(resp, txid) == ("203.0.113.9", 40000)
    assert stun.parse_response(resp, stun.new_transaction_id()) is None


def test_stun_not_confused_with_tunnel():
    assert not stun.is_stun(P.encode(KEY, P.T.PING, 1, 2, 1, b"x" * 8))
