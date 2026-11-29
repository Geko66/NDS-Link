"""Regresiones de la auditoría de seguridad (NDS-05): cada test reproduce un ataque del informe."""
import asyncio
import os

import pytest

from ndslink import node as N
from ndslink import protocol as P
from ndslink.node import ClientNode, Config, HostNode

KEY = os.urandom(16)


def cfg(prefix, port, key=KEY):
    return Config(room_key=key, bind_host="127.0.0.1", game_port=port, vip_prefix=prefix)


class Sniffer:
    """Envuelve el sendto del túnel para capturar lo que envía un nodo (atacante en la ruta)."""

    def __init__(self, node):
        self.sent = []
        orig = node.tunnel.sendto

        def spy(data, addr):
            self.sent.append((bytes(data), addr))
            orig(data, addr)
        node.tunnel.sendto = spy


class Attacker(asyncio.DatagramProtocol):
    def __init__(self):
        self.got = []

    def datagram_received(self, data, addr):
        self.got.append(data)


async def attacker_socket():
    tr, proto = await asyncio.get_running_loop().create_datagram_endpoint(Attacker, local_addr=("127.0.0.1", 0))
    return tr, proto


async def room(n_clients=2, base=31000):
    base += os.getpid() % 500 * 4
    host = HostNode(cfg("127.78.1", base))
    await host.start()
    sniff = Sniffer(host)
    hep = [("127.0.0.1", host.local_port)]
    clients = [ClientNode(cfg(f"127.78.{i + 2}", base + 1 + i), hep) for i in range(n_clients)]
    hellos = {}
    for c in clients:
        await c.start()
        hellos[c] = Sniffer(c)
    await asyncio.wait_for(asyncio.gather(*(c.connected.wait() for c in clients)), 5)
    await asyncio.sleep(0.2)
    assert len(host.players) == n_clients
    return host, clients, sniff, hellos, hep


async def teardown(*nodes):
    for n in nodes:
        await n.close()


def test_reflection_of_host_traffic_does_not_hijack():
    """Hallazgo 1: un paquete anfitrión→B reflejado al anfitrión no secuestra a nadie."""
    async def go():
        host, (a, b), sniff, _, hep = await room()
        tr, _ = await attacker_socket()
        try:
            addrs = {p.vid: p.addr for p in host.players}
            for data, _dst in list(sniff.sent):
                tr.sendto(data, hep[0])
            await asyncio.sleep(0.3)
            assert {p.vid: p.addr for p in host.players} == addrs
            assert host.dropped >= len(sniff.sent) - 1
        finally:
            tr.close()
            await teardown(a, b, host)
    asyncio.run(go())


def test_member_cannot_spoof_another_member():
    """Hallazgo 2: con la clave de sala, un miembro no puede hacerse pasar por otro (DATA ni BYE)."""
    async def go():
        host, (a, b), _, _, hep = await room()
        tr, _ = await attacker_socket()
        try:
            victim = a.my_vid
            room_hs = P.handshake_key(KEY)
            for key in (room_hs, b.keys.c2h):  # lo único que conoce el miembro malicioso B
                for t in (P.T.BYE, P.T.DATA):
                    tr.sendto(P.encode(key, t, victim, P.HOST_VID, 2**60, b"x"), hep[0])
            await asyncio.sleep(0.3)
            assert victim in host.by_vid and host.by_vid[victim].active is not None
            assert host.by_vid[victim].active.window.highest < 2**60
        finally:
            tr.close()
            await teardown(a, b, host)
    asyncio.run(go())


def test_replayed_hello_creates_no_ghost(monkeypatch):
    """Hallazgo 3: un HELLO capturado y reenviado tras la salida del jugador no crea un fantasma."""
    monkeypatch.setattr(N, "PENDING_TIMEOUT", 0.4)

    async def go():
        host, (a,), _, hellos, hep = await room(n_clients=1, base=33000)
        tr, atk = await attacker_socket()
        try:
            captured = [d for d, _ in hellos[a].sent if P.parse_header(d).type == P.T.HELLO][0]
            await a.close()
            await asyncio.sleep(0.3)
            assert host.players == []
            tr.sendto(captured, hep[0])
            await asyncio.sleep(0.2)
            assert host.players == []            # como mucho, una sesión pendiente
            await asyncio.sleep(0.6)
            assert host.by_vid == {}             # la pendiente caduca y libera el hueco
        finally:
            tr.close()
            await teardown(host)
    asyncio.run(go())


def test_replayed_welcome_is_ignored():
    """Hallazgo 5: un WELCOME de otra sesión (o de otro origen) no se acepta."""
    async def go():
        host, (a,), sniff, _, hep = await room(n_clients=1, base=34000)
        old_welcome = [d for d, _ in sniff.sent if P.parse_header(d).type == P.T.WELCOME][0]
        late = ClientNode(cfg("127.78.9", 34999), hep)  # sin arrancar: solo recibe lo que le damos
        try:
            late._on_tunnel_raw(old_welcome, hep[0])
            assert late.keys is None and not late.connected.is_set()
            late._on_tunnel_raw(old_welcome, ("127.0.0.1", 1))
            assert late.keys is None
        finally:
            await teardown(late, a, host)
    asyncio.run(go())


def test_host_ignores_unauthenticated_and_oversized_handshakes():
    """Hallazgos 4 y 13: sin la clave no hay respuesta, y los saludos grandes se descartan sin más."""
    async def go():
        host = HostNode(cfg("127.78.1", 35000))
        await host.start()
        tr, atk = await attacker_socket()
        try:
            hep = ("127.0.0.1", host.local_port)
            tr.sendto(P.encode(P.handshake_key(os.urandom(16)), P.T.HELLO, 0, 1, 1, b"c" * 300), hep)
            tr.sendto(P.encode(P.handshake_key(KEY), P.T.HELLO, 0, 1, 2, b"c" * 1000), hep)
            await asyncio.sleep(0.3)
            assert atk.got == [] and host.by_vid == {} and host.dropped == 2
        finally:
            tr.close()
            await host.close()
    asyncio.run(go())


def test_bridge_only_accepts_the_local_emulator():
    """Hallazgo 11: el puente solo reenvía lo que llega desde 127.0.0.1:<puerto del juego>."""
    seen = []
    n = HostNode(cfg("127.78.1", 7064))
    n._on_local = lambda vid, data: seen.append(data)
    n._on_bridge(2, b"ok", ("127.0.0.1", 7064))
    n._on_bridge(2, b"otra-ip", ("127.78.5.5", 7064))
    n._on_bridge(2, b"otro-puerto", ("127.0.0.1", 9999))
    n._on_bridge(2, b"x" * (P.MAX_PAYLOAD + 1), ("127.0.0.1", 7064))
    assert seen == [b"ok"]


@pytest.mark.parametrize("name", ["\x1b[31mrojo", "a\nb", "\x00\x07"])
def test_peer_names_are_sanitized(name):
    """Hallazgo 8: los nombres que llegan por la red no llevan caracteres de control."""
    c = ClientNode(cfg("127.78.2", 7064), [("127.0.0.1", 1)])
    raw = name.encode()
    c._ensure_bridge = lambda vid: None
    c._on_peers(bytes([1, len(raw)]) + raw)
    assert all(ch.isprintable() for ch in c.peers[1])


# --- Re-auditoría (N1-N4) ---------------------------------------------------------------
async def _confirmed(c):
    end = asyncio.get_running_loop().time() + 3
    while not c._confirmed:
        assert asyncio.get_running_loop().time() < end
        await asyncio.sleep(0.02)


def _hellos(sniffer):
    return [d for d, _ in sniffer.sent if P.parse_header(d).type == P.T.HELLO]


async def _reconnect(c):
    c._disconnect()
    await asyncio.wait_for(c.connected.wait(), 3)
    await _confirmed(c)


def test_old_hello_cannot_block_reconnection():
    """N1: un HELLO de una sesión anterior reenviado en bucle no impide reconectarse."""
    async def go():
        host, (a,), _, hellos, hep = await room(n_clients=1, base=36000)
        tr, _ = await attacker_socket()
        try:
            await _confirmed(a)
            old = _hellos(hellos[a])[0]
            await _reconnect(a)                       # sesión 2
            spam = True

            async def flood():
                while spam:
                    tr.sendto(old, hep[0])
                    await asyncio.sleep(0.01)
            task = asyncio.create_task(flood())
            await _reconnect(a)                       # sesión 3, con el HELLO viejo en bucle
            assert host.by_vid[a.my_vid].active.pub_a == a._dh_pub
            spam = False
            await task
        finally:
            tr.close()
            await teardown(a, host)
    asyncio.run(go())


def test_member_cannot_take_over_active_session_by_cid():
    """N2: un HELLO con el cid de otro jugador activo, sin prueba de reanudación, no lo desplaza."""
    async def go():
        host, (a, b), _, _, hep = await room(base=37000)
        tr, _ = await attacker_socket()
        try:
            await _confirmed(a)
            victim = host.by_id[a.client_id]
            _, pub = P.dh_keypair()
            hello = a.client_id + pub + P.NO_PROOF + b"malo"
            tr.sendto(P.encode(P.handshake_key(KEY), P.T.HELLO, 0, 1, 1, hello), hep[0])
            await asyncio.sleep(0.3)
            assert victim.pending is None and victim.active.pub_a == a._dh_pub
        finally:
            tr.close()
            await teardown(a, b, host)
    asyncio.run(go())


def test_dh_handshakes_are_rate_limited():
    """N3: una ráfaga de HELLO válidos no obliga al anfitrión a hacer un DH por cada uno."""
    async def go():
        host = HostNode(cfg("127.78.1", 38000))
        await host.start()
        tr, _ = await attacker_socket()
        try:
            hs = P.handshake_key(KEY)
            for i in range(40):
                _, pub = P.dh_keypair()
                tr.sendto(P.encode(hs, P.T.HELLO, 0, 1, i + 1, os.urandom(8) + pub + P.NO_PROOF), ("127.0.0.1", host.local_port))
            await asyncio.sleep(0.5)
            assert len(host.seen_pubs) <= N.DH_BURST_IP + 2
        finally:
            tr.close()
            await host.close()
    asyncio.run(go())


def test_address_migration_requires_reachability():
    """N4: un paquete válido desde otra dirección no desvía el tráfico hasta que esa dirección responde."""
    async def go():
        host, (a,), _, _, hep = await room(n_clients=1, base=39000)
        tr, atk = await attacker_socket()
        try:
            sess = host.by_vid[a.my_vid].active
            original = sess.addr
            # Paquete auténtico de la sesión de A llegando desde otra dirección (carrera en la ruta o NAT nueva).
            tr.sendto(P.encode(a.keys.c2h, P.T.PING, a.my_vid, 1, 2**50, b"\x00" * 8), hep[0])
            await asyncio.sleep(0.3)
            assert sess.addr == original                     # sin respuesta, no migra
            probes = [P.verify(a.keys.h2c, d) for d in atk.got]
            probe = next(p for p in probes if p and p.type == P.T.PING and p.payload[:1] == b"M")
            # Si la dirección nueva es de verdad el cliente (contesta al nonce), sí migra.
            tr.sendto(P.encode(a.keys.c2h, P.T.PONG, a.my_vid, 1, 2**50 + 1, probe.payload), hep[0])
            await asyncio.sleep(0.2)
            assert sess.addr != original and sess.addr[0] == "127.0.0.1"
        finally:
            tr.close()
            await teardown(a, host)
    asyncio.run(go())
