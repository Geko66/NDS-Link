"""Prueba extremo a extremo en un solo PC: tres "máquinas" simuladas (anfitrión, A y B).

Cada una usa su propio rango de IPs virtuales y su propio puerto de juego, para que los puentes no
choquen. Un "juego falso" en 127.0.0.1:<puerto> hace de melonDS. Se comprueba la propiedad clave
para el modo LAN de melonDS: cada juego ve a los demás con la MISMA IP virtual en todas las
máquinas (cliente→anfitrión, anfitrión→cliente y cliente↔cliente, la malla de melonDS).
"""
import asyncio
import os

from ndslink.node import ClientNode, Config, HostNode

PORT_BASE = 27000 + os.getpid() % 2000 * 3
GP = {"H": PORT_BASE, "A": PORT_BASE + 1, "B": PORT_BASE + 2}
PREFIX = {"H": "127.77.1", "A": "127.77.2", "B": "127.77.3"}
KEY = os.urandom(16)


class FakeGame(asyncio.DatagramProtocol):
    def __init__(self):
        self.q: asyncio.Queue = asyncio.Queue()

    def datagram_received(self, data, addr):
        self.q.put_nowait((data, addr))


async def fake_game(port):
    loop = asyncio.get_running_loop()
    tr, proto = await loop.create_datagram_endpoint(FakeGame, local_addr=("127.0.0.1", port))
    return tr, proto


async def expect(proto, timeout=2.0):
    return await asyncio.wait_for(proto.q.get(), timeout)


def cfg(m, name, redundancy=2):
    return Config(room_key=KEY, tunnel_port=0, bind_host="127.0.0.1", game_port=GP[m],
                  vip_prefix=PREFIX[m], name=name, redundancy=redundancy)


async def wait_until(cond, timeout=3.0):
    end = asyncio.get_running_loop().time() + timeout
    while not cond():
        if asyncio.get_running_loop().time() > end:
            raise AssertionError("condición no alcanzada")
        await asyncio.sleep(0.02)


async def scenario():
    host = HostNode(cfg("H", "Host"))
    await host.start()
    hep = [("127.0.0.1", host.local_port)]
    a = ClientNode(cfg("A", "Ana"), hep)
    b = ClientNode(cfg("B", "Bea"), [("127.0.0.1", 9), *hep])  # un endpoint muerto no debe molestar
    games = {m: await fake_game(GP[m]) for m in "HAB"}
    try:
        await a.start()
        await b.start()
        await asyncio.wait_for(asyncio.gather(a.connected.wait(), b.connected.wait()), 3)
        va, vb = a.my_vid, b.my_vid
        assert {va, vb} == {2, 3}
        await wait_until(lambda: len(a.bridges) == 2 and len(b.bridges) == 2 and len(host.bridges) == 2)

        gH, gA, gB = (games[m][1] for m in "HAB")
        trA, trB, trH = games["A"][0], games["B"][0], games["H"][0]

        # A -> anfitrión: el anfitrión ve a A en su IP virtual
        trA.sendto(b"a->h", (f"{PREFIX['A']}.1", GP["A"]))
        data, src = await expect(gH)
        assert data == b"a->h" and src == (f"{PREFIX['H']}.{va}", GP["H"])

        # anfitrión responde a esa dirección -> A lo recibe desde la IP virtual del anfitrión
        trH.sendto(b"h->a", src)
        data, src = await expect(gA)
        assert data == b"h->a" and src == (f"{PREFIX['A']}.1", GP["A"])

        # malla: A -> B usando la IP virtual de B (la que melonDS recibe en la lista de jugadores)
        trA.sendto(b"a->b", (f"{PREFIX['A']}.{vb}", GP["A"]))
        data, src = await expect(gB)
        assert data == b"a->b" and src == (f"{PREFIX['B']}.{va}", GP["B"])

        # la redundancia (2 copias) no duplica entregas
        await asyncio.sleep(0.2)
        assert gA.q.empty() and gB.q.empty() and gH.q.empty()

        # basura y paquetes sin la clave se descartan
        before = host.dropped
        host.tunnel.sendto(b"\x00" * 64, ("127.0.0.1", host.local_port))
        evil = ClientNode(Config(room_key=os.urandom(16), bind_host="127.0.0.1", game_port=GP["A"],
                                 vip_prefix="127.77.9"), hep)
        await evil.start()
        await asyncio.sleep(0.8)
        assert not evil.connected.is_set()
        assert host.dropped > before
        assert len(host.by_vid) == 2
        await evil.close()

        # el ping se mide
        await wait_until(lambda: a.stats.rtt_ms is not None and host.status()[0]["rtt_ms"] is not None)

        # salida ordenada de B: el anfitrión lo retira y A cierra su puente hacia B
        await b.close()
        await wait_until(lambda: vb not in host.by_vid and vb not in a.bridges)
    finally:
        for c in (a, b, host):
            await c.close()
        for tr, _ in games.values():
            tr.close()


def test_three_player_mesh_via_host():
    asyncio.run(scenario())


async def reconnect_scenario():
    host = HostNode(cfg("H", "Host"))
    await host.start()
    a = ClientNode(cfg("A", "Ana"), [("127.0.0.1", host.local_port)])
    try:
        await a.start()
        await asyncio.wait_for(a.connected.wait(), 3)
        vid = a.my_vid
        await wait_until(lambda: a._resume_key is not None)  # sesión confirmada por el anfitrión
        a._disconnect()                     # simula una pérdida de conexión
        await asyncio.wait_for(a.connected.wait(), 3)
        assert a.my_vid == vid              # recupera el mismo jugador: melonDS no nota el cambio
        assert len(host.by_vid) == 1
    finally:
        await a.close()
        await host.close()


def test_reconnect_keeps_player_slot():
    asyncio.run(reconnect_scenario())
