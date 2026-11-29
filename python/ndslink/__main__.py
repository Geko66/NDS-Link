"""Línea de órdenes de NDS Link.

    python -m ndslink host [--port 47064] [--name Ana]
    python -m ndslink join NDS-XXXXX-... [--name Luis]
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import secrets
import socket
import sys
import threading

from . import __version__
from .node import ClientNode, Config, HostNode
from .protocol import HOST_VID, ROOM_KEY_LEN
from .roomcode import JOIN_PREFIX, check_endpoint, make_join_code, make_room_code, parse_join_code, parse_room_code
from .stun import DEFAULT_SERVER

log = logging.getLogger("ndslink")
DEFAULT_HOST_PORT = 47064


def parse_endpoint(text: str) -> tuple[str, int]:
    host, sep, port = text.rpartition(":")
    if not sep or not host:
        raise argparse.ArgumentTypeError(f"usa el formato ip:puerto ({text!r})")
    try:
        port_n = int(port)
    except ValueError:
        raise argparse.ArgumentTypeError(f"puerto inválido: {port!r}") from None
    if not 0 < port_n < 65536:
        raise argparse.ArgumentTypeError(f"puerto inválido: {port!r}")
    return host, port_n


def parse_public(text: str) -> tuple[str, int]:
    host, port = parse_endpoint(text)
    try:
        return check_endpoint(host, port)
    except ValueError as exc:  # también AddressValueError (no es una IPv4)
        raise argparse.ArgumentTypeError(f"--public necesita una IPv4 pública: {exc}") from None


def port_number(allow_zero: bool):
    def parse(text: str) -> int:
        try:
            n = int(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"puerto inválido: {text!r}") from None
        if not (0 if allow_zero else 1) <= n <= 65535:
            raise argparse.ArgumentTypeError(f"puerto fuera de rango: {n}")
        return n
    return parse


def local_ipv4s() -> list[str]:
    ips: list[str] = []
    try:  # averigua la interfaz de salida; connect() en UDP no envía nada
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))
            ips.append(s.getsockname()[0])
    except OSError:
        pass
    try:
        ips += socket.gethostbyname_ex(socket.gethostname())[2]
    except OSError:
        pass
    out = []
    for ip in ips:
        if not ip.startswith(("127.", "169.254.", "0.")) and ip not in out:
            out.append(ip)
    return out


def _stdin_queue(loop: asyncio.AbstractEventLoop) -> asyncio.Queue:
    """Lee la consola en un hilo daemon (no bloquea el cierre del programa)."""
    q: asyncio.Queue = asyncio.Queue()

    def reader() -> None:
        for line in sys.stdin:
            loop.call_soon_threadsafe(q.put_nowait, line.strip())
        loop.call_soon_threadsafe(q.put_nowait, None)

    threading.Thread(target=reader, daemon=True).start()
    return q


def _valid(endpoints: list[tuple[str, int]]) -> list[tuple[str, int]]:
    out = []
    for ep in endpoints:
        try:
            out.append(check_endpoint(*ep))
        except ValueError:
            pass
    return out


def _fmt_rtt(rtt: float | None) -> str:
    return "—" if rtt is None else f"{rtt:.0f} ms"


def _config(args: argparse.Namespace, room_key: bytes, port: int) -> Config:
    return Config(room_key=room_key, tunnel_port=port, name=args.name, redundancy=args.redundancy,
                  game_port=args.game_port)


async def run_host(args: argparse.Namespace) -> int:
    node = HostNode(_config(args, secrets.token_bytes(ROOM_KEY_LEN), args.port))
    try:
        await node.start()
    except OSError as exc:
        print(f"No se pudo abrir el puerto UDP {args.port}: {exc}. Prueba con otro: --port 47065")
        return 1
    try:
        endpoints: list[tuple[str, int]] = []
        if args.public:
            endpoints.append(args.public)
        if not args.no_stun:
            pub = await node.stun_query(args.stun)
            if pub:
                endpoints.append(pub)
            else:
                print("Aviso: no se pudo averiguar la IP pública (STUN). Solo funcionará en tu red local, "
                      "o con --public si has abierto el puerto en el router.")
        endpoints += [(ip, node.local_port) for ip in local_ipv4s()]
        endpoints = _valid(endpoints)
        if not endpoints:
            print("No se ha encontrado ninguna dirección de red.")
            return 1
        code = make_room_code(node.cfg.room_key, endpoints)
        print(f"\nNDS Link {__version__} — sala abierta en el puerto UDP {node.local_port}\n")
        print("Código de sala (pásalo SOLO a tus jugadores, es la contraseña de la sala):\n")
        print(f"    {code}\n")
        print("En melonDS: abre el juego > Multiplayer > Host LAN game (como siempre).")
        print("Si un jugador no logra conectar, te dará un código NDSJ-...: pégalo aquí y pulsa Intro.")
        print("Órdenes: 'estado', 'salir'.\n")
        q = _stdin_queue(asyncio.get_running_loop())
        while True:
            line = await q.get()
            if line is None or line.lower() in ("salir", "exit", "quit"):
                return 0
            if line.upper().startswith(JOIN_PREFIX):
                try:
                    eps = parse_join_code(line)
                except ValueError as exc:
                    print(f"Código no válido: {exc}")
                    continue
                node.add_punch_targets(eps)
                print("Abriendo camino hacia el jugador durante 20 s... (que siga intentándolo)")
            elif line.lower() in ("estado", "status", "s"):
                rows = node.status()
                if not rows:
                    print("Aún no hay jugadores conectados.")
                for r in rows:
                    print(f"  jugador {r['vid']:>2}  {r['name']:<16} ping {_fmt_rtt(r['rtt_ms']):>7}  "
                          f"enviados {r['tx']}  recibidos {r['rx']}")
            elif line:
                print("Orden no reconocida. Usa 'estado', 'salir' o pega un código NDSJ-...")
    finally:
        await node.close()


async def run_join(args: argparse.Namespace) -> int:
    try:
        room_key, endpoints = parse_room_code(args.code)
    except ValueError as exc:
        print(f"Código de sala no válido: {exc}")
        return 1
    node = ClientNode(_config(args, room_key, args.port), endpoints)
    try:
        await node.start()
    except OSError as exc:
        print(f"No se pudo abrir el puerto UDP {args.port}: {exc}")
        return 1
    try:
        print(f"\nNDS Link {__version__} — conectando con el anfitrión...")
        stun_task = None if args.no_stun else asyncio.create_task(node.stun_query(args.stun))
        try:
            await asyncio.wait_for(node.connected.wait(), 4.0)
        except asyncio.TimeoutError:
            if node.rejected:
                return 1
            mine = []
            if stun_task:
                pub = await stun_task
                if pub:
                    mine.append(pub)
            mine += [(ip, node.local_port) for ip in local_ipv4s()]
            mine = _valid(mine)
            if mine:
                print("\nNo hay respuesta todavía. Envía este código al anfitrión para que lo pegue en su ventana:\n")
                print(f"    {make_join_code(mine)}\n")
            print("Sigo intentándolo...")
            await node.connected.wait()
        print(f"\n¡Conectado! Eres el jugador {node.my_vid}.")
        print(f"En melonDS: Multiplayer > Join LAN game > conexión directa a la IP  {node.vip(HOST_VID)}\n")
        print("Órdenes: 'estado', 'salir'.\n")
        q = _stdin_queue(asyncio.get_running_loop())
        while True:
            line = await q.get()
            if line is None or line.lower() in ("salir", "exit", "quit"):
                return 0
            if line.lower() in ("estado", "status", "s"):
                state = "conectado" if node.connected.is_set() else "reconectando"
                print(f"  {state} · ping {_fmt_rtt(node.stats.rtt_ms)} · enviados {node.stats.tx} · "
                      f"recibidos {node.stats.rx}")
                print("  jugadores: " + ", ".join(f"{v}:{n}" for v, n in sorted(node.peers.items())))
    finally:
        await node.close()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ndslink", description="Multijugador LAN de melonDS por Internet.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--name", default="jugador", help="tu nombre en la sala (lo ven todos los jugadores)")
        sp.add_argument("--redundancy", type=int, default=2, choices=range(1, 5),
                        help="copias de cada paquete del juego (más copias = menos cortes con pérdidas)")
        sp.add_argument("--game-port", type=port_number(False), default=7064, help="puerto LAN del emulador (melonDS: 7064)")
        sp.add_argument("--stun", type=parse_endpoint, default=DEFAULT_SERVER, help="servidor STUN host:puerto")
        sp.add_argument("--no-stun", action="store_true", help="no consultar la IP pública")
        sp.add_argument("-v", "--verbose", action="store_true")

    h = sub.add_parser("host", help="crear una sala")
    h.add_argument("--port", type=port_number(False), default=DEFAULT_HOST_PORT, help="puerto UDP del túnel")
    h.add_argument("--public", type=parse_public, help="ip:puerto público si has abierto el puerto en el router")
    common(h)
    j = sub.add_parser("join", help="unirse a una sala")
    j.add_argument("code", help="código de sala NDS-...")
    j.add_argument("--port", type=port_number(True), default=0, help="puerto UDP local (0 = automático)")
    common(j)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(message)s", datefmt="%H:%M:%S")
    runner = run_host if args.cmd == "host" else run_join
    try:
        return asyncio.run(runner(args))
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
