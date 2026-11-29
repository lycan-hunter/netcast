from __future__ import annotations

import argparse
import asyncio
import sys

from .client import AsyncNetCastClient, NetCastError
from .models import ConnectedSession, PeerNode


def _normalize_hash_hex(value: str) -> str:
    clean = value.strip().removeprefix("0x").lower()
    if len(clean) != 64 or any(c not in "0123456789abcdef" for c in clean):
        raise ValueError(f"Expected 64-char hex hash, got '{value}'")
    return clean


def _log(msg: str) -> None:
    sys.stderr.write(msg)
    sys.stderr.flush()


def _prompt_trust(
    *,
    role: str,
    addr: str,
    pub_key_hash_hex: str,
    name: str | None = None,
    os_family: str | None = None,
) -> bool:
    label = f" ({name}, {os_family})" if name and os_family else (f" ({name})" if name else "")
    _log(
        f"\nThe authenticity of host '{addr}'{label} cannot be established.\n"
        f"Key SHA-256 fingerprint is {pub_key_hash_hex}.\n"
        f"Are you sure you want to continue connecting ({role}) [y/N]? "
    )
    if not sys.stdin.isatty():
        _log("\n[!] Non-interactive stdin; pass --trust-all to trust automatically.\n")
        return False

    try:
        ans = input().strip().lower()
    except EOFError:
        return False
    return ans in ("y", "yes")


async def _ensure_trust(
    client: AsyncNetCastClient,
    *,
    peer_hash_hex: str,
    addr: str,
    trust_all: bool,
    trusted_hashes: list[str],
    role: str,
    name: str | None = None,
    os_family: str | None = None,
) -> None:
    if trust_all:
        return

    known = await client.get_nodes(trusted_hashes=trusted_hashes)
    node = next((n for n in known if n.pub_key_hash_hex == peer_hash_hex), None)
    if node is not None and node.trusted:
        return

    ok = await asyncio.to_thread(
        _prompt_trust,
        role=role,
        addr=addr,
        pub_key_hash_hex=peer_hash_hex,
        name=name or (node.name if node else None),
        os_family=os_family or (node.os_family if node else None),
    )
    if not ok:
        raise NetCastError(f"Host key verification failed for {peer_hash_hex}")


async def _open_session(
    client: AsyncNetCastClient,
    peer: str | None,
    listen: bool,
    *,
    trust_all: bool = False,
    trusted_hashes: list[str] | None = None,
) -> ConnectedSession:
    trusted_list = trusted_hashes or []

    if listen:
        _log("[*] Listening...\n")
        session = await client.listen_incoming()
        try:
            await _ensure_trust(
                client,
                peer_hash_hex=session.peer_pub_key_hash_hex,
                addr=session.peer_addr,
                trust_all=trust_all,
                trusted_hashes=trusted_list,
                role="incoming",
            )
        except Exception:
            await session.close()
            raise
    else:
        if not peer:
            raise ValueError("Specify 64-char peer pub_key_hash or pass --listen")
        target_hex = _normalize_hash_hex(peer)
        known = await client.get_nodes(trusted_hashes=trusted_list)
        target_node = next((n for n in known if n.pub_key_hash_hex == target_hex), None)
        preview_addr = (
            f"{target_node.addr.split(':')[0]}:{target_node.tcp_port}"
            if target_node is not None
            else target_hex
        )

        await _ensure_trust(
            client,
            peer_hash_hex=target_hex,
            addr=preview_addr,
            trust_all=trust_all,
            trusted_hashes=trusted_list,
            role="outgoing",
            name=target_node.name if target_node else None,
            os_family=target_node.os_family if target_node else None,
        )

        session = await client.connect(target_hex)

    _log(f"[+] Connected {session.peer_addr} ({session.peer_pub_key_hash_hex[:16]})\n")
    return session


async def cmd_nodes(args: argparse.Namespace) -> int:
    client = AsyncNetCastClient(socket_path=args.socket, timeout=args.timeout)
    nodes: list[PeerNode] = await client.get_nodes(trusted_hashes=args.trusted)

    if not nodes:
        print("No discovered peers.")
        return 0

    print(f"{'TRUST':<9} {'PUB_KEY_HASH (64 hex)':<66} {'ADDR':<22} {'OS':<10} {'NAME'}")
    print("-" * 130)
    for n in nodes:
        trust_mark = "TRUSTED" if n.trusted else "untrusted"
        h_hex = n.pub_key_hash.hex()
        addr_str = f"{n.addr.split(':')[0]}:{n.tcp_port}"
        print(f"{trust_mark:<9} {h_hex:<66} {addr_str:<22} {n.os_family:<10} {n.name}")
    return 0


async def _pipe_stdin_to_peer(session: ConnectedSession, stdin_eof: asyncio.Event) -> None:
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader()
    protocol = asyncio.StreamReaderProtocol(reader)
    await loop.connect_read_pipe(lambda: protocol, sys.stdin)

    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            await session.write(chunk)
    except (BrokenPipeError, ConnectionResetError, OSError):
        pass
    finally:
        stdin_eof.set()


async def _pipe_peer_to_stdout(session: ConnectedSession, peer_eof: asyncio.Event) -> None:
    try:
        while True:
            chunk = await session.read(65536)
            if not chunk:
                break
            sys.stdout.buffer.write(chunk)
            sys.stdout.buffer.flush()
    except (BrokenPipeError, ConnectionError, OSError):
        pass
    finally:
        peer_eof.set()


async def run_nc(args: argparse.Namespace) -> int:
    client = AsyncNetCastClient(socket_path=args.socket, timeout=args.timeout)
    async with await _open_session(
        client,
        args.peer,
        args.listen,
        trust_all=args.trust_all,
        trusted_hashes=args.trusted,
    ) as session:
        stdin_eof = asyncio.Event()
        peer_eof = asyncio.Event()

        t_in = asyncio.create_task(_pipe_stdin_to_peer(session, stdin_eof))
        t_out = asyncio.create_task(_pipe_peer_to_stdout(session, peer_eof))

        # Как в nc: если stdin кончился (например, cat file | ncast ...), ждём дочитывания ответа от пира
        # или обрыва с той стороны, но не висим вечно после EOF обеих сторон.
        done, pending = await asyncio.wait(
            [t_in, t_out],
            return_when=asyncio.FIRST_COMPLETED,
        )
        if t_in in done and not t_out.done():
            try:
                await asyncio.wait_for(t_out, timeout=2.0)
            except asyncio.TimeoutError:
                t_out.cancel()
                await asyncio.gather(t_out, return_exceptions=True)
        elif t_out in done and not t_in.done():
            t_in.cancel()
            await asyncio.gather(t_in, return_exceptions=True)

        for task in pending:
            if not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ncast",
        description="Netcat-like client for NetCast daemon",
    )
    parser.add_argument("--socket", default="/tmp/netcast.sock", help="Unix socket path")
    parser.add_argument("--timeout", type=float, default=5.0, help="Control timeout in seconds")
    parser.add_argument(
        "--trusted",
        action="append",
        default=[],
        help="Trusted pub_key_hash (64-char hex, repeatable)",
    )
    parser.add_argument("peer", nargs="?", default=None, help="Peer pub_key_hash (64-char hex)")
    parser.add_argument("-l", "--listen", action="store_true", help="Listen for incoming connection")
    parser.add_argument(
        "--trust-all",
        action="store_true",
        help="Trust peer key automatically without prompt",
    )
    return parser


def main() -> None:
    argv = sys.argv[1:]
    if argv and argv[0] == "nodes":
        nodes_parser = argparse.ArgumentParser(prog="ncast nodes", description="List discovered peers")
        nodes_parser.add_argument("--socket", default="/tmp/netcast.sock", help="Unix socket path")
        nodes_parser.add_argument("--timeout", type=float, default=5.0, help="Control timeout in seconds")
        nodes_parser.add_argument(
            "--trusted",
            action="append",
            default=[],
            help="Trusted pub_key_hash (64-char hex, repeatable)",
        )
        nodes_args = nodes_parser.parse_args(argv[1:])
        try:
            code = asyncio.run(cmd_nodes(nodes_args))
        except KeyboardInterrupt:
            _log("\n")
            code = 130
        except (NetCastError, ValueError, ConnectionError, OSError) as exc:
            _log(f"[!] {exc}\n")
            code = 1
        sys.exit(code)

    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        code = asyncio.run(run_nc(args))
    except KeyboardInterrupt:
        _log("\n")
        code = 130
    except (NetCastError, ValueError, ConnectionError, OSError) as exc:
        _log(f"[!] {exc}\n")
        code = 1

    sys.exit(code)
    
if __name__ == "__main__":
    main()