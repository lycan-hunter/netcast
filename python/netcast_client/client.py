from __future__ import annotations

import asyncio
import json
from typing import Any

from .models import ConnectedSession, PeerNode


class NetCastError(RuntimeError):
    pass


def _parse_hash_32(value: bytes | str) -> list[int]:
    if isinstance(value, str):
        clean = value.strip().removeprefix("0x")
        if len(clean) != 64:
            raise ValueError(f"Expected 64-char hex hash, got {len(clean)}")
        raw = bytes.fromhex(clean)
    elif isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
    else:
        raise TypeError(f"Unsupported hash type: {type(value).__name__}")

    if len(raw) != 32:
        raise ValueError(f"Expected 32-byte hash, got {len(raw)} bytes")
    return list(raw)


class AsyncNetCastClient:
    def __init__(
        self,
        socket_path: str = "/tmp/netcast.sock",
        timeout: float = 5.0,
    ) -> None:
        self.socket_path = socket_path
        self.timeout = timeout

    async def _close_pair(
        self,
        reader: asyncio.StreamReader | None,
        writer: asyncio.StreamWriter | None,
    ) -> None:
        _ = reader
        if writer is None:
            return
        if not writer.is_closing():
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    async def _send_cmd(
        self,
        payload: dict[str, Any],
        response_timeout: float | None = ...,  # type: ignore[assignment]
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, dict[str, Any]]:
        effective_timeout = self.timeout if response_timeout is ... else response_timeout
        reader: asyncio.StreamReader | None = None
        writer: asyncio.StreamWriter | None = None

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_unix_connection(self.socket_path),
                timeout=self.timeout,
            )
            line = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
            writer.write(line)
            await asyncio.wait_for(writer.drain(), timeout=self.timeout)

            raw_line = await asyncio.wait_for(
                reader.readline(),
                timeout=effective_timeout,
            )
            if not raw_line:
                raise NetCastError("Daemon closed unix socket unexpectedly")

            msg = json.loads(raw_line.decode("utf-8"))
            if not isinstance(msg, dict):
                raise NetCastError("Invalid response payload structure")

            if msg.get("event") == "Error":
                data = msg.get("data") or {}
                err_msg = data.get("message", "Unknown daemon error") if isinstance(data, dict) else str(data)
                raise NetCastError(err_msg)

            return reader, writer, msg
        except Exception:
            await self._close_pair(reader, writer)
            raise

    async def get_nodes(
        self,
        trusted_hashes: list[bytes | str] | None = None,
    ) -> list[PeerNode]:
        hashes = [_parse_hash_32(h) for h in (trusted_hashes or [])]
        reader, writer, msg = await self._send_cmd(
            {"cmd": "GetNodes", "data": {"trusted_pub_key_hashes": hashes}}
        )
        try:
            if msg.get("event") != "Nodes":
                raise NetCastError(f"Unexpected event: {msg}")

            data = msg.get("data")
            if not isinstance(data, dict):
                raise NetCastError("Missing or invalid 'data' in Nodes event")

            raw_nodes = data.get("nodes")
            if not isinstance(raw_nodes, list):
                raise NetCastError("Missing or invalid 'nodes' list in Nodes event")

            result: list[PeerNode] = []
            for item in raw_nodes:
                p = item["payload"]
                result.append(
                    PeerNode(
                        addr=str(item["addr"]),
                        trusted=bool(item["trusted"]),
                        pub_key_hash=bytes(p["pub_key_hash"]),
                        tcp_port=int(p["tcp_port"]),
                        ttl_seconds=int(p["ttl_seconds"]),
                        os_family=str(p["os_family"]),
                        name=str(p["name"]),
                    )
                )
            return result
        finally:
            await self._close_pair(reader, writer)

    async def connect(
        self,
        target_pub_key_hash: bytes | str,
        handshake_timeout: float | None = 12.0,
    ) -> ConnectedSession:
        req = {
            "cmd": "Connect",
            "data": {"target_pub_key_hash": _parse_hash_32(target_pub_key_hash)},
        }
        reader, writer, msg = await self._send_cmd(req, response_timeout=handshake_timeout)
        try:
            if msg.get("event") != "Connected":
                raise NetCastError(f"Unexpected event: {msg}")
            d = msg["data"]
            return ConnectedSession(
                reader=reader,
                writer=writer,
                peer_pub_key=bytes(d["peer_pub_key"]),
                peer_pub_key_hash=bytes(d["peer_pub_key_hash"]),
                peer_addr=str(d["peer_addr"]),
            )
        except Exception:
            await self._close_pair(reader, writer)
            raise

    async def listen_incoming(
        self,
        timeout: float | None = None,
    ) -> ConnectedSession:
        reader, writer, msg = await self._send_cmd(
            {"cmd": "ListenIncoming"},
            response_timeout=timeout,
        )
        try:
            if msg.get("event") != "Connected":
                raise NetCastError(f"Unexpected event: {msg}")
            d = msg["data"]
            return ConnectedSession(
                reader=reader,
                writer=writer,
                peer_pub_key=bytes(d["peer_pub_key"]),
                peer_pub_key_hash=bytes(d["peer_pub_key_hash"]),
                peer_addr=str(d["peer_addr"]),
            )
        except Exception:
            await self._close_pair(reader, writer)
            raise