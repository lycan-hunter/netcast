from __future__ import annotations

import asyncio
from dataclasses import dataclass


@dataclass(slots=True)
class PeerNode:
    addr: str
    trusted: bool
    pub_key_hash: bytes
    tcp_port: int
    ttl_seconds: int
    os_family: str
    name: str

    @property
    def pub_key_hash_hex(self) -> str:
        return self.pub_key_hash.hex()


@dataclass(slots=True)
class ConnectedSession:
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    peer_pub_key: bytes
    peer_pub_key_hash: bytes
    peer_addr: str

    @property
    def peer_pub_key_hex(self) -> str:
        return self.peer_pub_key.hex()

    @property
    def peer_pub_key_hash_hex(self) -> str:
        return self.peer_pub_key_hash.hex()

    async def read(self, n: int = 65536) -> bytes:
        return await self.reader.read(n)

    async def read_exactly(self, n: int) -> bytes:
        return await self.reader.readexactly(n)

    async def write(self, data: bytes) -> None:
        self.writer.write(data)
        await self.writer.drain()

    async def close(self) -> None:
        if self.writer.is_closing():
            return
        self.writer.close()
        try:
            await self.writer.wait_closed()
        except OSError:
            pass

    async def __aenter__(self) -> ConnectedSession:
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        await self.close()