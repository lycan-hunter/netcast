from __future__ import annotations

import asyncio
import json
import struct
from dataclasses import dataclass

from .models import ConnectedSession

MSG_TEXT = 0x01
MSG_FILE_META = 0x02
MSG_FILE_CHUNK = 0x03
MSG_FILE_END = 0x04

MAX_FRAME_SIZE = 16 * 1024 * 1024
_HEADER_STRUCT = struct.Struct("!BQ")


@dataclass(slots=True)
class Frame:
    kind: int
    payload: bytes


async def write_frame(session: ConnectedSession, kind: int, payload: bytes = b"") -> None:
    if len(payload) > MAX_FRAME_SIZE:
        raise ValueError(f"Frame payload too large: {len(payload)} bytes")
    header = _HEADER_STRUCT.pack(kind, len(payload))
    await session.write(header + payload)


async def read_frame(session: ConnectedSession) -> Frame | None:
    try:
        header = await session.read_exactly(_HEADER_STRUCT.size)
    except asyncio.IncompleteReadError as exc:
        if len(exc.partial) == 0:
            return None
        raise ConnectionError("Truncated frame header") from exc

    kind, length = _HEADER_STRUCT.unpack(header)
    if length > MAX_FRAME_SIZE:
        raise ValueError(f"Incoming frame too large: {length} bytes")

    if length == 0:
        return Frame(kind=kind, payload=b"")

    try:
        payload = await session.read_exactly(length)
    except asyncio.IncompleteReadError as exc:
        raise ConnectionError("Truncated frame payload") from exc

    return Frame(kind=kind, payload=payload)


async def send_file_over_session(
    session: ConnectedSession,
    file_path: str,
    chunk_size: int = 65536,
    on_progress=None,
) -> None:
    from pathlib import Path

    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")

    size = path.stat().st_size
    meta = json.dumps({"name": path.name, "size": size}, separators=(",", ":")).encode("utf-8")
    await write_frame(session, MSG_FILE_META, meta)

    sent = 0
    with path.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            await write_frame(session, MSG_FILE_CHUNK, chunk)
            sent += len(chunk)
            if on_progress is not None:
                on_progress(sent, size)

    await write_frame(session, MSG_FILE_END, b"")


async def recv_file_over_session(
    session: ConnectedSession,
    out_dir: str = ".",
    on_progress=None,
):
    from pathlib import Path

    frame = await read_frame(session)
    if frame is None or frame.kind != MSG_FILE_META:
        raise RuntimeError("Expected file metadata frame")

    meta = json.loads(frame.payload.decode("utf-8"))
    raw_name = Path(str(meta["name"])).name or "received.bin"
    expected_size = int(meta["size"])

    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    out_path = target_dir / raw_name

    received = 0
    with out_path.open("wb") as f:
        while True:
            nxt = await read_frame(session)
            if nxt is None:
                raise ConnectionError("Peer disconnected before file transfer finished")
            if nxt.kind == MSG_FILE_END:
                break
            if nxt.kind != MSG_FILE_CHUNK:
                raise RuntimeError(f"Unexpected frame kind during file transfer: {nxt.kind}")
            f.write(nxt.payload)
            received += len(nxt.payload)
            if on_progress is not None:
                on_progress(received, expected_size)

    return out_path, received