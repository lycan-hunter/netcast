# NetCast

**NetCast** is a peer-to-peer (P2P) networking daemon written in Rust (`tokio`) with an asynchronous Python client library and a `netcat`-style CLI (`ncast`). It provides local subnet peer discovery, authenticated end-to-end encrypted TCP sessions, and a local Unix domain socket interface for programmatic control, piping, and interactive streams.

---

## Features

- **LAN Peer Discovery (`NCNRP` over UDP):** Discovers peers across active non-loopback IPv4 interfaces using broadcast announcements, targeted requests, and adaptive heartbeats with automatic garbage collection based on TTL.
- **Authenticated Encrypted Sessions:** Establishes TCP peer connections with an **Ed25519** signed **X25519** ephemeral key exchange, **HKDF-SHA256** key derivation, and **ChaCha20-Poly1305** AEAD frame encryption with monotonic per-direction nonces.
- **Local Control Plane (Unix Domain Socket):** Exposes a newline-delimited JSON control protocol over a Unix socket (`GetNodes`, `Connect`, `ListenIncoming`) and seamlessly transitions into a bidirectional encrypted byte proxy once connected.
- **Persistent Configuration & Key Management:** Automatically generates and loads a `0o600` Ed25519 identity seed, manages a TOML configuration file (`netcast.toml`), enforces a bounded discovery table (`max_nodes_in_table`), and persists trusted peer key hashes.
- **Graceful Shutdown:** Coordinates background tasks (`discovery`, `garbage collection`, `heartbeat`, `unix socket UI`) and active sessions using `CancellationToken` on `SIGINT` and `SIGTERM`.
- **Python Client & `ncast` CLI:** Includes `netcast-client` (`AsyncNetCastClient`, `ConnectedSession`, `PeerNode`) and `ncast` for listing peers, interactive streams, and standard shell pipes (`<` / `>` / `|`).

---

## Architecture Overview

```text
+-------------------------------------------------------------------+
|                        Local Host / CLI                           |
|                                                                   |
|   ncast / Python App  <---(Unix Socket: JSON + Raw Stream)--->    |
+-------------------------------------------------------------------+
                                    |
                                    v
+-------------------------------------------------------------------+
|                        NetCast Daemon (Rust)                      |
|                                                                   |
|  +--------------------+  +------------------+  +---------------+  |
|  |  ConfigStore       |  |  OwnSecret       |  | SessionManager|  |
|  |  (netcast.toml)    |  |  (Ed25519 seed)  |  | (TCP / slots) |  |
|  +--------------------+  +------------------+  +---------------+  |
|            |                      |                    |          |
|            v                      v                    v          |
|  +-------------------------------------------------------------+  |
|  | Discovery (BeaconEther)       | Transport (X25519 + AEAD)   |  |
|  | UDP Request/Response/HB       | Ed25519 sig + HKDF-SHA256   |  |
|  | DashMap + adaptive TTL & GC   | ChaCha20-Poly1305 (64 KiB)  |  |
|  +-------------------------------------------------------------+  |
+-------------------------------------------------------------------+
            |                                           |
            | UDP Broadcast / Unicast                   | Encrypted TCP
            v                                           v
      [ LAN Peers ]                               [ Remote Peer ]
```

### Core Daemon Modules

- **`src/main.rs`:** Initializes logging, loads configuration and node identity keys, starts `BeaconEther`, `SessionManager`, and `DaemonEther`, handles `SIGINT`/`SIGTERM`, and awaits clean task termination via `CancellationToken`.
- **`src/config.rs`:** Resolves the config directory (`$XDG_CONFIG_HOME/netcast`, `$HOME/.config/netcast`, or `.netcast`), creates `netcast.toml` atomically on first run, validates `max_nodes_in_table` (minimum `128`), and persists trusted SHA-256 public key hashes.
- **`src/crypto.rs`:** Generates a 32-byte random Ed25519 seed stored with `0o600` permissions via atomic temporary-file replacement and computes the SHA-256 hash of the node's Ed25519 public key.
- **`src/discovery.rs` & `src/discovery/packet.rs`:** Implements `BeaconEther` and the `NCNRP` (v1) binary UDP packet format (`Request` `0x01`, `Response` `0x02`, `Heartbeat` `0x03`), tracking live peers in a `DashMap` with TTL deadlines, jittered broadcasts, and adaptive heartbeat intervals/TTLs based on active node count.
- **`src/transport.rs`:** Implements `perform_handshake` (128-byte hello exchange containing Ed25519 public key, X25519 ephemeral public key, and Ed25519 signature over the ephemeral key), derives directional `c2s` and `s2c` keys via `HKDF-SHA256`, and frames encrypted payloads up to `64 KiB` using `ChaCha20-Poly1305` with sequence-derived 96-bit nonces.
- **`src/session.rs`:** Manages outgoing connections (`establish_outgoing`) and single-slot incoming peer acceptance (`establish_incoming` with an atomic slot guard and cancellation support), returning an `EstablishedSession` with cipher state.
- **`src/ui.rs`:** Implements `DaemonEther` over a Unix domain socket. Handles JSON commands (`GetNodes`, `Connect`, `ListenIncoming`), records trusted peer hashes on established sessions, and runs bidirectional proxying (`proxy_bidirectional`) between the Unix stream and the encrypted TCP stream.

---

## Protocol Details

### 1. Discovery (`NCNRP` v1 over UDP)

Every packet starts with a 4-byte header:
- Bytes `0..2`: Magic `b"NC"`
- Byte `2`: Version `1`
- Byte `3`: Packet type:
  - `0x01` (`Request`): Empty payload (`4` bytes total); prompts peers to reply with a `Response`.
  - `0x02` (`Response`): 4-byte big-endian payload length followed by `ttl_seconds` (`u16`), `tcp_port` (`u16`), `pub_key_hash` (`[u8; 32]`), and length-prefixed UTF-8 strings (`os_family`, `name`, up to 255 bytes each).
  - `0x03` (`Heartbeat`): 34-byte payload (`ttl_seconds: u16` + `pub_key_hash: [u8; 32]`) used to refresh peer liveness and trigger targeted `Request`s for unknown peers.

### 2. Unix Socket Control & Stream Protocol

Clients connect to `socket_path` (default `/tmp/netcast.sock`) and send newline-delimited JSON objects:

- **List discovered peers:**
  ```json
  {"cmd": "GetNodes", "data": {"trusted_pub_key_hashes": []}}
  ```
  Responds with a `Nodes` event containing `addr`, `trusted`, and `payload`.

- **Connect to a peer:**
  ```json
  {"cmd": "Connect", "data": {"target_pub_key_hash": [0, 1, ...]}}
  ```

- **Listen for an incoming peer:**
  ```json
  {"cmd": "ListenIncoming"}
  ```

Once `Connect` or `ListenIncoming` completes the cryptographic handshake, the daemon emits a `Connected` event (`peer_pub_key`, `peer_pub_key_hash`, `peer_addr`) and switches the Unix socket into a raw bidirectional encrypted proxy.

---

## Configuration

On first startup, NetCast creates `netcast.toml` in the configuration directory:

```toml
[node]
name = "NetCast-Node-<32-hex-chars>"
udp_port = 31337
tcp_port = 31338
default_ttl = 900
socket_path = "/tmp/netcast.sock"

[crypto]
key_file = "netcast.key"

[trust]
trusted_pub_key_hashes = []

[etc]
max_nodes_in_table = 1024
```

- `key_file`: Relative paths resolve inside the NetCast configuration directory; absolute paths are used as-is.
- `max_nodes_in_table`: Must be at least `128`. When full, expired entries are garbage-collected first; if still at capacity, new unknown nodes are dropped.

---

## Getting Started

### Prerequisites

- Rust toolchain (`cargo`, `rustc`)
- Python `>= 3.11` (for `netcast-client` and `ncast`)

### 1. Build and Run the Rust Daemon

```bash
cargo build --release
./target/release/netcast
```

To run a second local instance on a separate port, socket, and config directory:

```bash
XDG_CONFIG_HOME=/tmp/netcast-node2 cargo run --bin netcast
```
*(Update `udp_port`, `tcp_port`, and `socket_path` in `/tmp/netcast-node2/netcast/netcast.toml` so they do not collide with the first instance.)*

### 2. Install the Python Client & `ncast` CLI

Using a virtual environment is recommended:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ./python
```

---

## Using `ncast` and `netcast-client`

### CLI Examples (`ncast`)

```bash
# List discovered peers with full 64-char SHA-256 key hashes
ncast nodes

# Listen for an incoming connection and write received data to stdout
ncast --listen > received.txt

# Connect to a peer and send file contents over stdin
cat payload.txt | ncast <64-char-hex-hash>

# Interactive terminal stream (stdin/stdout)
ncast <64-char-hex-hash>

# Automatically trust host keys without interactive prompt
ncast --trust-all <64-char-hex-hash> < payload.txt
```

### Python Library Example

```python
import asyncio
from netcast_client import AsyncNetCastClient


async def main() -> None:
    client = AsyncNetCastClient(socket_path="/tmp/netcast.sock")
    peers = await client.get_nodes()
    for peer in peers:
        print(peer.name, peer.addr, peer.pub_key_hash_hex, peer.trusted)

    if peers:
        async with await client.connect(peers[0].pub_key_hash_hex) as session:
            await session.write(b"ping\n")
            data = await session.read(4096)
            print("Received:", data)


if __name__ == "__main__":
    asyncio.run(main())
```

---

## Security & Maturity Notes

- **Active Development:** NetCast is an experimental P2P project; wire formats and control messages may evolve.
- **Trust Model:** The daemon automatically records connected peer key hashes into `trusted_pub_key_hashes` upon session establishment, while `ncast` prompts interactively on untrusted peers by default unless `--trust-all` is provided. For high-security environments, verify out-of-band key fingerprints before trusting peers.
- **Discovery Traffic:** UDP `NCNRP` discovery packets are unauthenticated broadcast/unicast messages intended for local discovery; sensitive session payloads are protected over TCP via X25519 + Ed25519 + ChaCha20-Poly1305.