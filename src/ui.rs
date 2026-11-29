use std::net::SocketAddrV4;
use std::path::Path;
use std::sync::Arc;

use futures::{SinkExt, StreamExt};
use log::{debug, error, info, warn};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio_util::codec::{Framed, LinesCodec};
use tokio_util::sync::CancellationToken;

use crate::config::{merge_trusted_hashes, ConfigStore};
use crate::discovery::packet::ResponsePayload;
use crate::discovery::BeaconEther;
use crate::session::SessionManager;
use crate::transport::{SessionDecryptor, SessionEncryptor};

const MAX_JSON_LINE_LEN: usize = 1024 * 1024;
const PROXY_BUF_SIZE: usize = 64 * 1024;

#[derive(Serialize, Deserialize, Debug)]
pub struct NodeInfo {
    pub addr: SocketAddrV4,
    pub trusted: bool,
    pub payload: ResponsePayload,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "cmd", content = "data")]
pub enum ClientCmd {
    GetNodes {
        #[serde(default)]
        trusted_pub_key_hashes: Vec<[u8; 32]>,
    },
    Connect {
        target_pub_key_hash: [u8; 32],
    },
    ListenIncoming,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "event", content = "data")]
pub enum DaemonEvent {
    Nodes {
        nodes: Vec<NodeInfo>,
    },
    Connected {
        peer_pub_key: [u8; 32],
        peer_pub_key_hash: [u8; 32],
        peer_addr: SocketAddrV4,
    },
    Error {
        message: String,
    },
}

pub struct DaemonEther {
    listener: UnixListener,
    network_ether: Arc<BeaconEther>,
    sessions: Arc<SessionManager>,
    config_store: Arc<ConfigStore>,
}

impl DaemonEther {
    pub async fn new(
        socket_path: &str,
        network_ether: Arc<BeaconEther>,
        sessions: Arc<SessionManager>,
        config_store: Arc<ConfigStore>,
    ) -> std::io::Result<Self> {
        if Path::new(socket_path).exists() {
            std::fs::remove_file(socket_path)?;
            warn!("Unix socket file was removed (it was already exists)");
        }

        let listener = UnixListener::bind(socket_path)?;
        Ok(Self {
            listener,
            network_ether,
            sessions,
            config_store,
        })
    }

    pub async fn run_loop(self: Arc<Self>, shutdown: CancellationToken) {
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                accepted = self.listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            info!("Client connected to unix socket");
                            let this = Arc::clone(&self);
                            let client_shutdown = shutdown.clone();
                            tokio::spawn(async move {
                                if let Err(e) = this.handle_client(stream, client_shutdown).await {
                                    warn!("Unix client finished with error: {}", e);
                                }
                            });
                        }
                        Err(e) => {
                            error!("Failed to accept unix client: {}", e);
                            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                        }
                    }
                }
            }
        }
    }

    fn encode_event(ev: &DaemonEvent) -> std::io::Result<String> {
        serde_json::to_string(ev)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    async fn handle_client(
        &self,
        stream: UnixStream,
        shutdown: CancellationToken,
    ) -> std::io::Result<()> {
        let mut framed = Framed::new(stream, LinesCodec::new_with_max_length(MAX_JSON_LINE_LEN));

        loop {
            let line_opt = tokio::select! {
                _ = shutdown.cancelled() => return Ok(()),
                next = framed.next() => next,
            };

            let Some(line_res) = line_opt else {
                break;
            };

            let line =
                line_res.map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            let cmd: ClientCmd = match serde_json::from_str(&line) {
                Ok(c) => c,
                Err(e) => {
                    let ev = DaemonEvent::Error {
                        message: format!("Invalid JSON: {}", e),
                    };
                    framed
                        .send(Self::encode_event(&ev)?)
                        .await
                        .map_err(std::io::Error::other)?;
                    continue;
                }
            };

            match cmd {
                ClientCmd::GetNodes {
                    trusted_pub_key_hashes,
                } => {
                    let cfg_trusted = self.config_store.trusted_hashes_32().await;
                    let trusted_set = merge_trusted_hashes(trusted_pub_key_hashes, cfg_trusted);

                    let nodes = self
                        .network_ether
                        .found_nodes_with_addr()
                        .into_iter()
                        .map(|n| NodeInfo {
                            addr: n.addr,
                            trusted: trusted_set.contains(&n.payload.pub_key_hash),
                            payload: n.payload,
                        })
                        .collect();

                    let ev = DaemonEvent::Nodes { nodes };
                    framed
                        .send(Self::encode_event(&ev)?)
                        .await
                        .map_err(std::io::Error::other)?;
                }

                ClientCmd::Connect { target_pub_key_hash } => {
                    let unix_stream = framed.into_inner();
                    return self
                        .run_outgoing_mode(unix_stream, target_pub_key_hash, shutdown)
                        .await;
                }

                ClientCmd::ListenIncoming => {
                    let unix_stream = framed.into_inner();
                    return self.run_incoming_mode(unix_stream, shutdown).await;
                }
            }
        }

        Ok(())
    }

    async fn send_json_line(stream: &mut UnixStream, ev: &DaemonEvent) -> std::io::Result<()> {
        let mut line = Self::encode_event(ev)?;
        line.push('\n');
        stream.write_all(line.as_bytes()).await?;
        stream.flush().await
    }

    async fn persist_trusted_peer(&self, peer_pub_key_hash: &[u8; 32]) {
        match self.config_store.add_trusted_hash(peer_pub_key_hash).await {
            Ok(true) => info!("Added peer hash to trusted list in config"),
            Ok(false) => debug!("Peer hash is already in trusted list"),
            Err(e) => warn!("Failed to save trusted peer hash to config: {}", e),
        }
    }

    async fn run_outgoing_mode(
        &self,
        mut unix_stream: UnixStream,
        target_pub_key_hash: [u8; 32],
        shutdown: CancellationToken,
    ) -> std::io::Result<()> {
        let est = match self.sessions.establish_outgoing(target_pub_key_hash).await {
            Ok(s) => s,
            Err(e) => {
                let _ = Self::send_json_line(
                    &mut unix_stream,
                    &DaemonEvent::Error {
                        message: e.to_string(),
                    },
                )
                .await;
                return Err(e);
            }
        };

        self.persist_trusted_peer(&est.peer_pub_key_hash).await;

        Self::send_json_line(
            &mut unix_stream,
            &DaemonEvent::Connected {
                peer_pub_key: est.peer_pub_key,
                peer_pub_key_hash: est.peer_pub_key_hash,
                peer_addr: est.peer_addr,
            },
        )
        .await?;

        self.proxy_bidirectional(
            unix_stream,
            est.tcp_stream,
            est.encryptor,
            est.decryptor,
            shutdown,
        )
        .await
    }

    async fn run_incoming_mode(
        &self,
        mut unix_stream: UnixStream,
        shutdown: CancellationToken,
    ) -> std::io::Result<()> {
        let cancel = CancellationToken::new();

        let est_res = tokio::select! {
            _ = shutdown.cancelled() => {
                cancel.cancel();
                Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "Daemon shutting down",
                ))
            }
            _ = async {
                let mut probe = [0u8; 1];
                loop {
                    if unix_stream.readable().await.is_err() {
                        break;
                    }
                    match unix_stream.try_read(&mut probe) {
                        Ok(0) | Ok(_) => break,
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                        Err(_) => break,
                    }
                }
                cancel.cancel();
            } => {
                Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "Unix client disconnected or sent unexpected data while listening",
                ))
            }
            res = self.sessions.establish_incoming(cancel.clone()) => res,
        };

        cancel.cancel();

        let est = match est_res {
            Ok(s) => s,
            Err(e) => {
                let _ = Self::send_json_line(
                    &mut unix_stream,
                    &DaemonEvent::Error {
                        message: e.to_string(),
                    },
                )
                .await;
                return Err(e);
            }
        };

        self.persist_trusted_peer(&est.peer_pub_key_hash).await;

        Self::send_json_line(
            &mut unix_stream,
            &DaemonEvent::Connected {
                peer_pub_key: est.peer_pub_key,
                peer_pub_key_hash: est.peer_pub_key_hash,
                peer_addr: est.peer_addr,
            },
        )
        .await?;

        self.proxy_bidirectional(
            unix_stream,
            est.tcp_stream,
            est.encryptor,
            est.decryptor,
            shutdown,
        )
        .await
    }

    async fn proxy_bidirectional(
        &self,
        unix_stream: UnixStream,
        tcp_stream: TcpStream,
        mut encryptor: SessionEncryptor,
        mut decryptor: SessionDecryptor,
        shutdown: CancellationToken,
    ) -> std::io::Result<()> {
        let cancel = CancellationToken::new();
        let (mut unix_read, mut unix_write) = unix_stream.into_split();
        let (mut tcp_read, mut tcp_write) = tcp_stream.into_split();

        let c1 = cancel.clone();
        let s1 = shutdown.clone();
        let unix_to_tcp = tokio::spawn(async move {
            let mut buf = vec![0u8; PROXY_BUF_SIZE];
            loop {
                tokio::select! {
                    _ = c1.cancelled() => break Ok::<(), std::io::Error>(()),
                    _ = s1.cancelled() => break Ok(()),
                    r = unix_read.read(&mut buf) => {
                        match r {
                            Ok(0) => {
                                let _ = tcp_write.shutdown().await;
                                break Ok(());
                            }
                            Ok(n) => {
                                if let Err(e) = encryptor.write_encrypted(&mut tcp_write, &buf[..n]).await {
                                    break Err(e);
                                }
                            }
                            Err(e) => break Err(e),
                        }
                    }
                }
            }
        });

        let c2 = cancel.clone();
        let s2 = shutdown.clone();
        let tcp_to_unix = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = c2.cancelled() => break Ok::<(), std::io::Error>(()),
                    _ = s2.cancelled() => break Ok(()),
                    r = decryptor.read_encrypted(&mut tcp_read) => {
                        match r {
                            Ok(Some(plain)) => {
                                if let Err(e) = unix_write.write_all(&plain).await {
                                    break Err(e);
                                }
                                if let Err(e) = unix_write.flush().await {
                                    break Err(e);
                                }
                            }
                            Ok(None) => {
                                let _ = unix_write.shutdown().await;
                                break Ok(());
                            }
                            Err(e) => break Err(e),
                        }
                    }
                }
            }
        });

        let r1 = unix_to_tcp.await;
        cancel.cancel();
        let r2 = tcp_to_unix.await;
        debug!("Proxy was closed");

        if let Ok(Err(e)) = r1 {
            return Err(e);
        }
        if let Ok(Err(e)) = r2 {
            return Err(e);
        }
        Ok(())
    }
}