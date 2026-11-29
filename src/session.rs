use std::net::SocketAddrV4;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use log::info;
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

use crate::crypto::OwnSecret;
use crate::discovery::BeaconEther;
use crate::transport::{perform_handshake, SessionDecryptor, SessionEncryptor};

pub struct EstablishedSession {
    pub tcp_stream: TcpStream,
    pub peer_addr: SocketAddrV4,
    pub peer_pub_key: [u8; 32],
    pub peer_pub_key_hash: [u8; 32],
    pub encryptor: SessionEncryptor,
    pub decryptor: SessionDecryptor,
}

struct ListenerSlotGuard<'a> {
    flag: &'a AtomicBool,
}

impl<'a> Drop for ListenerSlotGuard<'a> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::SeqCst);
    }
}

pub struct SessionManager {
    incoming_slot_busy: AtomicBool,
    listen_port: u16,
    network_ether: Arc<BeaconEther>,
    secret: Arc<OwnSecret>,
}

impl SessionManager {
    pub fn new(
        network_ether: Arc<BeaconEther>,
        secret: Arc<OwnSecret>,
        listen_port: u16,
    ) -> Self {
        Self {
            incoming_slot_busy: AtomicBool::new(false),
            listen_port,
            network_ether,
            secret,
        }
    }

    pub async fn establish_outgoing(
        &self,
        target_pub_key_hash: [u8; 32],
    ) -> std::io::Result<EstablishedSession> {
        let node = self
            .network_ether
            .found_nodes_with_addr()
            .into_iter()
            .find(|n| n.payload.pub_key_hash == target_pub_key_hash)
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "Target node not found")
            })?;

        let target_addr = SocketAddrV4::new(*node.addr.ip(), node.payload.tcp_port);
        let mut tcp_stream = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            TcpStream::connect(target_addr),
        )
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "TCP connect timeout"))??;

        let hs = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            perform_handshake(&mut tcp_stream, &self.secret, true),
        )
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "Handshake timeout"))??;

        Ok(EstablishedSession {
            tcp_stream,
            peer_addr: target_addr,
            peer_pub_key: hs.peer_pub_key,
            peer_pub_key_hash: hs.peer_pub_key_hash,
            encryptor: hs.encryptor,
            decryptor: hs.decryptor,
        })
    }

    pub async fn establish_incoming(
        &self,
        client_cancel: CancellationToken,
    ) -> std::io::Result<EstablishedSession> {
        if self
            .incoming_slot_busy
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                "Incoming listener slot is already taken by another client",
            ));
        }

        let _slot_guard = ListenerSlotGuard {
            flag: &self.incoming_slot_busy,
        };

        let listener = TcpListener::bind(("0.0.0.0", self.listen_port)).await?;
        info!(
            "Listening for incoming peer on 0.0.0.0:{}",
            self.listen_port
        );

        let (mut tcp_stream, peer_addr) = tokio::select! {
            _ = client_cancel.cancelled() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "Incoming listen cancelled",
                ));
            }
            accepted = listener.accept() => accepted?,
        };

        let v4 = match peer_addr {
            std::net::SocketAddr::V4(v4) => v4,
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "Only IPv4 is supported",
                ))
            }
        };

        let hs = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            perform_handshake(&mut tcp_stream, &self.secret, false),
        )
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "Handshake timeout"))??;

        Ok(EstablishedSession {
            tcp_stream,
            peer_addr: v4,
            peer_pub_key: hs.peer_pub_key,
            peer_pub_key_hash: hs.peer_pub_key_hash,
            encryptor: hs.encryptor,
            decryptor: hs.decryptor,
        })
    }
}