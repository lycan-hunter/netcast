use std::net::{Ipv4Addr, SocketAddrV4};
use std::time;

use dashmap::DashMap;
use pnet_datalink;
use tokio::net::UdpSocket;
use log::warn;

pub mod packet;
use packet::{HeartbeatPayload, NCNRPPacket, ResponsePayload};

pub const NETCAST_PORT: u16 = 31337;

struct FoundNodeInfo {
    addr: SocketAddrV4,
    payload: ResponsePayload,
    deadline: time::Instant,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FoundNodeView {
    pub addr: SocketAddrV4,
    pub payload: ResponsePayload,
}

pub struct BeaconEther {
    found_nodes: DashMap<[u8; 32], FoundNodeInfo>,
    sock: UdpSocket,
    port: u16,
    pub own_bp: NCNRPPacket,
    interfaces: Vec<(Ipv4Addr, Ipv4Addr)>,
    max_nodes_in_table: u64,
}

impl BeaconEther {
    pub async fn new_with_port(bp: ResponsePayload, port: u16, max_nodes_in_table: u64) -> Result<Self, std::io::Error> {
        let sock = UdpSocket::bind(("0.0.0.0", port)).await?;
        sock.set_broadcast(true)?;
        Ok(Self {
            found_nodes: DashMap::new(),
            sock,
            port,
            own_bp: NCNRPPacket::Response(bp),
            interfaces: Self::get_all_bcast_targets(),
            max_nodes_in_table,
        })
    }

    pub async fn new(bp: ResponsePayload, max_nodes_in_table: u64) -> Result<Self, std::io::Error> {
        Self::new_with_port(bp, NETCAST_PORT, max_nodes_in_table).await
    }

    pub async fn send_request_broadcast(&self) -> Vec<std::io::Result<usize>> {
        let mut ret = Vec::with_capacity(self.interfaces.len());
        let bytes = NCNRPPacket::Request.serialize();

        for ip_bcast in &self.interfaces {
            ret.push(
                self.sock
                    .send_to(&bytes, SocketAddrV4::new(ip_bcast.1, self.port))
                    .await,
            );
        }
        ret
    }

    pub async fn send_request_to(&self, ip: SocketAddrV4) -> std::io::Result<usize> {
        self.sock.send_to(&NCNRPPacket::Request.serialize(), ip).await
    }

    pub async fn send_response_broadcast(&self) -> Vec<std::io::Result<usize>> {
        let mut ret = Vec::with_capacity(self.interfaces.len());
        let bytes = self.own_bp.serialize();

        for ip_bcast in &self.interfaces {
            ret.push(
                self.sock
                    .send_to(&bytes, SocketAddrV4::new(ip_bcast.1, self.port))
                    .await,
            );
        }
        ret
    }

    pub async fn send_response_to(&self, ip: SocketAddrV4) -> std::io::Result<usize> {
        self.sock.send_to(&self.own_bp.serialize(), ip).await
    }

    pub async fn recv_packet(&self) -> std::io::Result<(NCNRPPacket, SocketAddrV4)> {
        loop {
            let mut buf = [0u8; 812];
            let (byte_len, sock_dst) = self.sock.recv_from(&mut buf).await?;
            let packet = NCNRPPacket::deserialize(&buf[..byte_len])?;

            let v4_addr = match sock_dst {
                std::net::SocketAddr::V4(addr) => addr,
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        "IPv6 addr not supported yet",
                    ))
                }
            };

            let own_pkh = self.get_own_pub_key_hash();

            let is_own_packet = match &packet {
                NCNRPPacket::Response(rp) => rp.pub_key_hash == own_pkh,
                NCNRPPacket::Heartbeat(hp) => hp.pub_key_hash == own_pkh,
                NCNRPPacket::Request => false,
            };

            if is_own_packet {
                continue;
            }

            match &packet {
                NCNRPPacket::Response(rp) => {
                    self.add_found_node(rp.clone(), v4_addr);
                }
                NCNRPPacket::Heartbeat(hp) => {
                    if let Some(mut node) = self.found_nodes.get_mut(&hp.pub_key_hash) {
                        node.addr = v4_addr;
                        node.deadline =
                            time::Instant::now() + time::Duration::from_secs(hp.ttl_seconds as u64);
                    }
                }
                NCNRPPacket::Request => {}
            }

            return Ok((packet, v4_addr));
        }
    }

    pub async fn send_heartbeat_broadcast_with_ttl(
        &self,
        ttl_seconds: u16,
    ) -> Vec<std::io::Result<usize>> {
        let mut ret = Vec::with_capacity(self.interfaces.len());
        let packet = NCNRPPacket::Heartbeat(HeartbeatPayload {
            pub_key_hash: self.get_own_pub_key_hash(),
            ttl_seconds,
        });
        let bytes = packet.serialize();

        for ip_bcast in &self.interfaces {
            ret.push(
                self.sock
                    .send_to(&bytes, SocketAddrV4::new(ip_bcast.1, self.port))
                    .await,
            );
        }
        ret
    }

    pub async fn send_heartbeat_broadcast(&self) -> Vec<std::io::Result<usize>> {
        let (_interval, ttl) = self.get_adaptive_timing();
        self.send_heartbeat_broadcast_with_ttl(ttl).await
    }

    pub fn found_nodes_gc(&self) -> usize {
        let last_pool_size = self.found_nodes.len();
        let now = time::Instant::now();
        self.found_nodes.retain(|_key, node| node.deadline > now);
        last_pool_size - self.found_nodes.len()
    }

    pub fn found_nodes(&self) -> Vec<ResponsePayload> {
        let now = time::Instant::now();
        self.found_nodes
            .iter()
            .filter(|entry| entry.value().deadline > now)
            .map(|entry| entry.value().payload.clone())
            .collect()
    }

    #[inline]
    pub fn is_in_found_nodes(&self, pkh: &[u8; 32]) -> bool {
        self.found_nodes.contains_key(pkh)
    }

    #[inline]
    fn get_own_pub_key_hash(&self) -> [u8; 32] {
        match &self.own_bp {
            NCNRPPacket::Response(resp) => resp.pub_key_hash,
            _ => [0u8; 32],
        }
    }

    pub fn get_all_bcast_targets() -> Vec<(Ipv4Addr, Ipv4Addr)> {
        let mut targets = Vec::new();

        for iface in pnet_datalink::interfaces() {
            if !iface.is_up() || iface.is_loopback() {
                continue;
            }

            for ip_net in iface.ips {
                if let (std::net::IpAddr::V4(ipv4), std::net::IpAddr::V4(bcast)) =
                    (ip_net.ip(), ip_net.broadcast())
                {
                    targets.push((ipv4, bcast));
                }
            }
        }

        targets
    }

    fn add_found_node(&self, rp: ResponsePayload, addr: SocketAddrV4) {
        let key = rp.pub_key_hash;
        if !self.found_nodes.contains_key(&key) {
            if self.found_nodes.len() >= self.max_nodes_in_table as usize {
                self.found_nodes_gc();
            }
            if self.found_nodes.len() >= self.max_nodes_in_table as usize {
                warn!("Too many nodes in table. Packet was dropped");
                return;
            }
        }

        let deadline = time::Instant::now() + time::Duration::from_secs(rp.ttl_seconds as u64);
        self.found_nodes.insert(
            key,
            FoundNodeInfo {
                addr,
                payload: rp,
                deadline,
            },
        );
    }

    pub fn get_adaptive_timing(&self) -> (std::time::Duration, u16) {
        let nodes_count = self.found_nodes.len();

        if nodes_count >= 150 {
            (std::time::Duration::from_secs(20), 60)
        } else if nodes_count >= 50 {
            (std::time::Duration::from_secs(10), 30)
        } else {
            (std::time::Duration::from_secs(5), 15)
        }
    }

    pub fn found_nodes_with_addr(&self) -> Vec<FoundNodeView> {
        let now = time::Instant::now();
        self.found_nodes
            .iter()
            .filter(|entry| entry.value().deadline > now)
            .map(|entry| FoundNodeView {
                addr: entry.value().addr,
                payload: entry.value().payload.clone(),
            })
            .collect()
    }

    pub fn active_nodes_count(&self) -> usize {
    let now = time::Instant::now();
    self.found_nodes
        .iter()
        .filter(|entry| entry.value().deadline > now)
        .count()
}
}