mod config;
mod crypto;
mod discovery;
mod session;
mod transport;
mod ui;

use std::env::consts::OS;
use std::sync::Arc;
use std::time;

use config::ConfigStore;
use crypto::OwnSecret;
use discovery::packet::{NCNRPPacket, ResponsePayload};
use discovery::BeaconEther;
use env_logger::{Builder, Env, WriteStyle};
use log::{debug, error, info};
use session::SessionManager;
use tokio_util::sync::CancellationToken;
use ui::DaemonEther;

#[tokio::main]
async fn main() {
    Builder::from_env(Env::default().default_filter_or("debug"))
        .format_timestamp(None)
        .format_module_path(false)
        .write_style(WriteStyle::Auto)
        .init();

    let shutdown = CancellationToken::new();

    let config_store = Arc::new(ConfigStore::load_or_init().expect("Failed to load config"));
    let cfg = config_store.snapshot().await;
    let key_path = ConfigStore::key_path_from_cfg(config_store.config_dir(), &cfg);

    let secret = Arc::new(
        OwnSecret::new_at(&key_path)
            .await
            .expect("Failed to initialize node identity key"),
    );

    let own_discovery_packet = ResponsePayload::new(
        cfg.node.default_ttl,
        cfg.node.tcp_port,
        String::from(OS),
        secret.get_pub_key_hash(),
        cfg.node.name.clone(),
    );

    let udp_port = cfg.node.udp_port;
    let tcp_port = cfg.node.tcp_port;
    let socket_path = cfg.node.socket_path.clone();

    let network_ether: Arc<BeaconEther>;
    network_ether = match BeaconEther::new_with_port(own_discovery_packet.clone(), udp_port, cfg.etc.max_nodes_in_table).await {
        Err(msg) => {
            error!("Failed to start netcast interface: {}", msg);
            shutdown.cancel();
            return;
        }
        Ok(be) => {
            Arc::new(be)
        }
    };

    let network_ether_ann = network_ether.clone();
    let ann_token = shutdown.clone();
    tokio::spawn(async move {
        if ann_token.is_cancelled() {
            return;
        }
        for iface in network_ether_ann.send_response_broadcast().await {
            if let Err(msg) = iface {
                error!(
                    "Failed to announce oneself on one of interfaces: {}",
                    msg
                );
            }
        }
    });

    debug!("Network ether is up");

    let network_ether_rr = network_ether.clone();
    let rr_token = shutdown.clone();
    let udp_spawn_limit = Arc::new(tokio::sync::Semaphore::new(64));
    let rr_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rr_token.cancelled() => break,
                res = network_ether_rr.recv_packet() => {
                    match res {
                        Ok((NCNRPPacket::Request, addr)) => {
                            let Ok(permit) = udp_spawn_limit.clone().try_acquire_owned() else {
                                continue;
                            };
                            let ether_resp = network_ether_rr.clone();
                            let t = rr_token.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                tokio::select! {
                                    _ = t.cancelled() => return,
                                    _ = tokio::time::sleep(time::Duration::from_millis(rand::random_range(16..=120))) => {}
                                }
                                if let Err(msg) = ether_resp.send_response_to(addr).await {
                                    error!("Failed to send response: {}", msg);
                                }
                            });
                        }
                        Ok((NCNRPPacket::Response(_), addr)) => {
                            info!("Received response packet from '{}'", addr);
                            debug!("Active nodes: {}", network_ether_rr.active_nodes_count());
                        }
                        Ok((NCNRPPacket::Heartbeat(hp), addr)) => {
                            debug!("Received heartbeat packet from '{addr}'");
                            if !network_ether_rr.is_in_found_nodes(&hp.pub_key_hash) {
                                let Ok(permit) = udp_spawn_limit.clone().try_acquire_owned() else {
                                    continue;
                                };
                                let ether_req = network_ether_rr.clone();
                                let t = rr_token.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let delay = rand::random_range(10..=200);
                                    tokio::select! {
                                        _ = t.cancelled() => return,
                                        _ = tokio::time::sleep(time::Duration::from_millis(delay)) => {}
                                    }

                                    if !ether_req.is_in_found_nodes(&hp.pub_key_hash) {
                                        if let Err(msg) = ether_req.send_request_to(addr).await {
                                            error!("Failed to send request to '{addr}': {msg}");
                                        }
                                    }
                                });
                            }
                        }
                        Err(msg) => error!("Failed to receive packet: {}", msg),
                    }
                }
            }
        }
    });

    let network_ether_gc = network_ether.clone();
    let gc_token = shutdown.clone();
    let gc_task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(time::Duration::from_secs(3));
        loop {
            tokio::select! {
                _ = gc_token.cancelled() => break,
                _ = tick.tick() => {
                    if network_ether_gc.found_nodes_gc() > 0 {
                        debug!("Found nodes pool was cleared by GC");
                    }
                }
            }
        }
    });

    let network_ether_hb = network_ether.clone();
    let hb_token = shutdown.clone();
    let hb_task = tokio::spawn(async move {
        loop {
            let (base_hb_interval, dynamic_ttl) = network_ether_hb.get_adaptive_timing();
            let jitter = time::Duration::from_millis(rand::random_range(16..=250));
            tokio::select! {
                _ = hb_token.cancelled() => break,
                _ = tokio::time::sleep(base_hb_interval + jitter) => {}
            }

            if hb_token.is_cancelled() {
                break;
            }

            for result in network_ether_hb
                .send_heartbeat_broadcast_with_ttl(dynamic_ttl)
                .await
            {
                if let Err(msg) = result {
                    error!("Failed to send heartbeat packet: {}", msg);
                }
            }
            debug!(
                "Sent heartbeat packet (nodes: {})",
                network_ether_hb.active_nodes_count()
            );
        }
    });

    let listen_port = network_ether
        .own_bp
        .get_tcp_port()
        .unwrap_or(tcp_port);

    let sessions = Arc::new(SessionManager::new(
        network_ether.clone(),
        secret.clone(),
        listen_port,
    ));

    let unisock_ether = match DaemonEther::new(
            &socket_path,
            network_ether.clone(),
            sessions.clone(),
            config_store.clone(),
        )
        .await
        {
            Err(msg) => {
                error!("Failed to start netcast unix socket: {}", msg);
                shutdown.cancel();
                return;
            }
            Ok(de) => {
                Arc::new(de)
            }
        };

    let unix_ether_runner = unisock_ether.clone();
    let ui_token = shutdown.clone();
    let ui_task = tokio::spawn(async move {
        unix_ether_runner.run_loop(ui_token).await;
    });
    debug!("Unix socket is up");

    info!("NetCast Daemon is up!");

    let wait_shutdown = async {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            match signal(SignalKind::terminate()) {
                Ok(mut sigterm) => {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {}
                        _ = async {
                            let _ = sigterm.recv().await;
                            std::future::pending::<()>().await;
                        } => {}
                    }
                }
                Err(e) => {
                    error!("Failed to register SIGTERM handler: {}", e);
                    let _ = tokio::signal::ctrl_c().await;
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    };

    wait_shutdown.await;
    info!("Shutting down NetCast Daemon...");
    shutdown.cancel();

    let _ = tokio::join!(rr_task, gc_task, hb_task, ui_task);
}