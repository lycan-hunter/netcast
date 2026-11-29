use std::collections::HashSet;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeConfig {
    pub name: String,
    pub udp_port: u16,
    pub tcp_port: u16,
    pub default_ttl: u16,
    pub socket_path: String,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            name: default_node_name(),
            udp_port: 31337,
            tcp_port: 31338,
            default_ttl: 900,
            socket_path: String::from("/tmp/netcast.sock"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CryptoConfig {
    pub key_file: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EtcConfig {
    pub max_nodes_in_table: u64,
}

impl Default for EtcConfig {
    fn default() -> Self {
        Self {
            max_nodes_in_table: 1024,
        }
    }
}

impl Default for CryptoConfig {
    fn default() -> Self {
        Self {
            key_file: String::from("netcast.key"),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TrustConfig {
    pub trusted_pub_key_hashes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NetcastConfig {
    pub node: NodeConfig,
    pub crypto: CryptoConfig,
    pub trust: TrustConfig,
    pub etc: EtcConfig,
}

pub struct ConfigStore {
    config_dir: PathBuf,
    config_path: PathBuf,
    inner: Mutex<NetcastConfig>,
}

impl ConfigStore {
    pub fn config_dir_path() -> PathBuf {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.trim().is_empty() {
                return PathBuf::from(xdg).join("netcast");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home).join(".config").join("netcast");
            }
        }
        PathBuf::from(".netcast")
    }

    pub fn load_or_init() -> io::Result<Self> {
        let config_dir = Self::config_dir_path();
        fs::create_dir_all(&config_dir)?;
        let config_path = config_dir.join("netcast.toml");

        let cfg = if config_path.exists() {
            let raw = fs::read_to_string(&config_path)?;
            toml::from_str::<NetcastConfig>(&raw)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
        } else {
            let default_cfg = NetcastConfig::default();
            Self::write_atomic(&config_path, &default_cfg)?;
            default_cfg
        };

        if cfg.etc.max_nodes_in_table < 128 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "max_nodes_in_table must be at least 128, got {}",
                    cfg.etc.max_nodes_in_table
                ),
            ));
        }


        Ok(Self {
            config_dir,
            config_path,
            inner: Mutex::new(cfg),
        })
    }

    pub fn key_path_from_cfg(config_dir: &Path, cfg: &NetcastConfig) -> PathBuf {
        let p = Path::new(&cfg.crypto.key_file);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            config_dir.join(p)
        }
    }

    pub async fn snapshot(&self) -> NetcastConfig {
        self.inner.lock().await.clone()
    }

    pub async fn trusted_hashes_32(&self) -> Vec<[u8; 32]> {
        let guard = self.inner.lock().await;
        guard
            .trust
            .trusted_pub_key_hashes
            .iter()
            .filter_map(|hex_str| parse_hash_32(hex_str))
            .collect()
    }

    pub async fn add_trusted_hash(&self, hash_bytes: &[u8; 32]) -> io::Result<bool> {
        let hex_hash = hex_encode_32(hash_bytes);
        let mut guard = self.inner.lock().await;

        let exists = guard
            .trust
            .trusted_pub_key_hashes
            .iter()
            .any(|h| h.eq_ignore_ascii_case(&hex_hash));

        if exists {
            return Ok(false);
        }

        let mut next_cfg = guard.clone();
        next_cfg.trust.trusted_pub_key_hashes.push(hex_hash.clone());
        let config_path = self.config_path.clone();

        tokio::task::spawn_blocking(move || Self::write_atomic(&config_path, &next_cfg))
            .await
            .map_err(|e| io::Error::other(format!("Config write task failed: {e}")))??;

        guard.trust.trusted_pub_key_hashes.push(hex_hash);
        Ok(true)
    }

    fn write_atomic(path: &Path, cfg: &NetcastConfig) -> io::Result<()> {
        let rendered = toml::to_string_pretty(cfg)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        let tmp_path = path.with_extension("toml.tmp");
        {
            let mut f = fs::File::create(&tmp_path)?;
            f.write_all(rendered.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    }

    pub fn config_dir(&self) -> &Path {
    &self.config_dir
}
}

pub fn default_node_name() -> String {
    let mut bytes = [0u8; 16];
    let _ = SystemRandom::new().fill(&mut bytes);
    format!("NetCast-Node-{}", hex_encode_16(&bytes))
}

fn hex_encode_16(bytes: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(32);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn parse_hash_32(s: &str) -> Option<[u8; 32]> {
    let clean = s.trim().strip_prefix("0x").unwrap_or(s.trim());
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

pub fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn merge_trusted_hashes(
    from_cmd: Vec<[u8; 32]>,
    from_cfg: Vec<[u8; 32]>,
) -> HashSet<[u8; 32]> {
    let mut set = HashSet::with_capacity(from_cmd.len() + from_cfg.len());
    set.extend(from_cmd);
    set.extend(from_cfg);
    set
}