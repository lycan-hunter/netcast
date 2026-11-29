use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use log::error;
use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{self, Ed25519KeyPair, KeyPair};

pub struct OwnSecret {
    key_pair: Ed25519KeyPair,
    pub_key_hash: [u8; 32],
}

impl OwnSecret {
    pub async fn new_at(key_path: &Path) -> io::Result<Self> {
        let path: PathBuf = key_path.to_path_buf();
        tokio::task::spawn_blocking(move || Self::load_or_create_blocking(&path))
            .await
            .map_err(|e| io::Error::other(format!("Key init task failed: {e}")))?
    }

    fn load_or_create_blocking(key_path: &Path) -> io::Result<Self> {
        match fs::exists(key_path) {
            Ok(is_exists) => {
                if !is_exists {
                    if let Some(parent) = key_path.parent() {
                        fs::create_dir_all(parent)?;
                    }

                    let mut private_key = [0u8; 32];
                    let rng = SystemRandom::new();
                    rng.fill(&mut private_key)
                        .map_err(|_| io::Error::other("Failed to fill seed with random bytes"))?;

                    let tmp_path = key_path.with_extension("key.tmp");
                    {
                        let mut key_file = OpenOptions::new()
                            .write(true)
                            .create(true)
                            .truncate(true)
                            .mode(0o600)
                            .open(&tmp_path)?;
                        key_file.write_all(&private_key)?;
                        key_file.sync_all()?;
                    }
                    fs::rename(&tmp_path, key_path)?;
                }

                let private_key_bytes = fs::read(key_path)?;
                let key_pair = signature::Ed25519KeyPair::from_seed_unchecked(&private_key_bytes)
                    .map_err(|_| {
                        io::Error::other("Failed to create key pair from private key")
                    })?;

                let pub_key_hash = digest::digest(&digest::SHA256, key_pair.public_key().as_ref())
                    .as_ref()
                    .try_into()
                    .map_err(|_| io::Error::other("Invalid SHA-256 digest length"))?;

                Ok(Self {
                    key_pair,
                    pub_key_hash,
                })
            }
            Err(msg) => {
                error!("Failed to search for '{}': {}", key_path.display(), msg);
                Err(io::Error::other(format!(
                    "Failed to search for '{}': {}",
                    key_path.display(),
                    msg
                )))
            }
        }
    }

    pub fn get_key_pair(&self) -> &Ed25519KeyPair {
        &self.key_pair
    }

    pub fn get_pub_key_hash(&self) -> [u8; 32] {
        self.pub_key_hash
    }

    pub fn get_pub_key(&self) -> [u8; 32] {
        let public_key = self.key_pair.public_key().as_ref();
        let mut pub_key_bytes = [0u8; 32];
        pub_key_bytes.copy_from_slice(public_key);
        pub_key_bytes
    }
}