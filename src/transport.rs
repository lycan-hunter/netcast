use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{self, EphemeralPrivateKey, PublicKey, UnparsedPublicKey, X25519};
use ring::digest;
use ring::hkdf;
use ring::rand::SystemRandom;
use ring::signature::{self, Ed25519KeyPair};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::crypto::OwnSecret;

const MAX_CIPHER_FRAME: usize = 64 * 1024;
const AEAD_TAG_LEN: usize = 16;

pub struct HandshakeResult {
    pub peer_pub_key: [u8; 32],
    pub peer_pub_key_hash: [u8; 32],
    pub encryptor: SessionEncryptor,
    pub decryptor: SessionDecryptor,
}

pub struct SessionEncryptor {
    key: LessSafeKey,
    seq: u64,
}

pub struct SessionDecryptor {
    key: LessSafeKey,
    seq: u64,
}

fn seq_to_nonce(seq: u64) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[4..12].copy_from_slice(&seq.to_be_bytes());
    Nonce::assume_unique_for_key(bytes)
}

fn derive_key_pair(
    shared: &[u8],
    is_initiator: bool,
) -> Result<(SessionEncryptor, SessionDecryptor), std::io::Error> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"netcast-session-v1");
    let prk = salt.extract(shared);

    let (send_info, recv_info): (&[&[u8]], &[&[u8]]) = if is_initiator {
        (&[b"c2s"], &[b"s2c"])
    } else {
        (&[b"s2c"], &[b"c2s"])
    };

    let send_okm = prk
        .expand(send_info, &aead::CHACHA20_POLY1305)
        .map_err(|_| std::io::Error::other("HKDF send expand failed"))?;
    let recv_okm = prk
        .expand(recv_info, &aead::CHACHA20_POLY1305)
        .map_err(|_| std::io::Error::other("HKDF recv expand failed"))?;

    let mut send_raw = [0u8; 32];
    let mut recv_raw = [0u8; 32];
    send_okm
        .fill(&mut send_raw)
        .map_err(|_| std::io::Error::other("HKDF send fill failed"))?;
    recv_okm
        .fill(&mut recv_raw)
        .map_err(|_| std::io::Error::other("HKDF recv fill failed"))?;

    let encryptor = SessionEncryptor {
        key: LessSafeKey::new(
            UnboundKey::new(&aead::CHACHA20_POLY1305, &send_raw)
                .map_err(|_| std::io::Error::other("AEAD send key failed"))?,
        ),
        seq: 0,
    };

    let decryptor = SessionDecryptor {
        key: LessSafeKey::new(
            UnboundKey::new(&aead::CHACHA20_POLY1305, &recv_raw)
                .map_err(|_| std::io::Error::other("AEAD recv key failed"))?,
        ),
        seq: 0,
    };

    Ok((encryptor, decryptor))
}

impl SessionEncryptor {
    pub async fn write_encrypted<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        plaintext: &[u8],
    ) -> std::io::Result<()> {
        for chunk in plaintext.chunks(MAX_CIPHER_FRAME) {
            let mut buf = chunk.to_vec();
            let nonce = seq_to_nonce(self.seq);
            self.key
                .seal_in_place_append_tag(nonce, Aad::empty(), &mut buf)
                .map_err(|_| std::io::Error::other("Encrypt failed"))?;

            self.seq = self
                .seq
                .checked_add(1)
                .ok_or_else(|| std::io::Error::other("Encrypt nonce overflow"))?;

            let len = buf.len() as u32;
            writer.write_all(&len.to_be_bytes()).await?;
            writer.write_all(&buf).await?;
        }
        writer.flush().await
    }
}

impl SessionDecryptor {
    pub async fn read_encrypted<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> std::io::Result<Option<Vec<u8>>> {
        let mut len_buf = [0u8; 4];
        match reader.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }

        let len = u32::from_be_bytes(len_buf) as usize;
        if len <= AEAD_TAG_LEN || len > MAX_CIPHER_FRAME + AEAD_TAG_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Invalid encrypted frame length",
            ));
        }

        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await?;

        let nonce = seq_to_nonce(self.seq);
        let plain = self
            .key
            .open_in_place(nonce, Aad::empty(), &mut buf)
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::PermissionDenied, "AEAD decrypt failed")
            })?;

        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| std::io::Error::other("Decrypt nonce overflow"))?;

        Ok(Some(plain.to_vec()))
    }
}

pub async fn perform_handshake<IO: AsyncRead + AsyncWrite + Unpin>(
    io: &mut IO,
    secret: &OwnSecret,
    is_initiator: bool,
) -> std::io::Result<HandshakeResult> {
    let rng = SystemRandom::new();
    let priv_eph: EphemeralPrivateKey = EphemeralPrivateKey::generate(&X25519, &rng)
        .map_err(|_| std::io::Error::other("X25519 keygen failed"))?;
    let pub_eph: PublicKey = priv_eph
        .compute_public_key()
        .map_err(|_| std::io::Error::other("X25519 pubkey failed"))?;

    let own_pub_key = secret.get_pub_key();
    let key_pair: &Ed25519KeyPair = secret.get_key_pair();
    let sig = key_pair.sign(pub_eph.as_ref());

    let mut own_hello = [0u8; 128];
    own_hello[0..32].copy_from_slice(&own_pub_key);
    own_hello[32..64].copy_from_slice(pub_eph.as_ref());
    own_hello[64..128].copy_from_slice(sig.as_ref());

    let mut peer_hello = [0u8; 128];
    if is_initiator {
        io.write_all(&own_hello).await?;
        io.flush().await?;
        io.read_exact(&mut peer_hello).await?;
    } else {
        io.read_exact(&mut peer_hello).await?;
        io.write_all(&own_hello).await?;
        io.flush().await?;
    }

    let mut peer_pub_key = [0u8; 32];
    peer_pub_key.copy_from_slice(&peer_hello[0..32]);
    let peer_eph_bytes = &peer_hello[32..64];
    let peer_sig_bytes = &peer_hello[64..128];

    let verifier = signature::UnparsedPublicKey::new(&signature::ED25519, peer_pub_key);
    verifier.verify(peer_eph_bytes, peer_sig_bytes).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Peer Ed25519 signature invalid",
        )
    })?;

    let peer_eph_key = UnparsedPublicKey::new(&X25519, peer_eph_bytes);
    let shared_secret: Vec<u8> = agreement::agree_ephemeral(priv_eph, &peer_eph_key, |secret_bytes| {
        secret_bytes.to_vec()
    })
    .map_err(|_| std::io::Error::other("X25519 agreement failed"))?;

    let (encryptor, decryptor) = derive_key_pair(&shared_secret, is_initiator)?;
    let hash_digest = digest::digest(&digest::SHA256, &peer_pub_key);
    let mut peer_pub_key_hash = [0u8; 32];
    peer_pub_key_hash.copy_from_slice(hash_digest.as_ref());

    Ok(HandshakeResult {
        peer_pub_key,
        peer_pub_key_hash,
        encryptor,
        decryptor,
    })
}