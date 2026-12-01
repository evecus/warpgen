//! warpgen-scan: stateless WireGuard handshake probing for Cloudflare WARP endpoints.
//!
//! The handshake initiation is built from the official WireGuard protocol
//! (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s) and carries Cloudflare's 3-byte
//! `reserved` value in the upper three bytes of the 32-bit type field.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use base64::{Engine, prelude::BASE64_STANDARD};
use blake2::{
    Blake2s256, Blake2sMac,
    digest::{Digest, KeyInit, Mac, consts::U16},
};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit as AeadKeyInit, Nonce, aead::{Aead, Payload}};
use rand::RngCore;
use serde::Serialize;
use tokio::{
    net::UdpSocket,
    sync::{Semaphore, mpsc},
    task::JoinSet,
    time::timeout,
};
use x25519_dalek::{PublicKey, StaticSecret};

const NOISE_CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const WG_IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8] = b"mac1----";
const MESSAGE_INITIATION_SIZE: usize = 148;
const MESSAGE_RESPONSE_SIZE: usize = 92;
const TAI64N_BASE: u64 = 0x4000_0000_0000_000a;
const TAI64N_WHITENER: u32 = 0x0100_0000 - 1;

fn hash(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    Digest::update(&mut h, data);
    h.finalize().into()
}

/// HMAC-BLAKE2s implemented directly because Hmac<Blake2s256> needs an eager
/// buffer that the digest crate's Blake2s256 wrapper does not provide.
fn hmac(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut padded = [0u8; 64];
    padded[..32].copy_from_slice(key);
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= padded[i];
        opad[i] ^= padded[i];
    }

    let mut inner = Blake2s256::new();
    Digest::update(&mut inner, ipad);
    Digest::update(&mut inner, data);
    let inner_result = inner.finalize();

    let mut outer = Blake2s256::new();
    Digest::update(&mut outer, opad);
    Digest::update(&mut outer, inner_result);
    outer.finalize().into()
}

fn kdf1(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let prk = hmac(key, input);
    hmac(&prk, &[0x01])
}

fn kdf2(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let prk = hmac(key, input);
    let t0 = hmac(&prk, &[0x01]);
    let mut t1_input = Vec::with_capacity(33);
    t1_input.extend_from_slice(&t0);
    t1_input.push(0x02);
    let t1 = hmac(&prk, &t1_input);
    (t0, t1)
}

fn mac1(key: &[u8; 32], message: &[u8]) -> [u8; 16] {
    let mut mac = <Blake2sMac<U16> as KeyInit>::new_from_slice(key).expect("16-byte blake2s MAC");
    Mac::update(&mut mac, message);
    mac.finalize().into_bytes().into()
}

fn aead_seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = <ChaCha20Poly1305 as AeadKeyInit>::new_from_slice(key)?;
    let nonce = Nonce::from_slice(&[0u8; 12]);
    cipher
        .encrypt(nonce, Payload { msg: plaintext, aad })
        .map_err(|_| anyhow::anyhow!("ChaCha20Poly1305 sealing failed"))
}

fn tai64n_now() -> [u8; 12] {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = TAI64N_BASE + now.as_secs();
    let nano = now.subsec_nanos() & !TAI64N_WHITENER;
    let mut out = [0u8; 12];
    out[..8].copy_from_slice(&secs.to_be_bytes());
    out[8..].copy_from_slice(&nano.to_be_bytes());
    out
}

#[derive(Debug, Clone)]
pub struct ProbeIdentity {
    pub private_key: [u8; 32],
    pub peer_public_key: [u8; 32],
    pub reserved: [u8; 3],
}

impl ProbeIdentity {
    pub fn from_parts(
        private_key_b64: &str,
        peer_public_key_b64: &str,
        reserved: &[u8],
    ) -> Result<Self> {
        let private: [u8; 32] = BASE64_STANDARD
            .decode(private_key_b64)
            .context("invalid private key")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("private key must be 32 bytes"))?;
        let peer: [u8; 32] = BASE64_STANDARD
            .decode(peer_public_key_b64)
            .context("invalid peer public key")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("peer public key must be 32 bytes"))?;
        let mut r = [0u8; 3];
        r[..reserved.len().min(3)].copy_from_slice(&reserved[..reserved.len().min(3)]);
        Ok(Self {
            private_key: private,
            peer_public_key: peer,
            reserved: r,
        })
    }

    pub fn from_core(identity: &warpgen_core::Identity) -> Result<Self> {
        Self::from_parts(
            &identity.private_key,
            &identity.peer_public_key,
            &identity.reserved,
        )
    }
}

/// Build a WireGuard handshake initiation message for this identity.
pub fn build_initiation(identity: &ProbeIdentity) -> Result<[u8; MESSAGE_INITIATION_SIZE]> {
    let static_secret = StaticSecret::from(identity.private_key);
    let peer_public = PublicKey::from(identity.peer_public_key);
    let ephemeral = StaticSecret::random();
    let ephemeral_public = PublicKey::from(&ephemeral).to_bytes();

    let initial_chain = hash(NOISE_CONSTRUCTION);
    let mut initial_input = Vec::with_capacity(32 + WG_IDENTIFIER.len());
    initial_input.extend_from_slice(&initial_chain);
    initial_input.extend_from_slice(WG_IDENTIFIER);
    let mut handshake_hash = hash(&initial_input);

    let mut with_peer = Vec::with_capacity(64);
    with_peer.extend_from_slice(&handshake_hash);
    with_peer.extend_from_slice(&identity.peer_public_key);
    handshake_hash = hash(&with_peer);

    let mut with_ephemeral = Vec::with_capacity(64);
    with_ephemeral.extend_from_slice(&handshake_hash);
    with_ephemeral.extend_from_slice(&ephemeral_public);
    handshake_hash = hash(&with_ephemeral);

    let mut chain_key = kdf1(&initial_chain, &ephemeral_public);

    let ss_e_peer = ephemeral.diffie_hellman(&peer_public).to_bytes();
    let (next_chain, key) = kdf2(&chain_key, &ss_e_peer);
    chain_key = next_chain;
    let static_public = PublicKey::from(&static_secret).to_bytes();
    let encrypted_static = aead_seal(&key, &handshake_hash, &static_public)?;

    let mut with_static = Vec::with_capacity(80);
    with_static.extend_from_slice(&handshake_hash);
    with_static.extend_from_slice(&encrypted_static);
    handshake_hash = hash(&with_static);

    let ss_static_peer = static_secret.diffie_hellman(&peer_public).to_bytes();
    let (next_chain, key) = kdf2(&chain_key, &ss_static_peer);
    chain_key = next_chain;
    let timestamp = tai64n_now();
    let encrypted_timestamp = aead_seal(&key, &handshake_hash, &timestamp)?;

    let mut with_timestamp = Vec::with_capacity(60);
    with_timestamp.extend_from_slice(&handshake_hash);
    with_timestamp.extend_from_slice(&encrypted_timestamp);
    let _handshake_hash = hash(&with_timestamp);
    let _ = chain_key; // PSK mixing is only needed when processing the response.

    let mut mac_input = Vec::with_capacity(40);
    mac_input.extend_from_slice(LABEL_MAC1);
    mac_input.extend_from_slice(&identity.peer_public_key);
    let mac1_key = hash(&mac_input);

    let mut msg = [0u8; MESSAGE_INITIATION_SIZE];
    // mac1 必须基于 reserved=0 的标准 type 字段计算，最后再 stamp reserved。
    msg[0..4].copy_from_slice(&1u32.to_le_bytes());
    let mut sender = [0u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut sender);
    msg[4..8].copy_from_slice(&sender);
    msg[8..40].copy_from_slice(&ephemeral_public);
    msg[40..88].copy_from_slice(&encrypted_static);
    msg[88..116].copy_from_slice(&encrypted_timestamp);
    let calculated = mac1(&mac1_key, &msg[..116]);
    msg[116..132].copy_from_slice(&calculated);
    msg[1..4].copy_from_slice(&identity.reserved);
    Ok(msg)
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event")]
pub enum ScanEvent {
    #[serde(rename = "started")]
    Started { total: usize },
    #[serde(rename = "progress")]
    Progress { done: usize, total: usize },
    #[serde(rename = "found")]
    Found {
        host: String,
        port: u16,
        rtt_ms: u64,
    },
    #[serde(rename = "finished")]
    Finished { done: usize, found: usize },
    #[serde(rename = "error")]
    Error { message: String },
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub ports: Vec<u16>,
    pub attempts: usize,
    pub timeout: Duration,
    pub concurrency: usize,
    pub include_ipv6_sample: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            ports: vec![2408, 500, 1701, 4500],
            attempts: 1,
            timeout: Duration::from_millis(800),
            concurrency: 64,
            include_ipv6_sample: true,
        }
    }
}

fn ipv4_addresses(base: [u8; 3], last: std::ops::Range<u16>) -> Vec<IpAddr> {
    last.map(|l| IpAddr::V4(Ipv4Addr::new(base[0], base[1], base[2], l as u8)))
        .collect()
}

/// Build the default Cloudflare WARP endpoint candidate list.
pub fn default_targets(options: &ScanOptions) -> Vec<SocketAddr> {
    let mut ips: Vec<IpAddr> = Vec::new();
    ips.extend(ipv4_addresses([162, 159, 192], 0..256));
    ips.extend(ipv4_addresses([162, 159, 193], 0..256));
    ips.extend(ipv4_addresses([162, 159, 195], 0..256));
    for i in 0..1024u32 {
        ips.push(IpAddr::V4(Ipv4Addr::new(
            188,
            114,
            96 + (i >> 8) as u8,
            (i & 0xff) as u8,
        )));
    }
    if options.include_ipv6_sample {
        for prefix in ["2606:4700:d0::", "2606:4700:d1::"] {
            for i in 1..=4u16 {
                if let Ok(ip) = format!("{prefix}{i:x}").parse::<Ipv6Addr>() {
                    ips.push(IpAddr::V6(ip));
                }
            }
        }
    }

    let mut targets = Vec::with_capacity(ips.len() * options.ports.len());
    for ip in ips {
        for port in &options.ports {
            targets.push(SocketAddr::new(ip, *port));
        }
    }
    targets
}

async fn probe_one(
    identity: &ProbeIdentity,
    target: SocketAddr,
    options: &ScanOptions,
) -> Option<Duration> {
    let bind_addr = if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let socket = UdpSocket::bind(bind_addr).await.ok()?;
    let mut rtts = Vec::new();
    for _ in 0..options.attempts {
        let packet = build_initiation(identity).ok()?;
        let started = std::time::Instant::now();
        socket.send_to(&packet, target).await.ok()?;
        let mut buf = [0u8; MESSAGE_RESPONSE_SIZE + 64];
        match timeout(options.timeout, socket.recv_from(&mut buf)).await {
            Ok(Ok((len, _))) if len == MESSAGE_RESPONSE_SIZE && buf[0] == 2 => {
                rtts.push(started.elapsed());
            }
            _ => {}
        }
    }
    rtts.sort();
    rtts.get(rtts.len() / 2).copied()
}

/// Run a full endpoint scan and stream progress through `tx`.
pub async fn scan(
    identity: ProbeIdentity,
    options: ScanOptions,
    tx: mpsc::Sender<ScanEvent>,
) -> Result<()> {
    let targets = default_targets(&options);
    let total = targets.len();
    let _ = tx.send(ScanEvent::Started { total }).await;
    let identity = Arc::new(identity);
    let semaphore = Arc::new(Semaphore::new(options.concurrency.max(1)));
    let mut tasks = JoinSet::new();
    let mut done = 0usize;
    let mut found = 0usize;

    for target in targets {
        let identity = identity.clone();
        let semaphore = semaphore.clone();
        let options = options.clone();
        tasks.spawn(async move {
            let _permit = semaphore.acquire().await.expect("semaphore closed");
            let rtt = probe_one(&identity, target, &options).await;
            (target, rtt)
        });
    }

    while let Some(joined) = tasks.join_next().await {
        done += 1;
        if let Ok((target, rtt)) = joined {
            if let Some(rtt) = rtt {
                found += 1;
                let _ = tx
                    .send(ScanEvent::Found {
                        host: target.ip().to_string(),
                        port: target.port(),
                        rtt_ms: rtt.as_millis() as u64,
                    })
                    .await;
            }
        }
        if done % 64 == 0 || done == total {
            let _ = tx.send(ScanEvent::Progress { done, total }).await;
        }
    }

    let _ = tx.send(ScanEvent::Finished { done, found }).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initiation_has_expected_size() {
        let identity = ProbeIdentity {
            private_key: [7u8; 32],
            peer_public_key: [9u8; 32],
            reserved: [1, 2, 3],
        };
        let msg = build_initiation(&identity).unwrap();
        assert_eq!(msg.len(), 148);
        let type_word = u32::from_le_bytes([msg[0], msg[1], msg[2], msg[3]]);
        assert_eq!(type_word, 1 | (1 << 8) | (2 << 16) | (3 << 24));
    }

    #[test]
    fn mac1_is_computed_with_zero_reserved() {
        // Cloudflare verifies mac1 with the reserved bytes (type field 1..4) treated as zero.
        // build_initiation must stamp reserved only AFTER computing mac1; otherwise the
        // server's verification fails and every handshake is silently dropped (scan returns nothing).
        let base = ProbeIdentity {
            private_key: [7u8; 32],
            peer_public_key: [9u8; 32],
            reserved: [0, 0, 0],
        };
        let stamped = ProbeIdentity {
            reserved: [197, 171, 166],
            ..base.clone()
        };
        let m0 = build_initiation(&base).unwrap();
        let m1 = build_initiation(&stamped).unwrap();
        // reserved is stamped into bytes 1..4
        assert_eq!(&m1[1..4], &[197, 171, 166]);
        assert_eq!(&m0[1..4], &[0, 0, 0]);
        // mac1 (bytes 116..132) must not depend on reserved.
        // Note: ephemeral key is random, so mac1 differs via other fields; instead
        // assert the invariant directly by recomputing over the zero-reserved header.
        let key = {
            let mut input = Vec::with_capacity(40);
            input.extend_from_slice(LABEL_MAC1);
            input.extend_from_slice(&stamped.peer_public_key);
            hash(&input)
        };
        let mut zeroed = m1;
        zeroed[1..4].fill(0);
        assert_eq!(&zeroed[116..132], &mac1(&key, &zeroed[..116]));
    }

    #[test]
    fn default_targets_are_populated() {
        let targets = default_targets(&ScanOptions::default());
        assert!(targets.len() > 1000);
    }
}
