//! warpgen-scan: stateless WireGuard handshake probing for Cloudflare WARP endpoints.
//!
//! The handshake initiation is built from the official WireGuard protocol
//! (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s) and carries Cloudflare's 3-byte
//! `reserved` value in the upper three bytes of the 32-bit type field.

use std::{
    net::SocketAddr,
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
use tokio::{net::UdpSocket, time::timeout};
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

mod search;

pub use search::{
    Candidate, SearchOptions, Verifier, VerifyFuture, WARP_ALL_PORTS, WARP_PRIMARY_PORTS, search,
};

/// 扫描过程事件（通过 SSE 推给面板）。
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event")]
pub enum ScanEvent {
    /// `total` 是搜索预算（秒）；进度按已用秒数 / 预算秒数计。
    #[serde(rename = "started")]
    Started { total: usize },
    #[serde(rename = "progress")]
    Progress { done: usize, total: usize },
    /// 当前阶段（找端口 / 搜索地址段 / 数据验证）。
    #[serde(rename = "stage")]
    Stage { name: String },
    #[serde(rename = "log")]
    Log { message: String },
    /// 一个通过验证的端点。
    #[serde(rename = "found")]
    Found {
        host: String,
        port: u16,
        /// 握手 RTT 中位数。
        rtt_ms: u64,
        /// 握手成功次数 / 总次数。
        ok: usize,
        total: usize,
        /// 握手丢包率（百分比）。
        loss_pct: u32,
        /// 是否通过了真实隧道的数据验证。
        verified: bool,
    },
    #[serde(rename = "finished")]
    Finished { done: usize, found: usize },
    #[serde(rename = "error")]
    Error { message: String },
}

/// 单次握手探测。socket 已 connect 到目标，只会收到目标地址的回包；
/// 并且只认 type=2、长度 92、receiver index 等于本次 initiation 的 sender index 的响应，
/// 防止把串线 / 旧包 / 别的东西的回包当成握手成功。
async fn probe_once(
    socket: &UdpSocket,
    identity: &ProbeIdentity,
    wait: Duration,
) -> Result<Option<Duration>, std::io::Error> {
    let packet = build_initiation(identity)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
    let started = std::time::Instant::now();
    socket.send(&packet).await?;
    let mut buf = [0u8; MESSAGE_RESPONSE_SIZE + 64];
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let Some(left) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            return Ok(None);
        };
        match timeout(left, socket.recv(&mut buf)).await {
            Ok(Ok(len))
                if len == MESSAGE_RESPONSE_SIZE && buf[0] == 2 && buf[8..12] == packet[4..8] =>
            {
                return Ok(Some(started.elapsed()));
            }
            // 收到了不符合的包：继续在剩余时间内等真正的响应。
            Ok(Ok(_)) => continue,
            // 对端 ICMP 不可达等：本次探测视为没有应答。
            Ok(Err(_)) | Err(_) => return Ok(None),
        }
    }
}

/// 对一个端点的握手探测结果。
#[derive(Debug, Clone, Default)]
pub struct Probe {
    /// 实际发出的握手次数。
    pub sent: usize,
    /// 收到合法响应的次数。
    pub answered: usize,
    /// 成功应答的 RTT 中位数。
    pub median: Option<Duration>,
    /// 本机原因导致无法探测（没有该地址族的路由 / socket 失败），与对端无关。
    pub local_failure: bool,
}

fn median(values: &mut [Duration]) -> Option<Duration> {
    if values.is_empty() {
        return None;
    }
    values.sort();
    let mid = values.len() / 2;
    Some(if values.len() % 2 == 1 {
        values[mid]
    } else {
        (values[mid - 1] + values[mid]) / 2
    })
}

/// 向 `target` 依次发 `attempts` 次握手，每次最多等 `wait`。
pub async fn probe_target(
    identity: &ProbeIdentity,
    target: SocketAddr,
    attempts: usize,
    wait: Duration,
) -> Probe {
    let mut probe = Probe::default();
    let bind_addr = if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let Ok(socket) = UdpSocket::bind(bind_addr).await else {
        probe.local_failure = true;
        return probe;
    };
    if socket.connect(target).await.is_err() {
        probe.local_failure = true;
        return probe;
    }
    let mut rtts = Vec::new();
    for _ in 0..attempts.max(1) {
        match probe_once(&socket, identity, wait).await {
            Ok(Some(rtt)) => {
                probe.sent += 1;
                rtts.push(rtt);
            }
            Ok(None) => probe.sent += 1,
            Err(_) => {
                // send 失败（ENETUNREACH 等）：没有发出去，不计入 sent。
                if probe.sent == 0 {
                    probe.local_failure = true;
                }
                break;
            }
        }
    }
    probe.answered = rtts.len();
    probe.median = median(&mut rtts);
    probe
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

    /// 起一个假端点：收到 initiation 后回 92 字节 type=2 响应，receiver index 由参数决定。
    async fn fake_endpoint(good_receiver: bool) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                if n != MESSAGE_INITIATION_SIZE {
                    continue;
                }
                let mut resp = [0u8; MESSAGE_RESPONSE_SIZE];
                resp[0] = 2;
                if good_receiver {
                    resp[8..12].copy_from_slice(&buf[4..8]);
                } else {
                    resp[8..12].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
                }
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        addr
    }

    fn test_identity() -> ProbeIdentity {
        ProbeIdentity {
            private_key: [7u8; 32],
            peer_public_key: [9u8; 32],
            reserved: [1, 2, 3],
        }
    }

    #[tokio::test]
    async fn probe_accepts_matching_response_and_counts() {
        let addr = fake_endpoint(true).await;
        let p = probe_target(&test_identity(), addr, 3, Duration::from_millis(500)).await;
        assert_eq!((p.sent, p.answered), (3, 3));
        assert!(p.median.is_some());
        assert!(!p.local_failure);
    }

    #[tokio::test]
    async fn probe_rejects_response_with_wrong_receiver_index() {
        let addr = fake_endpoint(false).await;
        let p = probe_target(&test_identity(), addr, 2, Duration::from_millis(150)).await;
        assert_eq!((p.sent, p.answered), (2, 0));
        assert!(p.median.is_none());
    }

    #[tokio::test]
    async fn probe_reports_partial_loss() {
        // 只回应第一个包的端点：应答 1 / 3。
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            let mut first = true;
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                if n != MESSAGE_INITIATION_SIZE || !first {
                    continue;
                }
                first = false;
                let mut resp = [0u8; MESSAGE_RESPONSE_SIZE];
                resp[0] = 2;
                resp[8..12].copy_from_slice(&buf[4..8]);
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        let p = probe_target(&test_identity(), addr, 3, Duration::from_millis(150)).await;
        assert_eq!((p.sent, p.answered), (3, 1));
    }
}
