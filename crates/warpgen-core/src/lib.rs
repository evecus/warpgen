//! warpgen-core: register a Cloudflare WARP device and emit a sing-box WireGuard outbound.
//!
//! The registration flow mirrors what the official WARP client does: generate a
//! Curve25519 key pair locally, send only the public key to Cloudflare's /reg
//! endpoint, then build a WireGuard config from the returned device identity.

use std::time::Duration;

use base64::{Engine, prelude::BASE64_STANDARD};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};

pub const USER_AGENT: &str = "WARP for Android";
pub const CLIENT_VERSION: &str = "a-6.35-4471";
pub const API_VERSION: &str = "v0a4471";
pub const DEFAULT_ENDPOINT: &str = "engage.cloudflareclient.com:2408";
/// MASQUE 端点（HTTP/3 over UDP 443；API 下发的 `.1` 对 H3 可用，`.2` 是 HTTP/2 兜底）。
pub const DEFAULT_MASQUE_ENDPOINT: &str = "162.159.198.1:443";
/// MASQUE TLS SNI。
pub const DEFAULT_MASQUE_SNI: &str = "client-masque.cloudflareclient.com";
pub const DEFAULT_API_HOSTS: [&str; 2] = ["api.cloudflareclient.com", "api.devices.cloudflare.com"];

pub mod masque;
pub use masque::{MasqueIdentity, generate_ec_keypair, register_masque};

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid base64 key: {0}")]
    BadKey(String),
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Cloudflare returned {status}: {body}")]
    Api { status: u16, body: String },
    #[error("invalid client_id (reserved) in Cloudflare response: {0}")]
    BadReserved(String),
    #[error("Cloudflare response is missing {0}")]
    MissingField(&'static str),
    #[error("all API hosts failed: {0}")]
    AllHostsFailed(String),
    #[error("invalid MASQUE peer key: {0}")]
    BadPeerKey(String),
}

pub type Result<T> = std::result::Result<T, CoreError>;

#[derive(Debug, Clone)]
pub struct KeyPair {
    pub private_key: String,
    pub public_key: String,
}

impl KeyPair {
    pub fn generate() -> Self {
        let secret = StaticSecret::random();
        let public = PublicKey::from(&secret);
        Self {
            private_key: BASE64_STANDARD.encode(secret.to_bytes()),
            public_key: BASE64_STANDARD.encode(public.to_bytes()),
        }
    }

    pub fn from_private(private_key: &str) -> Result<Self> {
        let bytes: [u8; 32] = BASE64_STANDARD
            .decode(private_key)
            .map_err(|_| CoreError::BadKey(private_key.to_string()))?
            .try_into()
            .map_err(|_| CoreError::BadKey(private_key.to_string()))?;
        let secret = StaticSecret::from(bytes);
        let public = PublicKey::from(&secret);
        Ok(Self {
            private_key: private_key.to_string(),
            public_key: BASE64_STANDARD.encode(public.to_bytes()),
        })
    }

    pub fn private_bytes(&self) -> Result<[u8; 32]> {
        let bytes: [u8; 32] = BASE64_STANDARD
            .decode(&self.private_key)
            .map_err(|_| CoreError::BadKey(self.private_key.clone()))?
            .try_into()
            .map_err(|_| CoreError::BadKey(self.private_key.clone()))?;
        Ok(bytes)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RegisterOptions {
    pub proxy: Option<String>,
    pub api_hosts: Vec<String>,
}

impl Default for RegisterOptions {
    fn default() -> Self {
        Self {
            proxy: None,
            api_hosts: DEFAULT_API_HOSTS.iter().map(|s| s.to_string()).collect(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Identity {
    pub device_id: String,
    pub token: String,
    pub license: String,
    pub ipv4: String,
    pub ipv6: String,
    pub private_key: String,
    pub peer_public_key: String,
    pub endpoint: String,
    pub reserved: Vec<u8>,
}

impl Identity {
    /// Render a sing-box wireguard outbound object.
    pub fn to_singbox(&self) -> Result<serde_json::Value> {
        let (server, port) = split_endpoint(&self.endpoint);
        let mut addresses = Vec::new();
        if !self.ipv4.is_empty() {
            addresses.push(format!("{}/32", self.ipv4.trim()));
        }
        if !self.ipv6.is_empty() {
            addresses.push(format!("{}/128", self.ipv6.trim()));
        }
        Ok(serde_json::json!({
            "type": "wireguard",
            "tag": "warp",
            "server": server,
            "server_port": port,
            "local_address": addresses,
            "private_key": self.private_key,
            "peer_public_key": self.peer_public_key,
            "reserved": self.reserved,
            "mtu": 1280,
        }))
    }
}

/// Split `host:port`, `[v6]:port`, or a bare host into a sing-box server pair.
pub fn split_endpoint(endpoint: &str) -> (String, u16) {
    let endpoint = endpoint.trim();
    if let Some(rest) = endpoint.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = &rest[..end];
            let tail = &rest[end + 1..];
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .unwrap_or(2408);
            return (host.to_string(), port);
        }
    }
    if let Some(idx) = endpoint.rfind(':') {
        let host = &endpoint[..idx];
        let port = endpoint[idx + 1..].parse().ok().unwrap_or(2408);
        return (host.to_string(), port);
    }
    (endpoint.to_string(), 2408)
}

/// Decode Cloudflare's base64 `client_id` into the 3-byte WireGuard reserved field.
///
/// A malformed value is a hard error: silently falling back to an empty reserved
/// would produce a config that looks valid but can never complete a WARP handshake.
fn parse_reserved(client_id: &str) -> Result<Vec<u8>> {
    BASE64_STANDARD
        .decode(client_id)
        .map_err(|e| CoreError::BadReserved(format!("{client_id}: {e}")))
}

#[derive(Debug, Serialize)]
struct RegisterRequest {
    key: String,
    tos: String,
    model: String,
    serial_number: String,
    key_type: String,
    tunnel_type: String,
    locale: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct DeviceResponse {
    id: String,
    /// POST /reg 响应必含 token；PATCH /reg/{id} 响应不回 token（token 注册时颁发、换 key 不变）。
    /// 因此 default 为空，POST 路径在 register() 里显式校验 fail-fast。
    #[serde(default)]
    token: String,
    #[serde(default)]
    account: Account,
    config: Config,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct Account {
    #[serde(default)]
    pub(crate) license: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct Config {
    #[serde(default)]
    pub(crate) client_id: String,
    pub(crate) interface: Interface,
    pub(crate) peers: Vec<Peer>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct Interface {
    pub(crate) addresses: Addresses,
}

#[derive(Debug, Deserialize)]
pub(crate) struct Addresses {
    pub(crate) v4: String,
    #[serde(default)]
    pub(crate) v6: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct Peer {
    pub(crate) public_key: String,
    #[allow(dead_code)]
    pub(crate) endpoint: EndpointInfo,
}

#[allow(dead_code)]
#[derive(Debug, Default, Deserialize)]
pub(crate) struct EndpointInfo {
    #[allow(dead_code)]
    pub(crate) host: String,
    #[serde(default)]
    pub(crate) v4: String,
    #[serde(default)]
    pub(crate) v6: String,
}

/// Error from a single /reg attempt. `may_have_registered` records whether the
/// server might have created a device, which decides if trying another host is safe.
pub(crate) struct AttemptError {
    message: String,
    may_have_registered: bool,
}

impl std::fmt::Display for AttemptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Perform one registration attempt against a single API host.
async fn try_register(
    client: &reqwest::Client,
    body: &RegisterRequest,
    host: &str,
) -> std::result::Result<DeviceResponse, AttemptError> {
    let url = format!("https://{}/{}/reg", host.trim(), API_VERSION);
    let response = client
        .post(&url)
        .header("CF-Client-Version", CLIENT_VERSION)
        .header("Content-Type", "application/json; charset=UTF-8")
        .json(body)
        .send()
        .await
        .map_err(|e| AttemptError {
            message: format!("{host}: {e}"),
            // reqwest surfaces connection-setup failures (DNS/TCP/TLS) as connect errors.
            // A connect error means the server never saw the POST, so another host is safe.
            may_have_registered: !e.is_connect(),
        })?;

    let status = response.status();
    let text = response.text().await.map_err(|e| AttemptError {
        message: format!("{host}: read body: {e}"),
        may_have_registered: true,
    })?;

    if !status.is_success() {
        return Err(AttemptError {
            message: format!("{host}: HTTP {}: {}", status.as_u16(), text),
            // A 4xx (except 429) is an explicit rejection — no device was created,
            // so falling back to another host is safe. Everything else may have
            // registered a device and must stay locked to this host.
            may_have_registered: status.is_server_error() || status.as_u16() == 429,
        });
    }

    serde_json::from_str(&text).map_err(|e| AttemptError {
        message: format!("{host}: invalid JSON: {e}"),
        may_have_registered: true,
    })
}

/// Register a new WARP device and return its complete WireGuard identity.
pub async fn register(options: &RegisterOptions) -> Result<Identity> {
    let keys = KeyPair::generate();
    let mut serial = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut serial);

    let body = RegisterRequest {
        key: keys.public_key.clone(),
        tos: chrono::Local::now()
            .format("%Y-%m-%dT%H:%M:%S%.3f%:z")
            .to_string(),
        model: "PC".to_string(),
        serial_number: hex::encode(serial),
        key_type: "curve25519".to_string(),
        tunnel_type: "wireguard".to_string(),
        locale: "en_US".to_string(),
    };

    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent(USER_AGENT);
    if let Some(proxy) = &options.proxy {
        builder = builder.proxy(reqwest::Proxy::all(proxy)?);
    }
    let client = builder.build()?;

    let hosts = if options.api_hosts.is_empty() {
        DEFAULT_API_HOSTS.iter().map(|s| s.to_string()).collect()
    } else {
        options.api_hosts.clone()
    };

    let mut failures = Vec::new();
    let mut device: Option<DeviceResponse> = None;
    for host in hosts {
        match try_register(&client, &body, &host).await {
            Ok(registered) => {
                device = Some(registered);
                break;
            }
            Err(err) => {
                failures.push(err.to_string());
                // POST /reg 非幂等：连接一旦建立，服务端可能已经处理并注册了设备。
                // 此时换 host 重试会注册出第二台设备，因此锁定在当前 host。
                if err.may_have_registered {
                    break;
                }
            }
        }
    }

    let device = device.ok_or_else(|| CoreError::AllHostsFailed(failures.join("; ")))?;
    // POST /reg 响应必须带 token（后续 PATCH/删除等都靠它鉴权），缺了就是异常响应，fail-fast。
    if device.token.is_empty() {
        return Err(CoreError::MissingField("token"));
    }
    let peer = device
        .config
        .peers
        .first()
        .ok_or(CoreError::MissingField("config.peers[0]"))?;
    let endpoint = if peer.endpoint.host.is_empty() {
        DEFAULT_ENDPOINT.to_string()
    } else {
        peer.endpoint.host.clone()
    };
    let reserved = parse_reserved(&device.config.client_id)?;

    Ok(Identity {
        device_id: device.id,
        token: device.token,
        license: device.account.license,
        ipv4: device.config.interface.addresses.v4,
        ipv6: device.config.interface.addresses.v6,
        private_key: keys.private_key,
        peer_public_key: peer.public_key.clone(),
        endpoint,
        reserved,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_endpoint_variants() {
        assert_eq!(split_endpoint("162.159.192.9:4500"), ("162.159.192.9".into(), 4500));
        assert_eq!(split_endpoint("[2606:4700:d0::1]:2408"), ("2606:4700:d0::1".into(), 2408));
        assert_eq!(split_endpoint("162.159.192.9"), ("162.159.192.9".into(), 2408));
    }

    #[test]
    fn key_roundtrip() {
        let kp = KeyPair::generate();
        let restored = KeyPair::from_private(&kp.private_key).unwrap();
        assert_eq!(kp.public_key, restored.public_key);
    }

    #[test]
    fn reserved_fail_fast() {
        // 合法 base64 正常解码
        assert_eq!(parse_reserved("AQID").unwrap(), vec![1, 2, 3]);
        // 非法 base64 必须报错，而不是静默降级成空 reserved（会产出连不通的配置）
        assert!(matches!(
            parse_reserved("!!!not-base64!!!"),
            Err(CoreError::BadReserved(_))
        ));
    }

    #[test]
    fn patch_response_without_token_parses() {
        // PATCH /reg/{id}（MASQUE 换 key）的成功响应不含 token；
        // token 只在 POST /reg 颁发，解析不能因为缺 token 失败。
        let body = r#"{
            "id": "dev-1",
            "account": {"license": "lic"},
            "config": {
                "client_id": "AQID",
                "interface": {"addresses": {"v4": "172.16.0.2"}},
                "peers": [{
                    "public_key": "-----BEGIN PUBLIC KEY-----\nA\n-----END PUBLIC KEY-----",
                    "endpoint": {"host": "engage.cloudflareclient.com:2408"}
                }]
            }
        }"#;
        let device: DeviceResponse = serde_json::from_str(body).unwrap();
        assert_eq!(device.id, "dev-1");
        assert!(device.token.is_empty());
        assert_eq!(device.account.license, "lic");
    }
}
