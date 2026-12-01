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
pub const DEFAULT_API_HOSTS: [&str; 2] = ["api.cloudflareclient.com", "api.devices.cloudflare.com"];

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid base64 key: {0}")]
    BadKey(String),
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Cloudflare returned {status}: {body}")]
    Api { status: u16, body: String },
    #[error("rate limited by Cloudflare, try again later")]
    RateLimited,
    #[error("Cloudflare response is missing {0}")]
    MissingField(&'static str),
    #[error("all API hosts failed: {0}")]
    AllHostsFailed(String),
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
struct DeviceResponse {
    id: String,
    token: String,
    #[serde(default)]
    account: Account,
    config: Config,
}

#[derive(Debug, Default, Deserialize)]
struct Account {
    #[serde(default)]
    license: String,
}

#[derive(Debug, Deserialize)]
struct Config {
    #[serde(default)]
    client_id: String,
    interface: Interface,
    peers: Vec<Peer>,
}

#[derive(Debug, Deserialize)]
struct Interface {
    addresses: Addresses,
}

#[derive(Debug, Deserialize)]
struct Addresses {
    v4: String,
    #[serde(default)]
    v6: String,
}

#[derive(Debug, Deserialize)]
struct Peer {
    public_key: String,
    endpoint: EndpointInfo,
}

#[allow(dead_code)]
#[derive(Debug, Default, Deserialize)]
struct EndpointInfo {
    host: String,
    #[serde(default)]
    v4: String,
    #[serde(default)]
    v6: String,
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
        let url = format!("https://{}/{}/reg", host.trim(), API_VERSION);
        let response = client
            .post(&url)
            .header("CF-Client-Version", CLIENT_VERSION)
            .header("Content-Type", "application/json; charset=UTF-8")
            .json(&body)
            .send()
            .await;

        match response {
            Ok(response) => {
                let status = response.status();
                if status.as_u16() == 429 {
                    return Err(CoreError::RateLimited);
                }
                let text = response.text().await?;
                if !status.is_success() {
                    return Err(CoreError::Api {
                        status: status.as_u16(),
                        body: text,
                    });
                }
                device = Some(serde_json::from_str(&text).map_err(|e| {
                    CoreError::Api {
                        status: status.as_u16(),
                        body: format!("invalid JSON: {e}"),
                    }
                })?);
                break;
            }
            Err(err) => failures.push(format!("{host}: {err}")),
        }
    }

    let device = device.ok_or_else(|| CoreError::AllHostsFailed(failures.join("; ")))?;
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
    let reserved = BASE64_STANDARD
        .decode(&device.config.client_id)
        .unwrap_or_default();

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
}
