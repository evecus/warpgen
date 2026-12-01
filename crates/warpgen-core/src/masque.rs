//! MASQUE 身份：注册占位设备 → PATCH 换 P-256 密钥 → 输出 sing-box masque outbound。
//!
//! Cloudflare 设备一次只能绑定一种 tunnel_type：enroll 会把设备从 wireguard
//! 切到 masque。因此 WG / MASQUE 两份配置必须来自两台设备，由调用方分别注册。
//!
//! 协议细节（对齐 usque）：
//! - POST /reg 先注册一台标准 wireguard 设备（X25519 占位）；
//! - PATCH /reg/{id} 携带 `key_type: secp256r1`、`tunnel_type: masque`、
//!   `key: <SPKI DER base64>` 完成换密钥；
//! - 响应 `config.peers[0].public_key` 从 PEM 文本给出服务端 ECDSA 公钥，
//!   解出 SPKI DER 存 base64，供 TLS pin 使用。

use base64::{Engine, prelude::BASE64_STANDARD};
use p256::ecdsa::SigningKey;
use p256::pkcs8::{DecodePublicKey as _, EncodePrivateKey as _, EncodePublicKey as _};
use serde::{Deserialize, Serialize};
use std::time::Duration;

use crate::{
    AttemptError, CoreError, DeviceResponse, RegisterOptions, Result, CLIENT_VERSION,
    DEFAULT_MASQUE_ENDPOINT, USER_AGENT,
};

/// MASQUE 设备身份（字段对齐 sing-box masque outbound）。
#[derive(Debug, Clone)]
pub struct MasqueIdentity {
    pub device_id: String,
    pub token: String,
    pub license: String,
    pub ipv4: String,
    pub ipv6: String,
    /// base64（PKCS8 DER）ECDSA P-256 私钥。
    pub private_key: String,
    /// base64（SPKI DER）对端公钥，供 TLS pin。
    pub peer_public_key: String,
}

impl MasqueIdentity {
    /// 渲染 sing-box masque outbound 对象。
    pub fn to_singbox(&self) -> serde_json::Value {
        let (server, port) = crate::split_endpoint(DEFAULT_MASQUE_ENDPOINT);
        let mut addresses = Vec::new();
        if !self.ipv4.is_empty() {
            addresses.push(format!("{}/32", self.ipv4.trim()));
        }
        if !self.ipv6.is_empty() {
            addresses.push(format!("{}/128", self.ipv6.trim()));
        }
        serde_json::json!({
            "type": "masque",
            "tag": "warp",
            "server": server,
            "server_port": port,
            "private_key": self.private_key,
            "peer_public_key": self.peer_public_key,
            "address": addresses,
            "mtu": 1280,
            "tls": {
                "enabled": true,
                "server_name": "client-masque.cloudflareclient.com",
            },
        })
    }
}

/// 生成 ECDSA P-256 密钥对。
/// 返回 (PKCS8 DER base64, SPKI DER base64)。
pub fn generate_ec_keypair() -> Result<(String, String)> {
    let signing_key = SigningKey::random(&mut rand::rngs::OsRng);
    let priv_der = signing_key
        .to_pkcs8_der()
        .map_err(|e| CoreError::BadKey(format!("encode private key: {e}")))?;
    let spki = signing_key
        .verifying_key()
        .to_public_key_der()
        .map_err(|e| CoreError::BadKey(format!("encode public key: {e}")))?;
    Ok((
        BASE64_STANDARD.encode(priv_der.as_bytes()),
        BASE64_STANDARD.encode(spki.as_bytes()),
    ))
}

/// 解析 Cloudflare 返回的 PEM 公钥（`-----BEGIN PUBLIC KEY-----`）为 SPKI DER base64。
fn parse_masque_peer_key(pem_text: &str) -> Result<String> {
    let block = pem::parse(pem_text.trim())
        .map_err(|e| CoreError::BadPeerKey(format!("invalid PEM: {e}")))?;
    let der = block.into_contents();
    // 校验确实是 ECDSA P-256 SPKI，坏数据 fail-fast。
    p256::ecdsa::VerifyingKey::from_public_key_der(&der)
        .map_err(|e| CoreError::BadPeerKey(format!("not a P-256 public key: {e}")))?;
    Ok(BASE64_STANDARD.encode(der))
}

#[derive(Debug, Serialize)]
struct EnrollRequest {
    key: String,
    key_type: &'static str,
    tunnel_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct EnrollErrorBody {
    #[serde(default)]
    errors: Vec<EnrollErrorItem>,
}

#[derive(Debug, Deserialize)]
struct EnrollErrorItem {
    #[serde(default)]
    message: String,
}

async fn try_enroll(
    client: &reqwest::Client,
    body: &EnrollRequest,
    host: &str,
    device_id: &str,
    device_token: &str,
) -> std::result::Result<DeviceResponse, AttemptError> {
    let url = format!("https://{host}/{}/reg/{device_id}", crate::API_VERSION);
    let response = client
        .patch(&url)
        .header("CF-Client-Version", CLIENT_VERSION)
        .header("Content-Type", "application/json; charset=UTF-8")
        .header("Authorization", format!("Bearer {device_token}"))
        .json(body)
        .send()
        .await
        .map_err(|e| AttemptError {
            message: format!("{host}: {e}"),
            // PATCH 换密钥非幂等失败风险仅在服务端已处理时存在；连接失败未达服务端。
            may_have_registered: !e.is_connect(),
        })?;

    let status = response.status();
    let text = response.text().await.map_err(|e| AttemptError {
        message: format!("{host}: read body: {e}"),
        may_have_registered: true,
    })?;

    if !status.is_success() {
        let detail = serde_json::from_str::<EnrollErrorBody>(&text)
            .ok()
            .map(|e| {
                e.errors
                    .iter()
                    .map(|i| i.message.as_str())
                    .collect::<Vec<_>>()
                    .join("; ")
            })
            .filter(|s| !s.is_empty());
        return Err(AttemptError {
            message: match detail {
                Some(d) => format!("{host}: HTTP {}: {d}", status.as_u16()),
                None => format!("{host}: HTTP {}: {text}", status.as_u16()),
            },
            may_have_registered: false,
        });
    }

    serde_json::from_str(&text).map_err(|e| AttemptError {
        message: format!("{host}: invalid JSON: {e}"),
        may_have_registered: true,
    })
}

/// 注册一台新设备并 enroll 为 MASQUE。
///
/// 流程：POST /reg（wireguard 占位）→ PATCH /reg/{id} 换 P-256 密钥。
/// 占位设备与最终身份在同一台设备上完成切换。
pub async fn register_masque(options: &RegisterOptions) -> Result<MasqueIdentity> {
    // 1. 生成 P-256 密钥对。
    let (priv_key_b64, spki_b64) = generate_ec_keypair()?;

    // 2. 注册占位设备（POST /reg 仍按 wireguard 语义，官方客户端同款两步）。
    let wg = crate::register(options).await?;

    // 3. PATCH 换密钥。
    let body = EnrollRequest {
        key: spki_b64.clone(),
        key_type: "secp256r1",
        tunnel_type: "masque",
        name: None,
    };

    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent(USER_AGENT);
    if let Some(proxy) = &options.proxy {
        builder = builder.proxy(reqwest::Proxy::all(proxy)?);
    }
    let client = builder.build()?;

    let hosts = if options.api_hosts.is_empty() {
        crate::DEFAULT_API_HOSTS.iter().map(|s| s.to_string()).collect()
    } else {
        options.api_hosts.clone()
    };

    let mut failures = Vec::new();
    let mut device: Option<DeviceResponse> = None;
    for host in hosts {
        match try_enroll(&client, &body, &host, &wg.device_id, &wg.token).await {
            Ok(enrolled) => {
                device = Some(enrolled);
                break;
            }
            Err(err) => {
                failures.push(err.to_string());
                if err.may_have_registered {
                    break;
                }
            }
        }
    }
    let device = device.ok_or_else(|| CoreError::AllHostsFailed(failures.join("; ")))?;

    let peer = device
        .config
        .peers
        .first()
        .ok_or(CoreError::MissingField("config.peers[0]"))?;
    let peer_public_key = parse_masque_peer_key(&peer.public_key)?;

    Ok(MasqueIdentity {
        device_id: device.id,
        // PATCH 响应不回 token；同一台设备的 token 就是注册（POST /reg）时颁发的那个。
        token: wg.token,
        license: device.account.license,
        ipv4: device.config.interface.addresses.v4,
        ipv6: device.config.interface.addresses.v6,
        private_key: priv_key_b64,
        peer_public_key,
    })
}

