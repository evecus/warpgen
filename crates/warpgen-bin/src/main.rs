use std::{io::Write as _, sync::Arc, time::Duration};

use aes_gcm::{
    AeadCore, Aes256Gcm,
    aead::{Aead, OsRng as AeadOsRng, Payload},
};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum::{
    Json, Router,
    extract::{Path, Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response, sse::{Event, KeepAlive, Sse}},
    routing::{delete, get, post},
};
use password_hash::{SaltString, rand_core::OsRng as HashOsRng};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool, sqlite::{SqliteConnectOptions, SqlitePoolOptions}};
use std::str::FromStr;
use tokio::sync::{RwLock, broadcast, mpsc};
use futures_util::stream::unfold;
use tower_http::trace::TraceLayer;
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};
use warpgen_core::{RegisterOptions, register};
use warpgen_scan::{ProbeIdentity, ScanEvent, SearchOptions, Verifier, search as run_search};

/// WARP 客户端运行时（原 warpgen-client crate，已并入本 crate）：
/// inbound（mixed/tproxy）+ outbound（direct/warp）+ router/dns/fakeip/sockopt。
mod client;
mod masque_auto;

/// 网页面板 HTML（由原 static/index.html 转为 Rust 字符串常量，去掉 include_str! 内嵌）。
#[path = "../static/index.rs"]
mod index_html_const;

#[derive(Debug, Clone, Serialize)]
struct JobEvent {
    job_id: String,
    event: String,
    data: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
struct RuntimeSettings {
    proxy: Option<String>,
    api_hosts: Vec<String>,
    scan_ports: Vec<u16>,
    scan_concurrency: usize,
    tls_fragment: bool,
    /// TLS 分片每片字节数范围（`最小-最大`，空 = 100-200）。
    tls_fragment_length: String,
    /// TLS 分片片间延迟范围（毫秒，`最小-最大`，空 = 10-20）。
    tls_fragment_interval: String,
    tunnel_mixed_bind: String,
    tunnel_tproxy_bind: String,
    tunnel_outbound: String,
    tunnel_rules: Vec<String>,
    /// 直连出站（direct）域名的 DNS 上游。
    tunnel_dns_direct: Vec<String>,
    /// 代理出站（warp）域名的 DNS 上游（查询经 WARP 隧道发出）。
    tunnel_dns_warp: Vec<String>,
    tunnel_dns_hijack_bind: String,
    tunnel_sniff: bool,
    tunnel_protocol: String,
    /// WARP 端点覆盖（扫描结果 `host:port`，空 = 使用配置默认域名）。
    tunnel_endpoint: String,
    /// MASQUE 候选端点（逗号 / 换行分隔；`ip`、`ip:port`、`[v6]:port`、域名，缺省端口 443）。
    /// 空 = 使用配置默认端点。多个时按序尝试，断线重连时轮换。
    tunnel_masque_endpoints: String,
    /// MASQUE TLS SNI 覆盖（空 = 使用配置默认）。
    tunnel_masque_sni: String,
    /// MASQUE 启动时自动测速，选出可用且最快的端点（并验证 SNI）。
    tunnel_masque_auto: bool,
    /// Fake-IP：warp 出站域名在 DNS 劫持里返回假地址。
    tunnel_fakeip_enabled: bool,
    /// Fake-IP v4 网段（如 `198.18.0.0/15`）。
    tunnel_fakeip_range_v4: String,
    /// Fake-IP v6 网段（如 `fc00::/18`，可选）。
    tunnel_fakeip_range_v6: String,
    /// ip-auto-route（nftables tproxy 全局劫持）开关。
    proxy_route_enabled: bool,
    /// ip-auto-route：同时生成 IPv6 规则。
    proxy_ipv6: bool,
    /// ip-auto-route：把 53 redirect 到 DNS 劫持监听端口。
    proxy_dns_hijack: bool,
    /// ip-auto-route：fakeip 网段 ICMP echo redirect（可 ping 通 fakeip）。
    proxy_fakeip_ping: bool,
    /// ip-auto-route 防回环机制：cgroup（默认）/ gid / mark。
    proxy_bypass_type: String,
    /// bypass-type=gid 时的有效 GID（0 = 沿用当前 egid）。
    proxy_primary_gid: u32,
    /// 进程出站 SO_MARK（空 = 默认 255；不得与劫持 fwmark 0x80/0xff 同值）。
    proxy_so_mark: String,
    /// 额外放行的 GID 列表。
    proxy_bypass_gid: Vec<u32>,
    /// 额外放行的 UID 列表。
    proxy_bypass_uid: Vec<u32>,
    /// 额外放行的 cgroup 路径列表。
    proxy_bypass_cgroup: Vec<String>,
    /// ip-auto-route：劫持 LAN 侧流量。
    proxy_lan_proxy: bool,
    /// LAN 入口网卡列表。
    proxy_lan_interface: Vec<String>,
}

impl Default for RuntimeSettings {
    fn default() -> Self {
        Self {
            proxy: None,
            api_hosts: vec![
                "api.cloudflareclient.com".into(),
                "api.devices.cloudflare.com".into(),
            ],
            scan_ports: vec![2408, 500, 1701, 4500],
            scan_concurrency: 64,
            tls_fragment: false,
            tls_fragment_length: String::new(),
            tls_fragment_interval: String::new(),
            tunnel_mixed_bind: "127.0.0.1:2080".into(),
            tunnel_tproxy_bind: String::new(),
            tunnel_outbound: "warp".into(),
            tunnel_rules: Vec::new(),
            tunnel_dns_direct: Vec::new(),
            tunnel_dns_warp: Vec::new(),
            tunnel_dns_hijack_bind: String::new(),
            tunnel_sniff: true,
            tunnel_protocol: "wireguard".into(),
            tunnel_endpoint: String::new(),
            tunnel_masque_endpoints: String::new(),
            tunnel_masque_sni: String::new(),
            tunnel_masque_auto: false,
            tunnel_fakeip_enabled: false,
            tunnel_fakeip_range_v4: "198.18.0.0/15".into(),
            tunnel_fakeip_range_v6: String::new(),
            proxy_route_enabled: false,
            proxy_ipv6: false,
            proxy_dns_hijack: true,
            proxy_fakeip_ping: true,
            proxy_bypass_type: "cgroup".into(),
            proxy_primary_gid: 0,
            proxy_so_mark: String::new(),
            proxy_bypass_gid: Vec::new(),
            proxy_bypass_uid: Vec::new(),
            proxy_bypass_cgroup: Vec::new(),
            proxy_lan_proxy: false,
            proxy_lan_interface: Vec::new(),
        }
    }
}

#[derive(Clone)]
struct AppState {
    pool: SqlitePool,
    data_key: Arc<[u8; 32]>,
    event_tx: broadcast::Sender<JobEvent>,
    settings: Arc<RwLock<RuntimeSettings>>,
    tunnel: Arc<RwLock<TunnelState>>,
    /// true 表示启用登录鉴权（设置了 WARPGEN_ADMIN_PASS）；false 为免登录模式
    auth_required: bool,
}

/// 运行中的隧道（warpgen-client 句柄）+ 展示信息。
#[derive(Default)]
struct TunnelState {
    handle: Option<client::ClientHandle>,
    config_name: Option<String>,
    started_at: Option<String>,
    /// ip-auto-route RAII guard（nftables + 策略路由），drop 时完整清理。
    iproute: Option<warpgen_iproute::Guard>,
}

/// 由面板设置构造 ip-auto-route 配置。
fn build_iproute_config(s: &RuntimeSettings) -> warpgen_iproute::Config {
    let port_of = |bind: &str| -> u16 {
        bind.trim()
            .rsplit_once(':')
            .and_then(|(_, p)| p.trim().parse().ok())
            .unwrap_or(0)
    };
    let trim_opt = |v: &str| -> Option<String> {
        let t = v.trim();
        (!t.is_empty()).then(|| t.to_string())
    };
    warpgen_iproute::Config {
        tproxy_port: port_of(&s.tunnel_tproxy_bind),
        ipv6: s.proxy_ipv6,
        dns_hijack: s.proxy_dns_hijack,
        dns_port: port_of(&s.tunnel_dns_hijack_bind),
        fakeip_v4: trim_opt(&s.tunnel_fakeip_range_v4),
        fakeip_v6: trim_opt(&s.tunnel_fakeip_range_v6),
        fakeip_ping: s.proxy_fakeip_ping,
        bypass_type: trim_opt(&s.proxy_bypass_type),
        bypass_gid: s.proxy_bypass_gid.clone(),
        bypass_uid: s.proxy_bypass_uid.clone(),
        bypass_cgroup: s.proxy_bypass_cgroup.clone(),
        cgroup_name: None,
        cgroup_id: None,
        primary_gid: (s.proxy_primary_gid != 0).then_some(s.proxy_primary_gid),
        mark: parse_so_mark(&s.proxy_so_mark),
        lan_proxy: s.proxy_lan_proxy,
        lan_interface: s.proxy_lan_interface.clone(),
        lan_bypass_ip: Vec::new(),
        lan_bypass_mac: Vec::new(),
        router_proxy: None,
    }
}

/// 解析面板 SO_MARK 输入：空 = None（用默认 255）；`0x` 前缀按十六进制，否则十进制。
fn parse_so_mark(s: &str) -> Option<u32> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(h, 16).ok()
    } else {
        t.parse::<u32>().ok()
    }
}

/// 面板保存设置时的代理配置校验。
fn validate_proxy_settings(s: &RuntimeSettings) -> Result<(), String> {
    match s.proxy_bypass_type.trim().to_ascii_lowercase().as_str() {
        "" | "cgroup" | "gid" | "mark" => {}
        other => return Err(format!("防回环类型 `{other}` 无效（可选 cgroup | gid | mark）")),
    }
    if s.tls_fragment {
        client::outbound::fragment::FragmentConfig::parse(&s.tls_fragment_length, &s.tls_fragment_interval)?;
    }
    if s.tunnel_fakeip_enabled {
        client::fakeip::FakeIpPool::new(
            Some(s.tunnel_fakeip_range_v4.trim()).filter(|v| !v.is_empty()),
            Some(s.tunnel_fakeip_range_v6.trim()).filter(|v| !v.is_empty()),
        )
        .map_err(|e| format!("Fake-IP 配置错误：{e}"))?;
    }
    if let Some(m) = parse_so_mark(&s.proxy_so_mark) {
        if m & 0xff == 0x80 {
            return Err(
                "SO_MARK 不得与劫持 fwmark 0x80（位窗 0x80/0xff）同值，否则进程自身流量会回环；留空使用默认 255，或选位窗外的值（如 0x100）"
                    .into(),
            );
        }
    } else if !s.proxy_so_mark.trim().is_empty() {
        return Err("SO_MARK 必须是十进制整数或 0x 开头的十六进制整数".into());
    }
    if s.proxy_route_enabled {
        if s.tunnel_tproxy_bind.trim().is_empty() {
            return Err("启用代理配置（ip-auto-route）需要先在路由配置页填写 tproxy 监听".into());
        }
        if s.proxy_dns_hijack && s.tunnel_dns_hijack_bind.trim().is_empty() {
            return Err("启用 53 端口 DNS 劫持需要先在路由配置页填写 DNS 劫持监听".into());
        }
        if s.proxy_lan_proxy && s.proxy_lan_interface.iter().all(|v| v.trim().is_empty()) {
            return Err("启用 LAN 劫持需要填写至少一个 LAN 入口网卡".into());
        }
    }
    Ok(())
}

fn now_str() -> String {
    chrono::Local::now().to_rfc3339()
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

fn sha256_hex(input: &[u8]) -> String {
    hex::encode(Sha256::digest(input))
}

/// 解析数据加密密钥：数据库优先；库里没有时兼容旧部署的环境变量，
/// 否则首次随机生成并写入 settings 表，使后续运行只需数据库文件。
async fn resolve_data_key(pool: &SqlitePool) -> anyhow::Result<[u8; 32]> {
    let from_db: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key = 'data_key'")
        .fetch_optional(pool)
        .await?;

    let key_hex = match from_db {
        Some(v) => v,
        None => {
            let generated = match std::env::var("WARPGEN_DATA_KEY") {
                Ok(v) => v,
                Err(_) => random_hex(32),
            };
            // 启动即校验，避免把坏密钥写进库
            let bytes = hex::decode(&generated)?;
            if bytes.len() != 32 {
                anyhow::bail!("data key must be 32 bytes (64 hex chars)");
            }
            sqlx::query("INSERT INTO settings(key, value) VALUES('data_key', ?)")
                .bind(&generated)
                .execute(pool)
                .await?;
            generated
        }
    };

    let bytes = hex::decode(&key_hex)?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("data key in database must be 32 bytes (64 hex chars)"))
}

fn encrypt_field(key: &[u8; 32], plaintext: &[u8]) -> anyhow::Result<String> {
    let cipher = <Aes256Gcm as aes_gcm::KeyInit>::new_from_slice(key)?;
    let nonce = Aes256Gcm::generate_nonce(&mut AeadOsRng);
    let ciphertext = cipher
        .encrypt(&nonce, Payload { msg: plaintext, aad: b"warpgen" })
        .map_err(|_| anyhow::anyhow!("encryption failed"))?;
    Ok(format!("{}:{}", hex::encode(nonce), hex::encode(ciphertext)))
}

fn decrypt_field(key: &[u8; 32], value: &str) -> anyhow::Result<Vec<u8>> {
    let (nonce, ciphertext) = value
        .split_once(':')
        .ok_or_else(|| anyhow::anyhow!("invalid encrypted field"))?;
    let nonce = hex::decode(nonce)?;
    let ciphertext = hex::decode(ciphertext)?;
    let cipher = <Aes256Gcm as aes_gcm::KeyInit>::new_from_slice(key)?;
    cipher
        .decrypt(
            aes_gcm::Nonce::from_slice(&nonce),
            Payload { msg: &ciphertext, aad: b"warpgen" },
        )
        .map_err(|_| anyhow::anyhow!("decryption failed"))
}

async fn load_settings(pool: &SqlitePool) -> anyhow::Result<RuntimeSettings> {
    let mut settings = RuntimeSettings::default();
    let rows = sqlx::query("SELECT key, value FROM settings").fetch_all(pool).await?;
    for row in rows {
        let key: String = row.try_get("key")?;
        let value: String = row.try_get("value")?;
        match key.as_str() {
            "proxy" => settings.proxy = serde_json::from_str(&value).ok(),
            "api_hosts" => {
                settings.api_hosts = serde_json::from_str(&value).unwrap_or(settings.api_hosts)
            }
            "scan_ports" => {
                settings.scan_ports = serde_json::from_str(&value).unwrap_or(settings.scan_ports)
            }
            "scan_concurrency" => {
                settings.scan_concurrency =
                    serde_json::from_str(&value).unwrap_or(settings.scan_concurrency)
            }
            "tls_fragment" => {
                settings.tls_fragment = serde_json::from_str(&value).unwrap_or(settings.tls_fragment)
            }
            "tls_fragment_length" => {
                settings.tls_fragment_length =
                    serde_json::from_str(&value).unwrap_or(settings.tls_fragment_length)
            }
            "tls_fragment_interval" => {
                settings.tls_fragment_interval =
                    serde_json::from_str(&value).unwrap_or(settings.tls_fragment_interval)
            }
            "tunnel_mixed_bind" => {
                settings.tunnel_mixed_bind =
                    serde_json::from_str(&value).unwrap_or(settings.tunnel_mixed_bind)
            }
            "tunnel_tproxy_bind" => {
                settings.tunnel_tproxy_bind =
                    serde_json::from_str(&value).unwrap_or(settings.tunnel_tproxy_bind)
            }
            "tunnel_outbound" => {
                settings.tunnel_outbound =
                    serde_json::from_str(&value).unwrap_or(settings.tunnel_outbound)
            }
            "tunnel_rules" => {
                settings.tunnel_rules = serde_json::from_str(&value).unwrap_or(settings.tunnel_rules)
            }
            "tunnel_dns_direct" => {
                settings.tunnel_dns_direct =
                    serde_json::from_str(&value).unwrap_or(settings.tunnel_dns_direct)
            }
            "tunnel_dns_warp" => {
                settings.tunnel_dns_warp =
                    serde_json::from_str(&value).unwrap_or(settings.tunnel_dns_warp)
            }
            "tunnel_dns_hijack_bind" => {
                settings.tunnel_dns_hijack_bind =
                    serde_json::from_str(&value).unwrap_or(settings.tunnel_dns_hijack_bind)
            }
            "tunnel_sniff" => {
                settings.tunnel_sniff = serde_json::from_str(&value).unwrap_or(settings.tunnel_sniff)
            }
            "tunnel_protocol" => {
                settings.tunnel_protocol =
                    serde_json::from_str(&value).unwrap_or(settings.tunnel_protocol)
            }
            "tunnel_endpoint" => {
                settings.tunnel_endpoint =
                    serde_json::from_str(&value).unwrap_or(settings.tunnel_endpoint)
            }
            "tunnel_masque_endpoints" => {
                settings.tunnel_masque_endpoints =
                    serde_json::from_str(&value).unwrap_or(settings.tunnel_masque_endpoints)
            }
            "tunnel_masque_auto" => {
                settings.tunnel_masque_auto =
                    serde_json::from_str(&value).unwrap_or(settings.tunnel_masque_auto)
            }
            "tunnel_masque_sni" => {
                settings.tunnel_masque_sni =
                    serde_json::from_str(&value).unwrap_or(settings.tunnel_masque_sni)
            }
            "tunnel_fakeip_enabled" => {
                settings.tunnel_fakeip_enabled =
                    serde_json::from_str(&value).unwrap_or(settings.tunnel_fakeip_enabled)
            }
            "tunnel_fakeip_range_v4" => {
                settings.tunnel_fakeip_range_v4 =
                    serde_json::from_str(&value).unwrap_or(settings.tunnel_fakeip_range_v4)
            }
            "tunnel_fakeip_range_v6" => {
                settings.tunnel_fakeip_range_v6 =
                    serde_json::from_str(&value).unwrap_or(settings.tunnel_fakeip_range_v6)
            }
            "proxy_route_enabled" => {
                settings.proxy_route_enabled =
                    serde_json::from_str(&value).unwrap_or(settings.proxy_route_enabled)
            }
            "proxy_ipv6" => {
                settings.proxy_ipv6 = serde_json::from_str(&value).unwrap_or(settings.proxy_ipv6)
            }
            "proxy_dns_hijack" => {
                settings.proxy_dns_hijack =
                    serde_json::from_str(&value).unwrap_or(settings.proxy_dns_hijack)
            }
            "proxy_fakeip_ping" => {
                settings.proxy_fakeip_ping =
                    serde_json::from_str(&value).unwrap_or(settings.proxy_fakeip_ping)
            }
            "proxy_bypass_type" => {
                settings.proxy_bypass_type =
                    serde_json::from_str(&value).unwrap_or(settings.proxy_bypass_type)
            }
            "proxy_primary_gid" => {
                settings.proxy_primary_gid =
                    serde_json::from_str(&value).unwrap_or(settings.proxy_primary_gid)
            }
            "proxy_so_mark" => {
                settings.proxy_so_mark =
                    serde_json::from_str(&value).unwrap_or(settings.proxy_so_mark)
            }
            "proxy_bypass_gid" => {
                settings.proxy_bypass_gid =
                    serde_json::from_str(&value).unwrap_or(settings.proxy_bypass_gid)
            }
            "proxy_bypass_uid" => {
                settings.proxy_bypass_uid =
                    serde_json::from_str(&value).unwrap_or(settings.proxy_bypass_uid)
            }
            "proxy_bypass_cgroup" => {
                settings.proxy_bypass_cgroup =
                    serde_json::from_str(&value).unwrap_or(settings.proxy_bypass_cgroup)
            }
            "proxy_lan_proxy" => {
                settings.proxy_lan_proxy =
                    serde_json::from_str(&value).unwrap_or(settings.proxy_lan_proxy)
            }
            "proxy_lan_interface" => {
                settings.proxy_lan_interface =
                    serde_json::from_str(&value).unwrap_or(settings.proxy_lan_interface)
            }
            "data_key" => {} // 加密密钥由 resolve_data_key 单独处理，不进 settings 内存结构
            _ => {}
        }
    }
    Ok(settings)
}

async fn save_settings(pool: &SqlitePool, settings: &RuntimeSettings) -> anyhow::Result<()> {
    let entries = [
        ("proxy", serde_json::to_string(&settings.proxy)?),
        ("api_hosts", serde_json::to_string(&settings.api_hosts)?),
        ("scan_ports", serde_json::to_string(&settings.scan_ports)?),
        (
            "scan_concurrency",
            serde_json::to_string(&settings.scan_concurrency)?,
        ),
        ("tls_fragment", serde_json::to_string(&settings.tls_fragment)?),
        (
            "tls_fragment_length",
            serde_json::to_string(&settings.tls_fragment_length)?,
        ),
        (
            "tls_fragment_interval",
            serde_json::to_string(&settings.tls_fragment_interval)?,
        ),
        (
            "tunnel_mixed_bind",
            serde_json::to_string(&settings.tunnel_mixed_bind)?,
        ),
        (
            "tunnel_tproxy_bind",
            serde_json::to_string(&settings.tunnel_tproxy_bind)?,
        ),
        (
            "tunnel_outbound",
            serde_json::to_string(&settings.tunnel_outbound)?,
        ),
        ("tunnel_rules", serde_json::to_string(&settings.tunnel_rules)?),
        (
            "tunnel_dns_direct",
            serde_json::to_string(&settings.tunnel_dns_direct)?,
        ),
        (
            "tunnel_dns_warp",
            serde_json::to_string(&settings.tunnel_dns_warp)?,
        ),
        (
            "tunnel_dns_hijack_bind",
            serde_json::to_string(&settings.tunnel_dns_hijack_bind)?,
        ),
        ("tunnel_sniff", serde_json::to_string(&settings.tunnel_sniff)?),
        (
            "tunnel_protocol",
            serde_json::to_string(&settings.tunnel_protocol)?,
        ),
        (
            "tunnel_endpoint",
            serde_json::to_string(&settings.tunnel_endpoint)?,
        ),
        (
            "tunnel_masque_endpoints",
            serde_json::to_string(&settings.tunnel_masque_endpoints)?,
        ),
        (
            "tunnel_masque_auto",
            serde_json::to_string(&settings.tunnel_masque_auto)?,
        ),
        (
            "tunnel_masque_sni",
            serde_json::to_string(&settings.tunnel_masque_sni)?,
        ),
        (
            "tunnel_fakeip_enabled",
            serde_json::to_string(&settings.tunnel_fakeip_enabled)?,
        ),
        (
            "tunnel_fakeip_range_v4",
            serde_json::to_string(&settings.tunnel_fakeip_range_v4)?,
        ),
        (
            "tunnel_fakeip_range_v6",
            serde_json::to_string(&settings.tunnel_fakeip_range_v6)?,
        ),
        (
            "proxy_route_enabled",
            serde_json::to_string(&settings.proxy_route_enabled)?,
        ),
        ("proxy_ipv6", serde_json::to_string(&settings.proxy_ipv6)?),
        (
            "proxy_dns_hijack",
            serde_json::to_string(&settings.proxy_dns_hijack)?,
        ),
        (
            "proxy_fakeip_ping",
            serde_json::to_string(&settings.proxy_fakeip_ping)?,
        ),
        (
            "proxy_bypass_type",
            serde_json::to_string(&settings.proxy_bypass_type)?,
        ),
        (
            "proxy_primary_gid",
            serde_json::to_string(&settings.proxy_primary_gid)?,
        ),
        (
            "proxy_so_mark",
            serde_json::to_string(&settings.proxy_so_mark)?,
        ),
        (
            "proxy_bypass_gid",
            serde_json::to_string(&settings.proxy_bypass_gid)?,
        ),
        (
            "proxy_bypass_uid",
            serde_json::to_string(&settings.proxy_bypass_uid)?,
        ),
        (
            "proxy_bypass_cgroup",
            serde_json::to_string(&settings.proxy_bypass_cgroup)?,
        ),
        (
            "proxy_lan_proxy",
            serde_json::to_string(&settings.proxy_lan_proxy)?,
        ),
        (
            "proxy_lan_interface",
            serde_json::to_string(&settings.proxy_lan_interface)?,
        ),
    ];
    for (key, value) in entries {
        sqlx::query(
            "INSERT INTO settings(key, value) VALUES(?, ?) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )
        .bind(key)
        .bind(value)
        .execute(pool)
        .await?;
    }
    Ok(())
}

/// 初始化管理员并返回是否启用鉴权。
/// 鉴权状态的唯一真相源是「users 表是否非空」：
/// - 库里已有用户 → 继续鉴权（即使本次未设 WARPGEN_ADMIN_PASS，也不会静默退回免登录）；
/// - 库里无用户且设置了 WARPGEN_ADMIN_PASS → 创建首启用户并启用鉴权；
/// - 库里无用户且未设密码 → 免登录模式。
async fn init_admin(pool: &SqlitePool) -> anyhow::Result<bool> {
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(pool)
        .await?;
    if count == 0 {
        if let Ok(password) = std::env::var("WARPGEN_ADMIN_PASS") {
            let username = std::env::var("WARPGEN_ADMIN_USER").unwrap_or_else(|_| "admin".into());
            let salt = SaltString::generate(&mut HashOsRng);
            let hash = Argon2::default()
                .hash_password(password.as_bytes(), &salt)?
                .to_string();
            sqlx::query("INSERT INTO users(username, password_hash, created_at) VALUES(?, ?, ?)")
                .bind(username)
                .bind(hash)
                .bind(now_str())
                .execute(pool)
                .await?;
        }
    }
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(pool)
        .await?;
    Ok(count > 0)
}

async fn insert_job(pool: &SqlitePool, id: &str, kind: &str) -> anyhow::Result<()> {
    sqlx::query("INSERT INTO jobs(id, kind, status, created_at) VALUES(?, ?, 'running', ?)")
        .bind(id)
        .bind(kind)
        .bind(now_str())
        .execute(pool)
        .await?;
    Ok(())
}

async fn finish_job(pool: &SqlitePool, id: &str, detail: &str) -> anyhow::Result<()> {
    sqlx::query("UPDATE jobs SET status = 'done', detail = ? WHERE id = ?")
        .bind(detail)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

async fn fail_job(pool: &SqlitePool, id: &str, detail: &str) -> anyhow::Result<()> {
    sqlx::query("UPDATE jobs SET status = 'failed', detail = ? WHERE id = ?")
        .bind(detail)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

fn broadcast_event(tx: &broadcast::Sender<JobEvent>, job_id: &str, event: &str, data: serde_json::Value) {
    let _ = tx.send(JobEvent {
        job_id: job_id.to_string(),
        event: event.to_string(),
        data,
    });
}

async fn auth_middleware(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    // 免登录模式：所有 API 直接放行
    if !state.auth_required {
        return next.run(req).await;
    }
    if !path.starts_with("/api/") || path == "/api/login" {
        return next.run(req).await;
    }
    let cookie = req
        .headers()
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let token = cookie
        .split(';')
        .find_map(|part| part.trim().strip_prefix("warpgen_session="))
        .unwrap_or("");
    if token.is_empty() {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "unauthorized"}))).into_response();
    }
    let token_hash = sha256_hex(token.as_bytes());
    let valid: Option<i64> = sqlx::query_scalar("SELECT expires_at FROM sessions WHERE token_hash = ?")
        .bind(&token_hash)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    match valid {
        Some(expires) if expires > chrono::Utc::now().timestamp() => next.run(req).await,
        _ => (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "unauthorized"}))).into_response(),
    }
}

/// 公开端点：告诉前端当前是否需要登录。
async fn auth_mode(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "auth_required": state.auth_required,
        // ip-auto-route（nftables tproxy）仅 Linux 支持；非 Linux 前端隐藏「代理配置」页。
        "proxy_route_supported": cfg!(any(target_os = "linux", target_os = "android")),
    }))
}

#[derive(Debug, Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

async fn login(State(state): State<AppState>, Json(body): Json<LoginRequest>) -> Response {
    let hash: Option<String> = match sqlx::query_scalar("SELECT password_hash FROM users WHERE username = ?")
        .bind(&body.username)
        .fetch_optional(&state.pool)
        .await
    {
        Ok(v) => v,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let Some(stored) = hash else {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "bad credentials"}))).into_response();
    };
    let parsed: PasswordHash<'_> = match PasswordHash::new(&stored) {
        Ok(v) => v,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if Argon2::default()
        .verify_password(body.password.as_bytes(), &parsed)
        .is_err()
    {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "bad credentials"}))).into_response();
    }

    let token = random_hex(32);
    let token_hash = sha256_hex(token.as_bytes());
    let expires = chrono::Utc::now().timestamp() + 86400;
    if sqlx::query("INSERT INTO sessions(token_hash, user_id, expires_at) VALUES(?, 1, ?)")
        .bind(&token_hash)
        .bind(expires)
        .execute(&state.pool)
        .await
        .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    let secure = std::env::var("WARPGEN_SECURE_COOKIE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let cookie = format!(
        "warpgen_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400{}",
        if secure { "; Secure" } else { "" }
    );
    let mut headers = HeaderMap::new();
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        headers.insert(header::SET_COOKIE, value);
    }
    (headers, Json(serde_json::json!({"ok": true}))).into_response()
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(token) = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|c| c.split(';').find_map(|p| p.trim().strip_prefix("warpgen_session=")))
    {
        let token_hash = sha256_hex(token.as_bytes());
        let _ = sqlx::query("DELETE FROM sessions WHERE token_hash = ?")
            .bind(&token_hash)
            .execute(&state.pool)
            .await;
    }
    let mut response_headers = HeaderMap::new();
    if let Ok(value) = HeaderValue::from_str("warpgen_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0") {
        response_headers.insert(header::SET_COOKIE, value);
    }
    (response_headers, Json(serde_json::json!({"ok": true}))).into_response()
}

#[derive(Debug, Deserialize)]
struct GenerateRequest {
    #[serde(default)]
    name: Option<String>,
}

async fn generate(State(state): State<AppState>, Json(body): Json<GenerateRequest>) -> Response {
    // 只允许保留一份配置：已有配置时拒绝（需先删除）。
    match sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM configs")
        .fetch_one(&state.pool)
        .await
    {
        Ok(n) if n > 0 => {
            return (StatusCode::CONFLICT, "已存在 WARP 配置，请先删除后再生成").into_response();
        }
        Ok(_) => {}
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
    let job_id = random_hex(16);
    if insert_job(&state.pool, &job_id, "generate").await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let settings = state.settings.read().await.clone();
    let pool = state.pool.clone();
    let key = state.data_key.clone();
    let tx = state.event_tx.clone();
    let task_job_id = job_id.clone();
    let name = body
        .name
        .unwrap_or_else(|| format!("warp-{}", chrono::Local::now().format("%Y%m%d-%H%M%S")));

    tokio::spawn(async move {
        let options = RegisterOptions {
            proxy: settings.proxy.filter(|s| !s.is_empty()),
            api_hosts: settings.api_hosts,
        };
        // 两份配置来自两台设备：Cloudflare 一台设备 enroll 后 tunnel_type 会切换，
        // WG / MASQUE 不能在同一设备上并存。
        let result = async {
            let identity = register(&options).await?;
            let wg_json = identity.to_singbox()?;
            let wg_text = serde_json::to_string_pretty(&wg_json)?;

            // WG 侧加密字段。
            let private_enc = encrypt_field(&key, identity.private_key.as_bytes()).unwrap_or_default();
            let token_enc = encrypt_field(&key, identity.token.as_bytes()).unwrap_or_default();
            let license_enc = encrypt_field(&key, identity.license.as_bytes()).unwrap_or_default();

            // MASQUE 设备：注册 + enroll 换 P-256 密钥。
            let masque = warpgen_core::register_masque(&options).await?;
            let masque_json = masque.to_singbox();
            let masque_text = serde_json::to_string_pretty(&masque_json)?;
            let masque_key_enc = encrypt_field(&key, masque.private_key.as_bytes()).unwrap_or_default();
            let masque_token_enc = encrypt_field(&key, masque.token.as_bytes()).unwrap_or_default();
            let masque_license_enc = encrypt_field(&key, masque.license.as_bytes()).unwrap_or_default();

            sqlx::query(
                "INSERT INTO configs(name, singbox_json, private_key_enc, token_enc, license_enc, endpoint, masque_json, masque_key_enc, masque_token_enc, masque_license_enc, created_at) \
                 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&name)
            .bind(&wg_text)
            .bind(&private_enc)
            .bind(&token_enc)
            .bind(&license_enc)
            .bind(&identity.endpoint)
            .bind(&masque_text)
            .bind(&masque_key_enc)
            .bind(&masque_token_enc)
            .bind(&masque_license_enc)
            .bind(now_str())
            .execute(&pool)
            .await?;
            Ok::<(), anyhow::Error>(())
        }.await;

        match result {
            Ok(()) => {
                let _ = finish_job(&pool, &task_job_id, "generated").await;
                broadcast_event(&tx, &task_job_id, "done", serde_json::json!({"ok": true}));
            }
            Err(e) => {
                let _ = fail_job(&pool, &task_job_id, &format!("{e:#}")).await;
                broadcast_event(&tx, &task_job_id, "error", serde_json::json!({"error": format!("{e:#}")}));
            }
        }
    });

    Json(serde_json::json!({"job_id": job_id})).into_response()
}

async fn list_configs(State(state): State<AppState>) -> Response {
    let rows = match sqlx::query(
        "SELECT id, name, endpoint, created_at, masque_json != '' AS has_masque FROM configs ORDER BY id DESC LIMIT 100",
    )
    .fetch_all(&state.pool)
    .await
    {
        Ok(rows) => rows,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let mut items = Vec::new();
    for row in rows {
        items.push(serde_json::json!({
            "id": row.try_get::<i64, _>("id").unwrap_or(0),
            "name": row.try_get::<String, _>("name").unwrap_or_default(),
            "endpoint": row.try_get::<String, _>("endpoint").unwrap_or_default(),
            "created_at": row.try_get::<String, _>("created_at").unwrap_or_default(),
            "has_masque": row.try_get::<bool, _>("has_masque").unwrap_or(false),
        }));
    }
    Json(serde_json::json!(items)).into_response()
}

#[derive(Debug, Deserialize)]
struct DownloadQuery {
    /// `wg`（默认）下载 wireguard 配置，`masque` 下载 MASQUE 配置。
    #[serde(default)]
    r#type: Option<String>,
}

async fn download_config(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Query(q): Query<DownloadQuery>,
) -> Response {
    let column = match q.r#type.as_deref().unwrap_or("wg") {
        "wg" | "wireguard" | "" => "singbox_json",
        "masque" => "masque_json",
        _ => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid type"}))).into_response();
        }
    };
    let text: Option<String> =
        sqlx::query_scalar::<_, String>(&format!("SELECT {column} FROM configs WHERE id = ?"))
            .bind(id)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten()
            .filter(|s| !s.is_empty());
    let filename = match column {
        "masque_json" => "warp-masque-singbox.json",
        _ => "warp-singbox.json",
    };
    match text {
        Some(text) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::CONTENT_DISPOSITION, &format!("attachment; filename={filename}")),
            ],
            text,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn delete_config(State(state): State<AppState>, Path(id): Path<i64>) -> Response {
    if state.tunnel.read().await.handle.is_some() {
        return (StatusCode::CONFLICT, "隧道运行中，请先停止隧道再删除配置").into_response();
    }
    // 配置删除后，auto-resume 记录的 config id 也随之失效。
    let _ = clear_tunnel_last(&state.pool).await;
    match sqlx::query("DELETE FROM configs WHERE id = ?")
        .bind(id)
        .execute(&state.pool)
        .await
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// 最新一份配置：握手探测用的身份，以及数据验证建隧道用的完整 WARP 配置（sing-box JSON）。
async fn latest_scan_target(
    pool: &SqlitePool,
    key: &[u8; 32],
) -> anyhow::Result<(ProbeIdentity, serde_json::Value)> {
    let row = sqlx::query("SELECT singbox_json, private_key_enc FROM configs ORDER BY id DESC LIMIT 1")
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| anyhow::anyhow!("no config available; generate one first"))?;
    let mut json: serde_json::Value = serde_json::from_str(&row.try_get::<String, _>("singbox_json")?)?;
    let private_enc: String = row.try_get("private_key_enc")?;
    let private_b64 = String::from_utf8(decrypt_field(key, &private_enc)?)?;
    let peer = json["peer_public_key"].as_str().unwrap_or_default();
    let reserved: Vec<u8> = serde_json::from_value(json["reserved"].clone()).unwrap_or_default();
    let identity = ProbeIdentity::from_parts(&private_b64, peer, &reserved)?;
    // 数据验证直接用这份 JSON 建隧道，确保私钥字段在里面。
    if let Some(obj) = json.as_object_mut() {
        obj.insert("private_key".to_string(), serde_json::json!(private_b64));
    }
    Ok((identity, json))
}

/// 数据验证：用候选端点建一条真实 WARP 隧道，经隧道向 1.1.1.1 发一个 HTTP 请求，
/// 收到 HTTP 响应才算数据面可用。握手有应答只说明 UDP 通，不说明数据能走。
fn make_verifier(warp: serde_json::Value) -> Verifier {
    Arc::new(move |addr, data_timeout| {
        let mut cfg_json = warp.clone();
        Box::pin(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Some(obj) = cfg_json.as_object_mut() {
                obj.insert("server".to_string(), serde_json::json!(addr.ip().to_string()));
                obj.insert("server_port".to_string(), serde_json::json!(addr.port()));
            }
            let Ok(cfg) = warpgen_wg::WgConfig::from_singbox(&cfg_json) else {
                return false;
            };
            // 握手最多再给 5 秒（候选刚有过应答），请求按 data_timeout。
            let overall = Duration::from_secs(5) + data_timeout;
            let attempt = async {
                let wg = warpgen_wg::WgOutbound::new(&cfg).await.ok()?;
                let mut stream = wg
                    .dial_tcp(std::net::SocketAddr::from(([1, 1, 1, 1], 80)))
                    .await
                    .ok()?;
                stream
                    .write_all(b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n")
                    .await
                    .ok()?;
                let mut head = [0u8; 8];
                let mut got = 0;
                while got < 5 {
                    let n = stream.read(&mut head[got..]).await.ok()?;
                    if n == 0 {
                        break;
                    }
                    got += n;
                }
                (got >= 5 && &head[..5] == b"HTTP/").then_some(())
            };
            // WgOutbound 随 attempt 结束被 drop，其后台 task 会随之退出。
            matches!(tokio::time::timeout(overall, attempt).await, Ok(Some(())))
        })
    })
}

async fn scan_endpoints(State(state): State<AppState>) -> Response {
    let (identity, warp_json) = match latest_scan_target(&state.pool, &state.data_key).await {
        Ok(v) => v,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": format!("{e:#}")}))).into_response();
        }
    };
    let job_id = random_hex(16);
    if insert_job(&state.pool, &job_id, "scan").await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let settings = state.settings.read().await.clone();
    let options = SearchOptions {
        ports: settings.scan_ports.clone(),
        concurrency: settings.scan_concurrency.clamp(1, 256),
        ..SearchOptions::default()
    };
    let verifier = make_verifier(warp_json);
    // 新一轮扫描前清掉旧结果：否则以前扫到、现在已失效的端点会一直留在列表里。
    let _ = sqlx::query("DELETE FROM endpoints").execute(&state.pool).await;
    let pool = state.pool.clone();
    let event_tx = state.event_tx.clone();
    let event_tx_task = event_tx.clone();
    let job_id_forward = job_id.clone();
    let pool_forward = pool.clone();
    let job_id_task = job_id.clone();
    let pool_task = pool.clone();

    let (tx, mut rx) = mpsc::channel(2048);
    let handle = tokio::spawn(async move {
        if let Err(e) = run_search(identity, options, Some(verifier), tx).await {
            let _ = fail_job(&pool_task, &job_id_task, &format!("{e:#}")).await;
            broadcast_event(&event_tx_task, &job_id_task, "error", serde_json::json!({"error": format!("{e:#}")}));
        } else {
            let _ = finish_job(&pool_task, &job_id_task, "scan complete").await;
        }
    });

    tokio::spawn(async move {
        while let Some(event) = rx.recv().await {
            let name = match &event {
                ScanEvent::Started { .. } => "started",
                ScanEvent::Progress { .. } => "progress",
                ScanEvent::Stage { .. } => "stage",
                ScanEvent::Log { .. } => "log",
                ScanEvent::Found { .. } => "found",
                ScanEvent::Finished { .. } => "finished",
                ScanEvent::Error { .. } => "error",
            };
            if let ScanEvent::Found { host, port, rtt_ms, .. } = &event {
                let _ = sqlx::query(
                    "INSERT INTO endpoints(host, port, rtt_ms, last_seen) VALUES(?, ?, ?, ?) \
                     ON CONFLICT(host, port) DO UPDATE SET rtt_ms = excluded.rtt_ms, last_seen = excluded.last_seen",
                )
                .bind(host)
                .bind(*port as i64)
                .bind(*rtt_ms as i64)
                .bind(now_str())
                .execute(&pool_forward)
                .await;
            }
            broadcast_event(
                &event_tx,
                &job_id_forward,
                name,
                serde_json::to_value(&event).unwrap_or_default(),
            );
        }
        let _ = handle.await;
    });

    Json(serde_json::json!({"job_id": job_id})).into_response()
}

async fn list_endpoints(State(state): State<AppState>) -> Response {
    let rows = match sqlx::query(
        "SELECT host, port, rtt_ms, last_seen FROM endpoints ORDER BY rtt_ms ASC LIMIT 50",
    )
    .fetch_all(&state.pool)
    .await
    {
        Ok(rows) => rows,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let mut items = Vec::new();
    for row in rows {
        items.push(serde_json::json!({
            "host": row.try_get::<String, _>("host").unwrap_or_default(),
            "port": row.try_get::<i64, _>("port").unwrap_or(0),
            "rtt_ms": row.try_get::<i64, _>("rtt_ms").unwrap_or(0),
            "last_seen": row.try_get::<String, _>("last_seen").unwrap_or_default(),
        }));
    }
    Json(serde_json::json!(items)).into_response()
}

async fn events(
    State(state): State<AppState>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, std::convert::Infallible>>> {
    let rx = state.event_tx.subscribe();
    let stream = unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(event) => {
                    let data = serde_json::to_string(&event).unwrap_or_default();
                    let item = Ok(Event::default().event("job").data(data));
                    return Some((item, rx));
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

async fn get_settings(State(state): State<AppState>) -> Response {
    let settings = state.settings.read().await;
    Json(serde_json::json!({
        "proxy": settings.proxy,
        "api_hosts": settings.api_hosts,
        "scan_ports": settings.scan_ports,
        "scan_concurrency": settings.scan_concurrency,
        "tls_fragment": settings.tls_fragment,
        "tls_fragment_length": settings.tls_fragment_length,
        "tls_fragment_interval": settings.tls_fragment_interval,
        "tunnel_mixed_bind": settings.tunnel_mixed_bind,
        "tunnel_tproxy_bind": settings.tunnel_tproxy_bind,
        "tunnel_outbound": settings.tunnel_outbound,
        "tunnel_rules": settings.tunnel_rules,
        "tunnel_dns_direct": settings.tunnel_dns_direct,
        "tunnel_dns_warp": settings.tunnel_dns_warp,
        "tunnel_dns_hijack_bind": settings.tunnel_dns_hijack_bind,
        "tunnel_sniff": settings.tunnel_sniff,
        "tunnel_protocol": settings.tunnel_protocol,
        "tunnel_endpoint": settings.tunnel_endpoint,
        "tunnel_masque_endpoints": settings.tunnel_masque_endpoints,
        "tunnel_masque_sni": settings.tunnel_masque_sni,
        "tunnel_masque_auto": settings.tunnel_masque_auto,
        "tunnel_fakeip_enabled": settings.tunnel_fakeip_enabled,
        "tunnel_fakeip_range_v4": settings.tunnel_fakeip_range_v4,
        "tunnel_fakeip_range_v6": settings.tunnel_fakeip_range_v6,
        "proxy_route_enabled": settings.proxy_route_enabled,
        "proxy_ipv6": settings.proxy_ipv6,
        "proxy_dns_hijack": settings.proxy_dns_hijack,
        "proxy_fakeip_ping": settings.proxy_fakeip_ping,
        "proxy_bypass_type": settings.proxy_bypass_type,
        "proxy_primary_gid": settings.proxy_primary_gid,
        "proxy_so_mark": settings.proxy_so_mark,
        "proxy_bypass_gid": settings.proxy_bypass_gid,
        "proxy_bypass_uid": settings.proxy_bypass_uid,
        "proxy_bypass_cgroup": settings.proxy_bypass_cgroup,
        "proxy_lan_proxy": settings.proxy_lan_proxy,
        "proxy_lan_interface": settings.proxy_lan_interface,
    }))
    .into_response()
}

async fn update_settings(
    State(state): State<AppState>,
    Json(body): Json<RuntimeSettings>,
) -> Response {
    if client::outbound::warp::TunnelProtocol::parse(&body.tunnel_protocol).is_err() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid tunnel_protocol"}))).into_response();
    }
    if body.scan_ports.contains(&0) {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid port"}))).into_response();
    }
    // 代理配置校验。
    if let Err(e) = validate_proxy_settings(&body) {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e}))).into_response();
    }
    let mut settings = state.settings.write().await;
    *settings = body.clone();
    if save_settings(&state.pool, &body).await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    Json(serde_json::json!({"ok": true})).into_response()
}

// ── 隧道（warpgen-client 运行时）─────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct TunnelStartRequest {
    config_id: i64,
    /// Optional `host:port` from the scanned endpoints; overrides the config's server.
    #[serde(default)]
    server: Option<String>,
}

/// 「上次运行的隧道」持久化：进程重启（含 systemd 自启动）后据此自动恢复。
/// 写在 settings 表（tunnel_last_config_id / tunnel_last_server），
/// 启动隧道时落库，手动停止时清除。
async fn save_tunnel_last(pool: &SqlitePool, config_id: i64, server: Option<&str>) -> anyhow::Result<()> {
    for (key, value) in [
        ("tunnel_last_config_id", config_id.to_string()),
        ("tunnel_last_server", server.unwrap_or("").to_string()),
    ] {
        sqlx::query(
            "INSERT INTO settings(key, value) VALUES(?, ?) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )
        .bind(key)
        .bind(value)
        .execute(pool)
        .await?;
    }
    Ok(())
}

async fn clear_tunnel_last(pool: &SqlitePool) -> anyhow::Result<()> {
    sqlx::query("DELETE FROM settings WHERE key IN ('tunnel_last_config_id', 'tunnel_last_server')")
        .execute(pool)
        .await?;
    Ok(())
}

async fn load_tunnel_last(pool: &SqlitePool) -> anyhow::Result<Option<(i64, Option<String>)>> {
    let id: Option<String> =
        sqlx::query_scalar("SELECT value FROM settings WHERE key = 'tunnel_last_config_id'")
            .fetch_optional(pool)
            .await?;
    let Some(config_id) = id.and_then(|v| v.parse::<i64>().ok()) else {
        return Ok(None);
    };
    let server: Option<String> =
        sqlx::query_scalar::<_, String>("SELECT value FROM settings WHERE key = 'tunnel_last_server'")
            .fetch_optional(pool)
            .await?
            .filter(|s| !s.is_empty());
    Ok(Some((config_id, server)))
}

/// 启动隧道的共享实现：面板 API 与进程启动时的自动恢复共用。
async fn start_tunnel_core(
    state: &AppState,
    config_id: i64,
    server: Option<String>,
) -> Result<(), (StatusCode, String)> {
    let mut st = state.tunnel.write().await;
    if st.handle.is_some() {
        return Err((StatusCode::CONFLICT, "tunnel already running".to_string()));
    }
    let settings_pre = state.settings.read().await.clone();
    let protocol = client::outbound::warp::TunnelProtocol::parse(&settings_pre.tunnel_protocol)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    // wireguard 用 singbox_json，masque 用 masque_json（生成时两份并存）。
    let json_column = match protocol {
        client::outbound::warp::TunnelProtocol::WireGuard => "singbox_json",
        client::outbound::warp::TunnelProtocol::Masque => "masque_json",
    };
    let row = sqlx::query(&format!(
        "SELECT name, {json_column} AS tunnel_json FROM configs WHERE id = ?"
    ))
    .bind(config_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let Some((name, tunnel_json)) = row.map(|r| (
        r.try_get::<String, _>("name").unwrap_or_default(),
        r.try_get::<String, _>("tunnel_json").unwrap_or_default(),
    )) else {
        return Err((StatusCode::NOT_FOUND, "config not found".to_string()));
    };
    if tunnel_json.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("config has no {} payload", protocol.as_str()),
        ));
    }
    let mut warp: serde_json::Value = serde_json::from_str(&tunnel_json)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("bad config: {e}")))?;

    // 若选了扫描端点，覆盖 WARP 配置的 server/server_port（保留私钥与 reserved 不变）。
    // 仅对 wireguard 生效：扫描端点来自 WireGuard 握手探测（2408/500/1701/4500），
    // masque 走 QUIC over UDP 443 + 固定域名端点，套用这些端口会导致握手超时，
    // 因此 masque 始终使用配置里的默认域名端点，忽略面板选中的扫描端点。
    if matches!(protocol, client::outbound::warp::TunnelProtocol::WireGuard) {
        // 开了「自动选择」且没手选端点：用最近一次扫描里延迟最低的端点
        // （启动时不重新扫描，WireGuard 全量扫描耗时太长；要刷新请先在面板点扫描）。
        let auto_pick: Option<String> = if settings_pre.tunnel_masque_auto
            && server.as_deref().map_or(true, |s| s.is_empty())
        {
            sqlx::query("SELECT host, port FROM endpoints ORDER BY rtt_ms ASC LIMIT 1")
                .fetch_optional(&state.pool)
                .await
                .ok()
                .flatten()
                .map(|r| {
                    let host = r.try_get::<String, _>("host").unwrap_or_default();
                    let port = r.try_get::<i64, _>("port").unwrap_or(2408);
                    if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
                })
        } else {
            None
        };
        if let Some(ep) = &auto_pick {
            tracing::info!("wireguard auto-select: using fastest scanned endpoint {ep}");
        }
        let server_eff = server.clone().or(auto_pick);
        if let Some(server) = server_eff.as_deref().filter(|s| !s.is_empty()) {
            let (host, port) = warpgen_core::split_endpoint(server);
            if let Some(obj) = warp.as_object_mut() {
                obj.insert("server".to_string(), serde_json::json!(host));
                obj.insert("server_port".to_string(), serde_json::json!(port));
            }
        }
    }

    // masque：候选端点（IPv4 / IPv6 / 域名，按序尝试）与 SNI 覆盖。
    if matches!(protocol, client::outbound::warp::TunnelProtocol::Masque) {
        let s = state.settings.read().await;
        let eps: Vec<String> = s
            .tunnel_masque_endpoints
            .split(|c: char| c == ',' || c == '\n' || c == ';')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect();
        let sni = s.tunnel_masque_sni.trim().to_string();
        drop(s);
        if let Some(obj) = warp.as_object_mut() {
            if !eps.is_empty() {
                obj.insert("endpoints".to_string(), serde_json::json!(eps));
            }
            if !sni.is_empty() {
                obj.insert(
                    "tls".to_string(),
                    serde_json::json!({"enabled": true, "server_name": sni}),
                );
            }
        }
    }

    let settings = state.settings.read().await.clone();
    let mut cfg = client::ClientConfig {
        warp: Some(warp),
        tunnel_protocol: Some(protocol.as_str().to_string()),
        mixed_bind: Some(settings.tunnel_mixed_bind.clone()).filter(|s| !s.is_empty()),
        tproxy_bind: Some(settings.tunnel_tproxy_bind.clone()).filter(|s| !s.is_empty()),
        outbound: Some(settings.tunnel_outbound.clone()),
        rules: settings.tunnel_rules.clone(),
        dns_direct: settings.tunnel_dns_direct.clone(),
        dns_warp: settings.tunnel_dns_warp.clone(),
        dns_hijack_bind: Some(settings.tunnel_dns_hijack_bind.clone()).filter(|s| !s.is_empty()),
        sniff: settings.tunnel_sniff,
        tls_fragment: settings.tls_fragment,
        tls_fragment_length: Some(settings.tls_fragment_length.clone()).filter(|s| !s.trim().is_empty()),
        tls_fragment_interval: Some(settings.tls_fragment_interval.clone()).filter(|s| !s.trim().is_empty()),
        fakeip_enable: settings.tunnel_fakeip_enabled,
        fakeip_range_v4: Some(settings.tunnel_fakeip_range_v4.clone()).filter(|s| !s.trim().is_empty()),
        fakeip_range_v6: Some(settings.tunnel_fakeip_range_v6.clone()).filter(|s| !s.trim().is_empty()),
        base_dir: None,
    };

    // ip-auto-route 防回环 bypass-type=gid：必须在任何 socket 创建前固定 egid。
    if settings.proxy_route_enabled {
        let iproute_cfg = build_iproute_config(&settings);
        warpgen_iproute::early_prepare(&iproute_cfg)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("ip-auto-route 前置准备失败: {e:#}")))?;
        // 进程出站统一 SO_MARK（参考 ant sockopt）：mark 防回环必需；cgroup/gid
        // 下无害（默认 255 在劫持 fwmark 位窗外），兜底 apply 时降级 mark。
        // 必须先于任何出站 socket 创建（隧道 / DNS / direct 都在 start 里建）。
        let so_mark = warpgen_iproute::resolve_so_mark(&iproute_cfg)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("ip-auto-route 配置错误: {e:#}")))?;
        client::sockopt::set_fwmark(so_mark);
    }

    // masque 自动测速：必须在 set_fwmark 之后（探测 socket 同样要打标防回环）。
    if settings.tunnel_masque_auto
        && matches!(protocol, client::outbound::warp::TunnelProtocol::Masque)
    {
        if let Some(w) = cfg.warp.as_mut() {
            if let Err(e) = masque_auto::auto_select(w, client::sockopt::fwmark_nonzero()).await {
                tracing::warn!("masque auto-select failed: {e:#}");
            }
        }
    }

    match client::start(cfg).await {
        Ok(handle) => {
            // 监听就绪后再装防火墙/策略路由；失败回滚整个启动（tproxy 没有规则可独立工作）。
            if settings.proxy_route_enabled {
                let iproute_cfg = build_iproute_config(&settings);
                match warpgen_iproute::apply(&iproute_cfg) {
                    Ok(guard) => st.iproute = Some(guard),
                    Err(e) => {
                        handle.stop().await;
                        return Err((
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("ip-auto-route 应用失败: {e:#}"),
                        ));
                    }
                }
            }
            st.handle = Some(handle);
            st.config_name = Some(name);
            st.started_at = Some(now_str());
            // 记录「上次运行的隧道」，供进程重启后自动恢复。
            save_tunnel_last(&state.pool, config_id, server.as_deref())
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")))?;
            Ok(())
        }
        Err(e) => Err((StatusCode::BAD_REQUEST, format!("{e:#}"))),
    }
}

#[derive(Deserialize)]
struct MasqueScanRequest {
    config_id: i64,
    /// true = 全量（4 个 IP × 7 个端口）；默认快速（4 个 IP:443 + IPv6）。
    #[serde(default)]
    full: bool,
}

/// 手动扫描：测每个候选 MASQUE 端点 / SNI 能否真实建立 CONNECT-IP，返回耗时。
/// 不改动任何设置，也不影响正在运行的隧道。
async fn masque_scan(
    State(state): State<AppState>,
    Json(body): Json<MasqueScanRequest>,
) -> Response {
    let bad = |code: StatusCode, msg: String| {
        (code, Json(serde_json::json!({"error": msg}))).into_response()
    };
    let json_text: Option<String> =
        match sqlx::query_scalar("SELECT masque_json FROM configs WHERE id = ?")
            .bind(body.config_id)
            .fetch_optional(&state.pool)
            .await
        {
            Ok(v) => v,
            Err(e) => return bad(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };
    let Some(json_text) = json_text.filter(|t| !t.is_empty()) else {
        return bad(StatusCode::BAD_REQUEST, "config has no masque payload".into());
    };
    let warp: serde_json::Value = match serde_json::from_str(&json_text) {
        Ok(v) => v,
        Err(e) => return bad(StatusCode::BAD_REQUEST, format!("bad config: {e}")),
    };
    let mut cfg = match warpgen_masque::MasqueConfig::from_singbox(&warp) {
        Ok(c) => c,
        Err(e) => return bad(StatusCode::BAD_REQUEST, format!("{e:#}")),
    };
    cfg.so_mark = client::sockopt::fwmark_nonzero();

    let settings = state.settings.read().await.clone();
    let user_eps: Vec<String> = settings
        .tunnel_masque_endpoints
        .split(|c: char| c == ',' || c == '\n' || c == ';')
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect();
    let mut candidates = user_eps;
    candidates.extend(if body.full {
        masque_auto::full_endpoints()
    } else {
        masque_auto::quick_endpoints()
    });
    let sni = Some(settings.tunnel_masque_sni.trim().to_string()).filter(|s| !s.is_empty());
    let report = masque_auto::scan(&cfg, candidates, sni, Vec::new()).await;
    Json(report).into_response()
}

async fn tunnel_start(
    State(state): State<AppState>,
    Json(body): Json<TunnelStartRequest>,
) -> Response {
    match start_tunnel_core(&state, body.config_id, body.server).await {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err((code, msg)) => (code, Json(serde_json::json!({"error": msg}))).into_response(),
    }
}

async fn tunnel_stop(State(state): State<AppState>) -> Response {
    let mut st = state.tunnel.write().await;
    // 先摘掉 ip-auto-route guard（drop 即清理 nftables/策略路由/sysctl），再停隧道。
    if let Some(guard) = st.iproute.take() {
        drop(guard);
    }
    if let Some(handle) = st.handle.take() {
        handle.stop().await;
    }
    st.config_name = None;
    st.started_at = None;
    // 手动停止后不再自动恢复。
    let _ = clear_tunnel_last(&state.pool).await;
    Json(serde_json::json!({"ok": true})).into_response()
}

async fn tunnel_status(State(state): State<AppState>) -> Response {
    let st = state.tunnel.read().await;
    let policy = match &st.handle {
        Some(h) => h.default_policy().as_str().to_string(),
        None => state.settings.read().await.tunnel_outbound.clone(),
    };
    Json(serde_json::json!({
        "running": st.handle.is_some(),
        "config_name": st.config_name,
        "started_at": st.started_at,
        "policy": policy,
        "proxy_route": st.iproute.is_some() && st.handle.is_some(),
    }))
    .into_response()
}

/// 面板 HTML 作为 Rust 字符串常量编译进二进制，运行期不依赖任何外部静态目录。
async fn index_html() -> axum::response::Html<&'static str> {
    axum::response::Html(index_html_const::INDEX_HTML)
}

/// `warpgen ruleset-convert -i <输入> [-o <输出>]`
///
/// 把文本规则集编译为 `.frs` 二进制（FST + 区间树，mmap 零拷贝加载）。
/// 输入格式按内容自动探测（与路由器 `RULE-SET` 加载逻辑一致）：
/// sing-box JSON（`{` 开头）/ mihomo YAML（含 `payload:`）/ key:value 文本。
/// `-o` 缺省时输出为输入路径替换扩展名为 `.frs`。
fn ruleset_convert(args: &[String]) -> anyhow::Result<()> {
    let mut input: Option<&str> = None;
    let mut output: Option<String> = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-i" | "--input" => {
                input = Some(it.next().ok_or_else(|| anyhow::anyhow!("-i 缺少参数值"))?)
            }
            "-o" | "--output" => {
                output = Some(it.next().ok_or_else(|| anyhow::anyhow!("-o 缺少参数值"))?.into())
            }
            "-h" | "--help" => {
                println!("用法: warpgen ruleset-convert -i <输入.yaml|json|txt> [-o <输出.frs>]");
                return Ok(());
            }
            other => anyhow::bail!("未知参数 `{other}`，用法: warpgen ruleset-convert -i <输入> [-o <输出>]"),
        }
    }
    let input = input.ok_or_else(|| anyhow::anyhow!("缺少 -i <输入文件>"))?;

    let text = std::fs::read_to_string(input)?;
    let trimmed = text.trim_start();
    let compiled = if trimmed.starts_with('{') {
        frsp::compiler::CompiledRuleSet::from_singbox_json(&text)?
    } else if text.contains("payload:") {
        frsp::compiler::CompiledRuleSet::from_mihomo_yaml(&text, None)?
    } else {
        frsp::compiler::CompiledRuleSet::from_text(&text)?
    };

    let out_path = output.unwrap_or_else(|| {
        std::path::Path::new(input)
            .with_extension("frs")
            .to_string_lossy()
            .into_owned()
    });
    let out = std::fs::File::create(&out_path)?;
    let mut w = std::io::BufWriter::new(out);
    compiled.serialize(&mut w)?;
    w.flush()?;
    println!(
        "{} -> {} ({} entries)",
        input,
        out_path,
        compiled.total_entries()
    );
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::registry()
        // 注意：bin crate 编译产物名为 `warpgen`，tracing target 也是 `warpgen`，
        // 默认过滤器必须与之匹配，否则 info 日志会被全部吞掉。
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| "warpgen=info".into()))
        // 非终端输出（systemd / docker / 重定向）不带 ANSI 颜色码：
        // journald 遇到控制字符会把整行显示成 `[NNB blob data]`。
        .with(tracing_subscriber::fmt::layer().with_ansi(
            std::io::IsTerminal::is_terminal(&std::io::stdout())
                && std::env::var_os("NO_COLOR").is_none(),
        ))
        .init();

    // 子命令分流：`warpgen ruleset-convert -i rules.yaml [-o rules.frs]`
    // 不依赖数据库/面板，独立完成后退出。
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.first().map(String::as_str) == Some("ruleset-convert") {
        return ruleset_convert(&argv[1..]);
    }
    if let Some(arg) = argv.first() {
        anyhow::bail!("未知子命令 `{arg}`，可用：ruleset-convert；无参数则启动面板服务");
    }

    let db_url = std::env::var("WARPGEN_DB").unwrap_or_else(|_| "sqlite://warpgen.db".into());
    let db_opts = SqliteConnectOptions::from_str(&db_url)?
        .create_if_missing(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(db_opts)
        .await?;
    sqlx::migrate!("../../migrations").run(&pool).await?;
    // 密钥随数据库走：库里没有时才回退到环境变量或首次生成。
    let key = resolve_data_key(&pool).await?;
    // 鉴权状态以 users 表为准（见 init_admin），避免去掉环境变量后静默变免登录。
    let auth_required = init_admin(&pool).await?;
    let settings = load_settings(&pool).await?;
    let (event_tx, _) = broadcast::channel(4096);

    let state = AppState {
        pool,
        data_key: Arc::new(key),
        event_tx,
        settings: Arc::new(RwLock::new(settings)),
        tunnel: Arc::new(RwLock::new(TunnelState::default())),
        auth_required,
    };

    // 自启动恢复：上次退出时隧道在运行 → 进程重启后（含 systemd enable 自启动）
    // 自动按上次配置拉起隧道；失败只打日志，不阻塞面板。
    {
        let resume_state = state.clone();
        tokio::spawn(async move {
            let last = load_tunnel_last(&resume_state.pool).await.ok().flatten();
            let Some((config_id, server)) = last else {
                return;
            };
            tracing::info!("auto-resume: restarting tunnel with config #{config_id}");
            match start_tunnel_core(&resume_state, config_id, server).await {
                Ok(()) => tracing::info!("tunnel auto-resumed"),
                Err((_, msg)) => tracing::warn!("tunnel auto-resume failed: {msg}"),
            }
        });
    }

    let protected = Router::new()
        .route("/api/generate", post(generate))
        .route("/api/configs", get(list_configs))
        .route("/api/configs/:id", delete(delete_config))
        .route("/api/configs/:id/download", get(download_config))
        .route("/api/scan", post(scan_endpoints))
        .route("/api/endpoints", get(list_endpoints))
        .route("/api/masque/scan", post(masque_scan))
        .route("/api/settings", get(get_settings).put(update_settings))
        .route("/api/tunnel/start", post(tunnel_start))
        .route("/api/tunnel/stop", post(tunnel_stop))
        .route("/api/tunnel/status", get(tunnel_status))
        .route("/api/events", get(events))
        .route("/api/logout", post(logout))
        .layer(middleware::from_fn_with_state(state.clone(), auth_middleware));

    let app = Router::new()
        .route("/api/login", post(login))
        .route("/api/auth-mode", get(auth_mode))
        .merge(protected)
        .fallback(index_html)
        .layer(TraceLayer::new_for_http())
        .with_state(state.clone());

    let bind = std::env::var("WARPGEN_BIND").unwrap_or_else(|_| "0.0.0.0:8080".into());
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    tracing::info!("warpgen listening on {bind}");
    // 不用 with_graceful_shutdown：SSE（/api/events）等长连接会让优雅排空一直挂起。
    // 收到信号后直接放弃 serve future，先清理 ip-auto-route 再退出。
    tokio::select! {
        r = axum::serve(listener, app) => { r?; }
        _ = shutdown_signal() => {
            tracing::info!("收到退出信号，清理 ip-auto-route 并停止隧道");
        }
    }
    shutdown_cleanup(&state).await;
    Ok(())
}

/// 等待 SIGINT（Ctrl+C）或 SIGTERM（systemctl stop / kill）。
#[cfg(unix)]
async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).ok();
    let mut int = signal(SignalKind::interrupt()).ok();
    let mut hup = signal(SignalKind::hangup()).ok();
    tokio::select! {
        _ = async { match term.as_mut() { Some(s) => { s.recv().await; } None => std::future::pending().await } } => {}
        _ = async { match int.as_mut() { Some(s) => { s.recv().await; } None => std::future::pending().await } } => {}
        _ = async { match hup.as_mut() { Some(s) => { s.recv().await; } None => std::future::pending().await } } => {}
    }
}

/// Windows：只监听 Ctrl+C。
#[cfg(not(unix))]
async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

/// 进程退出前清理：先摘 ip-auto-route guard（nft/策略路由/sysctl），再停隧道。
/// 与 tunnel_stop 不同：不清除 tunnel_last，下次启动仍可 auto-resume。
async fn shutdown_cleanup(state: &AppState) {
    let mut st = state.tunnel.write().await;
    if let Some(guard) = st.iproute.take() {
        drop(guard);
    }
    if let Some(handle) = st.handle.take() {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), handle.stop()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 对一个不会应答的端点：验证器必须在超时内返回 false，且不残留隧道后台 task。
    #[tokio::test]
    async fn verifier_fails_closed_on_silent_endpoint_without_leaking_tasks() {
        let warp = serde_json::json!({
            "private_key": "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU=",
            "peer_public_key": "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=",
            "server": "203.0.113.1",
            "server_port": 2408,
            "local_address": ["100.96.0.2/32"],
            "reserved": [1, 2, 3],
        });
        let verify = make_verifier(warp);
        let metrics = tokio::runtime::Handle::current().metrics();
        let baseline = metrics.num_alive_tasks();
        let started = std::time::Instant::now();
        // 127.0.0.1:9 无人监听。
        let ok = verify("127.0.0.1:9".parse().unwrap(), Duration::from_millis(200)).await;
        assert!(!ok);
        assert!(started.elapsed() < Duration::from_secs(8), "must respect the overall timeout");
        for _ in 0..40 {
            if metrics.num_alive_tasks() == baseline {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("verifier leaked tunnel tasks: {} alive, baseline {baseline}", metrics.num_alive_tasks());
    }
}
