//! warpgen-client：WARP 客户端运行时。
//!
//! 模块划分：
//! - [`outbound`]：出站抽象（`OutboundDialer`）+ 全局管理器（warp / direct）
//! - [`inbound`]：入站（mixed：HTTP CONNECT + SOCKS4/4a/5；tproxy：Linux 透明代理）
//! - [`router`]：分流规则（DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / IP-CIDR / MATCH）
//! - [`dns`]：DNS 解析器（UDP 上游 + 缓存，按出站绑定 direct/warp 双上游）
//!   与 53 端口劫持（按路由选上游；block 域名返回空 NOERROR）
//! - [`fakeip`]：Fake-IP 池（启用后 warp 出站域名在 DNS 劫持里返回假地址，
//!   入站对 fakeip 目标反查域名、强制 warp 出站）
//! - [`sockopt`]：出站 socket 统一创建 + SO_MARK 打标（mark 防回环必需，
//!   参考 ant 的 `app/sockopt.rs`）
//!
//! ```text
//! mixed / tproxy 入站
//!   └─ router 决策（域名/IP 规则 → warp / direct / block）
//!        ├─ direct 出站
//!        └─ warp 出站（tunnel_protocol: wireguard = warpgen-wg（smoltcp + boringtun）
//!           / masque = warpgen-masque（smoltcp + CONNECT-IP over QUIC））
//! ```
#![allow(dead_code)] // 原 warpgen-client 的库 API；并入 bin 后部分导出项当前未消费

pub mod dns;
pub mod fakeip;
pub mod inbound;
pub mod outbound;
pub mod router;
pub mod sniff;
pub mod sockopt;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::watch;

/// 出站策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Policy {
    /// 走 WARP 隧道。
    Warp,
    /// 直连。
    Direct,
    /// 拒绝。
    Block,
}

impl Policy {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "warp" | "proxy" => Some(Self::Warp),
            "direct" => Some(Self::Direct),
            "block" | "reject" => Some(Self::Block),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Warp => "warp",
            Self::Direct => "direct",
            Self::Block => "block",
        }
    }
}

/// 客户端整体配置。
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ClientConfig {
    /// WARP 身份（sing-box wireguard / masque outbound JSON，按 tunnel_protocol 解析）。
    #[serde(default)]
    pub warp: Option<serde_json::Value>,
    /// 隧道底层协议：`wireguard`（默认）或 `masque`。
    #[serde(default)]
    pub tunnel_protocol: Option<String>,
    /// mixed（HTTP + SOCKS）监听地址。
    #[serde(default)]
    pub mixed_bind: Option<String>,
    /// Linux tproxy TCP/UDP 监听地址。
    #[serde(default)]
    pub tproxy_bind: Option<String>,
    /// 默认出站策略（规则未命中时生效）。
    #[serde(default)]
    pub outbound: Option<String>,
    /// 分流规则，如 `"DOMAIN-SUFFIX,cn,direct"`、`"IP-CIDR,10.0.0.0/8,direct"`、`"MATCH,warp"`。
    #[serde(default)]
    pub rules: Vec<String>,
    /// 直连 DNS 上游（UDP 53），direct 出站的域名用它解析，如 `223.5.5.5`。
    #[serde(default)]
    pub dns_direct: Vec<String>,
    /// 代理 DNS 上游（UDP 53），warp 出站的域名用它解析（查询经 WARP 隧道发出），如 `1.1.1.1`。
    #[serde(default)]
    pub dns_warp: Vec<String>,
    /// DNS 劫持监听（UDP），如 `127.0.0.1:5353`；tproxy 场景可配合 iptables 把 53 转进来。
    #[serde(default)]
    pub dns_hijack_bind: Option<String>,
    /// Fake-IP 开关：启用后 warp 出站域名在 DNS 劫持里返回假地址
    /// （需要 dns_hijack_bind；入站对 fakeip 目标反查域名并强制 warp 出站）。
    #[serde(default)]
    pub fakeip_enable: bool,
    /// Fake-IP v4 网段（如 `198.18.0.0/15`；fakeip_enable 时至少给 v4/v6 之一）。
    #[serde(default)]
    pub fakeip_range_v4: Option<String>,
    /// Fake-IP v6 网段（如 `fc00::/18`）。
    #[serde(default)]
    pub fakeip_range_v6: Option<String>,
    /// TLS 分片：直连出站把首个 ClientHello 切成多段发出（warp 出站不受影响）。
    #[serde(default)]
    pub tls_fragment: bool,
    /// 每片字节数范围 `最小-最大`，空 = 100-200。
    #[serde(default)]
    pub tls_fragment_length: Option<String>,
    /// 片间延迟范围（毫秒）`最小-最大`，空 = 10-20。
    #[serde(default)]
    pub tls_fragment_interval: Option<String>,
    /// 协议嗅探（TLS SNI / HTTP Host / QUIC SNI），默认开启。
    #[serde(default = "default_true")]
    pub sniff: bool,
    /// RULE-SET 相对路径的基准目录（独立二进制从配置文件解析时自动填入）。
    #[serde(default)]
    pub base_dir: Option<String>,
}

fn default_true() -> bool {
    true
}

/// 运行中的客户端句柄；显式调用 [`ClientHandle::stop`] 停止。
pub struct ClientHandle {
    shutdown_tx: watch::Sender<bool>,
    joins: Vec<tokio::task::JoinHandle<()>>,
    pub manager: Arc<outbound::OutboundManager>,
    pub router: Arc<router::Router>,
}

impl ClientHandle {
    /// 停止监听并关闭出站。已建立的连接在后台自然排空。
    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        for job in self.joins.drain(..) {
            let _ = job.await;
        }
        // manager 最后 drop：warpgen-wg 的栈 poll task / wire task 随 channel 关闭退出。
    }

    /// 当前默认出站策略（规则未命中且无 MATCH 时生效）。
    pub fn default_policy(&self) -> Policy {
        self.router.default()
    }
}

/// 解析监听地址。
pub fn parse_bind(s: &str) -> Result<SocketAddr> {
    s.parse().with_context(|| format!("invalid bind address `{s}`"))
}

/// 启动客户端：路由 → 出站 → DNS → 入站。
pub async fn start(config: ClientConfig) -> Result<ClientHandle> {
    let router = Arc::new(router::Router::new(
        &config.rules,
        config.base_dir.as_deref().map(PathBuf::from).as_deref(),
        config
            .outbound
            .as_deref()
            .and_then(Policy::parse)
            .unwrap_or(if config.warp.is_some() { Policy::Warp } else { Policy::Direct }),
    )?);

    // warp 出站先建：manager 与代理 DNS 共用同一条隧道。
    let protocol = match &config.tunnel_protocol {
        Some(s) => outbound::warp::TunnelProtocol::parse(s)?,
        None => outbound::warp::TunnelProtocol::WireGuard,
    };
    let warp_dialer: Option<Arc<dyn outbound::OutboundDialer>> = match &config.warp {
        Some(v) => Some(Arc::new(
            outbound::warp::WarpOutbound::new(protocol, v).await?,
        )),
        None => None,
    };
    let fragment = if config.tls_fragment {
        let f = outbound::fragment::FragmentConfig::parse(
            config.tls_fragment_length.as_deref().unwrap_or(""),
            config.tls_fragment_interval.as_deref().unwrap_or(""),
        )
        .map_err(|e| anyhow::anyhow!(e))?;
        tracing::info!(len = ?f.len, interval_ms = ?f.interval_ms, "tls fragment enabled (direct outbound)");
        Some(f)
    } else {
        None
    };
    let manager = Arc::new(outbound::OutboundManager::new(warp_dialer.clone(), fragment));

    let dns_direct = Arc::new(dns::DnsResolver::new(&config.dns_direct));
    let dns_warp = match &warp_dialer {
        Some(dialer) => Arc::new(dns::DnsResolver::new_via(&config.dns_warp, dialer.clone())),
        None => Arc::new(dns::DnsResolver::new(&config.dns_warp)),
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut joins = Vec::new();

    // Fake-IP 池：仅在有 DNS 劫持监听时有意义（其他入站的 fakeip 目标同样能反查）。
    let fakeip = if config.fakeip_enable {
        Some(Arc::new(fakeip::FakeIpPool::new(
            config.fakeip_range_v4.as_deref(),
            config.fakeip_range_v6.as_deref(),
        )?))
    } else {
        None
    };

    let ctx = inbound::Ctx {
        manager: manager.clone(),
        router: router.clone(),
        dns_direct,
        dns_warp,
        sniff: config.sniff,
        fakeip: fakeip.clone(),
    };

    if let Some(bind) = &config.mixed_bind {
        let bind = parse_bind(bind)?;
        let ctx = ctx.clone();
        let shutdown = shutdown_rx.clone();
        joins.push(tokio::spawn(async move {
            if let Err(e) = inbound::run_mixed(bind, ctx, shutdown).await {
                tracing::error!("mixed inbound: {e:#}");
            }
        }));
        tracing::info!("mixed inbound listening on {bind}");
    }

    if let Some(bind) = &config.tproxy_bind {
        let bind = parse_bind(bind)?;
        let ctx = ctx.clone();
        let shutdown = shutdown_rx.clone();
        joins.push(tokio::spawn(async move {
            if let Err(e) = inbound::run_tproxy(bind, ctx, shutdown).await {
                tracing::error!("tproxy inbound: {e:#}");
            }
        }));
        tracing::info!("tproxy inbound listening on {bind}");
    }

    if let Some(bind) = &config.dns_hijack_bind {
        let bind = parse_bind(bind)?;
        let deps = dns::DnsHijackDeps {
            router: router.clone(),
            direct: ctx.dns_direct.clone(),
            warp: ctx.dns_warp.clone(),
            warp_dialer: warp_dialer.clone(),
            fakeip: fakeip.clone(),
        };
        // UDP + TCP 双监听：nft dns hijack 把 53 端口的 tcp+udp 一并 redirect 过来。
        let shutdown = shutdown_rx.clone();
        let deps_udp = deps.clone();
        joins.push(tokio::spawn(async move {
            if let Err(e) = dns::run_hijack_udp(bind, deps_udp, shutdown).await {
                tracing::error!("dns hijack udp: {e:#}");
            }
        }));
        let shutdown = shutdown_rx.clone();
        joins.push(tokio::spawn(async move {
            if let Err(e) = dns::run_hijack_tcp(bind, deps, shutdown).await {
                tracing::error!("dns hijack tcp: {e:#}");
            }
        }));
        tracing::info!("dns hijack listening on {bind} (udp+tcp)");
    }

    if joins.is_empty() {
        anyhow::bail!("no inbound configured (set mixed_bind / tproxy_bind / dns_hijack_bind)");
    }

    Ok(ClientHandle {
        shutdown_tx,
        joins,
        manager,
        router,
    })
}
