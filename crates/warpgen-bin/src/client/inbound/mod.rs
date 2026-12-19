//! 入站：mixed（HTTP CONNECT + SOCKS4/4a/5，TCP + UDP ASSOCIATE）与
//! Linux tproxy（TCP SO_ORIGINAL_DST + UDP IP_RECVORIGDSTADDR + raw socket 回源）。

pub mod mixed;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod tproxy;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use tproxy::run_tproxy;
pub use mixed::run_mixed;

use crate::client::outbound::OutboundManager;
use crate::client::router::Router;
use crate::client::Policy;
use anyhow::Result;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// 域名 / IP 解析：IP 字面量直过；有 DNS 上游走本 resolver，否则系统解析。
pub async fn resolve_or_ip(
    dns: &Arc<crate::client::dns::DnsResolver>,
    host: &str,
    port: u16,
    known_ip: Option<IpAddr>,
) -> Result<SocketAddr> {
    if let Some(ip) = known_ip {
        return Ok(SocketAddr::new(ip, port));
    }
    let host = host.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let ip = dns
        .resolve(host)
        .await
        .ok_or_else(|| anyhow::anyhow!("resolve failed for {host}"))?;
    Ok(SocketAddr::new(ip, port))
}

/// 出站和 DNS 上游绑定：direct → 直连 DNS；warp → 代理 DNS。
pub fn dns_for(ctx: &Ctx, policy: Policy) -> &Arc<crate::client::dns::DnsResolver> {
    match policy {
        Policy::Direct => &ctx.dns_direct,
        Policy::Warp | Policy::Block => &ctx.dns_warp,
    }
}

/// Fake-IP 目标处理：目标是假地址时反查域名，经代理 DNS 解析真实 IP。
/// 只有 warp 出站域名会拿到 fakeip，因此策略固定为 warp。
/// 返回 `(真实 dest, 域名)`；非 fakeip 目标返回 None。
pub async fn resolve_fakeip(
    ctx: &Ctx,
    dest: SocketAddr,
) -> Option<(SocketAddr, String)> {
    let pool = ctx.fakeip.as_ref()?;
    let domain = pool.domain_of(dest.ip().to_canonical())?;
    let real = ctx.dns_warp.resolve(&domain).await?;
    tracing::debug!("fakeip {} -> {domain} -> {real}", dest.ip());
    Some((SocketAddr::new(real, dest.port()), domain))
}

/// tproxy 内 53 端口兜底劫持依赖（不依赖 nft redirect；两侧上游都空则 None）。
pub fn dns_hijack_deps(ctx: &Ctx) -> Option<crate::client::dns::DnsHijackDeps> {
    if ctx.dns_direct.is_empty_upstream() && ctx.dns_warp.is_empty_upstream() {
        return None;
    }
    Some(crate::client::dns::DnsHijackDeps {
        router: ctx.router.clone(),
        direct: ctx.dns_direct.clone(),
        warp: ctx.dns_warp.clone(),
        warp_dialer: ctx.manager.warp_dialer(),
        fakeip: ctx.fakeip.clone(),
    })
}

/// 决策 + 解析一体：域名规则先定初步出站 → 用该出站绑定的 DNS 解析 →
/// IP 规则 → MATCH / 默认策略。block 出站不解析、不建连。
/// 返回 `(policy, dest, domain)`；block 时 `dest` 为 None。
pub async fn decide_and_resolve(
    ctx: &Ctx,
    host: &str,
    port: u16,
    dest_ip: Option<IpAddr>,
) -> Result<(Policy, Option<SocketAddr>, Option<String>)> {
    let h = host.trim_matches(|c| c == '[' || c == ']');
    // IP 字面量 / 已知 IP 目标：无需 DNS。
    if let Some(ip) = dest_ip.or_else(|| h.parse::<IpAddr>().ok()) {
        let canonical = ip.to_canonical();
        // Fake-IP 目标：反查域名，强制 warp 出站，经代理 DNS 解析真实 IP。
        if let Some((dest, domain)) = resolve_fakeip(ctx, SocketAddr::new(ip, port)).await {
            return Ok((Policy::Warp, Some(dest), Some(domain)));
        }
        // 落在假地址段却无映射 / 解析失败：报错，不拨号到假地址。
        if ctx.fakeip.as_ref().is_some_and(|p| p.contains(canonical)) {
            anyhow::bail!("fakeip {canonical} has no mapping or resolve failed");
        }
        let dest = SocketAddr::new(ip, port);
        let policy = ctx.router.decide(None, canonical).await;
        return Ok((policy, (policy != Policy::Block).then_some(dest), None));
    }
    // 域名目标：先用域名规则定初步出站，决定用哪个 DNS 上游。
    let initial = ctx
        .router
        .decide_domain(h)
        .await
        .unwrap_or_else(|| ctx.router.default());
    if initial == Policy::Block {
        return Ok((Policy::Block, None, Some(h.to_string())));
    }
    let ip = dns_for(ctx, initial)
        .resolve(h)
        .await
        .ok_or_else(|| anyhow::anyhow!("resolve failed for {h}"))?;
    let dest = SocketAddr::new(ip, port);
    let policy = ctx.router.decide(Some(h), ip.to_canonical()).await;
    if policy == Policy::Block {
        return Ok((Policy::Block, None, Some(h.to_string())));
    }
    Ok((policy, Some(dest), Some(h.to_string())))
}

/// 入站共享上下文。
#[derive(Clone)]
pub struct Ctx {
    pub manager: Arc<OutboundManager>,
    pub router: Arc<Router>,
    /// 直连出站（direct）域名的 DNS 上游。
    pub dns_direct: Arc<crate::client::dns::DnsResolver>,
    /// 代理出站（warp）域名的 DNS 上游（查询经 WARP 隧道发出）。
    pub dns_warp: Arc<crate::client::dns::DnsResolver>,
    /// 协议嗅探开关（TLS SNI / HTTP Host / QUIC SNI）。
    pub sniff: bool,
    /// Fake-IP 池（启用 fakeip 时）；warp 出站域名在 DNS 劫持里拿到假地址。
    pub fakeip: Option<Arc<crate::client::fakeip::FakeIpPool>>,
}

/// TCP 首包嗅探（200ms 内 peek，失败/超时返回 None）。
pub async fn peek_sniff_tcp(stream: &mut tokio::net::TcpStream, sniff: bool) -> Option<String> {
    if !sniff {
        return None;
    }
    let mut buf = vec![0u8; 2048];
    let n = tokio::time::timeout(std::time::Duration::from_millis(200), stream.peek(&mut buf))
        .await
        .ok()?
        .ok()?;
    crate::client::sniff::sniff_tcp_ex(&buf[..n], true, false).domain
}

/// 非 Linux 平台的 tproxy 占位：直接报错。
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub async fn run_tproxy(
    bind: std::net::SocketAddr,
    _ctx: Ctx,
    _shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    anyhow::bail!("tproxy inbound is only available on Linux (bind {bind})")
}
