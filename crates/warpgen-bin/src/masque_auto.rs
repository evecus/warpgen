//! MASQUE 端点 / 端口 / SNI 的自动测速与选择。
//!
//! 探测 = 真实走完 QUIC 握手 + 服务端证书 pin + CONNECT-IP 2xx（`warpgen_masque::probe`），
//! 只有整条链路都通才算可用；耗时即握手 RTT。
//!
//! 两阶段：
//! 1. 端点阶段：用主 SNI 并发探测全部候选 `ip:port`，按耗时排序；
//! 2. SNI 阶段：在最优端点上逐个试 SNI。SNI 不影响速度，只影响会不会被针对，
//!    所以主 SNI 能通就沿用，主 SNI 不通才换成能通的备选。

use anyhow::{Context, Result};
use serde::Serialize;
use std::{sync::Arc, time::Duration};
use tokio::{sync::Semaphore, task::JoinSet};
use warpgen_masque::{MasqueConfig, DEFAULT_SNI};

/// 已知 MASQUE 边缘 IP（usque 默认值 + 社区列表）。
pub const HOSTS: [&str; 4] = ["162.159.198.1", "162.159.198.2", "162.159.199.1", "162.159.199.2"];
/// 全量扫描时展开的端口（443 之外的端口来自社区列表，未经官方确认）。
pub const PORTS_FULL: [u16; 7] = [443, 500, 1701, 4500, 4443, 8443, 8095];
pub const V6_ENDPOINT: &str = "[2606:4700:103::]:443";
/// 备选 SNI：前三个是 Cloudflare 自家域名，后两个是社区使用的伪装域名。
pub const SNIS: [&str; 5] = [
    "client-masque.cloudflareclient.com",
    "zt-masque.cloudflareclient.com",
    "consumer-masque.cloudflareclient.com",
    "www.temu.com",
    "us.temu.com",
];

const PROBE_TIMEOUT: Duration = Duration::from_secs(4);
const CONCURRENCY: usize = 6;
/// 自动选择时最多保留的可用端点数（越多，断线后可轮换的越多）。
const KEEP_BEST: usize = 4;

pub fn quick_endpoints() -> Vec<String> {
    let mut v: Vec<String> = HOSTS.iter().map(|h| format!("{h}:443")).collect();
    v.push(V6_ENDPOINT.to_string());
    v
}

pub fn full_endpoints() -> Vec<String> {
    let mut v = Vec::new();
    for h in HOSTS {
        for p in PORTS_FULL {
            v.push(format!("{h}:{p}"));
        }
    }
    v.push(V6_ENDPOINT.to_string());
    v
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeResult {
    pub target: String,
    pub ok: bool,
    pub rtt_ms: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ScanReport {
    pub endpoints: Vec<ProbeResult>,
    pub snis: Vec<ProbeResult>,
    /// 可用端点，按耗时升序。
    pub best_endpoints: Vec<String>,
    pub best_sni: Option<String>,
}

fn dedup(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for i in items {
        if !i.is_empty() && !out.contains(&i) {
            out.push(i);
        }
    }
    out
}

async fn probe_many(
    cfg: &MasqueConfig,
    targets: Vec<(String, String, String)>, // (显示名, endpoint, sni)
) -> Vec<ProbeResult> {
    let sem = Arc::new(Semaphore::new(CONCURRENCY));
    let mut set = JoinSet::new();
    for (name, ep, sni) in targets {
        let cfg = cfg.clone();
        let sem = sem.clone();
        set.spawn(async move {
            let _permit = sem.acquire().await;
            match warpgen_masque::probe(&cfg, &ep, &sni, PROBE_TIMEOUT).await {
                Ok(rtt) => ProbeResult {
                    target: name,
                    ok: true,
                    rtt_ms: Some(rtt.as_millis() as u64),
                    error: None,
                },
                Err(e) => ProbeResult {
                    target: name,
                    ok: false,
                    rtt_ms: None,
                    error: Some(format!("{e:#}")),
                },
            }
        });
    }
    let mut out = Vec::new();
    while let Some(r) = set.join_next().await {
        if let Ok(r) = r {
            out.push(r);
        }
    }
    // 可用的在前，按耗时升序；不可用的按名字排序，输出稳定。
    out.sort_by(|a, b| match (a.rtt_ms, b.rtt_ms) {
        (Some(x), Some(y)) => x.cmp(&y),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.target.cmp(&b.target),
    });
    out
}

/// 扫描：`endpoints` 为候选端点，`primary_sni` 为主 SNI（None = 默认），`sni_pool` 为备选。
pub async fn scan(
    cfg: &MasqueConfig,
    endpoints: Vec<String>,
    primary_sni: Option<String>,
    sni_pool: Vec<String>,
) -> ScanReport {
    let base_sni = primary_sni.unwrap_or_else(|| DEFAULT_SNI.to_string());
    let endpoints = dedup(endpoints);

    // 阶段 1：端点（主 SNI）。
    let targets = endpoints
        .iter()
        .map(|e| (e.clone(), e.clone(), base_sni.clone()))
        .collect();
    let ep_results = probe_many(cfg, targets).await;
    let best_endpoints: Vec<String> = ep_results
        .iter()
        .filter(|r| r.ok)
        .map(|r| r.target.clone())
        .collect();

    // 阶段 2：SNI（在最优端点上）。没有可用端点就没必要测。
    let mut sni_results = Vec::new();
    let mut best_sni = None;
    if let Some(best_ep) = best_endpoints.first() {
        let base_rtt = ep_results.iter().find(|r| &r.target == best_ep).and_then(|r| r.rtt_ms);
        sni_results.push(ProbeResult {
            target: base_sni.clone(),
            ok: true,
            rtt_ms: base_rtt,
            error: None,
        });
        let others = dedup(sni_pool.into_iter().chain(SNIS.iter().map(|s| s.to_string())))
            .into_iter()
            .filter(|s| s != &base_sni)
            .map(|s| (s.clone(), best_ep.clone(), s))
            .collect();
        sni_results.extend(probe_many(cfg, others).await);
        // 主 SNI 已在阶段 1 通过同一个端点验证，直接沿用；备选 SNI 的测试结果
        // 只用来决定断线重连时可以轮换到哪些（见 auto_select）。
        best_sni = Some(base_sni);
    }

    ScanReport {
        endpoints: ep_results,
        snis: sni_results,
        best_endpoints,
        best_sni,
    }
}

/// 启动时自动选择：以 JSON 里已有的 `endpoints` / `tls.server_name`（来自面板设置）
/// 加内置快速列表为候选，扫描后把结果写回 JSON（可用端点按耗时排序，最多保留 4 个）。
/// 一个端点都不通时不改动 JSON（保持用户配置，交给正常启动流程去报错 / 重试）。
pub async fn auto_select(
    warp: &mut serde_json::Value,
    so_mark: Option<u32>,
) -> Result<ScanReport> {
    let mut cfg = MasqueConfig::from_singbox(warp).context("auto-select: parse masque config")?;
    cfg.so_mark = so_mark;

    let candidates = dedup(cfg.endpoints.iter().cloned().chain(quick_endpoints()));
    let primary = cfg.sni.clone();
    let report = scan(&cfg, candidates, primary, cfg.sni_candidates.clone()).await;

    if report.best_endpoints.is_empty() {
        tracing::warn!("masque auto-select: no endpoint reachable, keeping configured endpoints");
        return Ok(report);
    }
    let keep: Vec<String> = report.best_endpoints.iter().take(KEEP_BEST).cloned().collect();
    if let Some(obj) = warp.as_object_mut() {
        obj.insert("endpoints".into(), serde_json::json!(keep));
        if let Some(sni) = &report.best_sni {
            obj.insert(
                "tls".into(),
                serde_json::json!({"enabled": true, "server_name": sni}),
            );
            // 备选 SNI：断线重连时轮换用。
            let alts: Vec<String> = report
                .snis
                .iter()
                .filter(|r| r.ok && &r.target != sni)
                .map(|r| r.target.clone())
                .collect();
            obj.insert("sni_candidates".into(), serde_json::json!(alts));
        }
    }
    tracing::info!(
        "masque auto-select: endpoints={:?} sni={:?}",
        report.best_endpoints.iter().take(KEEP_BEST).collect::<Vec<_>>(),
        report.best_sni
    );
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_lists() {
        assert_eq!(quick_endpoints().len(), 5);
        assert_eq!(full_endpoints().len(), HOSTS.len() * PORTS_FULL.len() + 1);
        assert!(full_endpoints().contains(&"162.159.198.2:4443".to_string()));
    }

    #[test]
    fn dedup_keeps_order() {
        let v = dedup(["a".to_string(), "b".into(), "a".into(), "".into()]);
        assert_eq!(v, vec!["a".to_string(), "b".to_string()]);
    }
}
