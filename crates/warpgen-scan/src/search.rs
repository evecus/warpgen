//! WARP 端点搜索，策略参考 Throne 的 WARP finder：
//!
//! 1. **找端口**：先对几个锚点地址（各 /24 的 `.1` 加少量随机地址）探测常用端口；
//!    都不通再用完整端口表回退到少量地址上。哪些端口在*你的网络*上有回应，由实测决定。
//! 2. **搜地址段**：只在找到的端口上，按 /24 轮流随机抽样（每轮每段 16 个地址），
//!    而不是把整个地址段 × 端口全部扫一遍。
//! 3. **数据验证**：握手有回应只说明 UDP 通，不说明数据能走。命中的候选端点
//!    会交给 `Verifier` 走一次真实隧道请求，通过才算可用。
//! 4. **停止规则**：确认 N 个不同地址、预算用完、确认后安静一段时间，或快速档
//!    一直没有确认时转入慢速档（更长超时、更少并发）重试。

use std::{
    collections::{HashMap, HashSet},
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};

use rand::{Rng, SeedableRng, rngs::StdRng, seq::SliceRandom};
use tokio::{sync::mpsc, task::JoinSet};

use crate::{ProbeIdentity, ScanEvent, probe_target};

/// 文档里的四个常用 WARP WireGuard 端口。
pub const WARP_PRIMARY_PORTS: [u16; 4] = [2408, 500, 1701, 4500];

/// 常用端口都没回应时回退尝试的完整端口表（与 Throne 一致：官方四个 + 实测有回应的）。
pub const WARP_ALL_PORTS: &[u16] = &[
    500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943, 945, 946, 955,
    968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1701, 1843, 2371, 2408, 2506,
    3138, 3476, 3581, 3854, 4177, 4198, 4233, 4500, 5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319,
    8742, 8854, 8886,
];

/// 一个握手有应答的候选端点。
#[derive(Debug, Clone)]
pub struct Candidate {
    pub addr: IpAddr,
    pub port: u16,
    pub sent: usize,
    pub answered: usize,
    pub rtt: Duration,
}

impl Candidate {
    pub fn socket_addr(&self) -> SocketAddr {
        SocketAddr::new(self.addr, self.port)
    }

    /// 握手丢包率（百分比，四舍五入）。
    pub fn loss_pct(&self) -> u32 {
        if self.sent == 0 {
            return 100;
        }
        let lost = self.sent.saturating_sub(self.answered);
        ((lost * 100 + self.sent / 2) / self.sent) as u32
    }

    /// 排序键：丢包少的优先，其次 RTT 低的。
    fn rank(&self) -> (u32, Duration) {
        (self.loss_pct(), self.rtt)
    }

    fn better_than(&self, other: &Candidate) -> bool {
        self.rank() < other.rank()
    }
}

pub type VerifyFuture = Pin<Box<dyn Future<Output = bool> + Send>>;

/// 数据验证：用该端点建一条真实隧道并确认数据能收发。第二个参数是请求超时。
pub type Verifier = Arc<dyn Fn(SocketAddr, Duration) -> VerifyFuture + Send + Sync>;

/// 一个速度档位：快速档用于大多数网络，慢速档给高延迟 / 高丢包的链路。
#[derive(Debug, Clone, Copy)]
struct Pace {
    /// 找端口阶段每个目标的握手次数。
    discovery_attempts: usize,
    /// 搜地址段阶段每个目标的握手次数。
    attempts: usize,
    handshake_timeout: Duration,
    data_timeout: Duration,
    discovery_addresses: usize,
}

const FAST: Pace = Pace {
    discovery_attempts: 1,
    attempts: 3,
    handshake_timeout: Duration::from_millis(1000),
    data_timeout: Duration::from_millis(3000),
    discovery_addresses: 12,
};

const SLOW: Pace = Pace {
    discovery_attempts: 2,
    attempts: 2,
    handshake_timeout: Duration::from_millis(3000),
    data_timeout: Duration::from_millis(8000),
    discovery_addresses: 6,
};

/// 每个 /24 地址段每轮抽样的地址数。
const PER_PREFIX: usize = 16;
/// 数据验证一批同时建的隧道数。
const DATA_BATCH: usize = 4;
/// 回退端口表只在这么多个地址上尝试。
const FALLBACK_ADDRESSES: usize = 4;
/// 慢速档开始前，优先重验的握手命中但数据验证失败的候选数。
const SLOW_RECHECK: usize = 8;
/// 慢速档至少需要剩余的预算。
const SLOW_MIN_LEFT: Duration = Duration::from_secs(20);
/// 回退端口表在慢速档里至少需要剩余的预算。
const SLOW_FALLBACK_MIN_LEFT: Duration = Duration::from_secs(30);
/// 快速档累计这么多个“握手通但数据不通”的候选仍无确认，就转慢速档。
const FAST_DATA_FAILURES: usize = 8;
/// 两次发包之间的间隔，避免瞬间爆发的 UDP 被丢。
const SPAWN_INTERVAL: Duration = Duration::from_millis(2);

#[derive(Clone)]
pub struct SearchOptions {
    /// 常用端口（面板「扫描端口」设置）；找端口阶段先试这些。
    pub ports: Vec<u16>,
    pub concurrency: usize,
    /// 是否包含 IPv6 前缀（还会检查本机是否真有 IPv6 路由）。
    pub ipv6: bool,
    /// 确认这么多个不同地址后停止。
    pub stop_after: usize,
    /// 总预算。
    pub budget: Duration,
    /// 快速档在没有任何确认时最多跑这么久，然后转慢速档。
    pub fast_pass: Duration,
    /// 最近一次确认之后安静这么久（且没有待验证候选）就停止。
    pub quiet: Duration,
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            ports: WARP_PRIMARY_PORTS.to_vec(),
            concurrency: 32,
            ipv6: true,
            stop_after: 5,
            budget: Duration::from_secs(90),
            fast_pass: Duration::from_secs(40),
            quiet: Duration::from_secs(10),
        }
    }
}

// ── 地址池 ────────────────────────────────────────────────────────────────────

enum PoolKind {
    /// 一个 /24：`first` 是 `.1`，共 254 个可用地址（不含 .0 / .255）。
    V4 { first: u32 },
    /// 一个 IPv6 前缀（/64），地址在低 64 位随机取。
    V6 { net: u128 },
}

struct Pool {
    kind: PoolKind,
    used: HashSet<IpAddr>,
    exhausted: bool,
}

impl Pool {
    fn v4(first: Ipv4Addr) -> Self {
        Self {
            kind: PoolKind::V4 { first: u32::from(first) },
            used: HashSet::new(),
            exhausted: false,
        }
    }

    fn v6(net: Ipv6Addr) -> Self {
        Self {
            kind: PoolKind::V6 { net: u128::from(net) },
            used: HashSet::new(),
            exhausted: false,
        }
    }

    fn is_v6(&self) -> bool {
        matches!(self.kind, PoolKind::V6 { .. })
    }

    /// 该池的锚点地址：WARP 的 WireGuard 在每个 /24 的 `.1` 上必有应答。
    fn anchor(&mut self) -> Option<IpAddr> {
        match self.kind {
            PoolKind::V4 { first } => {
                let ip = IpAddr::V4(Ipv4Addr::from(first));
                self.used.insert(ip).then_some(ip)
            }
            PoolKind::V6 { .. } => None,
        }
    }

    /// 取一个没用过的随机地址；/24 抽完后标记耗尽。
    fn next(&mut self, rng: &mut StdRng) -> Option<IpAddr> {
        if self.exhausted {
            return None;
        }
        match self.kind {
            PoolKind::V6 { net } => {
                for _ in 0..16 {
                    let ip = IpAddr::V6(Ipv6Addr::from(net | u128::from(rng.r#gen::<u64>())));
                    if self.used.insert(ip) {
                        return Some(ip);
                    }
                }
                None
            }
            PoolKind::V4 { first } => {
                const COUNT: u32 = 254;
                if self.used.len() as u32 >= COUNT {
                    self.exhausted = true;
                    return None;
                }
                let at = |offset: u32| IpAddr::V4(Ipv4Addr::from(first + offset));
                for _ in 0..64 {
                    let ip = at(rng.gen_range(0..COUNT));
                    if self.used.insert(ip) {
                        return Some(ip);
                    }
                }
                for offset in 0..COUNT {
                    let ip = at(offset);
                    if self.used.insert(ip) {
                        return Some(ip);
                    }
                }
                self.exhausted = true;
                None
            }
        }
    }
}

fn build_pools(ipv6: bool) -> Vec<Pool> {
    let mut pools = Vec::new();
    for third in [192u8, 193, 195] {
        pools.push(Pool::v4(Ipv4Addr::new(162, 159, third, 1)));
    }
    for third in 96u8..=99 {
        pools.push(Pool::v4(Ipv4Addr::new(188, 114, third, 1)));
    }
    if ipv6 {
        for net in ["2606:4700:d0::", "2606:4700:d1::"] {
            if let Ok(ip) = net.parse::<Ipv6Addr>() {
                pools.push(Pool::v6(ip));
            }
        }
    }
    pools
}

/// 本机是否有 IPv6 路由：UDP connect 不发包，没有路由时直接失败。
fn ipv6_available() -> bool {
    let Ok(sock) = std::net::UdpSocket::bind("[::]:0") else {
        return false;
    };
    sock.connect("[2606:4700:4700::1111]:53").is_ok()
}

// ── 搜索 ─────────────────────────────────────────────────────────────────────

/// 运行一次完整搜索，通过 `tx` 推送事件。`verify` 为 `None` 时握手命中即视为可用。
pub async fn search(
    identity: ProbeIdentity,
    options: SearchOptions,
    verify: Option<Verifier>,
    tx: mpsc::Sender<ScanEvent>,
) -> anyhow::Result<()> {
    let ipv6 = options.ipv6 && ipv6_available();
    search_in_pools(identity, options, verify, tx, build_pools(ipv6), ipv6).await;
    Ok(())
}

/// 与 [`search`] 相同，但地址池由调用方给定（测试里用本机回环地址代替 Cloudflare 的段）。
async fn search_in_pools(
    identity: ProbeIdentity,
    options: SearchOptions,
    verify: Option<Verifier>,
    tx: mpsc::Sender<ScanEvent>,
    pools: Vec<Pool>,
    ipv6: bool,
) {
    let mut run = Run {
        identity: Arc::new(identity),
        pools,
        ipv6,
        opts: options,
        verify,
        tx,
        rng: StdRng::from_entropy(),
        ports: Vec::new(),
        discovery_hosts: Vec::new(),
        confirmed: HashMap::new(),
        unconfirmed: Vec::new(),
        pending: Vec::new(),
        checked: HashSet::new(),
        start: Instant::now(),
        last_confirm: None,
        slow: false,
        port_cursor: 0,
    };
    run.execute().await;
}

struct Run {
    identity: Arc<ProbeIdentity>,
    opts: SearchOptions,
    verify: Option<Verifier>,
    tx: mpsc::Sender<ScanEvent>,
    rng: StdRng,
    pools: Vec<Pool>,
    ipv6: bool,
    /// 找端口阶段确定的、在本网络上有应答的端口（按应答数、常用程度排序）。
    ports: Vec<u16>,
    discovery_hosts: Vec<IpAddr>,
    /// 已确认可用的端点（按地址去重，保留更好的那个）。
    confirmed: HashMap<IpAddr, Candidate>,
    /// 握手有应答但数据验证失败的候选。
    unconfirmed: Vec<Candidate>,
    /// 握手有应答、等待数据验证的候选。
    pending: Vec<Candidate>,
    /// 已做过数据验证的地址。
    checked: HashSet<IpAddr>,
    start: Instant,
    last_confirm: Option<Instant>,
    slow: bool,
    port_cursor: usize,
}

impl Run {
    fn pace(&self) -> Pace {
        if self.slow { SLOW } else { FAST }
    }

    fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }

    fn budget_left(&self) -> Duration {
        self.opts.budget.saturating_sub(self.elapsed())
    }

    async fn emit(&self, event: ScanEvent) {
        let _ = self.tx.send(event).await;
    }

    async fn log(&self, message: impl Into<String>) {
        self.emit(ScanEvent::Log { message: message.into() }).await;
    }

    async fn stage(&self, name: &str) {
        self.emit(ScanEvent::Stage { name: name.to_string() }).await;
    }

    async fn progress(&self) {
        let total = self.opts.budget.as_secs() as usize;
        let done = (self.elapsed().as_secs() as usize).min(total.saturating_sub(1));
        self.emit(ScanEvent::Progress { done, total }).await;
    }

    fn stop_rule_met(&self) -> bool {
        if self.confirmed.len() >= self.opts.stop_after.max(1) {
            return true;
        }
        let elapsed = self.elapsed();
        if elapsed >= self.opts.budget {
            return true;
        }
        if !self.slow
            && self.confirmed.is_empty()
            && (elapsed >= self.opts.fast_pass || self.unconfirmed.len() >= FAST_DATA_FAILURES)
        {
            return true;
        }
        // 确认之后安静了一段时间，且所有握手命中都已经验证过。
        match self.last_confirm {
            Some(at) => self.pending.is_empty() && at.elapsed() >= self.opts.quiet,
            None => false,
        }
    }

    async fn execute(&mut self) {
        let total = self.opts.budget.as_secs() as usize;
        self.emit(ScanEvent::Started { total }).await;
        self.log(format!(
            "开始搜索：常用端口 {:?}，并发 {}，IPv6 {}，{}",
            self.opts.ports,
            self.opts.concurrency,
            if self.ipv6 { "开" } else { "关（无路由或已关闭）" },
            if self.verify.is_some() { "命中后做数据验证" } else { "不做数据验证" },
        ))
        .await;

        self.search_pass().await;
        if self.confirmed.is_empty()
            && self.budget_left() >= SLOW_MIN_LEFT
            && self.elapsed() < self.opts.budget
        {
            self.slow_pass().await;
        }
        self.finish().await;
    }

    async fn finish(&mut self) {
        // 因为搜索没跑完（而不是因为已经确认够了/预算用尽）剩下的握手命中，补验证一次。
        self.drain_pending().await;
        if self.confirmed.is_empty() {
            self.log("没有找到可用端点：握手无应答，或应答的端点数据面不通。可以检查本机/机房是否放行 UDP、换端口再试")
                .await;
        } else {
            self.log(format!("搜索完成，确认 {} 个可用地址", self.confirmed.len())).await;
        }
        let done = self.elapsed().as_secs() as usize;
        self.emit(ScanEvent::Finished { done, found: self.confirmed.len() }).await;
    }

    /// 快速档没有任何确认时，用更长的超时和更少的并发再搜一遍。
    async fn slow_pass(&mut self) {
        self.slow = true;
        self.log("快速搜索没有确认任何端点，改用更长超时重试").await;
        // 握手命中但数据验证失败的优先重验。
        let mut recheck = std::mem::take(&mut self.unconfirmed);
        for c in std::mem::take(&mut self.pending) {
            if !recheck.iter().any(|o| o.addr == c.addr) {
                recheck.push(c);
            }
        }
        recheck.sort_by_key(Candidate::rank);
        recheck.truncate(SLOW_RECHECK);
        self.checked.clear();
        self.add_pending(recheck);
        self.drain_pending().await;
        if self.stop_rule_met() {
            return;
        }
        self.search_pass().await;
    }

    async fn search_pass(&mut self) {
        let mut seeds = Vec::new();
        // 快速档找到的端口沿用；只有还没有端口时才重新找。
        if self.ports.is_empty() {
            self.discover_ports(&mut seeds).await;
            if self.stop_rule_met() {
                return;
            }
        }
        self.sample_rounds(seeds).await;
    }

    // ── 找端口 ──

    fn discovery_addresses(&mut self, count: usize, anchors: bool) -> Vec<IpAddr> {
        let mut out = Vec::new();
        if anchors {
            for pool in self.pools.iter_mut() {
                if out.len() >= count {
                    break;
                }
                if let Some(ip) = pool.anchor() {
                    out.push(ip);
                }
            }
        }
        // IPv6 前缀排前面，保证混合列表里两个地址族都会试到。
        let mut order: Vec<usize> = (0..self.pools.len()).collect();
        order.sort_by_key(|i| !self.pools[*i].is_v6());
        let mut idle = 0usize;
        let mut i = 0usize;
        while out.len() < count && idle < order.len() {
            let idx = order[i % order.len()];
            i += 1;
            match self.pools[idx].next(&mut self.rng) {
                Some(ip) => {
                    idle = 0;
                    out.push(ip);
                }
                None => idle += 1,
            }
        }
        out
    }

    fn slow_discovery_addresses(&self) -> Vec<IpAddr> {
        let count = SLOW.discovery_addresses;
        let v4: Vec<_> = self.discovery_hosts.iter().filter(|a| a.is_ipv4()).copied().collect();
        let v6: Vec<_> = if self.ipv6 {
            self.discovery_hosts.iter().filter(|a| a.is_ipv6()).copied().collect()
        } else {
            Vec::new()
        };
        let mut picked = Vec::new();
        let mut i = 0;
        while picked.len() < count && (i < v4.len() || i < v6.len()) {
            if i < v4.len() {
                picked.push(v4[i]);
            }
            if i < v6.len() && picked.len() < count {
                picked.push(v6[i]);
            }
            i += 1;
        }
        picked
    }

    async fn discover_ports(&mut self, seeds: &mut Vec<SocketAddr>) {
        let pace = self.pace();
        if !self.slow {
            self.discovery_hosts = self.discovery_addresses(pace.discovery_addresses, true);
        }
        let addresses = if self.slow {
            self.slow_discovery_addresses()
        } else {
            self.discovery_hosts.clone()
        };
        if addresses.is_empty() {
            return;
        }
        let primary: Vec<u16> = self.opts.ports.clone();
        let cross = |hosts: &[IpAddr], ports: &[u16]| -> Vec<SocketAddr> {
            hosts
                .iter()
                .flat_map(|h| ports.iter().map(move |p| SocketAddr::new(*h, *p)))
                .collect()
        };

        self.stage("找端口").await;
        self.log(format!("在 {} 个地址上探测常用端口 {:?}", addresses.len(), primary)).await;
        let mut found: Vec<Candidate> = Vec::new();
        self.probe_targets(cross(&addresses, &primary), true, Some(&mut found)).await;
        if self.stop_rule_met() {
            return;
        }

        if found.is_empty()
            && (!self.slow || self.budget_left() >= SLOW_FALLBACK_MIN_LEFT)
        {
            let extra: Vec<u16> =
                WARP_ALL_PORTS.iter().copied().filter(|p| !primary.contains(p)).collect();
            let hosts = &addresses[..addresses.len().min(if self.slow { 1 } else { FALLBACK_ADDRESSES })];
            self.log(format!("常用端口都没有应答，改试另外 {} 个端口", extra.len())).await;
            self.probe_targets(cross(hosts, &extra), true, Some(&mut found)).await;
        }
        if found.is_empty() {
            return;
        }

        // 端口按应答次数排序，次数相同按常用程度。
        let mut answers: HashMap<u16, usize> = HashMap::new();
        for c in &found {
            *answers.entry(c.port).or_default() += 1;
        }
        let rank = |port: u16| -> usize {
            primary
                .iter()
                .position(|p| *p == port)
                .unwrap_or_else(|| {
                    primary.len()
                        + WARP_ALL_PORTS.iter().position(|p| *p == port).unwrap_or(usize::MAX / 2)
                })
        };
        let mut ports: Vec<u16> = answers.keys().copied().collect();
        ports.sort_by(|a, b| answers[b].cmp(&answers[a]).then(rank(*a).cmp(&rank(*b))));
        self.log(format!("有应答的端口：{:?}", ports)).await;
        self.ports = ports;

        // 每个有应答的地址，用它最好的端口作为第一轮的种子。
        let mut seeded = HashSet::new();
        for port in self.ports.clone() {
            for c in found.iter().filter(|c| c.port == port) {
                if seeded.insert(c.addr) {
                    seeds.push(SocketAddr::new(c.addr, port));
                }
            }
        }
    }

    // ── 搜地址段 ──

    fn round_targets(&mut self) -> Vec<SocketAddr> {
        if self.ports.is_empty() {
            return Vec::new();
        }
        let mut per_pool: Vec<Vec<IpAddr>> = Vec::new();
        for pool in self.pools.iter_mut() {
            let mut picks = Vec::new();
            for _ in 0..PER_PREFIX {
                match pool.next(&mut self.rng) {
                    Some(ip) => picks.push(ip),
                    None => break,
                }
            }
            if !picks.is_empty() {
                per_pool.push(picks);
            }
        }
        // 各地址段交错，端口在已找到的端口间轮转。
        let mut targets = Vec::new();
        for i in 0..PER_PREFIX {
            for picks in &per_pool {
                if let Some(ip) = picks.get(i) {
                    let port = self.ports[self.port_cursor % self.ports.len()];
                    self.port_cursor += 1;
                    targets.push(SocketAddr::new(*ip, port));
                }
            }
        }
        targets.shuffle(&mut self.rng);
        targets
    }

    async fn sample_rounds(&mut self, seeds: Vec<SocketAddr>) {
        let mut round = 1usize;
        let mut seeds = Some(seeds);
        loop {
            if self.stop_rule_met() {
                return;
            }
            let mut targets = seeds.take().unwrap_or_default();
            targets.extend(self.round_targets());
            if targets.is_empty() {
                return;
            }
            self.stage("搜索地址段").await;
            self.log(format!("第 {round} 轮：探测 {} 个地址", targets.len())).await;
            self.probe_targets(targets, false, None).await;
            round += 1;
        }
    }

    // ── 握手探测 ──

    /// 分块探测；非找端口阶段，每块的命中立刻进入数据验证。
    async fn probe_targets(
        &mut self,
        targets: Vec<SocketAddr>,
        discovery: bool,
        mut winners: Option<&mut Vec<Candidate>>,
    ) {
        let chunk = self.opts.concurrency.clamp(1, 256);
        for part in targets.chunks(chunk) {
            if self.stop_rule_met() {
                return;
            }
            let part: Vec<SocketAddr> = if self.ipv6 {
                part.to_vec()
            } else {
                part.iter().copied().filter(SocketAddr::is_ipv4).collect()
            };
            if part.is_empty() {
                continue;
            }
            let (batch, v6_local_failure) = self.probe_chunk(&part, discovery).await;
            if v6_local_failure && self.ipv6 {
                self.ipv6 = false;
                self.pools.retain(|p| !p.is_v6());
                self.log("本机无法发送 IPv6，已跳过 IPv6 地址段").await;
            }
            if let Some(w) = winners.as_deref_mut() {
                w.extend(batch.iter().cloned());
            }
            self.progress().await;
            if !discovery {
                self.add_pending(batch);
                self.drain_pending().await;
            }
        }
    }

    async fn probe_chunk(&self, targets: &[SocketAddr], discovery: bool) -> (Vec<Candidate>, bool) {
        let pace = self.pace();
        let attempts = if discovery { pace.discovery_attempts } else { pace.attempts };
        let mut set = JoinSet::new();
        for (i, target) in targets.iter().copied().enumerate() {
            if i > 0 {
                tokio::time::sleep(SPAWN_INTERVAL).await;
            }
            let identity = self.identity.clone();
            let wait = pace.handshake_timeout;
            set.spawn(async move {
                let probe = probe_target(&identity, target, attempts, wait).await;
                (target, probe)
            });
        }
        let mut winners = Vec::new();
        let mut v6_local_failure = false;
        while let Some(joined) = set.join_next().await {
            let Ok((target, probe)) = joined else { continue };
            if probe.local_failure && target.is_ipv6() {
                v6_local_failure = true;
            }
            if let Some(rtt) = probe.median.filter(|_| probe.answered > 0) {
                winners.push(Candidate {
                    addr: target.ip(),
                    port: target.port(),
                    sent: probe.sent,
                    answered: probe.answered,
                    rtt,
                });
            }
        }
        (winners, v6_local_failure)
    }

    // ── 数据验证 ──

    fn add_pending(&mut self, winners: Vec<Candidate>) {
        for c in winners {
            if self.checked.contains(&c.addr) || self.confirmed.contains_key(&c.addr) {
                continue;
            }
            if let Some(existing) = self.pending.iter_mut().find(|p| p.addr == c.addr) {
                if c.better_than(existing) {
                    *existing = c;
                }
                continue;
            }
            self.pending.push(c);
        }
        self.pending.sort_by_key(Candidate::rank);
    }

    /// 逐批做数据验证。停止规则在每批**之前**检查：已经确认够了就不再多验证，
    /// 剩下的候选留在 `pending` 里（快速档转慢速档时会被重验）。
    async fn drain_pending(&mut self) {
        while !self.pending.is_empty() && !self.stop_rule_met() {
            let take = self.pending.len().min(DATA_BATCH);
            let batch: Vec<Candidate> = self.pending.drain(..take).collect();
            for c in &batch {
                self.checked.insert(c.addr);
            }
            self.data_check(batch).await;
        }
    }

    async fn data_check(&mut self, batch: Vec<Candidate>) {
        let Some(verify) = self.verify.clone() else {
            // 不做数据验证：握手命中即视为可用。
            for c in batch {
                self.confirm(c, false).await;
            }
            return;
        };
        self.stage("数据验证").await;
        self.log(format!("对 {} 个端点做数据验证", batch.len())).await;
        let data_timeout = self.pace().data_timeout;
        let mut set = JoinSet::new();
        for (index, c) in batch.iter().enumerate() {
            let verify = verify.clone();
            let addr = c.socket_addr();
            set.spawn(async move { (index, verify(addr, data_timeout).await) });
        }
        let mut ok = vec![false; batch.len()];
        while let Some(joined) = set.join_next().await {
            if let Ok((index, passed)) = joined {
                ok[index] = passed;
            }
        }
        for (c, passed) in batch.into_iter().zip(ok) {
            if passed {
                self.confirm(c, true).await;
            } else {
                self.unconfirmed.push(c);
            }
        }
    }

    async fn confirm(&mut self, c: Candidate, verified: bool) {
        let is_new = !self.confirmed.contains_key(&c.addr);
        match self.confirmed.get(&c.addr) {
            Some(old) if !c.better_than(old) => return,
            _ => {}
        }
        if is_new {
            self.last_confirm = Some(Instant::now());
        }
        self.emit(ScanEvent::Found {
            host: c.addr.to_string(),
            port: c.port,
            rtt_ms: c.rtt.as_millis() as u64,
            ok: c.answered,
            total: c.sent,
            loss_pct: c.loss_pct(),
            verified,
        })
        .await;
        self.confirmed.insert(c.addr, c);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(sent: usize, answered: usize, ms: u64) -> Candidate {
        Candidate {
            addr: "162.159.192.1".parse().unwrap(),
            port: 2408,
            sent,
            answered,
            rtt: Duration::from_millis(ms),
        }
    }

    #[test]
    fn loss_pct_rounds() {
        assert_eq!(cand(3, 3, 10).loss_pct(), 0);
        assert_eq!(cand(3, 2, 10).loss_pct(), 33);
        assert_eq!(cand(3, 1, 10).loss_pct(), 67);
        assert_eq!(cand(0, 0, 10).loss_pct(), 100);
    }

    #[test]
    fn lower_loss_beats_lower_rtt() {
        // 丢包少的优先，即便 RTT 更高。
        assert!(cand(3, 3, 200).better_than(&cand(3, 2, 20)));
        assert!(cand(3, 3, 20).better_than(&cand(3, 3, 200)));
    }

    #[test]
    fn v4_pool_never_repeats_and_exhausts() {
        let mut pool = Pool::v4(Ipv4Addr::new(162, 159, 192, 1));
        let mut rng = StdRng::seed_from_u64(1);
        let mut seen = HashSet::new();
        while let Some(ip) = pool.next(&mut rng) {
            assert!(seen.insert(ip), "repeated {ip}");
            // 不含 .0 / .255，且都在同一个 /24。
            let IpAddr::V4(v4) = ip else { panic!() };
            assert_eq!(&v4.octets()[..3], &[162, 159, 192]);
            assert!(v4.octets()[3] >= 1 && v4.octets()[3] <= 254);
        }
        assert_eq!(seen.len(), 254);
        assert!(pool.exhausted);
    }

    #[test]
    fn anchor_is_dot_one_and_only_once() {
        let mut pool = Pool::v4(Ipv4Addr::new(188, 114, 96, 1));
        assert_eq!(pool.anchor(), Some("188.114.96.1".parse().unwrap()));
        assert_eq!(pool.anchor(), None);
        // 锚点已占用，随机抽样不会再给出它。
        let mut rng = StdRng::seed_from_u64(2);
        let mut all = HashSet::new();
        while let Some(ip) = pool.next(&mut rng) {
            all.insert(ip);
        }
        assert!(!all.contains(&"188.114.96.1".parse::<IpAddr>().unwrap()));
        assert_eq!(all.len(), 253);
    }

    #[test]
    fn v6_pool_stays_in_prefix() {
        let mut pool = Pool::v6("2606:4700:d0::".parse().unwrap());
        let mut rng = StdRng::seed_from_u64(3);
        for _ in 0..50 {
            let Some(IpAddr::V6(ip)) = pool.next(&mut rng) else { panic!() };
            assert_eq!(&ip.segments()[..4], &[0x2606, 0x4700, 0x00d0, 0]);
        }
    }

    #[test]
    fn build_pools_counts() {
        assert_eq!(build_pools(false).len(), 7);
        assert_eq!(build_pools(true).len(), 9);
    }

    #[test]
    fn all_ports_contain_primary() {
        for p in WARP_PRIMARY_PORTS {
            assert!(WARP_ALL_PORTS.contains(&p));
        }
    }

    use tokio::net::UdpSocket;

    /// 在 127.0.0.1..=254 的同一个端口上都起一个假 WARP 端点（对合法 initiation 回握手响应）。
    async fn spawn_loopback_endpoints() -> u16 {
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let mut socks = vec![first];
        for last in 2..=254u8 {
            if let Ok(s) = UdpSocket::bind(SocketAddr::from(([127, 0, 0, last], port))).await {
                socks.push(s);
            }
        }
        for sock in socks {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                    if n != 148 {
                        continue;
                    }
                    let mut resp = [0u8; 92];
                    resp[0] = 2;
                    resp[8..12].copy_from_slice(&buf[4..8]);
                    let _ = sock.send_to(&resp, peer).await;
                }
            });
        }
        port
    }

    fn test_identity() -> ProbeIdentity {
        ProbeIdentity { private_key: [7; 32], peer_public_key: [9; 32], reserved: [1, 2, 3] }
    }

    async fn collect(mut rx: mpsc::Receiver<ScanEvent>) -> Vec<ScanEvent> {
        let mut out = Vec::new();
        while let Some(e) = rx.recv().await {
            out.push(e);
        }
        out
    }

    #[tokio::test]
    async fn end_to_end_discovers_port_samples_and_verifies() {
        let port = spawn_loopback_endpoints().await;
        let (tx, rx) = mpsc::channel(4096);
        // 数据验证只放行最后一个字节为偶数的地址：模拟“握手通但数据不通”。
        let verify: Verifier = Arc::new(|addr, _| {
            Box::pin(async move {
                matches!(addr.ip(), IpAddr::V4(v4) if v4.octets()[3] % 2 == 0)
            })
        });
        let opts = SearchOptions {
            // 常用端口里混入一个必然不通的端口，端口发现应只保留有应答的那个。
            ports: vec![port.wrapping_add(1).max(1025), port],
            concurrency: 32,
            ipv6: false,
            stop_after: 3,
            budget: Duration::from_secs(20),
            fast_pass: Duration::from_secs(10),
            quiet: Duration::from_secs(5),
        };
        let pools = vec![Pool::v4(Ipv4Addr::new(127, 0, 0, 1))];
        let handle = tokio::spawn(search_in_pools(
            test_identity(),
            opts,
            Some(verify),
            tx,
            pools,
            false,
        ));
        let events = collect(rx).await;
        handle.await.unwrap();

        let found: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                ScanEvent::Found { host, port: p, verified, loss_pct, .. } => {
                    Some((host.clone(), *p, *verified, *loss_pct))
                }
                _ => None,
            })
            .collect();
        // stop_after 是“至少确认这么多个后停止”：同一批并发验证的端点会一起落地，
        // 所以允许超出不多于一批（DATA_BATCH - 1）。
        assert!(
            (3..3 + DATA_BATCH).contains(&found.len()),
            "should stop shortly after three confirmed, got {}: {found:?}",
            found.len()
        );
        for (host, p, verified, loss) in &found {
            let last: u8 = host.rsplit('.').next().unwrap().parse().unwrap();
            assert_eq!(last % 2, 0, "odd address {host} must fail data verification");
            assert_eq!(*p, port);
            assert!(*verified);
            assert_eq!(*loss, 0);
        }
        let distinct: HashSet<_> = found.iter().map(|f| f.0.clone()).collect();
        assert_eq!(distinct.len(), found.len(), "each address is reported once");
        assert!(matches!(
            events.last(),
            Some(ScanEvent::Finished { found: n, .. }) if *n == found.len()
        ));
        assert!(events.iter().any(|e| matches!(e, ScanEvent::Stage { name } if name == "找端口")));
        assert!(events.iter().any(|e| matches!(e, ScanEvent::Stage { name } if name == "数据验证")));
    }

    #[tokio::test]
    async fn without_verifier_handshake_hits_count_and_flag_unverified() {
        let port = spawn_loopback_endpoints().await;
        let (tx, rx) = mpsc::channel(4096);
        let opts = SearchOptions {
            ports: vec![port],
            ipv6: false,
            stop_after: 2,
            budget: Duration::from_secs(20),
            ..SearchOptions::default()
        };
        let pools = vec![Pool::v4(Ipv4Addr::new(127, 0, 0, 1))];
        let handle = tokio::spawn(search_in_pools(test_identity(), opts, None, tx, pools, false));
        let events = collect(rx).await;
        handle.await.unwrap();
        let verified: Vec<bool> = events
            .iter()
            .filter_map(|e| match e {
                ScanEvent::Found { verified, .. } => Some(*verified),
                _ => None,
            })
            .collect();
        // 没有验证器：握手命中即确认，且都标记为未验证；同一探测块的命中一起落地。
        assert!(verified.len() >= 2, "stop_after=2, got {}", verified.len());
        assert!(verified.iter().all(|v| !*v));
    }

    #[tokio::test]
    async fn nothing_answers_ends_with_zero_found() {
        // 没有任何端点在监听：回环上的端口会立刻 ICMP 不可达，找端口无结果后应直接结束。
        let (tx, rx) = mpsc::channel(4096);
        let opts = SearchOptions {
            ports: vec![9],
            ipv6: false,
            budget: Duration::from_secs(1),
            fast_pass: Duration::from_millis(300),
            ..SearchOptions::default()
        };
        let pools = vec![Pool::v4(Ipv4Addr::new(127, 0, 0, 1))];
        let handle = tokio::spawn(search_in_pools(test_identity(), opts, None, tx, pools, false));
        let events = collect(rx).await;
        handle.await.unwrap();
        assert!(matches!(events.last(), Some(ScanEvent::Finished { found: 0, .. })));
    }
}
