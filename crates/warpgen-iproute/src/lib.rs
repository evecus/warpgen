//! warpgen-iproute：Linux 全局透明代理控制面（ip-auto-route，tproxy）。
//!
//! 参考 ant（nexa 风格）的 `ip_auto_route` 实现，精简为 **仅 tproxy + 仅 nftables**：
//!
//! - nftables 劫持规则（本地 router + 可选 LAN），单一 `table inet warpgen-iproute`
//! - 策略路由：`ip rule add pref P fwmark M/mask table T` +
//!   `ip route add local default dev lo table T`（v4/v6）
//! - 防回环（[`BypassType`]）：cgroup（默认，可用时）/ gid（配合 bypass-gid、
//!   可选 primary-gid 提前 setgid）/ mark（对进程自身 SO_MARK）
//! - 保留网段（RFC1918/链路本地等）与 Fake-IP 网段不劫持
//! - DNS 劫持：本地/LAN 53 → dns_port（warpgen-client 的 DNS 劫持监听）
//! - bridge-nf sysctl 临时关闭 + 恢复
//! - RAII [`Guard`]：drop 时完整清理（nft 表 / ip rule / route / sysctl）
//!
//! 仅支持 Linux；其他平台 `apply` 返回错误，规则生成函数不参与编译。
//!
//! ## 为什么防回环不能只靠 tproxy fwmark
//!
//! 策略路由按 fwmark `0x80/0xff` 把包送进 `lo`，再由 prerouting `tproxy to :port`
//! 交给本进程。若本进程自己发出的流量也带 0x80 标记，就会被再次送回 tproxy
//! 形成回环。因此 output 链先按 bypass 规则（cgroup / skgid / mark）放过本进程
//! 流量，再做标记。

use anyhow::Result;
use serde::{Deserialize, Serialize};

#[cfg(any(target_os = "linux", target_os = "android"))]
mod cgroup;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod nft;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod route;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod sysctl;

/// nft 表名 / comment 标签。
#[cfg(any(target_os = "linux", target_os = "android"))]
pub const TABLE: &str = "warpgen-iproute";

/// 劫持 fwmark（nexa routing.tproxy_fw_mark）：被标记的包走策略路由进 lo。
#[cfg(any(target_os = "linux", target_os = "android"))]
pub const TPROXY_FWMARK: u32 = 0x0000_0080;

/// fwmark 位窗（nexa routing.tproxy_fw_mask）：只动低 8 位，不破坏其他服务的标记。
#[cfg(any(target_os = "linux", target_os = "android"))]
pub const FW_MASK: u32 = 0x0000_00ff;

/// 进程出站 SO_MARK 默认值（ant `global.mark` 同款 auto 255）。
///
/// 刻意不同于劫持 fwmark（0x80，落在 0x80/0xff 位窗内）：两者相等时进程自身
/// 的出站包会命中 `ip rule fwmark` 策略路由进 lo，被 prerouting tproxy 再劫持，
/// 形成回环。255 & 0xff = 0xff ≠ 0x80，普通路由直达。
pub const SO_MARK_DEFAULT: u32 = 0x0000_00ff;

/// 策略路由表号 / 优先级（nexa 同款 80 / 1024）。
#[cfg(any(target_os = "linux", target_os = "android"))]
pub const TPROXY_TABLE: u32 = 80;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub const TPROXY_PREF: u32 = 1024;

/// 默认 cgroup v2 子目录名 → `/sys/fs/cgroup/services/<name>`。
#[cfg(any(target_os = "linux", target_os = "android"))]
pub const CGROUP_NAME: &str = "warpgen";
/// cgroup v1 net_cls classid。
#[cfg(any(target_os = "linux", target_os = "android"))]
pub const CGROUP_ID: &str = "0x07250725";

/// 永不劫持的保留 IPv4 目的网段（nexa proxy.reserved_ip）。
#[cfg(any(target_os = "linux", target_os = "android"))]
pub const RESERVED_IP4: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "127.0.0.0/8",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

/// 永不劫持的保留 IPv6 目的网段（nexa proxy.reserved_ip6）。
#[cfg(any(target_os = "linux", target_os = "android"))]
pub const RESERVED_IP6: &[&str] = &[
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "100::/64",
    "64:ff9b::/96",
    "2001::/32",
    "2001:10::/28",
    "2001:20::/28",
    "2001:db8::/32",
    "2002::/16",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// 用户侧配置（面板/配置文件可直接 serde）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    /// tproxy 监听端口（warpgen-client tproxy inbound 的端口）。
    pub tproxy_port: u16,
    /// 同时生成 IPv6 规则与 v6 策略路由。
    #[serde(default)]
    pub ipv6: bool,
    /// 把 53 端口 redirect 到 dns_port（warpgen-client DNS 劫持监听）。
    #[serde(default)]
    pub dns_hijack: bool,
    /// DNS 劫持监听端口（dns_hijack = true 时必填）。
    #[serde(default)]
    pub dns_port: u16,
    /// Fake-IP v4 网段（从保留网段豁免中排除，保证 fakeip 目标可达）。
    #[serde(default)]
    pub fakeip_v4: Option<String>,
    /// Fake-IP v6 网段。
    #[serde(default)]
    pub fakeip_v6: Option<String>,
    /// Fake-IP ping 豁免：echo-request 到 fakeip 网段 redirect 回本机（可 ping 通）。
    #[serde(default)]
    pub fakeip_ping: bool,
    /// 防回环机制：`cgroup`（默认）/ `gid` / `mark`；缺省自动选 cgroup，不可用退 mark。
    #[serde(default)]
    pub bypass_type: Option<String>,
    /// 额外放行的 GID 列表（`meta skgid`）。
    #[serde(default)]
    pub bypass_gid: Vec<u32>,
    /// 额外放行的 UID 列表（`meta skuid`）。
    #[serde(default)]
    pub bypass_uid: Vec<u32>,
    /// 额外放行的 cgroup 路径列表（`socket cgroupv2 level N "path"`）。
    #[serde(default)]
    pub bypass_cgroup: Vec<String>,
    /// cgroup v2 子目录名（bypass-type=cgroup 时）。
    #[serde(default)]
    pub cgroup_name: Option<String>,
    /// cgroup v1 net_cls classid（bypass-type=cgroup 且 v1 时）。
    #[serde(default)]
    pub cgroup_id: Option<String>,
    /// bypass-type=gid 时把进程 egid 固定到该 GID（需要 CAP_SETGID，必须在
    /// 任何 socket 创建前调用 [`early_prepare`]）；0 或缺省沿用当前 egid。
    #[serde(default)]
    pub primary_gid: Option<u32>,
    /// 进程出站 SO_MARK（ant `global.mark` 对应）：给进程自身所有出站 socket
    /// 打标，防回环用。0/缺省 → `WARPGEN_SO_MARK` 环境变量 → 255。
    /// 不得与劫持 fwmark（0x80/0xff）同值，见 [`resolve_so_mark`]。
    #[serde(default)]
    pub mark: Option<u32>,
    /// 劫持 LAN 侧流量（prerouting，需要 lan_interface）。
    #[serde(default)]
    pub lan_proxy: bool,
    /// LAN 入口网卡列表。
    #[serde(default)]
    pub lan_interface: Vec<String>,
    /// LAN 侧按源 IP 放行（不劫持）。
    #[serde(default)]
    pub lan_bypass_ip: Vec<String>,
    /// LAN 侧按源 MAC 放行（不劫持）。
    #[serde(default)]
    pub lan_bypass_mac: Vec<String>,
    /// 劫持本机（router/output）流量；默认 true。
    #[serde(default)]
    pub router_proxy: Option<bool>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use super::*;
    use anyhow::bail;

    /// 防回环机制。
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum BypassType {
        /// `socket cgroupv2 level N "path"`（v2）/ `meta cgroup <id>`（v1）。
        Cgroup,
        /// `meta skgid { <primary_gid> }` — 匹配进程有效 GID。
        Gid,
        /// `meta mark & 0xffffffff == <SO_MARK>` — 匹配进程自身 SO_MARK。
        Mark,
    }

    /// 解析后的运行参数。
    #[derive(Debug, Clone)]
    pub struct Params {
        pub tproxy_port: u16,
        pub ipv6: bool,
        pub dns_hijack: bool,
        pub dns_port: u16,
        pub fakeip_v4: Option<String>,
        pub fakeip_v6: Option<String>,
        pub fakeip_ping: bool,
        pub bypass_type: BypassType,
        pub bypass_uid: Vec<u32>,
        pub bypass_gid: Vec<u32>,
        pub bypass_cgroup: Vec<String>,
        pub cgroup_name: String,
        pub cgroup_id: String,
        /// apply 时进程实际落位的 cgroup 路径（v2 相对 cgroup2 根）。
        pub cgroup_path: String,
        pub cgroup_level: usize,
        pub cgroup_v2: bool,
        /// bypass-type=gid 使用的有效 GID。
        pub primary_gid: u32,
        /// bypass-type=mark 使用的进程 SO_MARK。
        pub mark: u32,
        pub lan_proxy: bool,
        pub router_proxy: bool,
        pub lan_interface: Vec<String>,
        pub lan_bypass_ip: Vec<String>,
        pub lan_bypass_mac: Vec<String>,
        pub bypass_ip: Vec<String>,
        pub bypass_ip6: Vec<String>,
        pub fwmark: u32,
        pub fwmask: u32,
        pub table: u32,
        pub pref: u32,
    }

    impl Params {
        pub fn from_config(cfg: &Config) -> Result<Self> {
            if cfg.tproxy_port == 0 {
                bail!("iproute: tproxy_port is required");
            }
            if cfg.dns_hijack && cfg.dns_port == 0 {
                bail!("iproute: dns_port is required when dns_hijack is enabled");
            }
            let requested = match cfg
                .bypass_type
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .as_deref()
            {
                Some("") | None => None,
                Some("cgroup") => Some(BypassType::Cgroup),
                Some("gid") => Some(BypassType::Gid),
                Some("mark") => Some(BypassType::Mark),
                Some(other) => bail!(
                    "iproute: bypass-type `{other}` is invalid; expected cgroup|gid|mark"
                ),
            };
            let version = cgroup::detect();
            let bypass_type = match requested {
                Some(BypassType::Mark) => BypassType::Mark,
                Some(BypassType::Gid) => BypassType::Gid,
                Some(BypassType::Cgroup) if version == cgroup::Version::None => {
                    tracing::warn!(
                        "iproute: bypass-type=cgroup requested, but no writable cgroup \
                         mount was found; falling back to bypass-type=mark"
                    );
                    BypassType::Mark
                }
                Some(BypassType::Cgroup) => BypassType::Cgroup,
                None if version == cgroup::Version::None => {
                    tracing::warn!("iproute: cgroup unavailable, using mark for loop prevention");
                    BypassType::Mark
                }
                None => BypassType::Cgroup,
            };
            let cgroup_name = cfg
                .cgroup_name
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| CGROUP_NAME.to_string());
            let cgroup_id = cfg
                .cgroup_id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| CGROUP_ID.to_string());
            let mark = super::resolve_so_mark(cfg)?;
            Ok(Self {
                tproxy_port: cfg.tproxy_port,
                ipv6: cfg.ipv6,
                dns_hijack: cfg.dns_hijack,
                dns_port: cfg.dns_port,
                fakeip_v4: cfg.fakeip_v4.clone().filter(|s| !s.trim().is_empty()),
                fakeip_v6: cfg.fakeip_v6.clone().filter(|s| !s.trim().is_empty()),
                fakeip_ping: cfg.fakeip_ping,
                bypass_type,
                bypass_uid: cfg.bypass_uid.clone(),
                bypass_gid: cfg.bypass_gid.clone(),
                bypass_cgroup: cfg
                    .bypass_cgroup
                    .iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
                cgroup_name: cgroup_name.clone(),
                cgroup_id,
                cgroup_path: format!("services/{cgroup_name}"),
                cgroup_level: 2,
                cgroup_v2: version == cgroup::Version::V2,
                primary_gid: cfg.primary_gid.unwrap_or(0),
                mark,
                lan_proxy: cfg.lan_proxy && !cfg.lan_interface.is_empty(),
                router_proxy: cfg.router_proxy.unwrap_or(true),
                lan_interface: cfg
                    .lan_interface
                    .iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
                lan_bypass_ip: cfg.lan_bypass_ip.clone(),
                lan_bypass_mac: cfg.lan_bypass_mac.clone(),
                bypass_ip: RESERVED_IP4.iter().map(|s| s.to_string()).collect(),
                bypass_ip6: RESERVED_IP6.iter().map(|s| s.to_string()).collect(),
                fwmark: TPROXY_FWMARK,
                fwmask: FW_MASK,
                table: TPROXY_TABLE,
                pref: TPROXY_PREF,
            })
        }
    }

    /// 解析进程出站 SO_MARK：显式配置 > `WARPGEN_SO_MARK` 环境变量 > 255。
    ///
    /// 无论防回环类型是哪种（cgroup / gid / mark），调用方都应在创建任何出站
    /// socket 之前把该值打上 SO_MARK（参考 ant `sockopt`）：mark 防回环必需；
    /// cgroup/gid 下无害（值在劫持 fwmark 位窗外），并兜底 apply 时 cgroup
    /// 不可用自动降级 mark 的场景。
    ///
    /// 校验：不允许与劫持 fwmark（0x80，位窗 0xff）同值，否则进程自身出站
    /// 包会命中 `ip rule fwmark` 策略路由形成回环。
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn resolve_so_mark(cfg: &Config) -> Result<u32> {
        let mark = raw_so_mark(cfg);
        if mark & FW_MASK == TPROXY_FWMARK {
            bail!(
                "iproute: so-mark {mark:#x} conflicts with the tproxy fwmark \
                 {TPROXY_FWMARK:#x}/{FW_MASK:#x}; pick a value outside the low-8-bit window"
            );
        }
        Ok(mark)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn raw_so_mark(cfg: &Config) -> u32 {
        cfg.mark
            .filter(|m| *m != 0)
            .or_else(|| {
                std::env::var("WARPGEN_SO_MARK").ok().and_then(|v| {
                    u32::from_str_radix(v.trim().trim_start_matches("0x"), 16).ok()
                })
            })
            .unwrap_or(SO_MARK_DEFAULT)
    }

    /// bypass-type=gid 时在任何 socket 创建前固定 egid。
    ///
    /// * `primary_gid` 有值且不同 → `setgid(g)`（不动 supplementary groups）。
    /// * 结果为 0 拒绝：匹配 `skgid 0` 会放行整个 root 组，防回环失效。
    pub fn early_prepare(cfg: &Config) -> Result<()> {
        if cfg.bypass_type.as_deref().map(|s| s.trim().to_ascii_lowercase()).as_deref() != Some("gid")
        {
            return Ok(());
        }
        let current = unsafe { libc::getegid() } as u32;
        let target = cfg.primary_gid.unwrap_or(current);
        if target == 0 {
            bail!(
                "iproute: bypass-type=gid requires a non-zero GID (current egid is 0 and \
                 primary-gid is unset or 0); set primary-gid or use bypass-type cgroup|mark"
            );
        }
        if target != current {
            let rc = unsafe { libc::setgid(target as libc::gid_t) };
            if rc != 0 {
                return Err(anyhow::anyhow!(
                    "setgid({target}): {} (need CAP_SETGID / root)",
                    std::io::Error::last_os_error()
                ));
            }
            let after = unsafe { libc::getegid() } as u32;
            if after != target {
                bail!("setgid({target}) reported success but egid is still {after}");
            }
            tracing::info!(from = current, to = target, "iproute: setgid for GID bypass");
        }
        Ok(())
    }

    /// RAII guard：drop 时清理防火墙规则 + 策略路由 + sysctl。
    pub struct Guard {
        inner: Option<Params>,
    }

    /// 应用全部规则。失败时清理半成品并返回 Err。
    pub fn apply(cfg: &Config) -> Result<Guard> {
        let mut params = Params::from_config(cfg)?;

        // 防回环身份落位：cgroup 立即进入；gid 依赖 early_prepare 已固定 egid。
        if params.bypass_type == BypassType::Cgroup {
            match cgroup::enter(&params.cgroup_name, &params.cgroup_id) {
                Ok(pl) => {
                    params.cgroup_path = pl.path;
                    params.cgroup_level = pl.level;
                    params.cgroup_v2 = pl.version == cgroup::Version::V2;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "iproute: could not join cgroup, fallback to mark");
                    params.bypass_type = BypassType::Mark;
                }
            }
        } else if params.bypass_type == BypassType::Gid {
            let gid = unsafe { libc::getegid() } as u32;
            if gid == 0 {
                tracing::warn!(
                    "iproute: bypass-type=gid but egid is still 0 at apply time; \
                     falling back to mark"
                );
                params.bypass_type = BypassType::Mark;
            } else {
                params.primary_gid = gid;
            }
        }

        tracing::info!(
            port = params.tproxy_port,
            bypass = ?params.bypass_type,
            fwmark = format!("0x{:x}/0x{:x}", params.fwmark, params.fwmask),
            table = params.table,
            pref = params.pref,
            router = params.router_proxy,
            lan = params.lan_proxy,
            "iproute: applying"
        );

        sysctl::prepare(&params);

        if let Err(e) = route::install(&params) {
            cleanup_all(&params);
            return Err(e.context("iproute: policy routing"));
        }
        if let Err(e) = nft::apply(&params) {
            cleanup_all(&params);
            return Err(e.context("iproute: nftables rules"));
        }

        Ok(Guard { inner: Some(params) })
    }

    fn cleanup_all(p: &Params) {
        nft::cleanup();
        route::cleanup(p);
        sysctl::restore();
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            let Some(params) = self.inner.take() else {
                return;
            };
            tracing::info!("iproute: cleanup on drop");
            cleanup_all(&params);
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use imp::*;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn early_prepare_cfg(cfg: &Config) -> Result<()> {
    early_prepare(cfg)
}

/// 非 Linux 平台占位：始终报错。
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn early_prepare(_cfg: &Config) -> Result<()> {
    anyhow::bail!("iproute is only supported on Linux")
}

/// 非 Linux 平台占位 guard（不可构造，仅用于统一签名）。
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub struct Guard {
    _priv: (),
}

/// 非 Linux 平台占位：始终报错。
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn apply(_cfg: &Config) -> Result<Guard> {
    anyhow::bail!("iproute is only supported on Linux")
}

/// 非 Linux 占位：返回默认 SO_MARK（255）。
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn resolve_so_mark(_cfg: &Config) -> Result<u32> {
    Ok(SO_MARK_DEFAULT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_serde_roundtrip() {
        let json = r#"{
            "tproxy_port": 7878,
            "ipv6": false,
            "dns_hijack": true,
            "dns_port": 5353,
            "fakeip_v4": "198.18.0.0/15",
            "bypass_type": "gid",
            "bypass_gid": [7777],
            "primary_gid": 7777
        }"#;
        let cfg: Config = serde_json::from_str(json).unwrap();
        assert_eq!(cfg.tproxy_port, 7878);
        assert_eq!(cfg.bypass_gid, vec![7777]);
        assert_eq!(cfg.primary_gid, Some(7777));
        assert_eq!(cfg.fakeip_v4.as_deref(), Some("198.18.0.0/15"));
    }

    /// SO_MARK 解析：缺省 255；与劫持 fwmark 0x80（位窗 0xff）同值被拒。
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn so_mark_resolution() {
        let cfg = Config::default();
        assert_eq!(resolve_so_mark(&cfg).unwrap(), SO_MARK_DEFAULT);
        let mut cfg = Config::default();
        cfg.mark = Some(TPROXY_FWMARK);
        assert!(resolve_so_mark(&cfg).is_err(), "mark == fwmark must be rejected");
        cfg.mark = Some(0x100);
        assert_eq!(resolve_so_mark(&cfg).unwrap(), 0x100);
    }
}
