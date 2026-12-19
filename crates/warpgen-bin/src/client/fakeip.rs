//! Fake-IP 池（参考 ant 的 `dns/fakeip.rs`，内存版，无持久化）。
//!
//! 「默认 warp 代理出站的域名走 fakeip」：DNS 劫持按路由决策，warp 出站的
//! 域名分配一个 fakeip 网段内的假地址并建立「域名 ↔ 假地址」双向映射；
//! tproxy / mixed 收到目标是 fakeip 的连接时反查域名，强制走 warp 出站
//! （先经代理 DNS 解析真实 IP 再通过隧道拨号），从而：
//!
//! - 系统层看到的 DNS 应答是 fakeip，真实解析只发生在 WARP 隧道内；
//! - 分流决策在域名层面完成，不依赖真实 IP 规则匹配。

use anyhow::{bail, Result};
use ipnet::IpNet;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

pub struct FakeIpPool {
    v4: Option<Range<u32>>,
    v6: Option<Range<u128>>,
    by_domain4: Mutex<HashMap<String, Ipv4Addr>>,
    by_domain6: Mutex<HashMap<String, Ipv6Addr>>,
    by_ip: Mutex<HashMap<IpAddr, String>>,
}

struct Range<N> {
    start: N,
    end: N,
    next: Mutex<N>,
}

impl FakeIpPool {
    /// `v4` / `v6` 形如 `198.18.0.0/15`、`fc00::/18`，至少给一个。
    pub fn new(v4: Option<&str>, v6: Option<&str>) -> Result<Self> {
        let v4 = match v4 {
            Some(s) if !s.trim().is_empty() => Some(parse_v4(s)?),
            _ => None,
        };
        let v6 = match v6 {
            Some(s) if !s.trim().is_empty() => Some(parse_v6(s)?),
            _ => None,
        };
        if v4.is_none() && v6.is_none() {
            bail!("fakeip requires at least one range (v4 and/or v6)");
        }
        Ok(Self {
            v4,
            v6,
            by_domain4: Mutex::new(HashMap::new()),
            by_domain6: Mutex::new(HashMap::new()),
            by_ip: Mutex::new(HashMap::new()),
        })
    }

    /// 目标 IP 是否落在 fakeip 网段内。
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v) => self
                .v4
                .as_ref()
                .map(|r| u32::from(v) >= r.start && u32::from(v) <= r.end)
                .unwrap_or(false),
            IpAddr::V6(v) => self
                .v6
                .as_ref()
                .map(|r| u128::from(v) >= r.start && u128::from(v) <= r.end)
                .unwrap_or(false),
        }
    }

    /// fakeip → 域名。
    pub fn domain_of(&self, ip: IpAddr) -> Option<String> {
        self.by_ip.lock().ok()?.get(&ip).cloned()
    }

    /// 为域名分配（或复用）fakeip。`v6` 选择地址族。
    pub fn allocate(&self, domain: &str, v6: bool) -> Option<IpAddr> {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() {
            return None;
        }
        if v6 {
            self.alloc6(&domain).map(IpAddr::V6)
        } else {
            self.alloc4(&domain).map(IpAddr::V4)
        }
    }

    /// 该域名是否已分配过（任一地址族）。
    pub fn has_domain(&self, domain: &str) -> bool {
        let d = domain.trim_end_matches('.').to_ascii_lowercase();
        match (self.by_domain4.lock(), self.by_domain6.lock()) {
            (Ok(m4), Ok(m6)) => m4.contains_key(&d) || m6.contains_key(&d),
            _ => false,
        }
    }

    fn alloc4(&self, domain: &str) -> Option<Ipv4Addr> {
        let range = self.v4.as_ref()?;
        let mut map = self.by_domain4.lock().ok()?;
        if let Some(ip) = map.get(domain) {
            return Some(*ip);
        }
        let mut next = range.next.lock().ok()?;
        let span = range.end.saturating_sub(range.start).saturating_add(1);
        for _ in 0..span {
            let n = *next;
            *next = if n >= range.end { range.start } else { n + 1 };
            let ip = Ipv4Addr::from(n);
            let mut by_ip = self.by_ip.lock().ok()?;
            if by_ip.contains_key(&IpAddr::V4(ip)) {
                continue;
            }
            by_ip.insert(IpAddr::V4(ip), domain.to_string());
            map.insert(domain.to_string(), ip);
            return Some(ip);
        }
        None
    }

    fn alloc6(&self, domain: &str) -> Option<Ipv6Addr> {
        let range = self.v6.as_ref()?;
        let mut map = self.by_domain6.lock().ok()?;
        if let Some(ip) = map.get(domain) {
            return Some(*ip);
        }
        let mut next = range.next.lock().ok()?;
        // 大段 v6 网段不做全量扫描，限制碰撞次数。
        for _ in 0..4096 {
            let n = *next;
            *next = if n >= range.end { range.start } else { n + 1 };
            let ip = Ipv6Addr::from(n);
            let mut by_ip = self.by_ip.lock().ok()?;
            if by_ip.contains_key(&IpAddr::V6(ip)) {
                continue;
            }
            by_ip.insert(IpAddr::V6(ip), domain.to_string());
            map.insert(domain.to_string(), ip);
            return Some(ip);
        }
        None
    }
}

fn parse_v4(s: &str) -> Result<Range<u32>> {
    let net: IpNet = s
        .trim()
        .parse()
        .map_err(|e| anyhow::anyhow!("fakeip v4 range `{s}`: {e}"))?;
    let IpNet::V4(net) = net else {
        bail!("fakeip v4 range must be an IPv4 CIDR, got `{s}`");
    };
    let mut start = u32::from(net.network());
    let mut end = u32::from(net.broadcast());
    // 大网段跳过网络/广播地址。
    if net.prefix_len() <= 30 {
        start += 1;
        end -= 1;
    }
    if start > end {
        bail!("fakeip v4 range `{s}` has no usable address");
    }
    Ok(Range {
        start,
        end,
        next: Mutex::new(start),
    })
}

fn parse_v6(s: &str) -> Result<Range<u128>> {
    let net: IpNet = s
        .trim()
        .parse()
        .map_err(|e| anyhow::anyhow!("fakeip v6 range `{s}`: {e}"))?;
    let IpNet::V6(net) = net else {
        bail!("fakeip v6 range must be an IPv6 CIDR, got `{s}`");
    };
    let start = u128::from(net.network()) + 1;
    let end = u128::from(net.broadcast());
    if start > end {
        bail!("fakeip v6 range `{s}` has no usable address");
    }
    Ok(Range {
        start,
        end,
        next: Mutex::new(start),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool() -> FakeIpPool {
        FakeIpPool::new(Some("198.18.0.0/15"), None).unwrap()
    }

    #[test]
    fn allocate_is_stable_per_domain() {
        let p = pool();
        let a = p.allocate("example.com", false).unwrap();
        let b = p.allocate("example.com.", false).unwrap();
        assert_eq!(a, b);
        assert!(p.contains(a));
    }

    #[test]
    fn domain_lookup_roundtrip() {
        let p = pool();
        let ip = p.allocate("www.example.com", false).unwrap();
        assert_eq!(p.domain_of(ip).as_deref(), Some("www.example.com"));
        let other = p.allocate("other.example.org", false).unwrap();
        assert_ne!(ip, other);
        assert_eq!(p.domain_of(other).as_deref(), Some("other.example.org"));
    }

    #[test]
    fn range_bounds_and_uniqueness() {
        let p = pool();
        let mut seen = std::collections::HashSet::new();
        for i in 0..256 {
            let ip = p.allocate(&format!("d{i}.test"), false).unwrap();
            assert!(seen.insert(ip));
            let IpAddr::V4(v) = ip else { panic!() };
            assert!(v.octets()[0] == 198 && (v.octets()[1] == 18 || v.octets()[1] == 19));
        }
    }

    #[test]
    fn outside_range_not_contained() {
        let p = pool();
        assert!(!p.contains("8.8.8.8".parse().unwrap()));
        assert!(p.contains("198.19.255.254".parse().unwrap()));
    }

    #[test]
    fn v6_pool() {
        let p = FakeIpPool::new(None, Some("fc00::/18")).unwrap();
        let ip = p.allocate("v6.example.com", true).unwrap();
        assert!(matches!(ip, IpAddr::V6(_)));
        assert!(p.contains(ip));
        assert_eq!(p.domain_of(ip).as_deref(), Some("v6.example.com"));
        // v6 池不分配 v4
        assert!(p.allocate("x.test", false).is_none());
    }

    #[test]
    fn requires_at_least_one_range() {
        assert!(FakeIpPool::new(None, None).is_err());
    }
}
