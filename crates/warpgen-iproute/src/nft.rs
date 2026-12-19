//! nftables 规则集（nexa 风格，精简为 tproxy-only）。
//!
//! 表 `table inet warpgen-iproute`，链拓扑：
//!
//! | 链                        | 作用                                            |
//! |---------------------------|------------------------------------------------|
//! | `router_dns_hijack`       | 本地 53 → `redirect to :dns_port`                |
//! | `router_tproxy`           | 本地 TCP/UDP → **仅打标记**                      |
//! | `lan_dns_hijack`          | LAN 53 → `redirect to :dns_port`                 |
//! | `lan_tproxy`              | LAN TCP/UDP → 标记 + `tproxy to :tproxy_port`    |
//! | `nat_output`              | `type nat hook output priority filter`           |
//! | `mangle_output`           | `type route hook output priority mangle`         |
//! | `mangle_prerouting_router`| `type filter hook prerouting priority mangle-1`  |
//! | `dstnat`                  | `type nat hook prerouting priority dstnat-10`    |
//! | `mangle_prerouting_lan`   | `type filter hook prerouting priority mangle`    |
//!
//! 本地流量模型：`mangle_output` 仅打标记 → 策略路由送 lo →
//! `mangle_prerouting_router` 对 `iifname lo` 做 `tproxy to :port`。

use super::Params;
use anyhow::{Context, Result};
use std::io::Write;
use std::process::Command;
use tracing::info;

/// 本地（output）与转发（prerouting）两种匹配域。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Router,
    Lan,
}

pub fn apply(p: &Params) -> Result<()> {
    cleanup();
    let script = build_script(p);
    run_nft(&script).with_context(|| format!("nft apply:\n{script}"))?;
    info!(table = super::TABLE, "iproute: nftables applied");
    Ok(())
}

pub fn cleanup() {
    let _ = Command::new("nft")
        .args(["delete", "table", "inet", super::TABLE])
        .output();
}

fn run_nft(script: &str) -> Result<()> {
    let out = Command::new("nft")
        .args(["-f", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            if let Some(mut s) = c.stdin.take() {
                s.write_all(script.as_bytes())?;
            }
            c.wait_with_output()
        })
        .context("spawn nft (nftables is required)")?;
    if !out.status.success() {
        anyhow::bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

fn mark_hex(v: u32) -> String {
    format!("0x{v:x}")
}

/// `meta mark set meta mark & <umask> | <mark>`（保留其他位窗）。
fn set_mark(mark: u32, mask: u32) -> String {
    format!("meta mark set meta mark & 0x{:x} | {}", !mask, mark_hex(mark))
}

fn bare(elems: &[String]) -> String {
    elems.join(", ")
}

/// `set <name> { type <ty>; flags interval[, auto-merge]; elements = { .. } }`
fn emit_set(s: &mut String, name: &str, ty: &str, auto_merge: bool, elems: &[String]) {
    emit_set_q(s, name, ty, auto_merge, elems, false)
}

/// 同 [`emit_set`]，`quote` 为真时元素加双引号（ifname 集合：`br-lan`、`eth0.100`、
/// 数字开头的网卡名不加引号会被 nft 解析失败；对齐 ant）。
fn emit_set_q(s: &mut String, name: &str, ty: &str, auto_merge: bool, elems: &[String], quote: bool) {
    s.push_str(&format!("\tset {name} {{\n\t\ttype {ty}\n"));
    s.push_str("\t\tflags interval\n");
    if auto_merge {
        s.push_str("\t\tauto-merge\n");
    }
    if !elems.is_empty() {
        let list = if quote {
            elems.iter().map(|e| format!("\"{e}\"")).collect::<Vec<_>>().join(", ")
        } else {
            bare(elems)
        };
        s.push_str(&format!("\t\telements = {{ {list} }}\n"));
    }
    s.push_str("\t}\n\n");
}

/// 防回环 + 用户自定义 cgroup / gid / uid 放行 — 仅本地（output）作用域，
/// 转发流量没有本机 socket 可匹配。
fn identity_bypass(p: &Params, scope: Scope) -> String {
    if scope != Scope::Router {
        return String::new();
    }
    let mut s = String::new();
    match p.bypass_type {
        super::BypassType::Cgroup => {
            if p.cgroup_v2 {
                s.push_str(&format!(
                    "\t\tsocket cgroupv2 level {} \"{}\" counter return\n",
                    p.cgroup_level, p.cgroup_path
                ));
            } else {
                s.push_str(&format!("\t\tmeta cgroup {} counter return\n", p.cgroup_id));
            }
        }
        super::BypassType::Gid => {
            s.push_str(&format!(
                "\t\tmeta skgid {{ {} }} counter return\n",
                p.primary_gid
            ));
        }
        super::BypassType::Mark => {
            s.push_str(&format!(
                "\t\tmeta mark & {} == {} counter return\n",
                mark_hex(0xffff_ffff),
                mark_hex(p.mark)
            ));
        }
    }
    for cg in &p.bypass_cgroup {
        let level = cg.split('/').filter(|x| !x.is_empty()).count().max(1);
        s.push_str(&format!(
            "\t\tsocket cgroupv2 level {level} \"{cg}\" counter return\n"
        ));
    }
    if !p.bypass_gid.is_empty() {
        s.push_str(&format!(
            "\t\tmeta skgid {{ {} }} counter return\n",
            bare(&p.bypass_gid.iter().map(|g| g.to_string()).collect::<Vec<_>>())
        ));
    }
    if !p.bypass_uid.is_empty() {
        s.push_str(&format!(
            "\t\tmeta skuid {{ {} }} counter return\n",
            bare(&p.bypass_uid.iter().map(|u| u.to_string()).collect::<Vec<_>>())
        ));
    }
    s
}

/// 目的侧放行：本地/广播 → 回复方向 → 保留网段（排除 Fake-IP 网段本身）。
fn dest_bypass(p: &Params, scope: Scope) -> String {
    let mut s = String::new();
    s.push_str("\t\tfib daddr type { local, broadcast, anycast, multicast } counter return\n");
    s.push_str("\t\tct direction reply counter return\n");
    if !p.bypass_ip.is_empty() {
        let mut line = String::from("\t\tip daddr @reserved_ip");
        if let Some(ref r) = p.fakeip_v4 {
            line.push_str(&format!(" ip daddr != {r}"));
        }
        line.push_str(" counter return\n");
        s.push_str(&line);
    }
    if !p.bypass_ip6.is_empty() {
        let mut line = String::from("\t\tip6 daddr @reserved_ip6");
        if let Some(ref r) = p.fakeip_v6 {
            line.push_str(&format!(" ip6 daddr != {r}"));
        }
        line.push_str(" counter return\n");
        s.push_str(&line);
    }
    if scope == Scope::Lan {
        if !p.lan_bypass_ip.is_empty() {
            s.push_str(&format!(
                "\t\tip saddr {{ {} }} counter return\n",
                bare(&p.lan_bypass_ip)
            ));
        }
        if !p.lan_bypass_mac.is_empty() {
            s.push_str(&format!(
                "\t\tether saddr {{ {} }} counter return\n",
                bare(&p.lan_bypass_mac)
            ));
        }
    }
    s
}

fn bypass_prefix(p: &Params, scope: Scope) -> String {
    let mut s = identity_bypass(p, scope);
    s.push_str(&dest_bypass(p, scope));
    s
}

fn nfproto_elems(v6: bool) -> Vec<String> {
    let mut v = vec!["ipv4".to_string()];
    if v6 {
        v.push("ipv6".to_string());
    }
    v
}

/// tproxy 链内 53 端口让给 DNS 劫持。
fn dns_skip(p: &Params) -> String {
    if p.dns_hijack && p.dns_port > 0 {
        "\t\tmeta nfproto @dns_hijack_nfproto meta l4proto { tcp, udp } th dport 53 counter return\n"
            .to_string()
    } else {
        String::new()
    }
}

/// Fake-IP ping 豁免：echo-request 到 fakeip 网段 redirect 回本机。
fn fakeip_ping_rules(p: &Params) -> String {
    if !p.fakeip_ping {
        return String::new();
    }
    let mut s = String::new();
    if let Some(ref r) = p.fakeip_v4 {
        s.push_str(&format!(
            "\t\ticmp type echo-request ip daddr {r} counter redirect\n"
        ));
    }
    if let Some(ref r) = p.fakeip_v6 {
        s.push_str(&format!(
            "\t\ticmpv6 type echo-request ip6 daddr {r} counter redirect\n"
        ));
    }
    s
}

fn build_script(p: &Params) -> String {
    let table = super::TABLE;
    let mut s = String::new();
    s.push_str(&format!("table inet {table} {{\n"));

    emit_set(
        &mut s,
        "dns_hijack_nfproto",
        "nf_proto",
        false,
        &nfproto_elems(p.ipv6),
    );
    emit_set(&mut s, "proxy_nfproto", "nf_proto", false, &nfproto_elems(p.ipv6));
    emit_set(&mut s, "reserved_ip", "ipv4_addr", true, &p.bypass_ip);
    emit_set(&mut s, "reserved_ip6", "ipv6_addr", true, &p.bypass_ip6);
    if p.lan_proxy {
        emit_set_q(&mut s, "lan_inbound_device", "ifname", true, &p.lan_interface, true);
    }

    // ── 本地（router）链 ────────────────────────────────────────────────
    if p.router_proxy {
        s.push_str("\tchain router_dns_hijack {\n");
        if p.dns_hijack && p.dns_port > 0 {
            s.push_str(&format!(
                "\t\tmeta nfproto @dns_hijack_nfproto meta l4proto {{ tcp, udp }} th dport 53 counter redirect to :{}\n",
                p.dns_port
            ));
        }
        s.push_str("\t}\n\n");

        s.push_str("\tchain router_tproxy {\n");
        s.push_str(&dns_skip(p));
        s.push_str(&format!(
            "\t\tmeta nfproto @proxy_nfproto meta l4proto {{ tcp, udp }} {} counter accept\n",
            set_mark(p.fwmark, p.fwmask)
        ));
        s.push_str("\t}\n\n");

        s.push_str("\tchain nat_output {\n");
        s.push_str("\t\ttype nat hook output priority filter; policy accept;\n");
        s.push_str(&bypass_prefix(p, Scope::Router));
        s.push_str("\t\tjump router_dns_hijack\n");
        s.push_str(&fakeip_ping_rules(p));
        s.push_str("\t}\n\n");

        s.push_str("\tchain mangle_output {\n");
        s.push_str("\t\ttype route hook output priority mangle; policy accept;\n");
        s.push_str(&bypass_prefix(p, Scope::Router));
        s.push_str("\t\tmeta l4proto vmap { tcp: jump router_tproxy, udp: jump router_tproxy }\n");
        s.push_str("\t}\n\n");
    }

    // 本地流量的实际 tproxy：进 lo 后按标记 tproxy 进端口。
    s.push_str("\tchain mangle_prerouting_router {\n");
    s.push_str("\t\ttype filter hook prerouting priority mangle - 1; policy accept;\n");
    s.push_str(&format!(
        "\t\tiifname \"lo\" meta l4proto {{ tcp, udp }} meta mark & {} == {} tproxy to :{} counter accept\n",
        mark_hex(p.fwmask),
        mark_hex(p.fwmark),
        p.tproxy_port
    ));
    s.push_str("\t}\n\n");

    // ── LAN 链 ──────────────────────────────────────────────────────────
    if p.lan_proxy {
        s.push_str("\tchain lan_dns_hijack {\n");
        if p.dns_hijack && p.dns_port > 0 {
            s.push_str(&format!(
                "\t\tmeta nfproto @dns_hijack_nfproto meta l4proto {{ tcp, udp }} th dport 53 counter redirect to :{}\n",
                p.dns_port
            ));
        }
        s.push_str("\t}\n\n");

        s.push_str("\tchain lan_tproxy {\n");
        s.push_str(&dns_skip(p));
        s.push_str(&format!(
            "\t\tmeta nfproto @proxy_nfproto meta l4proto {{ tcp, udp }} {} tproxy to :{} counter accept\n",
            set_mark(p.fwmark, p.fwmask),
            p.tproxy_port
        ));
        s.push_str("\t}\n\n");

        s.push_str("\tchain dstnat {\n");
        s.push_str("\t\ttype nat hook prerouting priority dstnat - 10; policy accept;\n");
        s.push_str("\t\tiifname @lan_inbound_device jump lan_dns_hijack\n");
        s.push_str(&fakeip_ping_rules(p));
        s.push_str("\t}\n\n");

        s.push_str("\tchain mangle_prerouting_lan {\n");
        s.push_str("\t\ttype filter hook prerouting priority mangle; policy accept;\n");
        s.push_str(&bypass_prefix(p, Scope::Lan));
        s.push_str("\t\tiifname @lan_inbound_device meta l4proto vmap { tcp: jump lan_tproxy, udp: jump lan_tproxy }\n");
        s.push_str("\t}\n\n");
    }

    s.push_str("}\n");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_params() -> Params {
        Params {
            tproxy_port: 7878,
            ipv6: false,
            dns_hijack: true,
            dns_port: 5353,
            fakeip_v4: Some("198.18.0.0/15".into()),
            fakeip_v6: None,
            fakeip_ping: true,
            bypass_type: super::super::BypassType::Gid,
            bypass_uid: vec![1000],
            bypass_gid: vec![7777],
            bypass_cgroup: vec![],
            cgroup_name: "warpgen".into(),
            cgroup_id: super::super::CGROUP_ID.into(),
            cgroup_path: "services/warpgen".into(),
            cgroup_level: 2,
            cgroup_v2: true,
            primary_gid: 7777,
            mark: 0x80,
            lan_proxy: false,
            router_proxy: true,
            lan_interface: vec![],
            lan_bypass_ip: vec![],
            lan_bypass_mac: vec![],
            bypass_ip: super::super::RESERVED_IP4
                .iter()
                .map(|s| s.to_string())
                .collect(),
            bypass_ip6: super::super::RESERVED_IP6
                .iter()
                .map(|s| s.to_string())
                .collect(),
            fwmark: super::super::TPROXY_FWMARK,
            fwmask: super::super::FW_MASK,
            table: super::super::TPROXY_TABLE,
            pref: super::super::TPROXY_PREF,
        }
    }

    #[test]
    fn script_contains_core_rules() {
        let p = base_params();
        let s = build_script(&p);
        assert!(s.contains("table inet warpgen-iproute {"));
        // 防回环（gid）
        assert!(s.contains("meta skgid { 7777 } counter return"));
        // DNS 劫持
        assert!(s.contains("redirect to :5353"));
        // 打标记
        assert!(s.contains("meta mark set meta mark & 0xffffff00 | 0x80"));
        // 本地 tproxy
        assert!(s.contains("iifname \"lo\" meta l4proto { tcp, udp } meta mark & 0xff == 0x80 tproxy to :7878"));
        // fakeip 网段从保留网段豁免里排除
        assert!(s.contains("ip daddr @reserved_ip ip daddr != 198.18.0.0/15"));
        // fakeip ping redirect
        assert!(s.contains("icmp type echo-request ip daddr 198.18.0.0/15 counter redirect"));
        // uid 放行
        assert!(s.contains("meta skuid { 1000 } counter return"));
        // 无 LAN 链
        assert!(!s.contains("lan_tproxy"));
    }

    #[test]
    fn script_with_lan_proxy() {
        let mut p = base_params();
        p.lan_proxy = true;
        p.lan_interface = vec!["eth0".into()];
        let s = build_script(&p);
        assert!(s.contains("chain lan_tproxy"));
        assert!(s.contains("elements = { \"eth0\" }"), "ifname 集合元素需加引号");
        assert!(s.contains("iifname @lan_inbound_device meta l4proto vmap { tcp: jump lan_tproxy, udp: jump lan_tproxy }"));
        // LAN 作用域不做 cgroup/gid 防回环（无本机 socket）
        let lan_chain = s.split("chain mangle_prerouting_lan").nth(1).unwrap();
        assert!(!lan_chain.contains("meta skgid"));
    }

    #[test]
    fn cgroup_bypass_rule_v2() {
        let mut p = base_params();
        p.bypass_type = super::super::BypassType::Cgroup;
        p.primary_gid = 0;
        let s = build_script(&p);
        assert!(s.contains("socket cgroupv2 level 2 \"services/warpgen\" counter return"));
        assert!(!s.contains("meta skgid { 0 }"));
    }
}
