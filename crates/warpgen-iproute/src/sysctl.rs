//! `net.bridge.bridge-nf-call-iptables` 处理（移植自 ant，nexa `proxy.init`）。
//!
//! 有网桥 + br_netfilter 时 tproxy 的 fwmark → 策略路由路径会被桥接 netfilter
//! 二次注入破坏；运行期临时关闭，清理时恢复。flag 文件保证崩溃后不会永久关闭。

use super::Params;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use tracing::info;

fn flag_path(key: &str) -> PathBuf {
    let name = format!("warpgen-{key}.flag");
    std::env::temp_dir().join(name)
}

fn sysctl_get(key: &str) -> Option<String> {
    let out = Command::new("sysctl")
        .args(["-e", "-n", key])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn sysctl_set(key: &str, val: &str) {
    let _ = Command::new("sysctl")
        .args(["-q", "-w", &format!("{key}={val}")])
        .output();
}

fn has_bridge() -> bool {
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return false;
    };
    entries.flatten().any(|e| e.path().join("bridge").is_dir())
}

fn module_loaded(name: &str) -> bool {
    match fs::read_to_string("/proc/modules") {
        Ok(s) => s
            .lines()
            .any(|l| l.split_once(' ').map(|(a, _)| a) == Some(name)),
        Err(_) => false,
    }
}

/// tproxy 劫持运行期关闭 bridge-nf。
pub fn prepare(p: &Params) {
    if !has_bridge() || !module_loaded("br_netfilter") {
        return;
    }
    for (key, enabled) in [
        ("net.bridge.bridge-nf-call-iptables", true),
        ("net.bridge.bridge-nf-call-ip6tables", p.ipv6),
    ] {
        if !enabled {
            continue;
        }
        if sysctl_get(key).as_deref() != Some("1") {
            continue;
        }
        let flag = flag_path(key);
        if fs::write(&flag, b"1").is_err() {
            continue;
        }
        sysctl_set(key, "0");
        info!(key, "iproute: temporarily disabled (bridge + tproxy)");
    }
}

/// 恢复 prepare 关闭的 sysctl。可无条件调用。
pub fn restore() {
    if !has_bridge() {
        return;
    }
    for key in [
        "net.bridge.bridge-nf-call-iptables",
        "net.bridge.bridge-nf-call-ip6tables",
    ] {
        let flag = flag_path(key);
        if flag.exists() {
            let _ = fs::remove_file(&flag);
            sysctl_set(key, "1");
            info!(key, "iproute: restored");
        }
    }
}
