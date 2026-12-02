//! 策略路由（tproxy）：`ip rule add pref P fwmark M/mask table T` +
//! `ip route add local default dev lo table T`，v4/v6 各一套。
//!
//! 直接用 iproute2 命令（`ip`），安装与清理同一途径，Drop 清理时无需 tokio。

use super::Params;
use anyhow::{Context, Result};
use std::process::Command;
use tracing::info;

fn run(args: &[&str]) -> Result<()> {
    let out = Command::new("ip")
        .args(args)
        .output()
        .context("spawn `ip` (iproute2 is required)")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        // 已存在视为成功（幂等重入）。
        if err.contains("File exists") || err.contains("EEXIST") {
            return Ok(());
        }
        anyhow::bail!("ip {}: {}", args.join(" "), err);
    }
    Ok(())
}

/// 安装 tproxy 策略路由。
pub fn install(p: &Params) -> Result<()> {
    let families: &[&str] = if p.ipv6 { &["-4", "-6"] } else { &["-4"] };
    for fam in families {
        let fam = *fam;
        // local default dev lo table T
        run(&[
            fam,
            "route",
            "replace",
            "local",
            "default",
            "dev",
            "lo",
            "table",
            &p.table.to_string(),
        ])
        .with_context(|| format!("local default lo table {} ({fam})", p.table))?;
        // fwmark M/mask table T pref P
        run(&[
            fam,
            "rule",
            "add",
            "pref",
            &p.pref.to_string(),
            "fwmark",
            &format!("{:#x}/{}", p.fwmark, p.fwmask),
            "table",
            &p.table.to_string(),
        ])
        .with_context(|| format!("fwmark rule ({fam})"))?;
    }
    info!(
        table = p.table,
        pref = p.pref,
        mark = format!("0x{:x}/0x{:x}", p.fwmark, p.fwmask),
        "iproute: tproxy policy routing installed"
    );
    Ok(())
}

/// 清理 ip rule / table 路由。
pub fn cleanup(p: &Params) {
    let families: &[&str] = if p.ipv6 { &["-4", "-6"] } else { &["-4"] };
    for fam in families {
        let _ = Command::new("ip")
            .args([fam, "rule", "del", "pref", &p.pref.to_string()])
            .output();
        let _ = Command::new("ip")
            .args([fam, "rule", "del", "table", &p.table.to_string()])
            .output();
        let _ = Command::new("ip")
            .args([fam, "route", "flush", "table", &p.table.to_string()])
            .output();
    }
}
