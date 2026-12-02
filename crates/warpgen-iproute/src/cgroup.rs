//! cgroup 防回环（移植自 ant，nexa `internal/cgroupsupport`）。
//!
//! v2：`/sys/fs/cgroup/services/<name>` + `socket cgroupv2 level N`
//! v1：`/sys/fs/cgroup/net_cls/<name>` + `meta cgroup <classid>`

use std::fs;
use std::path::{Path, PathBuf};
use tracing::{info, warn};

/// 检测结果。`None` = 防回环需退回 mark。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    None,
    V1,
    V2,
}

/// 进程实际落位。
#[derive(Debug, Clone)]
pub struct Placement {
    /// v2：相对 cgroup2 根（`services/warpgen`）；v1：相对 net_cls 挂载点。
    pub path: String,
    /// 路径层级 — nft 的 `socket cgroupv2 level <n>`。
    pub level: usize,
    pub version: Version,
}

/// 扫描 `/proc/mounts` 找可写的 cgroup2（优先）或带 net_cls 的 cgroup v1。
pub fn detect() -> Version {
    let Ok(mounts) = fs::read_to_string("/proc/mounts") else {
        return Version::None;
    };
    let mut v1: Option<PathBuf> = None;
    let mut v2: Option<PathBuf> = None;
    for line in mounts.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        let (mount_point, fs_type, opts) = (f[1], f[2], f[3]);
        match fs_type {
            "cgroup2" if v2.is_none() => v2 = Some(PathBuf::from(mount_point)),
            "cgroup" if opts.contains("net_cls") && v1.is_none() => {
                v1 = Some(PathBuf::from(mount_point))
            }
            _ => {}
        }
    }
    if let Some(p) = v2 {
        if writable(&p) {
            return Version::V2;
        }
    }
    if let Some(p) = v1 {
        if writable(&p) {
            return Version::V1;
        }
    }
    Version::None
}

/// 真实 mkdir 探测 — 容器内权限位不可信。
fn writable(dir: &Path) -> bool {
    let probe = dir.join(".warpgen_cgroup_probe");
    if fs::create_dir(&probe).is_err() {
        return false;
    }
    let _ = fs::remove_dir(&probe);
    true
}

/// 把当前进程写进 cgroup 并报告落位（单次 write、无换行 — cgroup.procs 语义）。
pub fn enter(name: &str, classid: &str) -> anyhow::Result<Placement> {
    let pid = std::process::id().to_string();
    match detect() {
        Version::V2 => {
            let dir = PathBuf::from("/sys/fs/cgroup/services").join(name);
            if let Err(e) = fs::create_dir_all(&dir) {
                warn!(
                    err = %e,
                    dir = %dir.display(),
                    "iproute: cannot create cgroup dir, writing into `services` instead"
                );
                let path = "/sys/fs/cgroup/services/cgroup.procs";
                fs::write(path, &pid).map_err(|e| anyhow::anyhow!("write {path} ({e})"))?;
                return Ok(Placement {
                    path: "services".to_string(),
                    level: 1,
                    version: Version::V2,
                });
            }
            let path = dir.join("cgroup.procs");
            fs::write(&path, &pid)
                .map_err(|e| anyhow::anyhow!("write {} ({e})", path.display()))?;
            info!(
                path = %dir.display(),
                pid = %pid,
                "iproute: process placed into cgroup (loop prevention)"
            );
            Ok(Placement {
                path: format!("services/{name}"),
                level: 2,
                version: Version::V2,
            })
        }
        Version::V1 => {
            let dir = PathBuf::from("/sys/fs/cgroup/net_cls").join(name);
            fs::create_dir_all(&dir)
                .map_err(|e| anyhow::anyhow!("mkdir {} ({e})", dir.display()))?;
            if !classid.is_empty() {
                if let Err(e) = fs::write(dir.join("net_cls.classid"), classid) {
                    warn!(err = %e, "iproute: net_cls.classid write failed");
                }
            }
            let path = dir.join("cgroup.procs");
            fs::write(&path, &pid)
                .map_err(|e| anyhow::anyhow!("write {} ({e})", path.display()))?;
            info!(
                path = %dir.display(),
                pid = %pid,
                "iproute: process placed into cgroup (loop prevention)"
            );
            Ok(Placement {
                path: name.to_string(),
                level: 1,
                version: Version::V1,
            })
        }
        Version::None => anyhow::bail!("no cgroup mount available"),
    }
}
