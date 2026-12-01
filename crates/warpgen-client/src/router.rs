//! 分流规则：DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / IP-CIDR / RULE-SET / MATCH。
//!
//! 规则格式（clash 风格）：`TYPE,VALUE,POLICY`
//!
//! ```text
//! DOMAIN,example.com,direct
//! DOMAIN-SUFFIX,cn,direct
//! DOMAIN-KEYWORD,baidu,direct
//! IP-CIDR,192.168.0.0/16,direct
//! IP-CIDR6,fc00::/7,direct
//! RULE-SET,geosite.dat,warp     # frsp 规则集：.frs 二进制 / 文本 / mihomo yaml / sing-box json
//! MATCH,warp                    # 兜底（优先级高于默认策略）
//! ```
//!
//! frsp（与 ant 的二进制规则集同源）用 FST 存 domain/suffix，区间树存 IP CIDR，
//! 规则集匹配顺序排在逐条简单规则之后、MATCH 之前。
//!
//! 决策顺序：域名规则 → 规则集域名匹配 → IP 规则 → 规则集 IP 匹配 → MATCH → 默认策略。

use crate::Policy;
use anyhow::{bail, Context, Result};
use ipnet::IpNet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;

#[derive(Clone)]
enum Rule {
    Domain { host: String, policy: Policy },
    DomainSuffix { suffix: String, policy: Policy },
    DomainKeyword { keyword: String, policy: Policy },
    IpCidr { net: IpNet, policy: Policy },
    /// frsp 规则集（域名 + IP + 端口一体匹配）。
    RuleSet { rs: Arc<frsp::RuleSet>, policy: Policy },
    /// MATCH 兜底；解析期单独抽出。
    Match(Policy),
}

pub struct Router {
    rules: Vec<Rule>,
    fallback: Option<Policy>,
    default: RwLock<Policy>,
}

impl Router {
    /// `base_dir` 用于把 RULE-SET 的相对路径解析成绝对路径。
    pub fn new(rules: &[String], base_dir: Option<&Path>, default: Policy) -> Result<Self> {
        let mut parsed = Vec::new();
        let mut fallback = None;
        for (i, raw) in rules.iter().enumerate() {
            let raw = raw.trim();
            if raw.is_empty() || raw.starts_with('#') {
                continue;
            }
            let rule = parse_rule(raw, base_dir)
                .with_context(|| format!("rule #{} `{raw}`", i + 1))?;
            if let Rule::Match(p) = rule {
                fallback = Some(p);
            } else {
                parsed.push(rule);
            }
        }
        Ok(Self {
            rules: parsed,
            fallback,
            default: RwLock::new(default),
        })
    }

    pub fn default_policy(&self) -> &RwLock<Policy> {
        &self.default
    }

    pub async fn set_default(&self, policy: Policy) {
        *self.default.write().await = policy;
    }

    /// 域名规则匹配。
    pub async fn decide_domain(&self, host: &str) -> Option<Policy> {
        let h = host.to_ascii_lowercase();
        for rule in &self.rules {
            let policy = match rule {
                Rule::Domain { host, policy } => (*host == h).then_some(*policy),
                Rule::DomainSuffix { suffix, policy } => {
                    (h == *suffix || h.ends_with(&format!(".{suffix}"))).then_some(*policy)
                }
                Rule::DomainKeyword { keyword, policy } => h.contains(keyword).then_some(*policy),
                Rule::RuleSet { rs, policy } => rs
                    .has_domain_matchers()
                    .then(|| rs.matches(&frsp::MatchTarget::Domain(&h)).then_some(*policy))
                    .flatten(),
                _ => None,
            };
            if let Some(p) = policy {
                return Some(p);
            }
        }
        None
    }

    /// IP 规则匹配（对解析后/字面量的目标地址）。
    pub async fn decide_ip(&self, ip: IpAddr) -> Option<Policy> {
        for rule in &self.rules {
            let policy = match rule {
                Rule::IpCidr { net, policy } => net.contains(&ip).then_some(*policy),
                Rule::RuleSet { rs, policy } => rs
                    .has_ip_matchers()
                    .then(|| rs.matches(&frsp::MatchTarget::Ip(ip)).then_some(*policy))
                    .flatten(),
                _ => None,
            };
            if let Some(p) = policy {
                return Some(p);
            }
        }
        None
    }

    /// 完整决策：域名 → IP → MATCH → 默认策略。`host` 为 None 表示 IP 字面量。
    pub async fn decide(&self, host: Option<&str>, dest_ip: IpAddr) -> Policy {
        if let Some(h) = host {
            if let Some(p) = self.decide_domain(h).await {
                return p;
            }
        }
        if let Some(p) = self.decide_ip(dest_ip).await {
            return p;
        }
        self.fallback.unwrap_or(*self.default.read().await)
    }
}

fn parse_rule(raw: &str, base_dir: Option<&Path>) -> Result<Rule> {
    let parts: Vec<&str> = raw.split(',').map(|s| s.trim()).collect();
    let rtype = parts
        .first()
        .copied()
        .ok_or_else(|| anyhow::anyhow!("empty rule"))?
        .to_ascii_uppercase();
    // MATCH 只有两段（MATCH,POLICY）；其余规则 TYPE,VALUE,POLICY。
    let policy_idx = if rtype == "MATCH" { 1 } else { 2 };
    let policy = parts
        .get(policy_idx)
        .and_then(|s| Policy::parse(s))
        .ok_or_else(|| anyhow::anyhow!("missing/unknown policy"))?;

    match rtype.as_str() {
        "DOMAIN" => Ok(Rule::Domain {
            host: parts
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("missing value"))?
                .to_ascii_lowercase(),
            policy,
        }),
        "DOMAIN-SUFFIX" => Ok(Rule::DomainSuffix {
            suffix: parts
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("missing value"))?
                .trim_start_matches('.')
                .to_ascii_lowercase(),
            policy,
        }),
        "DOMAIN-KEYWORD" => Ok(Rule::DomainKeyword {
            keyword: parts
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("missing value"))?
                .to_ascii_lowercase(),
            policy,
        }),
        "IP-CIDR" | "IP-CIDR6" => {
            let value = parts
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("missing value"))?;
            let net: IpNet = value.parse().with_context(|| format!("bad cidr `{value}`"))?;
            Ok(Rule::IpCidr { net, policy })
        }
        "RULE-SET" => {
            let file = parts
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("missing ruleset file"))?;
            let path = PathBuf::from(file);
            let path = if path.is_absolute() {
                path
            } else {
                base_dir.unwrap_or(Path::new(".")).join(path)
            };
            let rs = Arc::new(load_ruleset(&path).with_context(|| format!("load ruleset `{}`", path.display()))?);
            tracing::info!("ruleset `{}` loaded ({} rules)", path.display(), rs.rule_count());
            Ok(Rule::RuleSet { rs, policy })
        }
        "MATCH" => Ok(Rule::Match(policy)),
        other => bail!("unknown rule type `{other}`"),
    }
}

/// 加载 frsp 规则集：`.frs` 二进制（零拷贝 FST）或文本（key:value /
/// mihomo YAML / sing-box JSON，自动探测）。
fn load_ruleset(path: &Path) -> Result<frsp::RuleSet> {
    let bytes = std::fs::read(path).with_context(|| format!("read `{}`", path.display()))?;

    // 二进制 .frs 优先：magic 不匹配时 from_bytes 会报错，回落文本解析。
    if let Ok(loaded) = frsp::LoadedRuleSet::from_bytes(&bytes) {
        if let Ok(rs) = frsp::RuleSet::from_loaded(loaded) {
            return Ok(rs);
        }
    }

    let text = String::from_utf8(bytes).context("ruleset is neither .frs binary nor UTF-8 text")?;
    let trimmed = text.trim_start();
    let compiled = if trimmed.starts_with('{') {
        frsp::compiler::CompiledRuleSet::from_singbox_json(&text)?
    } else if text.contains("payload:") {
        frsp::compiler::CompiledRuleSet::from_mihomo_yaml(&text, None)?
    } else {
        frsp::compiler::CompiledRuleSet::from_text(&text)?
    };
    let loaded = frsp::loader::LoadedRuleSet::from_compiled(compiled)?;
    Ok(frsp::RuleSet::from_loaded(loaded)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt(rules: &[&str]) -> Router {
        let owned: Vec<String> = rules.iter().map(|s| s.to_string()).collect();
        Router::new(&owned, None, Policy::Warp).unwrap()
    }

    fn rs_from_text(src: &str) -> Arc<frsp::RuleSet> {
        Arc::new(frsp::RuleSet::from_text(src).unwrap())
    }

    #[tokio::test]
    async fn domain_suffix() {
        let r = rt(&["DOMAIN-SUFFIX,cn,direct"]);
        assert_eq!(r.decide(Some("www.gov.cn"), "1.2.3.4".parse().unwrap()).await, Policy::Direct);
        assert_eq!(r.decide(Some("cn"), "1.2.3.4".parse().unwrap()).await, Policy::Direct);
        // 无标签边界 / 后缀非本域：不应命中
        assert_eq!(r.decide(Some("abccn.com"), "1.2.3.4".parse().unwrap()).await, Policy::Warp);
        assert_eq!(r.decide(Some("cn.example.com"), "1.2.3.4".parse().unwrap()).await, Policy::Warp);
    }

    #[tokio::test]
    async fn ip_cidr() {
        let r = rt(&["IP-CIDR,10.0.0.0/8,direct", "MATCH,warp"]);
        assert_eq!(r.decide(None, "10.1.2.3".parse().unwrap()).await, Policy::Direct);
        assert_eq!(r.decide(None, "8.8.8.8".parse().unwrap()).await, Policy::Warp);
    }

    #[tokio::test]
    async fn keyword_block_then_match() {
        let r = rt(&["DOMAIN-KEYWORD,ads,block", "MATCH,direct"]);
        assert_eq!(r.decide(Some("ads.example.com"), "1.1.1.1".parse().unwrap()).await, Policy::Block);
        assert_eq!(r.decide(Some("example.org"), "1.1.1.1".parse().unwrap()).await, Policy::Direct);
    }

    #[tokio::test]
    async fn frsp_ruleset_domain_and_ip() {
        let rs = rs_from_text("domain-suffix: google.com\nip-cidr: 10.0.0.0/8\nport: 443\n");
        let router = Router {
            rules: vec![Rule::RuleSet { rs, policy: Policy::Direct }],
            fallback: None,
            default: RwLock::new(Policy::Warp),
        };
        assert_eq!(router.decide(Some("www.google.com"), "8.8.8.8".parse().unwrap()).await, Policy::Direct);
        assert_eq!(router.decide(Some("example.com"), "10.1.2.3".parse().unwrap()).await, Policy::Direct);
        assert_eq!(router.decide(Some("example.com"), "8.8.8.8".parse().unwrap()).await, Policy::Warp);
    }

    #[test]
    fn parse_errors() {
        assert!(Router::new(&["FOO,x,direct".to_string()], None, Policy::Warp).is_err());
        assert!(Router::new(&["DOMAIN-SUFFIX,cn".to_string()], None, Policy::Warp).is_err());
    }
}
