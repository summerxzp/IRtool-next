//! 工作台规则引擎、持久化（S8）与恶意 IP 外置配置（S7）。
//!
//! - **S7 修复**：彻底移除源码中硬编码的恶意 IP 列表，改由 `config_dir/malicious-ips.txt`
//!   管理（每行一条 IP/域名，支持 `#` 注释），支持在规则管理弹窗中可视化编辑并实时落盘同步。
//! - **S8 修复**：规则集持久化到 `config_dir/workspace-rules.json`（启动加载，增/删/改/启停/导入自动落盘），
//!   JSON 格式兼容 React `rules/storage.ts` 数组格式及旧版 IRtool IOC 对象格式。

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use irtool_service::types::{AutorunItem, NetConn, SysmonEvent};
use serde::{Deserialize, Serialize};

pub const RULES_FILENAME: &str = "workspace-rules.json";
pub const MALICIOUS_IPS_FILENAME: &str = "malicious-ips.txt";
pub const RULE_ID_MALICIOUS_IP_NET: &str = "default-malicious-ip-network";
pub const RULE_ID_MALICIOUS_IP_EVT: &str = "default-malicious-ip-event";

const MALICIOUS_IPS_TEMPLATE: &str = "\
# IRtool 恶意 IP / 域名 IOC 清单（每行一条，# 开头为注释）
# 修改后可在本页「规则管理 → 恶意 IP 清单」保存或重启自动生效
";

// ── 规则模型（与 React storage.ts 互通） ───────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleTarget {
    #[serde(alias = "autorun")]
    Autorun,
    #[serde(alias = "network")]
    Network,
    #[serde(alias = "event")]
    Event,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConditionType {
    #[serde(alias = "Contains")]
    Contains,
    #[serde(alias = "Regex")]
    Regex,
    #[serde(alias = "Equals")]
    Equals,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    #[serde(alias = "Critical")]
    Critical,
    #[serde(alias = "High")]
    High,
    #[serde(alias = "Medium")]
    Medium,
    #[serde(alias = "Low")]
    Low,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Logic {
    #[default]
    #[serde(alias = "And", alias = "AND")]
    And,
    #[serde(alias = "Or", alias = "OR")]
    Or,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Condition {
    pub field: String,
    #[serde(rename = "type", alias = "cond_type")]
    pub cond_type: ConditionType,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub target: RuleTarget,
    pub conditions: Vec<Condition>,
    #[serde(default)]
    pub logic: Logic,
    pub severity: Severity,
    pub family: String,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

// ── S7: 外置恶意 IP 配置 ───────────────────────────────────

pub fn malicious_ips_path(config_dir: &Path) -> PathBuf {
    config_dir.join(MALICIOUS_IPS_FILENAME)
}

/// 从 `malicious-ips.txt` 读取有效 IOC 列表（忽略空行和 `#` 注释）。
/// 若文件不存在，创建带注释头的空模板文件并返回空串（零源码硬编码 IP）。
pub fn load_malicious_ips(config_dir: &Path) -> String {
    let path = malicious_ips_path(config_dir);
    if !path.exists() {
        let _ = std::fs::create_dir_all(config_dir);
        let _ = std::fs::write(&path, MALICIOUS_IPS_TEMPLATE);
        return String::new();
    }
    match std::fs::read_to_string(&path) {
        Ok(raw) => normalize_ioc_text(&raw),
        Err(e) => {
            tracing::warn!("read {}: {}", path.display(), e);
            String::new()
        }
    }
}

/// 将用户在 UI 编辑的恶意 IP/IOC 清单写回 `malicious-ips.txt`（保留注释头）。
pub fn save_malicious_ips(config_dir: &Path, raw: &str) -> std::io::Result<String> {
    std::fs::create_dir_all(config_dir)?;
    let cleaned = normalize_ioc_text(raw);
    let mut content = String::from(MALICIOUS_IPS_TEMPLATE);
    if !cleaned.is_empty() {
        content.push_str(&cleaned);
        content.push('\n');
    }
    std::fs::write(malicious_ips_path(config_dir), content)?;
    Ok(cleaned)
}

/// 去除 `#` 注释和空白行，输出规范化的多行 IOC 字符串。
pub fn normalize_ioc_text(raw: &str) -> String {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
}

/// 将规范化的恶意 IP 列表同步到内置两条恶意 IP 规则的条件值中。
pub fn sync_malicious_ips_into_rules(rules: &mut [Rule], ioc_text: &str) {
    for rule in rules.iter_mut() {
        if rule.id == RULE_ID_MALICIOUS_IP_NET || rule.id == RULE_ID_MALICIOUS_IP_EVT {
            if let Some(cond) = rule.conditions.first_mut() {
                cond.value = ioc_text.to_string();
            }
        }
    }
}

// ── 默认规则（无硬编码恶意 IP） ────────────────────────────

pub fn default_rules_with_ips(malicious_ips: &str) -> Vec<Rule> {
    vec![
        Rule {
            id: "default-temp-persistence".to_string(),
            name: "Temp 目录可疑持久化".to_string(),
            target: RuleTarget::Autorun,
            conditions: vec![Condition {
                field: "image_path".to_string(),
                cond_type: ConditionType::Contains,
                value: "\\Temp\\".to_string(),
            }],
            logic: Logic::And,
            severity: Severity::High,
            family: "持久化".to_string(),
            enabled: true,
            description: Some("检测从 Temp 目录启动的持久化项，常见于恶意软件".to_string()),
        },
        Rule {
            id: "default-appdata-persistence".to_string(),
            name: "AppData 可疑持久化".to_string(),
            target: RuleTarget::Autorun,
            conditions: vec![Condition {
                field: "image_path".to_string(),
                cond_type: ConditionType::Contains,
                value: "\\AppData\\".to_string(),
            }],
            logic: Logic::And,
            severity: Severity::Medium,
            family: "持久化".to_string(),
            enabled: true,
            description: Some("检测从 AppData 目录启动的持久化项，部分合法软件也使用此路径".to_string()),
        },
        Rule {
            id: RULE_ID_MALICIOUS_IP_NET.to_string(),
            name: "恶意 IP 连接 (网络)".to_string(),
            target: RuleTarget::Network,
            conditions: vec![Condition {
                field: "remote_addr".to_string(),
                cond_type: ConditionType::Contains,
                value: malicious_ips.to_string(),
            }],
            logic: Logic::And,
            severity: Severity::Critical,
            family: "恶意IP".to_string(),
            enabled: true,
            description: Some("检测连接外置清单（malicious-ips.txt）中恶意 IP 的网络连接".to_string()),
        },
        Rule {
            id: RULE_ID_MALICIOUS_IP_EVT.to_string(),
            name: "恶意 IP 连接 (事件)".to_string(),
            target: RuleTarget::Event,
            conditions: vec![Condition {
                field: "destination_ip".to_string(),
                cond_type: ConditionType::Contains,
                value: malicious_ips.to_string(),
            }],
            logic: Logic::And,
            severity: Severity::Critical,
            family: "恶意IP".to_string(),
            enabled: true,
            description: Some("检测 Sysmon 事件中连接外置清单（malicious-ips.txt）中恶意 IP 的事件".to_string()),
        },
    ]
}

// ── S8: 规则集持久化与导入导出 ─────────────────────────────

pub fn rules_path(config_dir: &Path) -> PathBuf {
    config_dir.join(RULES_FILENAME)
}

/// 启动加载：优先读 `workspace-rules.json`，缺失/损坏时用默认规则初始化并落盘。
/// 同时同步外置 `malicious-ips.txt`（若外置文件非空）。
pub fn load_rules(config_dir: &Path) -> (Vec<Rule>, String) {
    let iocs = load_malicious_ips(config_dir);
    let path = rules_path(config_dir);

    if let Ok(raw) = std::fs::read_to_string(&path) {
        if let Ok(mut rules) = serde_json::from_str::<Vec<Rule>>(&raw) {
            if !rules.is_empty() {
                if !iocs.is_empty() {
                    sync_malicious_ips_into_rules(&mut rules, &iocs);
                }
                return (rules, iocs);
            }
        }
    }

    let rules = default_rules_with_ips(&iocs);
    let _ = save_rules(config_dir, &rules);
    (rules, iocs)
}

pub fn save_rules(config_dir: &Path, rules: &[Rule]) -> std::io::Result<()> {
    std::fs::create_dir_all(config_dir)?;
    let json = serde_json::to_string_pretty(rules)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    std::fs::write(rules_path(config_dir), json)
}

/// 解析导入的规则 JSON：兼容标准 `Vec<Rule>` 数组与旧版 IRtool IOC `{ "rules": { name: {...} } }`。
pub fn import_rules_from_str(text: &str) -> Result<Vec<Rule>, String> {
    if let Ok(rules) = serde_json::from_str::<Vec<Rule>>(text) {
        if !rules.is_empty() {
            return Ok(rules);
        }
    }

    // 尝试旧版 IRtool IOC 对象格式
    let val: serde_json::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let Some(map) = val.get("rules").and_then(|v| v.as_object()) else {
        return Err("JSON 既不是规则数组也不是有效的 IRtool IOC 对象".to_string());
    };

    let mut out = Vec::new();
    let base_ts = chrono::Utc::now().timestamp_millis();
    for (idx, (name, entry)) in map.iter().enumerate() {
        let Some(obj) = entry.as_object() else { continue };
        let target = match obj.get("target").and_then(|v| v.as_str()).unwrap_or("Autorun") {
            "Network" | "network" => RuleTarget::Network,
            "Event" | "event" => RuleTarget::Event,
            _ => RuleTarget::Autorun,
        };
        let cond_type = match obj.get("type").and_then(|v| v.as_str()).unwrap_or("contains") {
            "regex" | "Regex" => ConditionType::Regex,
            "equals" | "Equals" => ConditionType::Equals,
            _ => ConditionType::Contains,
        };
        let severity = match obj.get("severity").and_then(|v| v.as_str()).unwrap_or("medium") {
            "critical" | "Critical" => Severity::Critical,
            "high" | "High" => Severity::High,
            "low" | "Low" => Severity::Low,
            _ => Severity::Medium,
        };
        let field = obj
            .get("field")
            .and_then(|v| v.as_str())
            .unwrap_or("image_path")
            .to_string();
        let value = obj.get("value").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let family = obj.get("family").and_then(|v| v.as_str()).unwrap_or("导入").to_string();
        let enabled = obj.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
        let description = obj.get("description").and_then(|v| v.as_str()).map(ToString::to_string);

        out.push(Rule {
            id: format!("ioc-{}-{}", base_ts, idx),
            name: name.clone(),
            target,
            conditions: vec![Condition {
                field,
                cond_type,
                value,
            }],
            logic: Logic::And,
            severity,
            family,
            enabled,
            description,
        });
    }

    if out.is_empty() {
        return Err("未解析出有效规则".to_string());
    }
    Ok(out)
}

// ── 字段提取与匹配引擎（预编译正则） ────────────────────────

struct CompiledCondition<'a> {
    field: &'a str,
    cond_type: ConditionType,
    literals_lower: Vec<String>,
    regexes: Vec<regex::Regex>,
}

struct CompiledRule<'a> {
    rule: &'a Rule,
    conditions: Vec<CompiledCondition<'a>>,
}

impl<'a> CompiledRule<'a> {
    fn compile(rule: &'a Rule) -> Self {
        let conditions = rule
            .conditions
            .iter()
            .map(|c| {
                let lines: Vec<&str> = c
                    .value
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .collect();
                let (literals_lower, regexes) = match c.cond_type {
                    ConditionType::Regex => (
                        Vec::new(),
                        lines.into_iter().filter_map(|p| regex::Regex::new(p).ok()).collect(),
                    ),
                    ConditionType::Contains | ConditionType::Equals => {
                        (lines.into_iter().map(str::to_lowercase).collect(), Vec::new())
                    }
                };
                CompiledCondition {
                    field: c.field.as_str(),
                    cond_type: c.cond_type,
                    literals_lower,
                    regexes,
                }
            })
            .collect();
        Self { rule, conditions }
    }

    fn matches(&self, get_field: impl Fn(&str) -> String) -> bool {
        if self.conditions.is_empty() {
            return false;
        }
        let check = |c: &CompiledCondition<'_>| -> bool {
            let val = get_field(c.field);
            if val.is_empty() {
                return false;
            }
            match c.cond_type {
                ConditionType::Regex => c.regexes.iter().any(|re| re.is_match(&val)),
                ConditionType::Contains => {
                    let lower = val.to_lowercase();
                    c.literals_lower.iter().any(|pat| lower.contains(pat.as_str()))
                }
                ConditionType::Equals => {
                    let lower = val.to_lowercase();
                    c.literals_lower.contains(&lower)
                }
            }
        };
        match self.rule.logic {
            Logic::And => self.conditions.iter().all(check),
            Logic::Or => self.conditions.iter().any(check),
        }
    }
}

fn get_autorun_field(item: &AutorunItem, field: &str) -> String {
    match field {
        "entry" => item.entry.clone(),
        "image_path" => item.image_path.clone().unwrap_or_default(),
        "launch_string" => item.launch_string.clone().unwrap_or_default(),
        "location" => item.location.clone(),
        "publisher" => item.publisher.clone(),
        "description" => item.description.clone(),
        "category" => item.category.clone(),
        "enabled" => item.enabled.to_string(),
        "timestamp" => item.timestamp.clone().unwrap_or_default(),
        "file_exists" => item.file_exists.to_string(),
        "md5" => item.md5.clone().unwrap_or_default(),
        "sha256" => item.sha256.clone().unwrap_or_default(),
        "risk" => item.risk.as_str().to_string(),
        "signature" => format!("{:?}", item.signature),
        _ => String::new(),
    }
}

fn get_network_field(item: &NetConn, field: &str) -> String {
    match field {
        "pid" => item.pid.to_string(),
        "process_name" => item.process_name.clone().unwrap_or_default(),
        "process_path" => item.process_path.clone().unwrap_or_default(),
        "process_cmdline" => item.process_cmdline.clone().unwrap_or_default(),
        "proto" => format!("{:?}", item.proto),
        "family" => format!("{:?}", item.family),
        "local_addr" => item.local.addr.clone(),
        "local_port" => item.local.port.to_string(),
        "remote_addr" => item.remote.addr.clone(),
        "remote_port" => item.remote.port.to_string(),
        "state" => item.state.as_str().to_string(),
        "first_seen" => item.first_seen.to_string(),
        "last_seen" => item.last_seen.to_string(),
        _ => String::new(),
    }
}

fn get_event_field(item: &SysmonEvent, field: &str) -> String {
    match field {
        "event_id" => item.event_id.to_string(),
        "event_type" => item.event_type.label().to_string(),
        "timestamp" => item.timestamp.clone(),
        "process_name" => item.process_name.clone(),
        "process_path" => item.process_path.clone(),
        "user" => item.user.clone(),
        "query_name" => item.query_name.clone(),
        "destination_ip" => item.destination_ip.clone(),
        "destination_port" => item.destination_port.to_string(),
        "source_ip" => item.source_ip.clone(),
        "protocol" => item.protocol.clone(),
        "target_filename" => item.target_filename.clone(),
        _ => String::new(),
    }
}

pub fn network_key(item: &NetConn) -> String {
    format!(
        "{:?}|{:?}|{}:{}|{}:{}|{}",
        item.proto, item.family, item.local.addr, item.local.port, item.remote.addr, item.remote.port, item.pid
    )
}

pub fn event_key(item: &SysmonEvent) -> String {
    format!("{}-{}-{}", item.record_id.unwrap_or(0), item.timestamp, item.event_id)
}

pub fn scan_autoruns(items: &[AutorunItem], rules: &[Rule]) -> HashMap<u64, Vec<Rule>> {
    let compiled: Vec<CompiledRule<'_>> = rules
        .iter()
        .filter(|r| r.enabled && r.target == RuleTarget::Autorun)
        .map(CompiledRule::compile)
        .collect();
    let mut result = HashMap::new();
    if compiled.is_empty() {
        return result;
    }
    for item in items {
        let matched: Vec<Rule> = compiled
            .iter()
            .filter(|cr| cr.matches(|f| get_autorun_field(item, f)))
            .map(|cr| cr.rule.clone())
            .collect();
        if !matched.is_empty() {
            result.insert(item.id, matched);
        }
    }
    result
}

pub fn scan_network(items: &[NetConn], rules: &[Rule]) -> HashMap<String, Vec<Rule>> {
    let compiled: Vec<CompiledRule<'_>> = rules
        .iter()
        .filter(|r| r.enabled && r.target == RuleTarget::Network)
        .map(CompiledRule::compile)
        .collect();
    let mut result = HashMap::new();
    if compiled.is_empty() {
        return result;
    }
    for item in items {
        let matched: Vec<Rule> = compiled
            .iter()
            .filter(|cr| cr.matches(|f| get_network_field(item, f)))
            .map(|cr| cr.rule.clone())
            .collect();
        if !matched.is_empty() {
            result.insert(network_key(item), matched);
        }
    }
    result
}

pub fn scan_events(items: &[SysmonEvent], rules: &[Rule]) -> HashMap<String, Vec<Rule>> {
    let compiled: Vec<CompiledRule<'_>> = rules
        .iter()
        .filter(|r| r.enabled && r.target == RuleTarget::Event)
        .map(CompiledRule::compile)
        .collect();
    let mut result = HashMap::new();
    if compiled.is_empty() {
        return result;
    }
    for item in items {
        let matched: Vec<Rule> = compiled
            .iter()
            .filter(|cr| cr.matches(|f| get_event_field(item, f)))
            .map(|cr| cr.rule.clone())
            .collect();
        if !matched.is_empty() {
            result.insert(event_key(item), matched);
        }
    }
    result
}

// ── 跨源搜索 ──────────────────────────────────────────────

pub fn search_autoruns(items: &[AutorunItem], query: &str) -> HashSet<u64> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return items.iter().map(|i| i.id).collect();
    }
    items
        .iter()
        .filter(|item| {
            let blob = format!(
                "{} {} {} {} {} {} {} {} {} {}",
                item.entry,
                item.image_path.as_deref().unwrap_or(""),
                item.launch_string.as_deref().unwrap_or(""),
                item.location,
                item.publisher,
                item.description,
                item.category,
                item.md5.as_deref().unwrap_or(""),
                item.sha256.as_deref().unwrap_or(""),
                item.risk.as_str(),
            )
            .to_lowercase();
            blob.contains(&q)
        })
        .map(|i| i.id)
        .collect()
}

pub fn search_network(items: &[NetConn], query: &str) -> HashSet<String> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return items.iter().map(network_key).collect();
    }
    items
        .iter()
        .filter(|item| {
            let blob = format!(
                "{} {} {} {} {} {:?} {:?} {}:{} {}:{}",
                item.pid,
                item.process_name.as_deref().unwrap_or(""),
                item.process_path.as_deref().unwrap_or(""),
                item.process_cmdline.as_deref().unwrap_or(""),
                item.state.as_str(),
                item.proto,
                item.family,
                item.local.addr,
                item.local.port,
                item.remote.addr,
                item.remote.port,
            )
            .to_lowercase();
            blob.contains(&q)
        })
        .map(network_key)
        .collect()
}

pub fn search_events(items: &[SysmonEvent], query: &str) -> HashSet<String> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return items.iter().map(event_key).collect();
    }
    items
        .iter()
        .filter(|item| {
            let blob = format!(
                "{} {} {} {} {} {} {} {} {} {} {} {}",
                item.event_id,
                item.event_type.label(),
                item.timestamp,
                item.process_name,
                item.process_path,
                item.user,
                item.query_name,
                item.destination_ip,
                item.destination_port,
                item.source_ip,
                item.protocol,
                item.target_filename,
            )
            .to_lowercase();
            blob.contains(&q)
        })
        .map(event_key)
        .collect()
}

// ── 跨源关联分析（对齐 React association.ts） ──────────────

pub struct AssociationSummary {
    pub source_key: String,
    pub autoruns_count: usize,
    pub network_count: usize,
    pub events_count: usize,
}

pub fn find_associations_for_autorun(
    item: &AutorunItem,
    autoruns: &[AutorunItem],
    network: &[NetConn],
    events: &[SysmonEvent],
) -> AssociationSummary {
    let paths: Vec<String> = item
        .image_path
        .as_deref()
        .filter(|p| !p.is_empty())
        .map(|p| vec![p.to_lowercase()])
        .unwrap_or_default();
    compute_associations(&[], &paths, &[], autoruns, network, events)
}

pub fn find_associations_for_network(
    item: &NetConn,
    autoruns: &[AutorunItem],
    network: &[NetConn],
    events: &[SysmonEvent],
) -> AssociationSummary {
    let pids = if item.pid > 0 { vec![item.pid] } else { vec![] };
    let paths: Vec<String> = item
        .process_path
        .as_deref()
        .filter(|p| !p.is_empty())
        .map(|p| vec![p.to_lowercase()])
        .unwrap_or_default();
    let ips = if !item.remote.addr.is_empty() && !is_private_ip(&item.remote.addr) {
        vec![item.remote.addr.clone()]
    } else {
        vec![]
    };
    compute_associations(&pids, &paths, &ips, autoruns, network, events)
}

pub fn find_associations_for_event(
    item: &SysmonEvent,
    autoruns: &[AutorunItem],
    network: &[NetConn],
    events: &[SysmonEvent],
) -> AssociationSummary {
    let pids = if item.process_id > 0 {
        vec![item.process_id]
    } else {
        vec![]
    };
    let paths = if !item.process_path.is_empty() {
        vec![item.process_path.to_lowercase()]
    } else {
        vec![]
    };
    let ips = if !item.destination_ip.is_empty() && !is_private_ip(&item.destination_ip) {
        vec![item.destination_ip.clone()]
    } else {
        vec![]
    };
    compute_associations(&pids, &paths, &ips, autoruns, network, events)
}

fn compute_associations(
    pids: &[u32],
    paths: &[String],
    ips: &[String],
    autoruns: &[AutorunItem],
    network: &[NetConn],
    events: &[SysmonEvent],
) -> AssociationSummary {
    let mut keys = Vec::new();
    if !pids.is_empty() {
        let s: Vec<String> = pids.iter().map(ToString::to_string).collect();
        keys.push(format!("PID: {}", s.join(", ")));
    }
    if !paths.is_empty() {
        keys.push(format!("Path: {}", paths.join(", ")));
    }
    if !ips.is_empty() {
        keys.push(format!("IP: {}", ips.join(", ")));
    }

    let autoruns_count = if paths.is_empty() {
        0
    } else {
        autoruns
            .iter()
            .filter(|a| {
                a.image_path
                    .as_deref()
                    .map(|p| paths.iter().any(|k| p.eq_ignore_ascii_case(k)))
                    .unwrap_or(false)
            })
            .count()
    };

    let network_count = network
        .iter()
        .filter(|n| {
            pids.contains(&n.pid)
                || n.process_path
                    .as_deref()
                    .map(|p| paths.iter().any(|k| p.eq_ignore_ascii_case(k)))
                    .unwrap_or(false)
                || ips.iter().any(|ip| ip == &n.remote.addr)
        })
        .count();

    let events_count = events
        .iter()
        .filter(|e| {
            pids.contains(&e.process_id)
                || (!e.process_path.is_empty() && paths.iter().any(|k| e.process_path.eq_ignore_ascii_case(k)))
                || ips.iter().any(|ip| ip == &e.destination_ip)
        })
        .count();

    AssociationSummary {
        source_key: keys.join(" / "),
        autoruns_count,
        network_count,
        events_count,
    }
}

fn is_private_ip(ip: &str) -> bool {
    if ip.is_empty() || ip == "0.0.0.0" || ip == "::" || ip == "::ffff:0.0.0.0" || ip == "*" {
        return true;
    }
    let lower = ip.to_lowercase();
    if lower.starts_with("10.")
        || lower.starts_with("192.168.")
        || lower.starts_with("127.")
        || lower == "::1"
        || lower.starts_with("169.254.")
        || lower.starts_with("fe80")
    {
        return true;
    }
    if let Some(rest) = lower.strip_prefix("172.") {
        if let Some(second) = rest.split('.').next().and_then(|s| s.parse::<u8>().ok()) {
            if (16..=31).contains(&second) {
                return true;
            }
        }
    }
    false
}

pub fn fields_for_target(t: RuleTarget) -> &'static [&'static str] {
    match t {
        RuleTarget::Autorun => &[
            "entry",
            "image_path",
            "launch_string",
            "location",
            "publisher",
            "description",
            "category",
            "md5",
            "sha256",
            "risk",
        ],
        RuleTarget::Network => &[
            "pid",
            "process_name",
            "process_path",
            "process_cmdline",
            "proto",
            "family",
            "local_addr",
            "local_port",
            "remote_addr",
            "remote_port",
            "state",
        ],
        RuleTarget::Event => &[
            "event_id",
            "event_type",
            "process_name",
            "process_path",
            "user",
            "query_name",
            "destination_ip",
            "destination_port",
            "protocol",
            "target_filename",
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "irtool_ws_rules_{}_{}",
            tag,
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn s7_malicious_ips_are_externalized_not_hardcoded() {
        let dir = temp_dir("s7");
        // 首次加载：不应包含硬编码恶意 IP，且自动生成模板文件
        let (rules, iocs) = load_rules(&dir);
        assert!(iocs.is_empty());
        assert!(malicious_ips_path(&dir).exists());
        let net_rule = rules.iter().find(|r| r.id == RULE_ID_MALICIOUS_IP_NET).unwrap();
        assert!(net_rule.conditions[0].value.is_empty());

        // 写入自定义恶意 IP 清单并重新加载
        let cleaned = save_malicious_ips(&dir, "# comment\n198.51.100.23\n\n203.0.113.7\n").unwrap();
        assert_eq!(cleaned, "198.51.100.23\n203.0.113.7");
        let (rules2, iocs2) = load_rules(&dir);
        assert_eq!(iocs2, "198.51.100.23\n203.0.113.7");
        let net_rule2 = rules2.iter().find(|r| r.id == RULE_ID_MALICIOUS_IP_NET).unwrap();
        assert_eq!(net_rule2.conditions[0].value, "198.51.100.23\n203.0.113.7");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn s8_rules_persist_and_import_both_formats() {
        let dir = temp_dir("s8");
        let (mut rules, _) = load_rules(&dir);
        rules.push(Rule {
            id: "custom-ps-encoded".into(),
            name: "Encoded PowerShell".into(),
            target: RuleTarget::Network,
            conditions: vec![Condition {
                field: "process_cmdline".into(),
                cond_type: ConditionType::Regex,
                value: "(?i)-enc(odedcommand)?".into(),
            }],
            logic: Logic::And,
            severity: Severity::High,
            family: "Execution".into(),
            enabled: true,
            description: Some("Detects encoded powershell".into()),
        });
        save_rules(&dir, &rules).unwrap();

        let (reloaded, _) = load_rules(&dir);
        assert!(reloaded.iter().any(|r| r.id == "custom-ps-encoded"));

        // 标准数组导入 + 旧版 IOC 对象导入
        let std_json = serde_json::to_string(&reloaded).unwrap();
        assert_eq!(import_rules_from_str(&std_json).unwrap().len(), reloaded.len());

        let legacy_json = r#"{
            "rules": {
                "Legacy C2": {
                    "target": "Network",
                    "field": "remote_addr",
                    "type": "equals",
                    "value": "198.51.100.99",
                    "severity": "critical",
                    "family": "C2"
                }
            }
        }"#;
        let legacy = import_rules_from_str(legacy_json).unwrap();
        assert_eq!(legacy.len(), 1);
        assert_eq!(legacy[0].name, "Legacy C2");
        assert_eq!(legacy[0].severity, Severity::Critical);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
