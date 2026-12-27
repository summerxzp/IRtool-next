//! 权限匹配：将目标域名与扩展的 update_url、host_permissions、源码引用做分层归因匹配
//!
//! 实现设计文档 §4.2.4 / §9.2 中定义的域名→扩展匹配能力，并针对应急响应场景分层处理：
//! - 证据层级：`UpdateUrl` > `ScriptSource` > `ExactHost` > `ConfigOrRuleRef` > `BroadHost`
//! - 已禁用扩展策略：
//!   - `update_url` 命中必须保留（浏览器 `ExtensionUpdater` 仍可能对已禁用扩展发起更新检查）
//!   - 强相关线索（脚本源码命中 / 定向域名权限 / IOC / 安全类禁用原因）保留但降权排在已启用扩展之后
//!   - 仅凭宽泛权限（`<all_urls>` 等）或普通规则/HTML 文本提及的已禁用扩展直接过滤，降低噪点
//! - 自动排除 IRtool 自身的 Helper Extension 与已卸载占位（`pref_state == Some(2)`）

use crate::extension_inventory::{is_security_disable_reason, ExtensionInfo};
use crate::install_helper::HELPER_EXTENSION_ID;
use crate::url_utils::domain_matches_url;
use regex::Regex;
use serde::{Deserialize, Serialize};
use specta::Type;
use tracing::debug;

/// 扩展与目标域名的匹配证据层级（按归因强度从高到低）
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionMatchKind {
    /// 扩展 update_url 命中目标域名（即使扩展已禁用，浏览器后台更新检查仍可能请求该域名）
    UpdateUrl,
    /// 扩展可执行脚本（.js/.mjs/.cjs）源码直接包含目标域名（带域名边界校验）
    ScriptSource,
    /// manifest 显式声明针对目标域名的 host_permissions（非 <all_urls> 等全网通配）
    ExactHost,
    /// 扩展配置/HTML/过滤规则文件（.json/.html/.htm）提及目标域名（弱线索，广告规则库/设置页常见）
    ConfigOrRuleRef,
    /// 仅凭全网宽泛权限（<all_urls> / *://*/* / http://*/* / https://*/*）覆盖所有域名
    #[default]
    BroadHost,
}

fn default_true() -> bool {
    true
}

/// 权限匹配结果
#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct PermissionMatchResult {
    /// 匹配的扩展列表，按启用态、证据层级与风险等级排序
    pub matching_extensions: Vec<MatchedExtension>,
}

/// 匹配到的扩展
#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct MatchedExtension {
    pub id: String,
    pub name: String,
    pub version: String,
    /// 该扩展在对应 Profile 中是否处于启用状态
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// 所属浏览器 Profile 名称（如 Default、Profile 1）
    #[serde(default)]
    pub profile: String,
    /// 禁用原因标签（如 user_action / malware / corrupted / blocked_by_policy）
    #[serde(default)]
    pub disable_reasons: Vec<String>,
    /// 最强匹配证据层级
    #[serde(default)]
    pub match_kind: ExtensionMatchKind,
    pub risk_flags: Vec<String>,
    /// 匹配到的模式或线索（如 update_url:host / source:bg.js / ref:options.html / *://*.evil.com/*）
    pub matched_patterns: Vec<String>,
    /// 是否拥有敏感权限组合（如 webRequest + <all_urls>）
    pub has_sensitive_permissions: bool,
}

/// 将目标域名与扩展列表做匹配（不附带 Profile 名，保留兼容签名）
pub fn match_domain_to_extensions(domain: &str, extensions: &[ExtensionInfo]) -> PermissionMatchResult {
    match_domain_to_extensions_for_profile(domain, "", extensions)
}

/// 将目标域名与指定 Profile 下的扩展列表做分层匹配
pub fn match_domain_to_extensions_for_profile(
    domain: &str,
    profile: &str,
    extensions: &[ExtensionInfo],
) -> PermissionMatchResult {
    let mut matched: Vec<MatchedExtension> = extensions
        .iter()
        .filter_map(|ext| match_extension(domain, profile, ext))
        .collect();

    sort_matched_extensions(&mut matched);

    debug!(
        "domain '{}' (profile='{}') matched {} extension(s)",
        domain,
        profile,
        matched.len()
    );

    PermissionMatchResult {
        matching_extensions: matched,
    }
}

/// 判断 host pattern 是否为全网宽泛权限（匹配所有/几乎所有域名）
fn is_broad_host_pattern(pattern: &str) -> bool {
    matches!(pattern, "<all_urls>" | "*://*/*" | "http://*/*" | "https://*/*")
}

/// 静态源码扫描结果：严格区分可执行脚本命中与配置/规则/HTML 文本提及
struct SourceDomainHits {
    script_hits: Vec<String>,
    config_ref_hits: Vec<String>,
}

/// 检查单个扩展是否匹配目标域名
///
/// 综合检查：
/// 1. `update_url` 域名匹配（已禁用扩展亦可能由浏览器后台更新检查发起请求）
/// 2. MV3 `host_permissions` 与 MV2 `permissions` 中的 host pattern（区分定向域名 vs 全网宽泛权限）
/// 3. 扩展目录源码静态检索（带域名边界校验，区分 `.js/.mjs/.cjs` 脚本命中与 `.json/.html` 规则/配置提及）
fn match_extension(domain: &str, profile: &str, ext: &ExtensionInfo) -> Option<MatchedExtension> {
    // 排除 IRtool 自身 Helper Extension 与已卸载占位（state == 2）
    if ext.id.eq_ignore_ascii_case(HELPER_EXTENSION_ID) || ext.pref_state == Some(2) {
        return None;
    }

    let domain_trimmed = domain.trim();
    if domain_trimmed.is_empty() {
        return None;
    }

    let mut matched_patterns: Vec<String> = Vec::new();
    let mut risk_flags = ext.risk_flags.clone();

    // 1. 检查 update_url（即使扩展已禁用，浏览器后台更新仍可能访问此域名）
    let mut update_url_hit = false;
    if let Some(ref update_url) = ext.update_url {
        if domain_matches_url(domain_trimmed, update_url) {
            update_url_hit = true;
            let host = url::Url::parse(update_url)
                .ok()
                .and_then(|u| u.host_str().map(String::from))
                .unwrap_or_else(|| domain_trimmed.to_string());
            matched_patterns.push(format!("update_url:{}", host));
            if !risk_flags.iter().any(|f| f == "update_url_domain_match") {
                risk_flags.push("update_url_domain_match".to_string());
            }
        }
    }

    // 2. 检查 host_permissions（MV3）与 permissions 中的 host pattern（MV2），区分定向域名 vs 全网宽泛权限
    let mut specific_host_hits: Vec<String> = Vec::new();
    let mut broad_host_hits: Vec<String> = Vec::new();

    for pattern in &ext.host_permissions {
        if domain_matches_host_pattern(domain_trimmed, pattern) {
            if is_broad_host_pattern(pattern) {
                if !broad_host_hits.contains(pattern) {
                    broad_host_hits.push(pattern.clone());
                }
            } else if !specific_host_hits.contains(pattern) {
                specific_host_hits.push(pattern.clone());
            }
        }
    }

    for pattern in &ext.permissions {
        if (pattern == "<all_urls>" || pattern.contains("://")) && domain_matches_host_pattern(domain_trimmed, pattern)
        {
            if is_broad_host_pattern(pattern) {
                if !broad_host_hits.contains(pattern) {
                    broad_host_hits.push(pattern.clone());
                }
            } else if !specific_host_hits.contains(pattern) {
                specific_host_hits.push(pattern.clone());
            }
        }
    }

    // 3. 静态源码检索：优先扫描可执行脚本（.js/.mjs/.cjs），与 .json/.html 规则/配置提及分层记录
    let source_hits = if ext.path.is_dir() {
        scan_extension_dir_for_domain(&ext.path, domain_trimmed)
    } else {
        SourceDomainHits {
            script_hits: vec![],
            config_ref_hits: vec![],
        }
    };

    for rel in &source_hits.script_hits {
        matched_patterns.push(format!("source:{}", rel));
    }
    if !source_hits.script_hits.is_empty() && !risk_flags.iter().any(|f| f == "source_domain_match") {
        risk_flags.push("source_domain_match".to_string());
    }

    for pat in &specific_host_hits {
        if !matched_patterns.contains(pat) {
            matched_patterns.push(pat.clone());
        }
    }

    for rel in &source_hits.config_ref_hits {
        matched_patterns.push(format!("ref:{}", rel));
    }

    for pat in &broad_host_hits {
        if !matched_patterns.contains(pat) {
            matched_patterns.push(pat.clone());
        }
    }

    // 敏感权限组合：webRequest + 广域 host 权限（<all_urls> / *://*/* 等）
    let has_webrequest = ext.permissions.iter().any(|p| p == "webRequest");
    let has_all_urls = ext
        .host_permissions
        .iter()
        .chain(ext.permissions.iter())
        .any(|p| is_broad_host_pattern(p));
    let has_sensitive_permissions = has_webrequest && has_all_urls;

    // 判定最强证据层级
    let match_kind = if update_url_hit {
        ExtensionMatchKind::UpdateUrl
    } else if !source_hits.script_hits.is_empty() {
        ExtensionMatchKind::ScriptSource
    } else if !specific_host_hits.is_empty() {
        ExtensionMatchKind::ExactHost
    } else if !source_hits.config_ref_hits.is_empty() {
        ExtensionMatchKind::ConfigOrRuleRef
    } else if !broad_host_hits.is_empty() || has_sensitive_permissions {
        ExtensionMatchKind::BroadHost
    } else {
        return None;
    };

    // 已禁用扩展的分层过滤策略：
    // - update_url 命中：保留（浏览器后台更新检查仍可向该域名发请求）
    // - 强线索（脚本源码命中 / 定向域名权限）或 IOC / 安全类禁用原因（恶意下架/篡改/策略阻断）：保留（覆盖事后排查与关闭前残留）
    // - 仅凭全网宽泛权限或普通规则/HTML 文本提及的已禁用扩展：直接排除，避免噪点干扰
    if !ext.enabled {
        let has_security_disable = ext.disable_reasons.iter().any(|r| is_security_disable_reason(r));
        let has_ioc = !ext.ioc_matches.is_empty();
        let is_strong = matches!(
            match_kind,
            ExtensionMatchKind::UpdateUrl | ExtensionMatchKind::ScriptSource | ExtensionMatchKind::ExactHost
        );
        if !is_strong && !has_ioc && !has_security_disable {
            return None;
        }
    }

    Some(MatchedExtension {
        id: ext.id.clone(),
        name: ext.name.clone(),
        version: ext.version.clone(),
        enabled: ext.enabled,
        profile: profile.to_string(),
        disable_reasons: ext.disable_reasons.clone(),
        match_kind,
        risk_flags,
        matched_patterns,
        has_sensitive_permissions,
    })
}

/// 域名/IP 边界匹配（输入均为小写 ASCII）：
/// - 左侧不能紧邻字母、数字、`-` 或 `_`（允许 `.` 从而支持子域名，如 `www.google.com` 命中 `google.com`，但拒绝 `notgoogle.com`）
/// - 右侧不能紧邻字母、数字、`-` 或 `.`（拒绝 `google.com.evil.org` 或 `google.company` 或 `1.2.3.45`）
fn contains_domain_with_boundary(haystack_lower: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return false;
    }
    let bytes = haystack_lower.as_bytes();
    let needle_len = needle_lower.len();
    let mut start = 0usize;

    while let Some(rel_idx) = haystack_lower[start..].find(needle_lower) {
        let idx = start + rel_idx;
        let left_ok = if idx == 0 {
            true
        } else {
            let b = bytes[idx - 1];
            !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        };
        let end = idx + needle_len;
        let right_ok = if end >= bytes.len() {
            true
        } else {
            let b = bytes[end];
            !(b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        };
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

/// 在扩展目录中静态检索目标域名：
/// - 优先扫描可执行脚本（`.js`/`.mjs`/`.cjs`），防止广告过滤规则库等大量 `.json` 文件耗尽配额；
/// - 使用域名边界匹配避免子串误报；
/// - 分别收集脚本命中（上限 5）与配置/规则/HTML 提及（上限 3）。
fn scan_extension_dir_for_domain(root: &std::path::Path, domain: &str) -> SourceDomainHits {
    let needle = domain.trim().to_ascii_lowercase();
    if needle.len() < 3 {
        return SourceDomainHits {
            script_hits: vec![],
            config_ref_hits: vec![],
        };
    }

    const MAX_SCRIPT_FILES: usize = 100;
    const MAX_CONFIG_FILES: usize = 60;
    const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
    const MAX_SCRIPT_HITS: usize = 5;
    const MAX_CONFIG_HITS: usize = 3;

    let mut script_files: Vec<std::path::PathBuf> = Vec::new();
    let mut config_files: Vec<std::path::PathBuf> = Vec::new();
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        if script_files.len() >= MAX_SCRIPT_FILES && config_files.len() >= MAX_CONFIG_FILES {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let dir_name = entry.file_name();
                let dir_str = dir_name.to_string_lossy();
                if !matches!(
                    dir_str.as_ref(),
                    "_locales" | "_metadata" | "icons" | "images" | "fonts"
                ) {
                    stack.push(path);
                }
                continue;
            }
            let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
                continue;
            };
            let ext_lower = ext.to_ascii_lowercase();
            let is_script = matches!(ext_lower.as_str(), "js" | "mjs" | "cjs");
            let is_config = matches!(ext_lower.as_str(), "json" | "html" | "htm");
            if !is_script && !is_config {
                continue;
            }
            if is_script && script_files.len() >= MAX_SCRIPT_FILES {
                continue;
            }
            if is_config && config_files.len() >= MAX_CONFIG_FILES {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            if meta.len() > MAX_FILE_BYTES {
                continue;
            }
            if is_script {
                script_files.push(path);
            } else {
                config_files.push(path);
            }
        }
    }

    let mut script_hits = Vec::new();
    for path in script_files {
        if script_hits.len() >= MAX_SCRIPT_HITS {
            break;
        }
        if let Ok(content) = std::fs::read_to_string(&path) {
            if contains_domain_with_boundary(&content.to_ascii_lowercase(), &needle) {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                script_hits.push(rel);
            }
        }
    }

    let mut config_ref_hits = Vec::new();
    for path in config_files {
        if config_ref_hits.len() >= MAX_CONFIG_HITS {
            break;
        }
        if let Ok(content) = std::fs::read_to_string(&path) {
            if contains_domain_with_boundary(&content.to_ascii_lowercase(), &needle) {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                config_ref_hits.push(rel);
            }
        }
    }

    SourceDomainHits {
        script_hits,
        config_ref_hits,
    }
}

/// 检查域名是否匹配某个 host_permissions 模式
///
/// 输入为纯域名（如 `evil.com`），匹配时只比较 host 部分，
/// 忽略 pattern 中的 scheme 和 path。
fn domain_matches_host_pattern(domain: &str, pattern: &str) -> bool {
    // 特殊值 <all_urls> 匹配所有域名
    if pattern == "<all_urls>" {
        return true;
    }

    let Some(host_pattern) = extract_host_from_pattern(pattern) else {
        debug!("failed to parse match pattern: {}", pattern);
        return false;
    };

    match_host_pattern(domain, &host_pattern)
}

/// 从 Chromium match pattern 中提取 host 部分
///
/// 格式: `<scheme>://<host><path>`，提取 host 部分
fn extract_host_from_pattern(pattern: &str) -> Option<String> {
    let rest = pattern
        .strip_prefix("*://")
        .or_else(|| pattern.strip_prefix("http://"))
        .or_else(|| pattern.strip_prefix("https://"))?;

    // host 到第一个 / 为止
    let host = match rest.find('/') {
        Some(idx) => &rest[..idx],
        None => rest,
    };

    Some(host.to_string())
}

/// 将域名与 host pattern 做匹配
///
/// - `*` 匹配任意主机
/// - `*.example.com` 匹配 example.com 及其子域名
/// - `example.com` 精确匹配，不匹配子域名
fn match_host_pattern(domain: &str, host_pattern: &str) -> bool {
    if host_pattern == "*" {
        return true;
    }

    let domain_lower = domain.to_lowercase();
    let pattern_lower = host_pattern.to_lowercase();

    if let Some(suffix) = pattern_lower.strip_prefix("*.") {
        // *.example.com 匹配 example.com 及其子域名
        domain_lower == suffix || domain_lower.ends_with(&format!(".{}", suffix))
    } else {
        // 精确匹配
        domain_lower == pattern_lower
    }
}

/// 将 Chromium match pattern 转换为正则表达式
///
/// Chromium match pattern 格式：`<scheme>://<host><path>`
/// - scheme: `*` 或 `http` 或 `https`
/// - host: `*` 或 `*.example.com` 或 `example.com`
/// - path: `/*` 或 `/path/*`
/// - 特殊值 `<all_urls>` 匹配所有
///
/// 注意：域名匹配场景下使用 `domain_matches_host_pattern` 即可，
/// 此函数用于需要完整 URL 匹配的场景。
pub fn match_pattern_to_regex(pattern: &str) -> Option<Regex> {
    // 特殊值
    if pattern == "<all_urls>" {
        return Regex::new(r"(?i)^.+$").ok();
    }

    // 解析 scheme://host/path
    let rest = pattern
        .strip_prefix("*://")
        .map(|r| ("*", r))
        .or_else(|| pattern.strip_prefix("http://").map(|r| ("http", r)))
        .or_else(|| pattern.strip_prefix("https://").map(|r| ("https", r)));

    let (scheme, rest) = rest?;

    // 分离 host 和 path：host 到第一个 / 为止
    let (host_part, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };

    // 构建 scheme 正则
    let scheme_re = match scheme {
        "*" => "(?:https?|ftp)",
        "http" => "http",
        "https" => "https",
        _ => return None,
    };

    // 构建 host 正则
    let host_re = if host_part == "*" {
        r"[^/]+".to_string()
    } else if let Some(suffix) = host_part.strip_prefix("*.") {
        let escaped = regex::escape(suffix);
        format!(r"(?:.*\.)?{}", escaped)
    } else {
        regex::escape(host_part)
    };

    // 构建 path 正则
    let path_re = regex::escape(path_part).replace("\\*", ".*");

    let regex_str = format!(r"(?i)^{}://{}{}$", scheme_re, host_re, path_re);

    Regex::new(&regex_str).ok()
}

/// 风险标志的排序优先级
fn risk_flag_priority(flag: &str) -> u32 {
    match flag {
        "update_url_domain_match" => 0,
        "source_domain_match" => 1,
        "high_privilege_combo" => 2,
        "side_loaded" => 3,
        "preferences_tampered" => 4,
        "unknown_update_url" => 5,
        "broad_host_access" => 6,
        "content_script_inject" => 7,
        _ => 8,
    }
}

/// 匹配条目的主排序层级（数值越小越靠前）
///
/// 0: 已启用 + 强命中（UpdateUrl / ScriptSource / ExactHost）
/// 1: 已禁用 + UpdateUrl 命中（关闭后浏览器更新检查仍可能发请求）
/// 2: 已启用 + 配置/规则/HTML 提及（ConfigOrRuleRef）
/// 3: 已禁用 + 强线索/IOC/安全禁用（事后排查保留）
/// 4: 已启用 + 仅全网宽泛权限（BroadHost）
fn attribution_tier(m: &MatchedExtension) -> u8 {
    match (m.enabled, m.match_kind) {
        (true, ExtensionMatchKind::UpdateUrl | ExtensionMatchKind::ScriptSource | ExtensionMatchKind::ExactHost) => 0,
        (false, ExtensionMatchKind::UpdateUrl) => 1,
        (true, ExtensionMatchKind::ConfigOrRuleRef) => 2,
        (false, _) => 3,
        (true, ExtensionMatchKind::BroadHost) => 4,
    }
}

/// 对匹配到的扩展排序
///
/// 排序规则：
/// 1. 主层级（已启用强命中 > 已禁用 update_url > 已启用配置提及 > 已禁用强线索 > 已启用宽泛权限）
/// 2. 证据强度 `match_kind`（UpdateUrl > ScriptSource > ExactHost > ConfigOrRuleRef > BroadHost）
/// 3. 有 risk_flags 的扩展优先，且按风险优先级排序
/// 4. 同级别按名称排序
fn sort_matched_extensions(extensions: &mut [MatchedExtension]) {
    extensions.sort_by(|a, b| {
        match attribution_tier(a).cmp(&attribution_tier(b)) {
            std::cmp::Ordering::Equal => {}
            ord => return ord,
        }

        match a.match_kind.cmp(&b.match_kind) {
            std::cmp::Ordering::Equal => {}
            ord => return ord,
        }

        let a_has_flags = !a.risk_flags.is_empty();
        let b_has_flags = !b.risk_flags.is_empty();
        match b_has_flags.cmp(&a_has_flags) {
            std::cmp::Ordering::Equal => {}
            ord => return ord,
        }

        let a_min = a
            .risk_flags
            .iter()
            .map(|f| risk_flag_priority(f))
            .min()
            .unwrap_or(u32::MAX);
        let b_min = b
            .risk_flags
            .iter()
            .map(|f| risk_flag_priority(f))
            .min()
            .unwrap_or(u32::MAX);
        match a_min.cmp(&b_min) {
            std::cmp::Ordering::Equal => {}
            ord => return ord,
        }

        a.name.cmp(&b.name)
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn make_ext(overrides: impl FnOnce(&mut ExtensionInfo)) -> ExtensionInfo {
        let mut ext = ExtensionInfo {
            id: "testid".to_string(),
            name: "Test".to_string(),
            version: "1.0".to_string(),
            description: None,
            enabled: true,
            pref_state: Some(1),
            disable_reasons: vec![],
            install_time: None,
            install_source: None,
            update_url: None,
            was_installed_by_default: None,
            permissions: vec![],
            host_permissions: vec![],
            has_content_scripts: false,
            has_background: false,
            preferences_tampered: false,
            risk_flags: vec![],
            ioc_matches: vec![],
            path: PathBuf::from("/tmp/test"),
            risk_score: 0,
            risk_level: crate::extension_risk::RiskLevel::Low,
        };
        overrides(&mut ext);
        ext
    }

    // === match_pattern_to_regex 单元测试 ===

    #[test]
    fn all_urls_matches_any_domain() {
        assert!(domain_matches_host_pattern("evil.com", "<all_urls>"));
        assert!(domain_matches_host_pattern("sub.evil.com", "<all_urls>"));
        assert!(domain_matches_host_pattern("anything.example.org", "<all_urls>"));
    }

    #[test]
    fn wildcard_scheme_and_subdomain() {
        // *://*.example.com/* 匹配子域名和自身
        assert!(domain_matches_host_pattern("sub.example.com", "*://*.example.com/*"));
        assert!(domain_matches_host_pattern("example.com", "*://*.example.com/*"));
        assert!(domain_matches_host_pattern("a.b.example.com", "*://*.example.com/*"));
        // 不匹配其他域名
        assert!(!domain_matches_host_pattern("notexample.com", "*://*.example.com/*"));
    }

    #[test]
    fn exact_host_no_subdomain() {
        // *://example.com/* 匹配 example.com 但不匹配子域名
        assert!(domain_matches_host_pattern("example.com", "*://example.com/*"));
        assert!(!domain_matches_host_pattern("sub.example.com", "*://example.com/*"));
    }

    #[test]
    fn https_scheme_pattern() {
        // https://*.example.com/* 匹配域名（域名匹配忽略 scheme）
        assert!(domain_matches_host_pattern(
            "sub.example.com",
            "https://*.example.com/*"
        ));
        assert!(domain_matches_host_pattern("example.com", "https://*.example.com/*"));
        // 精确匹配
        assert!(domain_matches_host_pattern("example.com", "https://example.com/*"));
        assert!(!domain_matches_host_pattern("sub.example.com", "https://example.com/*"));
    }

    #[test]
    fn http_scheme_pattern() {
        assert!(domain_matches_host_pattern("example.com", "http://example.com/*"));
        assert!(!domain_matches_host_pattern("sub.example.com", "http://example.com/*"));
    }

    #[test]
    fn wildcard_host_matches_any() {
        assert!(domain_matches_host_pattern("anything.com", "*://*/*"));
    }

    #[test]
    fn path_pattern_ignored_for_domain_match() {
        // 域名匹配忽略 path 部分
        assert!(domain_matches_host_pattern("example.com", "*://example.com/api/*"));
        assert!(!domain_matches_host_pattern("sub.example.com", "*://example.com/api/*"));
    }

    // === 敏感权限组合测试 ===

    #[test]
    fn webrequest_sensitive_permissions() {
        let ext = make_ext(|e| {
            e.permissions = vec!["webRequest".to_string()];
            e.host_permissions = vec!["<all_urls>".to_string()];
        });
        let result = match_extension("unrelated.com", "Default", &ext);
        assert!(result.is_some());
        let matched = result.unwrap();
        assert!(matched.has_sensitive_permissions);
        assert_eq!(matched.match_kind, ExtensionMatchKind::BroadHost);
        // <all_urls> 匹配所有域名
        assert!(matched.matched_patterns.contains(&"<all_urls>".to_string()));
    }

    #[test]
    fn webrequest_without_all_urls_not_sensitive() {
        let ext = make_ext(|e| {
            e.permissions = vec!["webRequest".to_string()];
            e.host_permissions = vec!["*://specific.com/*".to_string()];
        });
        // 不匹配 unrelated.com，且不是敏感权限组合
        let result = match_extension("unrelated.com", "Default", &ext);
        assert!(result.is_none());
    }

    #[test]
    fn webrequest_all_urls_in_permissions() {
        let ext = make_ext(|e| {
            e.permissions = vec!["webRequest".to_string(), "<all_urls>".to_string()];
            e.host_permissions = vec![];
        });
        let result = match_extension("any.com", "Default", &ext);
        assert!(result.is_some());
        let matched = result.unwrap();
        assert!(matched.has_sensitive_permissions);
    }

    // === match_domain_to_extensions 集成测试 ===

    #[test]
    fn match_domain_full_integration() {
        let extensions = vec![
            // 全网宽泛权限：webRequest + <all_urls>（BroadHost）
            make_ext(|e| {
                e.id = "ext1".to_string();
                e.name = "Ad Blocker Pro".to_string();
                e.version = "2.0".to_string();
                e.permissions = vec!["webRequest".to_string(), "tabs".to_string(), "cookies".to_string()];
                e.host_permissions = vec!["<all_urls>".to_string()];
                e.risk_flags = vec!["high_privilege_combo".to_string(), "broad_host_access".to_string()];
            }),
            // 定向域名匹配：*://*.evil.com/*（ExactHost，应优先于泛化 <all_urls>）
            make_ext(|e| {
                e.id = "ext2".to_string();
                e.name = "Site Helper".to_string();
                e.version = "1.0".to_string();
                e.host_permissions = vec!["*://*.evil.com/*".to_string()];
                e.risk_flags = vec!["content_script_inject".to_string()];
                e.has_content_scripts = true;
            }),
            // 无风险：不匹配
            make_ext(|e| {
                e.id = "ext3".to_string();
                e.name = "Safe Extension".to_string();
                e.version = "1.0".to_string();
                e.host_permissions = vec!["*://*.safe.com/*".to_string()];
                e.risk_flags = vec![];
            }),
        ];

        let result = match_domain_to_extensions("evil.com", &extensions);

        // 应匹配 ext2 (ExactHost) 和 ext1 (BroadHost)
        assert_eq!(result.matching_extensions.len(), 2);

        // 定向权限 ExactHost 排在全网宽泛权限 BroadHost 前面
        assert_eq!(result.matching_extensions[0].id, "ext2");
        assert_eq!(result.matching_extensions[0].match_kind, ExtensionMatchKind::ExactHost);
        assert!(result.matching_extensions[0]
            .matched_patterns
            .contains(&"*://*.evil.com/*".to_string()));

        assert_eq!(result.matching_extensions[1].id, "ext1");
        assert_eq!(result.matching_extensions[1].match_kind, ExtensionMatchKind::BroadHost);
        assert!(result.matching_extensions[1].has_sensitive_permissions);
        assert!(result.matching_extensions[1]
            .matched_patterns
            .contains(&"<all_urls>".to_string()));
    }

    #[test]
    fn no_matching_extensions() {
        let extensions = vec![make_ext(|e| {
            e.host_permissions = vec!["*://*.safe.com/*".to_string()];
        })];
        let result = match_domain_to_extensions("evil.com", &extensions);
        assert!(result.matching_extensions.is_empty());
    }

    #[test]
    fn sorting_by_risk_flag_priority() {
        let extensions = vec![
            // content_script_inject
            make_ext(|e| {
                e.id = "ext_cs".to_string();
                e.name = "Content Script Ext".to_string();
                e.host_permissions = vec!["<all_urls>".to_string()];
                e.risk_flags = vec!["content_script_inject".to_string()];
            }),
            // high_privilege_combo
            make_ext(|e| {
                e.id = "ext_hp".to_string();
                e.name = "High Privilege Ext".to_string();
                e.permissions = vec!["webRequest".to_string()];
                e.host_permissions = vec!["<all_urls>".to_string()];
                e.risk_flags = vec!["high_privilege_combo".to_string()];
            }),
            // broad_host_access
            make_ext(|e| {
                e.id = "ext_broad".to_string();
                e.name = "Broad Access Ext".to_string();
                e.host_permissions = vec!["<all_urls>".to_string()];
                e.risk_flags = vec!["broad_host_access".to_string()];
            }),
        ];

        let result = match_domain_to_extensions("any.com", &extensions);
        assert_eq!(result.matching_extensions.len(), 3);

        // 排序：high_privilege_combo > broad_host_access > content_script_inject
        assert_eq!(result.matching_extensions[0].id, "ext_hp");
        assert_eq!(result.matching_extensions[1].id, "ext_broad");
        assert_eq!(result.matching_extensions[2].id, "ext_cs");
    }

    #[test]
    fn sorting_same_risk_level_by_name() {
        let extensions = vec![
            make_ext(|e| {
                e.id = "ext_b".to_string();
                e.name = "Bravo".to_string();
                e.host_permissions = vec!["<all_urls>".to_string()];
                e.risk_flags = vec!["broad_host_access".to_string()];
            }),
            make_ext(|e| {
                e.id = "ext_a".to_string();
                e.name = "Alpha".to_string();
                e.host_permissions = vec!["<all_urls>".to_string()];
                e.risk_flags = vec!["broad_host_access".to_string()];
            }),
        ];

        let result = match_domain_to_extensions("any.com", &extensions);
        assert_eq!(result.matching_extensions[0].name, "Alpha");
        assert_eq!(result.matching_extensions[1].name, "Bravo");
    }

    #[test]
    fn extensions_with_risk_flags_prioritized() {
        let extensions = vec![
            // 无 risk_flags
            make_ext(|e| {
                e.id = "ext_no_risk".to_string();
                e.name = "No Risk".to_string();
                e.host_permissions = vec!["<all_urls>".to_string()];
                e.risk_flags = vec![];
            }),
            // 有 risk_flags
            make_ext(|e| {
                e.id = "ext_risk".to_string();
                e.name = "With Risk".to_string();
                e.host_permissions = vec!["<all_urls>".to_string()];
                e.risk_flags = vec!["broad_host_access".to_string()];
            }),
        ];

        let result = match_domain_to_extensions("any.com", &extensions);
        assert_eq!(result.matching_extensions[0].id, "ext_risk");
        assert_eq!(result.matching_extensions[1].id, "ext_no_risk");
    }

    #[test]
    fn subdomain_matching_with_wildcard() {
        // *://*.evil.com/* 应匹配 sub.evil.com
        let ext = make_ext(|e| {
            e.host_permissions = vec!["*://*.evil.com/*".to_string()];
        });
        let result = match_extension("sub.evil.com", "Default", &ext);
        assert!(result.is_some());
        assert!(result
            .unwrap()
            .matched_patterns
            .contains(&"*://*.evil.com/*".to_string()));
    }

    #[test]
    fn exact_host_rejects_subdomain() {
        // *://evil.com/* 不应匹配 sub.evil.com
        let ext = make_ext(|e| {
            e.host_permissions = vec!["*://evil.com/*".to_string()];
        });
        let result = match_extension("sub.evil.com", "Default", &ext);
        assert!(result.is_none());
    }

    #[test]
    fn invalid_pattern_returns_false() {
        assert!(!domain_matches_host_pattern("example.com", "not-a-valid-pattern"));
    }

    #[test]
    fn multiple_patterns_matched() {
        let ext = make_ext(|e| {
            e.host_permissions = vec![
                "<all_urls>".to_string(),
                "*://*.evil.com/*".to_string(),
                "*://safe.com/*".to_string(),
            ];
        });
        let result = match_extension("evil.com", "Default", &ext);
        assert!(result.is_some());
        let matched = result.unwrap();
        assert_eq!(matched.match_kind, ExtensionMatchKind::ExactHost);
        // <all_urls> 和 *://*.evil.com/* 都匹配
        assert!(matched.matched_patterns.contains(&"<all_urls>".to_string()));
        assert!(matched.matched_patterns.contains(&"*://*.evil.com/*".to_string()));
        // *://safe.com/* 不匹配
        assert!(!matched.matched_patterns.contains(&"*://safe.com/*".to_string()));
    }

    // === 归因分层、已禁用策略、边界匹配与自身排除测试 ===

    #[test]
    fn helper_extension_itself_is_excluded() {
        let ext = make_ext(|e| {
            e.id = HELPER_EXTENSION_ID.to_string();
            e.name = "IRTool Network Attribution Helper".to_string();
            e.permissions = vec!["webRequest".to_string()];
            e.host_permissions = vec!["<all_urls>".to_string()];
            e.risk_flags = vec!["side_loaded".to_string(), "broad_host_access".to_string()];
        });
        assert!(match_extension("evil.com", "Default", &ext).is_none());
    }

    #[test]
    fn disabled_broad_only_extension_is_filtered_out() {
        let ext = make_ext(|e| {
            e.id = "disabled_broad".to_string();
            e.enabled = false;
            e.pref_state = Some(0);
            e.disable_reasons = vec!["user_action".to_string()];
            e.permissions = vec!["webRequest".to_string()];
            e.host_permissions = vec!["<all_urls>".to_string()];
        });
        assert!(match_extension("evil.com", "Default", &ext).is_none());
    }

    #[test]
    fn disabled_extension_with_update_url_hit_is_retained_high_priority() {
        let extensions = vec![
            make_ext(|e| {
                e.id = "enabled_broad".to_string();
                e.name = "Enabled Broad".to_string();
                e.enabled = true;
                e.host_permissions = vec!["<all_urls>".to_string()];
            }),
            make_ext(|e| {
                e.id = "disabled_updater".to_string();
                e.name = "Disabled Custom Updater".to_string();
                e.enabled = false;
                e.pref_state = Some(0);
                e.disable_reasons = vec!["user_action".to_string()];
                e.update_url = Some("https://c2.evil.com/update.xml".to_string());
            }),
        ];

        let result = match_domain_to_extensions_for_profile("c2.evil.com", "Default", &extensions);
        assert_eq!(result.matching_extensions.len(), 2);
        // 已禁用但 update_url 命中的扩展（浏览器更新检查仍可能发请求）排在仅宽泛权限扩展之前
        assert_eq!(result.matching_extensions[0].id, "disabled_updater");
        assert!(!result.matching_extensions[0].enabled);
        assert_eq!(result.matching_extensions[0].match_kind, ExtensionMatchKind::UpdateUrl);
        assert_eq!(result.matching_extensions[0].profile, "Default");
    }

    #[test]
    fn disabled_extension_with_script_or_security_disable_retained_below_enabled_strong() {
        let dir_enabled = tempfile::tempdir().unwrap();
        std::fs::write(dir_enabled.path().join("bg.js"), r#"fetch("https://c2.evil.test/a")"#).unwrap();
        let dir_disabled = tempfile::tempdir().unwrap();
        std::fs::write(dir_disabled.path().join("bg.js"), r#"fetch("https://c2.evil.test/b")"#).unwrap();

        let extensions = vec![
            make_ext(|e| {
                e.id = "disabled_script".to_string();
                e.name = "A Disabled Script".to_string();
                e.enabled = false;
                e.pref_state = Some(0);
                e.disable_reasons = vec!["user_action".to_string()];
                e.path = dir_disabled.path().to_path_buf();
            }),
            make_ext(|e| {
                e.id = "disabled_malware_broad".to_string();
                e.name = "B Malware Disabled".to_string();
                e.enabled = false;
                e.pref_state = Some(0);
                e.disable_reasons = vec!["malware".to_string()];
                e.host_permissions = vec!["<all_urls>".to_string()];
            }),
            make_ext(|e| {
                e.id = "enabled_script".to_string();
                e.name = "Z Enabled Script".to_string();
                e.enabled = true;
                e.path = dir_enabled.path().to_path_buf();
            }),
        ];

        let result = match_domain_to_extensions("c2.evil.test", &extensions);
        assert_eq!(result.matching_extensions.len(), 3);
        assert_eq!(result.matching_extensions[0].id, "enabled_script");
        assert_eq!(result.matching_extensions[1].id, "disabled_script");
        assert_eq!(result.matching_extensions[2].id, "disabled_malware_broad");
    }

    #[test]
    fn source_scan_distinguishes_script_from_json_rules_and_enforces_domain_boundary() {
        let dir_rules = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir_rules.path().join("filters")).unwrap();
        std::fs::write(
            dir_rules.path().join("filters/ruleset_4.json"),
            r#"{"domains":["www.google.com"]}"#,
        )
        .unwrap();

        let dir_false_substr = tempfile::tempdir().unwrap();
        std::fs::write(
            dir_false_substr.path().join("bg.js"),
            r#"const a = "notgoogle.com"; const b = "google.com.evil.org"; const c = "google.company";"#,
        )
        .unwrap();

        let ext_rules_enabled = make_ext(|e| {
            e.id = "adguard_like".to_string();
            e.name = "AdGuard Like".to_string();
            e.enabled = true;
            e.path = dir_rules.path().to_path_buf();
        });
        let ext_rules_disabled = make_ext(|e| {
            e.id = "adguard_disabled".to_string();
            e.name = "AdGuard Disabled".to_string();
            e.enabled = false;
            e.pref_state = Some(0);
            e.path = dir_rules.path().to_path_buf();
        });
        let ext_false_substr = make_ext(|e| {
            e.id = "false_substr".to_string();
            e.name = "False Substring".to_string();
            e.enabled = true;
            e.path = dir_false_substr.path().to_path_buf();
        });

        let m_rules = match_extension("www.google.com", "Default", &ext_rules_enabled).unwrap();
        assert_eq!(m_rules.match_kind, ExtensionMatchKind::ConfigOrRuleRef);
        assert!(!m_rules.risk_flags.contains(&"source_domain_match".to_string()));
        assert!(m_rules
            .matched_patterns
            .iter()
            .any(|p| p == "ref:filters/ruleset_4.json"));

        // 已禁用且仅在规则 JSON 提及的扩展应被过滤
        assert!(match_extension("www.google.com", "Default", &ext_rules_disabled).is_none());

        // 子串边界校验：notgoogle.com / google.com.evil.org / google.company 均不得命中 google.com
        assert!(match_extension("google.com", "Default", &ext_false_substr).is_none());
    }

    #[test]
    fn domain_boundary_helper_edge_cases() {
        assert!(contains_domain_with_boundary(
            "https://www.google.com/search",
            "google.com"
        ));
        assert!(contains_domain_with_boundary(
            "https://www.google.com:443",
            "www.google.com"
        ));
        assert!(contains_domain_with_boundary("http://1.2.3.4:8080/a", "1.2.3.4"));
        assert!(!contains_domain_with_boundary("https://notgoogle.com/", "google.com"));
        assert!(!contains_domain_with_boundary("https://google.com.cn/", "google.com"));
        assert!(!contains_domain_with_boundary("http://11.2.3.4/", "1.2.3.4"));
        assert!(!contains_domain_with_boundary("http://1.2.3.45/", "1.2.3.4"));
    }

    // === match_pattern_to_regex 单元测试（完整 URL 匹配）===

    #[test]
    fn regex_all_urls() {
        let re = match_pattern_to_regex("<all_urls>").unwrap();
        assert!(re.is_match("https://evil.com/path"));
        assert!(re.is_match("http://evil.com/"));
    }

    #[test]
    fn regex_wildcard_scheme() {
        let re = match_pattern_to_regex("*://example.com/*").unwrap();
        assert!(re.is_match("http://example.com/"));
        assert!(re.is_match("https://example.com/"));
        assert!(re.is_match("https://example.com/path/to/page"));
        assert!(!re.is_match("https://sub.example.com/"));
    }

    #[test]
    fn regex_https_only() {
        let re = match_pattern_to_regex("https://example.com/*").unwrap();
        assert!(re.is_match("https://example.com/"));
        assert!(!re.is_match("http://example.com/"));
    }

    #[test]
    fn regex_subdomain_wildcard() {
        let re = match_pattern_to_regex("*://*.example.com/*").unwrap();
        assert!(re.is_match("https://sub.example.com/"));
        assert!(re.is_match("http://a.b.example.com/path"));
        assert!(re.is_match("https://example.com/"));
        assert!(!re.is_match("https://notexample.com/"));
    }
}
