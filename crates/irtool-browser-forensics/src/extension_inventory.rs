//! 扩展资产盘点：manifest.json + Preferences + Secure Preferences 三源合并

use crate::core::webkit_timestamp;
use crate::extension_risk::{compute_risk_flags, match_ioc};
use crate::profile::BrowserProfile;
use serde::{Deserialize, Serialize};
use specta::Type;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tracing::{debug, warn};

/// 扩展资产清单
#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct ExtensionInventory {
    pub browser: crate::core::BrowserKind,
    pub profile: String,
    pub extensions: Vec<ExtensionInfo>,
}

/// 单个扩展的完整信息
#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct ExtensionInfo {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: Option<String>,
    pub enabled: bool,
    /// Chromium Preferences 中的原始 state（1=启用, 0=禁用, 2=外部卸载占位, None=无登记）
    #[serde(default)]
    pub pref_state: Option<u32>,
    /// 禁用原因标签（如 user_action / malware / corrupted / blocked_by_policy）
    #[serde(default)]
    pub disable_reasons: Vec<String>,
    pub install_time: Option<String>,
    pub install_source: Option<String>,
    pub update_url: Option<String>,
    pub was_installed_by_default: Option<bool>,
    pub permissions: Vec<String>,
    pub host_permissions: Vec<String>,
    pub has_content_scripts: bool,
    pub has_background: bool,
    pub preferences_tampered: bool,
    pub risk_flags: Vec<String>,
    pub ioc_matches: Vec<crate::extension_risk::IocMatch>,
    pub path: PathBuf,
    pub risk_score: u32,
    pub risk_level: crate::extension_risk::RiskLevel,
}

/// manifest.json 的关键字段（非完整反序列化）
#[derive(Debug, Deserialize)]
struct Manifest {
    name: Option<String>,
    version: Option<String>,
    description: Option<String>,
    permissions: Option<Vec<serde_json::Value>>,
    host_permissions: Option<Vec<String>>,
    background: Option<serde_json::Value>,
    content_scripts: Option<Vec<serde_json::Value>>,
    update_url: Option<String>,
    #[serde(rename = "default_locale")]
    default_locale: Option<String>,
}

/// Preferences / Secure Preferences 中 `extensions.settings.<id>` 的合并关键字段
#[derive(Debug, Default)]
struct ExtensionPrefEntry {
    state: Option<u32>,
    disable_reasons: Vec<String>,
    install_time: Option<String>,
    install_source: Option<String>,
    update_url: Option<String>,
    was_installed_by_default: Option<bool>,
    path: Option<String>,
}

/// 判断禁用原因是否属于安全/恶意/篡改/策略阻断类（事后排查中属于高价值取证线索）
pub fn is_security_disable_reason(reason: &str) -> bool {
    matches!(
        reason,
        "malware"
            | "corrupted"
            | "greylist"
            | "not_verified"
            | "sideload_wipeout"
            | "blocked_by_policy"
            | "remote_install"
    )
}

/// 将 Chromium `disable_reasons`（支持旧版位掩码整数与新版数组两种格式）映射为可读标签列表
fn parse_disable_reasons(val: &serde_json::Value) -> Vec<String> {
    const KNOWN_BITS: &[(u64, &str)] = &[
        (1 << 0, "user_action"),
        (1 << 1, "permissions_increase"),
        (1 << 2, "reload"),
        (1 << 3, "unsupported_requirement"),
        (1 << 4, "sideload_wipeout"),
        (1 << 6, "not_verified"),
        (1 << 7, "greylist"),
        (1 << 8, "corrupted"),
        (1 << 9, "remote_install"),
        (1 << 11, "external_extension"),
        (1 << 12, "update_required_by_policy"),
        (1 << 13, "custodian_approval_required"),
        (1 << 14, "blocked_by_policy"),
        (1 << 19, "malware"),
    ];

    let mut out = Vec::new();
    match val {
        serde_json::Value::Array(arr) => {
            for item in arr {
                if let Some(code) = item.as_u64() {
                    if code == 0 {
                        continue;
                    }
                    let label = KNOWN_BITS
                        .iter()
                        .find(|(bit, _)| *bit == code)
                        .map(|(_, name)| (*name).to_string())
                        .unwrap_or_else(|| format!("reason_{}", code));
                    if !out.contains(&label) {
                        out.push(label);
                    }
                }
            }
        }
        serde_json::Value::Number(n) => {
            if let Some(mut mask) = n.as_u64() {
                if mask != 0 {
                    for &(bit, name) in KNOWN_BITS {
                        if mask & bit != 0 {
                            out.push(name.to_string());
                            mask &= !bit;
                        }
                    }
                    if mask != 0 {
                        out.push(format!("reason_mask_{}", mask));
                    }
                }
            }
        }
        _ => {}
    }
    out
}

/// 将 Chromium `extensions.settings.<id>.location` 整数枚举映射为可读安装来源
///
/// 参考 Chromium `extensions/common/mojom/manifest.mojom` (`ManifestLocation`)：
/// - 1: kInternal (商店或普通安装)
/// - 2: kExternalPref (外部配置侧载)
/// - 3: kExternalRegistry (Windows 注册表侧载)
/// - 4: kUnpacked (开发者模式加载已解压扩展)
/// - 5: kComponent (浏览器内置组件)
/// - 6: kExternalPrefDownload
/// - 7: kExternalPolicyDownload (企业策略强制安装)
/// - 8: kCommandLine (`--load-extension` 命令行侧载)
/// - 9: kExternalPolicy (企业组策略安装)
/// - 10: kExternalComponent
fn location_code_to_source(location: u64, from_webstore: Option<bool>) -> String {
    match location {
        1 => {
            if from_webstore == Some(true) {
                "webstore".to_string()
            } else {
                "internal".to_string()
            }
        }
        2 => "external_pref".to_string(),
        3 => "external_registry".to_string(),
        4 => "unpacked".to_string(),
        5 => "component".to_string(),
        6 => "external_pref_download".to_string(),
        7 => "external_policy".to_string(),
        8 => "command_line".to_string(),
        9 => "external_policy".to_string(),
        10 => "external_component".to_string(),
        _ => "other".to_string(),
    }
}

/// _locales/<locale>/messages.json 中的消息条目
#[derive(Debug, Deserialize)]
struct LocaleMessage {
    message: Option<String>,
}

/// 扫描指定 Profile 下的所有扩展（包含 `<Profile>/Extensions/` 以及 `Preferences`/`Secure Preferences` 中登记的未打包/侧载扩展）
pub fn scan_extensions(profile: &BrowserProfile) -> ExtensionInventory {
    let mut inventory = ExtensionInventory {
        browser: profile.browser,
        profile: profile.name.clone(),
        extensions: vec![],
    };

    // 数据源 2 & 3：Preferences 和 Secure Preferences
    let prefs = read_json_file::<serde_json::Value>(&profile.path.join("Preferences"));
    let secure_prefs = read_json_file::<serde_json::Value>(&profile.path.join("Secure Preferences"));

    // 收集候选 (ext_id, version_dir)：先扫磁盘 Extensions/，再补齐 Preferences/Secure Preferences 中指向外部路径的未打包/侧载扩展
    let mut seen_ids = std::collections::HashSet::new();
    let mut candidates: Vec<(String, PathBuf)> = Vec::new();

    // 数据源 1：Extensions 目录扫描
    let extensions_dir = profile.path.join("Extensions");
    if extensions_dir.is_dir() {
        match std::fs::read_dir(&extensions_dir) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    let Some(ext_id) = entry.file_name().to_str().map(String::from) else {
                        continue;
                    };
                    if let Some(version_dir) = find_latest_version_dir(entry.path()) {
                        if seen_ids.insert(ext_id.clone()) {
                            candidates.push((ext_id, version_dir));
                        }
                    } else {
                        debug!("no version dir for extension {}", ext_id);
                    }
                }
            }
            Err(err) => {
                warn!("failed to read Extensions dir: {}", err);
            }
        }
    } else {
        debug!("no Extensions directory: {}", extensions_dir.display());
    }

    // 补齐 Preferences / Secure Preferences 中的外部路径扩展（开发者模式 unpacked / --load-extension / 侧载）
    for src in [&prefs, &secure_prefs] {
        let Some(settings) = src
            .as_ref()
            .and_then(|p| p.get("extensions"))
            .and_then(|e| e.get("settings"))
            .and_then(|s| s.as_object())
        else {
            continue;
        };

        for (ext_id, val) in settings {
            if seen_ids.contains(ext_id) {
                continue;
            }
            // 跳过浏览器纯内置组件（location == 5 或 10 且无 manifest.json）
            let loc = val.get("location").and_then(|v| v.as_u64());
            let Some(raw_path) = val.get("path").and_then(|v| v.as_str()) else {
                continue;
            };
            if raw_path.is_empty() {
                continue;
            }
            let p = PathBuf::from(raw_path);
            let resolved = if p.is_absolute() { p } else { extensions_dir.join(p) };
            if !resolved.join("manifest.json").is_file() {
                // 内置组件常无物理 manifest.json，静默跳过
                if !matches!(loc, Some(5) | Some(10)) {
                    debug!(
                        "pref extension {} path missing manifest.json: {}",
                        ext_id,
                        resolved.display()
                    );
                }
                continue;
            }
            if seen_ids.insert(ext_id.clone()) {
                candidates.push((ext_id.clone(), resolved));
            }
        }
    }

    for (ext_id, version_dir) in candidates {
        let manifest_path = version_dir.join("manifest.json");
        let mut manifest = match read_json_file::<Manifest>(&manifest_path) {
            Some(m) => m,
            None => {
                warn!("failed to read manifest for extension {}", ext_id);
                continue;
            }
        };

        // 解析国际化名称
        let name = resolve_extension_name(&manifest, &version_dir);

        // 解析 permissions（可能是字符串或对象，过滤只保留字符串）
        let permissions = parse_permissions(&manifest.permissions);

        // 从 Preferences & Secure Preferences 合并提取补充信息（Secure Preferences 优先）
        let (pref_entry, tampered) = extract_pref_info(&prefs, &secure_prefs, &ext_id, profile.browser);

        // state == 2 表示 Chromium EXTERNAL_EXTENSION_UNINSTALLED（已卸载占位），跳过不计入当前扩展清单
        if pref_entry.as_ref().is_some_and(|p| p.state == Some(2)) {
            debug!("skipping uninstalled extension tombstone (state=2): {}", ext_id);
            continue;
        }

        let install_time = pref_entry
            .as_ref()
            .and_then(|p| p.install_time.as_ref())
            .and_then(|ts| ts.parse::<i64>().ok())
            .and_then(webkit_timestamp::from_webkit_micros)
            .map(|dt| dt.to_rfc3339());

        let pref_state = pref_entry.as_ref().and_then(|p| p.state);
        let disable_reasons = pref_entry
            .as_ref()
            .map(|p| p.disable_reasons.clone())
            .unwrap_or_default();
        let enabled = pref_state == Some(1);

        let mut ext_info = ExtensionInfo {
            id: ext_id.clone(),
            name,
            version: manifest.version.take().unwrap_or_default(),
            description: manifest.description.take(),
            enabled,
            pref_state,
            disable_reasons,
            install_time,
            install_source: pref_entry.as_ref().and_then(|p| p.install_source.clone()),
            update_url: pref_entry
                .as_ref()
                .and_then(|p| p.update_url.clone())
                .or_else(|| manifest.update_url.take()),
            was_installed_by_default: pref_entry.and_then(|p| p.was_installed_by_default),
            permissions,
            host_permissions: manifest.host_permissions.unwrap_or_default(),
            has_content_scripts: manifest.content_scripts.is_some(),
            has_background: manifest.background.is_some(),
            preferences_tampered: tampered,
            risk_flags: vec![],
            ioc_matches: vec![],
            path: version_dir,
            risk_score: 0,
            risk_level: crate::extension_risk::RiskLevel::Low,
        };

        // 风险标注 + IOC 匹配
        ext_info.risk_flags = compute_risk_flags(&ext_info);
        ext_info.ioc_matches = match_ioc(&ext_info);

        // 数值风险评分（依赖 ioc_matches 已填充）
        ext_info.risk_score = crate::extension_risk::compute_risk_score(&ext_info);
        ext_info.risk_level = crate::extension_risk::RiskLevel::from_score(ext_info.risk_score);

        inventory.extensions.push(ext_info);
    }

    inventory
}

/// 扩展扫描缓存键
type CacheKey = (crate::core::BrowserKind, String);

/// 缓存条目
type CacheValue = (Instant, ExtensionInventory);

/// 获取扩展扫描全局缓存
fn get_extension_cache() -> &'static Mutex<HashMap<CacheKey, CacheValue>> {
    static CACHE: OnceLock<Mutex<HashMap<CacheKey, CacheValue>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 缓存 TTL（秒）
const CACHE_TTL_SECS: u64 = 30;

/// 带缓存的扩展扫描
///
/// 使用进程级缓存避免重复 I/O，缓存 TTL 为 30 秒。
/// 如果缓存未命中或已过期，重新扫描并更新缓存。
pub fn scan_extensions_cached(browser: crate::core::BrowserKind, profile: &BrowserProfile) -> ExtensionInventory {
    let mut cache = get_extension_cache().lock().unwrap();
    let key = (browser, profile.name.clone());

    // 清理过期条目
    let now = Instant::now();
    cache.retain(|_, (ts, _)| now.duration_since(*ts) < Duration::from_secs(CACHE_TTL_SECS));

    // 查找缓存
    if let Some((_, inventory)) = cache.get(&key) {
        return inventory.clone();
    }

    // 未命中，重新扫描
    let inventory = scan_extensions(profile);
    cache.insert(key, (now, inventory.clone()));
    inventory
}

/// 找到扩展目录下最新版本子目录
fn find_latest_version_dir(ext_dir: PathBuf) -> Option<PathBuf> {
    // Chromium 扩展版本目录名通常是数字点分格式如 "1.0.0"
    // 也可能是纯数字。按修改时间取最新的。
    let entries = std::fs::read_dir(&ext_dir).ok()?;
    let mut latest: Option<(PathBuf, std::time::SystemTime)> = None;

    for entry in entries.flatten() {
        if !entry.path().is_dir() {
            continue;
        }
        let modified = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .unwrap_or(std::time::SystemTime::UNIX_EPOCH);

        match &latest {
            None => latest = Some((entry.path(), modified)),
            Some((_, prev)) if modified > *prev => latest = Some((entry.path(), modified)),
            _ => {}
        }
    }

    latest.map(|(p, _)| p)
}

/// 解析国际化扩展名称
///
/// manifest.json 中的 name 可能是 `__MSG_name__` 格式，
/// 此时需要从 `_locales/<locale>/messages.json` 读取实际名称（Chromium 规范要求键名大小写不敏感）。
fn resolve_extension_name(manifest: &Manifest, version_dir: &std::path::Path) -> String {
    if let Some(name) = &manifest.name {
        if let Some(msg_key) = extract_message_key(name) {
            let mut locales_to_try = Vec::new();
            if let Some(ref locale) = manifest.default_locale {
                locales_to_try.push(locale.clone());
            }
            for fallback in ["zh_CN", "en", "en_US"] {
                if !locales_to_try.iter().any(|l| l.eq_ignore_ascii_case(fallback)) {
                    locales_to_try.push(fallback.to_string());
                }
            }

            for locale in locales_to_try {
                let msg_path = version_dir.join("_locales").join(&locale).join("messages.json");
                if let Some(messages) = read_json_file::<std::collections::HashMap<String, LocaleMessage>>(&msg_path) {
                    if let Some((_, msg)) = messages.iter().find(|(k, _)| k.eq_ignore_ascii_case(msg_key)) {
                        if let Some(message) = &msg.message {
                            return message.clone();
                        }
                    }
                }
            }
            debug!("could not resolve i18n name for key: {}", msg_key);
        }
        return name.clone();
    }
    String::new()
}

/// 从 `__MSG_xxx__` 格式提取消息键名
fn extract_message_key(name: &str) -> Option<&str> {
    let trimmed = name.trim();
    if trimmed.starts_with("__MSG_") && trimmed.ends_with("__") {
        Some(&trimmed[6..trimmed.len() - 2])
    } else {
        None
    }
}

/// 解析 permissions 字段
///
/// MV2 中 permissions 可以是字符串或对象（如 {"fileHandler": [...]}），
/// 只保留字符串类型的权限名
fn parse_permissions(raw: &Option<Vec<serde_json::Value>>) -> Vec<String> {
    match raw {
        Some(arr) => arr.iter().filter_map(|v| v.as_str().map(String::from)).collect(),
        None => vec![],
    }
}

/// 从单个 JSON 对象解析 `extensions.settings.<id>` 字段
fn parse_pref_value(v: &serde_json::Value) -> ExtensionPrefEntry {
    let disable_reasons = v.get("disable_reasons").map(parse_disable_reasons).unwrap_or_default();

    let state = v.get("state").and_then(|s| s.as_u64()).map(|s| s as u32).or_else(|| {
        v.get("disable_reasons")
            .map(|_| if !disable_reasons.is_empty() { 0 } else { 1 })
    });

    let install_time = v
        .get("install_time")
        .or_else(|| v.get("first_install_time"))
        .or_else(|| v.get("last_update_time"))
        .and_then(|s| s.as_str())
        .map(String::from);

    let from_webstore = v.get("from_webstore").and_then(|b| b.as_bool());
    let install_source = v
        .get("install_source")
        .and_then(|s| s.as_str())
        .map(String::from)
        .or_else(|| {
            v.get("location")
                .and_then(|l| l.as_u64())
                .map(|loc| location_code_to_source(loc, from_webstore))
        })
        .or_else(|| from_webstore.map(|ws| if ws { "webstore" } else { "other" }.to_string()));

    let update_url = v
        .get("update_url")
        .and_then(|s| s.as_str())
        .or_else(|| {
            v.get("manifest")
                .and_then(|m| m.get("update_url"))
                .and_then(|s| s.as_str())
        })
        .map(String::from);

    let was_installed_by_default = v.get("was_installed_by_default").and_then(|b| b.as_bool());
    let path = v.get("path").and_then(|s| s.as_str()).map(String::from);

    ExtensionPrefEntry {
        state,
        disable_reasons,
        install_time,
        install_source,
        update_url,
        was_installed_by_default,
        path,
    }
}

/// 从 Preferences 和 Secure Preferences 合并提取扩展信息
///
/// Windows 新版 Chrome/Edge 将受保护的扩展权威状态存放在 `Secure Preferences` 中，
/// 旧版或残余字段可能滞留在 `Preferences` 中，因此合并时以 `Secure Preferences` 优先，
/// `Preferences` 仅作为缺省回退。
///
/// 返回 (扩展条目信息, 是否被篡改)
fn extract_pref_info(
    prefs: &Option<serde_json::Value>,
    secure_prefs: &Option<serde_json::Value>,
    ext_id: &str,
    browser: crate::core::BrowserKind,
) -> (Option<ExtensionPrefEntry>, bool) {
    let p1 = prefs
        .as_ref()
        .and_then(|p| p.get("extensions"))
        .and_then(|e| e.get("settings"))
        .and_then(|s| s.get(ext_id))
        .map(parse_pref_value);

    let p2 = secure_prefs
        .as_ref()
        .and_then(|p| p.get("extensions"))
        .and_then(|e| e.get("settings"))
        .and_then(|s| s.get(ext_id))
        .map(parse_pref_value);

    let merged = match (p1, p2) {
        (Some(a), Some(b)) => Some(ExtensionPrefEntry {
            state: b.state.or(a.state),
            disable_reasons: if !b.disable_reasons.is_empty() {
                b.disable_reasons
            } else {
                a.disable_reasons
            },
            install_time: b.install_time.or(a.install_time),
            install_source: b.install_source.or(a.install_source),
            update_url: b.update_url.or(a.update_url),
            was_installed_by_default: b.was_installed_by_default.or(a.was_installed_by_default),
            path: b.path.or(a.path),
        }),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let tampered = check_hmac(secure_prefs, ext_id, browser);

    (merged, tampered)
}

/// 检查 Secure Preferences 中扩展条目的 HMAC 是否存在
///
/// Chrome/Chromium 浏览器使用 HMAC 机制保护扩展配置完整性，HMAC 存储在
/// `protection.macs.extensions.settings.<ext_id>` 路径下。如果该路径下缺少
/// HMAC，则标记为被篡改。
///
/// Edge 部分版本不使用此 HMAC 机制，跳过检查。
fn check_hmac(secure_prefs: &Option<serde_json::Value>, ext_id: &str, browser: crate::core::BrowserKind) -> bool {
    // Edge 某些版本不使用 HMAC 机制，跳过检查
    if browser == crate::core::BrowserKind::Edge {
        return false;
    }

    let hmac = secure_prefs
        .as_ref()
        .and_then(|p| p.get("protection"))
        .and_then(|p| p.get("macs"))
        .and_then(|m| m.get("extensions"))
        .and_then(|e| e.get("settings"))
        .and_then(|s| s.get(ext_id));

    match hmac {
        None => true, // 缺少 HMAC → 被篡改
        Some(v) => v.is_null() || (v.is_string() && v.as_str() == Some("")),
    }
}

/// 读取 JSON 文件
fn read_json_file<T: serde::de::DeserializeOwned>(path: &std::path::Path) -> Option<T> {
    if !path.exists() {
        debug!("file not found: {}", path.display());
        return None;
    }
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(err) => {
            warn!("failed to read {}: {}", path.display(), err);
            return None;
        }
    };
    match serde_json::from_str(&content) {
        Ok(v) => Some(v),
        Err(err) => {
            warn!("failed to parse JSON {}: {}", path.display(), err);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::BrowserKind;
    use std::fs;

    fn setup_test_profile(dir: &std::path::Path) -> BrowserProfile {
        BrowserProfile {
            browser: BrowserKind::Chrome,
            name: "Default".to_string(),
            display_name: None,
            path: dir.to_path_buf(),
        }
    }

    fn create_test_extension(ext_dir: &std::path::Path, ext_id: &str, version: &str, manifest_content: &str) {
        let version_dir = ext_dir.join(ext_id).join(version);
        fs::create_dir_all(&version_dir).unwrap();
        fs::write(version_dir.join("manifest.json"), manifest_content).unwrap();
    }

    fn create_test_preferences(dir: &std::path::Path, prefs_json: &str) {
        fs::write(dir.join("Preferences"), prefs_json).unwrap();
    }

    fn create_test_secure_preferences(dir: &std::path::Path, prefs_json: &str) {
        fs::write(dir.join("Secure Preferences"), prefs_json).unwrap();
    }

    #[test]
    fn scan_empty_profile() {
        let temp = tempfile::tempdir().unwrap();
        let profile = setup_test_profile(temp.path());
        // 创建 Preferences 使其成为有效 Profile
        fs::write(temp.path().join("Preferences"), "{}").unwrap();

        let inventory = scan_extensions(&profile);
        assert!(inventory.extensions.is_empty());
    }

    #[test]
    fn scan_with_basic_extension() {
        let temp = tempfile::tempdir().unwrap();
        let profile = setup_test_profile(temp.path());
        fs::write(temp.path().join("Preferences"), "{}").unwrap();

        let ext_dir = temp.path().join("Extensions");
        fs::create_dir_all(&ext_dir).unwrap();

        let manifest = r#"{
            "name": "Test Extension",
            "version": "1.0.0",
            "description": "A test extension",
            "permissions": ["tabs", "storage"],
            "content_scripts": [{"matches": ["<all_urls>"], "js": ["content.js"]}]
        }"#;
        create_test_extension(&ext_dir, "abcdefghijk", "1.0.0", manifest);

        let inventory = scan_extensions(&profile);
        assert_eq!(inventory.extensions.len(), 1);

        let ext = &inventory.extensions[0];
        assert_eq!(ext.id, "abcdefghijk");
        assert_eq!(ext.name, "Test Extension");
        assert_eq!(ext.version, "1.0.0");
        assert!(ext.has_content_scripts);
        assert!(!ext.has_background);
        assert!(ext.permissions.contains(&"tabs".to_string()));
        assert!(ext.permissions.contains(&"storage".to_string()));
    }

    #[test]
    fn scan_with_preferences_info() {
        let temp = tempfile::tempdir().unwrap();
        let profile = setup_test_profile(temp.path());

        let prefs = r#"{
            "extensions": {
                "settings": {
                    "testextid": {
                        "state": 1,
                        "install_time": "13348444800000000",
                        "install_source": "webstore",
                        "update_url": "https://clients2.google.com/service/update2/crx",
                        "was_installed_by_default": false
                    }
                }
            }
        }"#;
        create_test_preferences(temp.path(), prefs);
        create_test_secure_preferences(
            temp.path(),
            r#"{"protection":{"macs":{"extensions":{"settings":{"testextid":"fake_hmac_value"}}}}}"#,
        );

        let ext_dir = temp.path().join("Extensions");
        fs::create_dir_all(&ext_dir).unwrap();

        let manifest = r#"{"name": "Test", "version": "2.0"}"#;
        create_test_extension(&ext_dir, "testextid", "2.0", manifest);

        let inventory = scan_extensions(&profile);
        assert_eq!(inventory.extensions.len(), 1);

        let ext = &inventory.extensions[0];
        assert!(ext.enabled);
        assert!(ext.install_time.is_some());
        assert_eq!(ext.install_source.as_deref(), Some("webstore"));
        assert!(!ext.preferences_tampered);
    }

    #[test]
    fn scan_detects_tampered_preferences() {
        let temp = tempfile::tempdir().unwrap();
        let profile = setup_test_profile(temp.path());

        let prefs = r#"{
            "extensions": {
                "settings": {
                    "tamperedext": {
                        "state": 1,
                        "install_time": "13348444800000000"
                    }
                }
            }
        }"#;
        create_test_preferences(temp.path(), prefs);
        // Secure Preferences 中缺少该扩展的 HMAC
        create_test_secure_preferences(temp.path(), r#"{"protection":{"macs":{"extensions":{"settings":{}}}}}"#);

        let ext_dir = temp.path().join("Extensions");
        fs::create_dir_all(&ext_dir).unwrap();

        let manifest = r#"{"name": "Tampered", "version": "1.0"}"#;
        create_test_extension(&ext_dir, "tamperedext", "1.0", manifest);

        let inventory = scan_extensions(&profile);
        assert_eq!(inventory.extensions.len(), 1);
        assert!(inventory.extensions[0].preferences_tampered);
    }

    #[test]
    fn scan_with_i18n_name() {
        let temp = tempfile::tempdir().unwrap();
        let profile = setup_test_profile(temp.path());
        fs::write(temp.path().join("Preferences"), "{}").unwrap();

        let ext_dir = temp.path().join("Extensions");
        fs::create_dir_all(&ext_dir).unwrap();

        let version_dir = ext_dir.join("i18next").join("1.0");
        fs::create_dir_all(&version_dir).unwrap();

        let manifest = r#"{
            "name": "__MSG_extensionName__",
            "version": "1.0",
            "default_locale": "en"
        }"#;
        fs::write(version_dir.join("manifest.json"), manifest).unwrap();

        let locale_dir = version_dir.join("_locales").join("en");
        fs::create_dir_all(&locale_dir).unwrap();
        let messages = r#"{
            "extensionname": {
                "message": "My i18n Extension"
            }
        }"#;
        fs::write(locale_dir.join("messages.json"), messages).unwrap();

        let inventory = scan_extensions(&profile);
        assert_eq!(inventory.extensions.len(), 1);
        assert_eq!(inventory.extensions[0].name, "My i18n Extension");
    }

    #[test]
    fn extract_message_key_basic() {
        assert_eq!(extract_message_key("__MSG_name__"), Some("name"));
        assert_eq!(extract_message_key("__MSG_ext_name__"), Some("ext_name"));
        assert_eq!(extract_message_key("Normal Name"), None);
        assert_eq!(extract_message_key("__MSG_"), None);
    }

    #[test]
    fn parse_permissions_filters_objects() {
        let raw = Some(vec![
            serde_json::Value::String("tabs".to_string()),
            serde_json::json!({"fileHandler": ["text/plain"]}),
            serde_json::Value::String("storage".to_string()),
        ]);
        let result = parse_permissions(&raw);
        assert_eq!(result, vec!["tabs", "storage"]);
    }

    #[test]
    fn check_hmac_missing_entry() {
        use crate::core::BrowserKind;
        let secure = Some(serde_json::json!({
            "protection": {"macs": {"extensions": {"settings": {}}}}
        }));
        assert!(check_hmac(&secure, "missing_ext", BrowserKind::Chrome));
    }

    #[test]
    fn check_hmac_null_value() {
        use crate::core::BrowserKind;
        let secure = Some(serde_json::json!({
            "protection": {"macs": {"extensions": {"settings": {"extid": null}}}}
        }));
        assert!(check_hmac(&secure, "extid", BrowserKind::Chrome));
    }

    #[test]
    fn check_hmac_present() {
        use crate::core::BrowserKind;
        let secure = Some(serde_json::json!({
            "protection": {"macs": {"extensions": {"settings": {"extid": "valid_hmac"}}}}
        }));
        assert!(!check_hmac(&secure, "extid", BrowserKind::Chrome));
    }

    #[test]
    fn disabled_extension() {
        let temp = tempfile::tempdir().unwrap();
        let profile = setup_test_profile(temp.path());

        let prefs = r#"{
            "extensions": {
                "settings": {
                    "disabledext": {
                        "state": 0,
                        "disable_reasons": 1
                    }
                }
            }
        }"#;
        create_test_preferences(temp.path(), prefs);
        create_test_secure_preferences(
            temp.path(),
            r#"{"protection":{"macs":{"extensions":{"settings":{"disabledext":"x"}}}}}"#,
        );

        let ext_dir = temp.path().join("Extensions");
        fs::create_dir_all(&ext_dir).unwrap();

        let manifest = r#"{"name": "Disabled", "version": "1.0"}"#;
        create_test_extension(&ext_dir, "disabledext", "1.0", manifest);

        let inventory = scan_extensions(&profile);
        assert!(!inventory.extensions[0].enabled);
    }

    #[test]
    fn scan_includes_unpacked_external_extension_with_location_4() {
        let profile_dir = tempfile::tempdir().unwrap();
        let external_ext_dir = tempfile::tempdir().unwrap();
        let profile = setup_test_profile(profile_dir.path());

        // 模拟开发者模式加载的外部未打包 PUA 扩展（不在 <Profile>/Extensions 下）
        fs::write(
            external_ext_dir.path().join("manifest.json"),
            r#"{"manifest_version":3,"name":"PUA Unpacked","version":"0.1","background":{"service_worker":"sw.js"}}"#,
        )
        .unwrap();
        fs::write(
            external_ext_dir.path().join("sw.js"),
            r#"fetch("https://evil-c2.test/beacon", { mode: "no-cors" });"#,
        )
        .unwrap();

        let ext_path_str = external_ext_dir.path().to_string_lossy().replace('\\', "\\\\");
        let secure_prefs = format!(
            r#"{{"extensions":{{"settings":{{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":{{"location":4,"state":1,"path":"{}"}}}}}}}}"#,
            ext_path_str
        );
        create_test_preferences(profile_dir.path(), "{}");
        create_test_secure_preferences(profile_dir.path(), &secure_prefs);

        let inventory = scan_extensions(&profile);
        assert_eq!(inventory.extensions.len(), 1);
        let ext = &inventory.extensions[0];
        assert_eq!(ext.name, "PUA Unpacked");
        assert_eq!(ext.install_source.as_deref(), Some("unpacked"));
        assert!(ext.enabled);
        assert!(ext.risk_flags.contains(&"side_loaded".to_string()));

        // 验证无 host_permissions 时静态源码检索仍能命中该 PUA 扩展
        let matched = crate::permission_matcher::match_domain_to_extensions("evil-c2.test", &inventory.extensions);
        assert_eq!(matched.matching_extensions.len(), 1);
        assert!(matched.matching_extensions[0]
            .risk_flags
            .contains(&"source_domain_match".to_string()));
        assert!(matched.matching_extensions[0]
            .matched_patterns
            .iter()
            .any(|p| p == "source:sw.js"));
    }

    #[test]
    fn secure_preferences_state_overrides_legacy_preferences() {
        let temp = tempfile::tempdir().unwrap();
        let profile = setup_test_profile(temp.path());

        // Preferences 残留旧 state=1，Secure Preferences 已更新为 state=0（禁用）+ disable_reasons=[1]
        create_test_preferences(
            temp.path(),
            r#"{"extensions":{"settings":{"extoverride":{"state":1}}}}"#,
        );
        create_test_secure_preferences(
            temp.path(),
            r#"{"extensions":{"settings":{"extoverride":{"state":0,"disable_reasons":[1,524288]}}}}"#,
        );

        let ext_dir = temp.path().join("Extensions");
        fs::create_dir_all(&ext_dir).unwrap();
        create_test_extension(
            &ext_dir,
            "extoverride",
            "1.0",
            r#"{"name":"OverrideTest","version":"1.0"}"#,
        );

        let inventory = scan_extensions(&profile);
        assert_eq!(inventory.extensions.len(), 1);
        let ext = &inventory.extensions[0];
        assert!(
            !ext.enabled,
            "Secure Preferences state=0 must override Preferences state=1"
        );
        assert_eq!(ext.pref_state, Some(0));
        assert!(ext.disable_reasons.contains(&"user_action".to_string()));
        assert!(ext.disable_reasons.contains(&"malware".to_string()));
    }

    #[test]
    fn uninstalled_tombstone_state_2_is_skipped() {
        let temp = tempfile::tempdir().unwrap();
        let profile = setup_test_profile(temp.path());

        create_test_preferences(temp.path(), "{}");
        create_test_secure_preferences(
            temp.path(),
            r#"{"extensions":{"settings":{"uninstalledext":{"state":2}}}}"#,
        );

        let ext_dir = temp.path().join("Extensions");
        fs::create_dir_all(&ext_dir).unwrap();
        create_test_extension(
            &ext_dir,
            "uninstalledext",
            "1.0",
            r#"{"name":"Remnant","version":"1.0"}"#,
        );

        let inventory = scan_extensions(&profile);
        assert!(
            inventory.extensions.is_empty(),
            "state=2 (EXTERNAL_EXTENSION_UNINSTALLED) tombstone should be skipped"
        );
    }

    #[test]
    fn disable_reasons_parses_bitmask_and_array() {
        let mask_reasons = parse_disable_reasons(&serde_json::json!(1 | 256));
        assert!(mask_reasons.contains(&"user_action".to_string()));
        assert!(mask_reasons.contains(&"corrupted".to_string()));

        let arr_reasons = parse_disable_reasons(&serde_json::json!([1, 16384]));
        assert!(arr_reasons.contains(&"user_action".to_string()));
        assert!(arr_reasons.contains(&"blocked_by_policy".to_string()));
        assert!(is_security_disable_reason("blocked_by_policy"));
        assert!(!is_security_disable_reason("user_action"));
    }
}
