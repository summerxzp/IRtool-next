//! SNSS 解析 + 当前标签页恢复
//!
//! 按 Chromium `components/sessions/core/` 真实二进制规范解析 SNSS (`Session_<id>` / `Tabs_<id>`)：
//! - 文件头：`"SNSS"` (4 字节) + `version: u32` (LE)
//! - 记录流：每条记录 `[size: u16 LE][command_id: u8][payload: size - 1 字节]`
//! - 优先读取 `<Profile>/Sessions/Session_<max_id>`（当前打开的标签页），
//!   无 `Session_*` 时再回退到 `Tabs_<max_id>` 或旧版 `Current Session` / `Last Session`。
//! - `kCommandUpdateTabNavigation` 载荷采用 Chromium `base::Pickle`（4 字节对齐，URL UTF-8，Title UTF-16LE）。

use crate::core::BrowserKind;
use crate::profile::BrowserProfile;
use serde::{Deserialize, Serialize};
use specta::Type;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use tracing::warn;

/// Session Recovery 结果
#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct SessionRecoveryResult {
    pub browser: BrowserKind,
    pub profile: String,
    pub tabs: Vec<RecoveredTab>,
    pub parse_errors: Vec<String>,
}

/// 恢复的标签页
#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct RecoveredTab {
    pub url: String,
    pub title: String,
    pub active: bool,
    pub tab_index: Option<u32>,
}

/// SNSS 文件魔数 `"SNSS"`
const SNSS_MAGIC: [u8; 4] = *b"SNSS";

// Chromium SessionService 命令 ID（`components/sessions/core/session_service_commands.cc`）
const CMD_SESSION_SET_TAB_WINDOW: u8 = 0;
const CMD_SESSION_SET_TAB_INDEX_IN_WINDOW: u8 = 2;
const CMD_SESSION_TAB_NAV_PRUNED_BACK: u8 = 5;
const CMD_SESSION_UPDATE_TAB_NAVIGATION: u8 = 6;
const CMD_SESSION_SET_SELECTED_NAVIGATION_INDEX: u8 = 7;
const CMD_SESSION_SET_SELECTED_TAB_IN_INDEX: u8 = 8;
const CMD_SESSION_TAB_NAV_PRUNED_FRONT: u8 = 11;
const CMD_SESSION_TAB_CLOSED: u8 = 16;
const CMD_SESSION_WINDOW_CLOSED: u8 = 17;
const CMD_SESSION_SET_ACTIVE_WINDOW: u8 = 20;

// Chromium TabRestoreService 命令 ID（`Tabs_*` 文件回退）
const CMD_TABS_UPDATE_TAB_NAVIGATION: u8 = 1;
const CMD_TABS_SELECTED_NAVIGATION_IN_TAB: u8 = 4;

/// SNSS 文件类型
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SnssFileKind {
    /// `Session_<id>` / `Current Session` / `Last Session`（当前打开标签页）
    Session,
    /// `Tabs_<id>` / `Current Tabs` / `Last Tabs`（TabRestore 最近关闭记录，仅作回退）
    Tabs,
}

/// 恢复指定 Profile 的当前标签页
///
/// Chromium 运行时会以独占锁（Windows `os error 32`）锁定最新 `Session_<id>` 文件，
/// 因此按优先级依次尝试所有候选文件（最新 `Session_*` → 上一快照 `Session_*` → `Tabs_*` → 旧版路径），
/// 遇到被浏览器独占锁定的文件时自动回退到下一个可读快照。
pub fn recover_tabs(profile: &BrowserProfile) -> SessionRecoveryResult {
    let candidates = find_session_candidates(&profile.path);
    if candidates.is_empty() {
        return SessionRecoveryResult {
            browser: profile.browser,
            profile: profile.name.clone(),
            tabs: vec![],
            parse_errors: vec!["no Session/Tabs file found".to_string()],
        };
    }

    let mut locked_notes = Vec::new();
    for (session_path, kind) in candidates {
        match std::fs::read(&session_path) {
            Ok(data) => {
                let mut res = parse_snss_stream(&data, kind, profile.browser, &profile.name);
                if !locked_notes.is_empty() && res.tabs.is_empty() {
                    res.parse_errors.extend(locked_notes);
                }
                return res;
            }
            Err(e) => {
                // Windows ERROR_SHARING_VIOLATION (32)：浏览器运行中独占锁定了最新 Session 文件，尝试下一快照
                let is_locked = e.raw_os_error() == Some(32) || e.kind() == std::io::ErrorKind::PermissionDenied;
                if is_locked {
                    locked_notes.push(format!(
                        "session file locked by running browser: {:?}",
                        session_path.file_name().unwrap_or_default()
                    ));
                    continue;
                }
                warn!("failed to read session file {:?}: {}", session_path, e);
                locked_notes.push(format!("failed to read session file: {}", e));
            }
        }
    }

    SessionRecoveryResult {
        browser: profile.browser,
        profile: profile.name.clone(),
        tabs: vec![],
        parse_errors: locked_notes,
    }
}

/// 按优先级列出所有候选 Session/Tabs 文件（同类型按数字时间戳降序排列）
///
/// 优先级：
/// 1. `<Profile>/Sessions/Session_<id>`（降序，最新在前，当前打开标签页）
/// 2. `<Profile>/Sessions/Tabs_<id>`（降序，TabRestore 回退）
/// 3. 旧版路径：`Current Session` → `Last Session` → `Current Tabs` → `Last Tabs`
fn find_session_candidates(profile_path: &Path) -> Vec<(PathBuf, SnssFileKind)> {
    let mut out = Vec::new();
    let sessions_dir = profile_path.join("Sessions");

    if sessions_dir.is_dir() {
        for p in list_prefixed_files_desc(&sessions_dir, "Session_") {
            out.push((p, SnssFileKind::Session));
        }
        for p in list_prefixed_files_desc(&sessions_dir, "Tabs_") {
            out.push((p, SnssFileKind::Tabs));
        }
    }

    for (name, kind) in [
        ("Current Session", SnssFileKind::Session),
        ("Last Session", SnssFileKind::Session),
        ("Current Tabs", SnssFileKind::Tabs),
        ("Last Tabs", SnssFileKind::Tabs),
    ] {
        let legacy = profile_path.join(name);
        if legacy.is_file() {
            out.push((legacy, kind));
        }
    }

    out
}

#[cfg(test)]
fn find_session_file_with_kind(profile_path: &Path) -> Option<(PathBuf, SnssFileKind)> {
    find_session_candidates(profile_path).into_iter().next()
}

#[cfg(test)]
fn find_session_files(profile_path: &Path) -> Option<PathBuf> {
    find_session_file_with_kind(profile_path).map(|(p, _)| p)
}

/// 在 Sessions 目录中找到指定前缀的全部文件，按数字时间戳 ID 降序返回
fn list_prefixed_files_desc(sessions_dir: &Path, prefix: &str) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(sessions_dir) else {
        return vec![];
    };
    let mut matched: Vec<(u64, PathBuf)> = Vec::new();

    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if let Some(id_str) = name_str.strip_prefix(prefix) {
            if let Ok(id) = id_str.parse::<u64>() {
                matched.push((id, entry.path()));
            }
        }
    }

    matched.sort_by_key(|b| std::cmp::Reverse(b.0));
    matched.into_iter().map(|(_, p)| p).collect()
}

/// 单个标签页的重放状态
#[derive(Debug, Default)]
struct TabReplayState {
    window_id: Option<i32>,
    tab_index_in_window: Option<u32>,
    selected_nav_index: Option<i32>,
    /// navigation_index → (url, title)
    navigations: HashMap<i32, (String, String)>,
    closed: bool,
    /// 最后一次更新顺序，用于无 tab_index 时的稳定排序
    last_seq: usize,
}

/// 解析 SNSS 二进制命令流并重放标签页状态
fn parse_snss_stream(data: &[u8], kind: SnssFileKind, browser: BrowserKind, profile: &str) -> SessionRecoveryResult {
    let mut errors = Vec::new();

    if data.len() < 8 {
        return SessionRecoveryResult {
            browser,
            profile: profile.to_string(),
            tabs: vec![],
            parse_errors: vec!["file too short for SNSS header".to_string()],
        };
    }

    if data[0..4] != SNSS_MAGIC {
        let is_likely_dpapi = data.len() >= 8
            && data[0] == 0x01
            && data[1] == 0x00
            && data[2] == 0x00
            && data[3] == 0x00
            && data[4] == 0xD0
            && data[5] == 0x07;
        let error_msg = if is_likely_dpapi {
            "Session file appears to be DPAPI-encrypted; decryption is not supported"
        } else {
            "invalid SNSS magic"
        };
        return SessionRecoveryResult {
            browser,
            profile: profile.to_string(),
            tabs: vec![],
            parse_errors: vec![error_msg.to_string()],
        };
    }

    let _version = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);

    let mut tabs: HashMap<i32, TabReplayState> = HashMap::new();
    let mut window_selected_tab: HashMap<i32, u32> = HashMap::new();
    let mut closed_windows: HashSet<i32> = HashSet::new();
    let mut active_window: Option<i32> = None;

    let mut offset = 8usize;
    let mut seq = 0usize;

    while offset + 2 <= data.len() {
        let record_size = u16::from_le_bytes([data[offset], data[offset + 1]]) as usize;
        offset += 2;

        // 0 长度或尾部截断（浏览器正在追加写入时常见），优雅结束
        if record_size == 0 || offset + record_size > data.len() {
            break;
        }

        let command_id = data[offset];
        let payload = &data[offset + 1..offset + record_size];
        offset += record_size;
        seq += 1;

        match kind {
            SnssFileKind::Session => match command_id {
                CMD_SESSION_SET_TAB_WINDOW => {
                    if let Some((window_id, tab_id)) = read_two_i32(payload) {
                        let entry = tabs.entry(tab_id).or_default();
                        entry.window_id = Some(window_id);
                        entry.closed = false;
                        entry.last_seq = seq;
                        closed_windows.remove(&window_id);
                    }
                }
                CMD_SESSION_SET_TAB_INDEX_IN_WINDOW => {
                    if let Some((tab_id, index)) = read_two_i32(payload) {
                        if index >= 0 {
                            let entry = tabs.entry(tab_id).or_default();
                            entry.tab_index_in_window = Some(index as u32);
                            entry.last_seq = seq;
                        }
                    }
                }
                CMD_SESSION_UPDATE_TAB_NAVIGATION => {
                    if let Some((tab_id, nav_index, url, title)) = parse_update_tab_navigation_pickle(payload) {
                        let entry = tabs.entry(tab_id).or_default();
                        entry.navigations.insert(nav_index, (url, title));
                        entry.closed = false;
                        entry.last_seq = seq;
                    } else {
                        errors.push(format!(
                            "failed to parse UpdateTabNavigation pickle at offset {}",
                            offset
                        ));
                    }
                }
                CMD_SESSION_SET_SELECTED_NAVIGATION_INDEX => {
                    if let Some((tab_id, index)) = read_two_i32(payload) {
                        let entry = tabs.entry(tab_id).or_default();
                        entry.selected_nav_index = Some(index);
                        entry.last_seq = seq;
                    }
                }
                CMD_SESSION_SET_SELECTED_TAB_IN_INDEX => {
                    if let Some((window_id, index)) = read_two_i32(payload) {
                        if index >= 0 {
                            window_selected_tab.insert(window_id, index as u32);
                        }
                    }
                }
                CMD_SESSION_TAB_NAV_PRUNED_BACK => {
                    if let Some((tab_id, index)) = read_two_i32(payload) {
                        if let Some(entry) = tabs.get_mut(&tab_id) {
                            entry.navigations.retain(|&idx, _| idx < index);
                        }
                    }
                }
                CMD_SESSION_TAB_NAV_PRUNED_FRONT => {
                    if let Some((tab_id, count)) = read_two_i32(payload) {
                        if count > 0 {
                            if let Some(entry) = tabs.get_mut(&tab_id) {
                                let shifted: HashMap<i32, (String, String)> = entry
                                    .navigations
                                    .drain()
                                    .filter_map(|(idx, val)| {
                                        let new_idx = idx - count;
                                        if new_idx >= 0 {
                                            Some((new_idx, val))
                                        } else {
                                            None
                                        }
                                    })
                                    .collect();
                                entry.navigations = shifted;
                            }
                        }
                    }
                }
                CMD_SESSION_TAB_CLOSED => {
                    if let Some(tab_id) = read_one_i32(payload) {
                        if let Some(entry) = tabs.get_mut(&tab_id) {
                            entry.closed = true;
                        }
                    }
                }
                CMD_SESSION_WINDOW_CLOSED => {
                    if let Some(window_id) = read_one_i32(payload) {
                        closed_windows.insert(window_id);
                    }
                }
                CMD_SESSION_SET_ACTIVE_WINDOW => {
                    if let Some(window_id) = read_one_i32(payload) {
                        active_window = Some(window_id);
                    }
                }
                _ => {}
            },
            SnssFileKind::Tabs => match command_id {
                CMD_TABS_UPDATE_TAB_NAVIGATION => {
                    if let Some((tab_id, nav_index, url, title)) = parse_update_tab_navigation_pickle(payload) {
                        let entry = tabs.entry(tab_id).or_default();
                        entry.navigations.insert(nav_index, (url, title));
                        entry.closed = false;
                        entry.last_seq = seq;
                    }
                }
                CMD_TABS_SELECTED_NAVIGATION_IN_TAB => {
                    if let Some((tab_id, index)) = read_two_i32(payload) {
                        let entry = tabs.entry(tab_id).or_default();
                        entry.selected_nav_index = Some(index);
                        entry.last_seq = seq;
                    }
                }
                _ => {}
            },
        }
    }

    // 汇总存活标签页：排除已关闭标签页和已关闭窗口下的标签页
    let mut recovered_with_sort_key: Vec<((i32, u32, usize), RecoveredTab)> = Vec::new();
    for (_tab_id, state) in tabs {
        if state.closed {
            continue;
        }
        if let Some(wid) = state.window_id {
            if closed_windows.contains(&wid) {
                continue;
            }
        }

        // 取当前选中导航项；缺失则取最大 nav_index
        let nav = state
            .selected_nav_index
            .and_then(|idx| state.navigations.get(&idx))
            .or_else(|| state.navigations.iter().max_by_key(|(&idx, _)| idx).map(|(_, v)| v));

        let Some((url, title)) = nav else {
            continue;
        };
        if url.is_empty() {
            continue;
        }

        let is_active = match (state.window_id, state.tab_index_in_window) {
            (Some(wid), Some(tidx)) => {
                let win_matches = active_window.is_none_or(|aw| aw == wid);
                win_matches && window_selected_tab.get(&wid).copied() == Some(tidx)
            }
            _ => false,
        };

        let sort_key = (
            state.window_id.unwrap_or(i32::MAX),
            state.tab_index_in_window.unwrap_or(u32::MAX),
            state.last_seq,
        );
        recovered_with_sort_key.push((
            sort_key,
            RecoveredTab {
                url: url.clone(),
                title: title.clone(),
                active: is_active,
                tab_index: state.tab_index_in_window,
            },
        ));
    }

    recovered_with_sort_key.sort_by_key(|(k, _)| *k);
    let recovered: Vec<RecoveredTab> = recovered_with_sort_key.into_iter().map(|(_, t)| t).collect();

    SessionRecoveryResult {
        browser,
        profile: profile.to_string(),
        tabs: recovered,
        parse_errors: errors,
    }
}

fn read_one_i32(payload: &[u8]) -> Option<i32> {
    if payload.len() < 4 {
        return None;
    }
    Some(i32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]))
}

fn read_two_i32(payload: &[u8]) -> Option<(i32, i32)> {
    if payload.len() < 8 {
        return None;
    }
    let a = i32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let b = i32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
    Some((a, b))
}

/// Chromium `base::Pickle` 顺序读取器（4 字节对齐，小端序）
struct PickleReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> PickleReader<'a> {
    fn new(payload: &'a [u8]) -> Option<Self> {
        if payload.len() < 4 {
            return None;
        }
        let pickle_payload_size = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
        let end = (4 + pickle_payload_size).min(payload.len());
        Some(Self {
            buf: &payload[4..end],
            pos: 0,
        })
    }

    fn read_u32(&mut self) -> Option<u32> {
        if self.pos + 4 > self.buf.len() {
            return None;
        }
        let v = u32::from_le_bytes([
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
        ]);
        self.pos += 4;
        Some(v)
    }

    fn read_i32(&mut self) -> Option<i32> {
        self.read_u32().map(|v| v as i32)
    }

    /// 读取 4 字节对齐的 UTF-8 字符串（u32 字节长度 + bytes + padding）
    fn read_string(&mut self) -> Option<String> {
        let len = self.read_u32()? as usize;
        if self.pos + len > self.buf.len() {
            return None;
        }
        let s = String::from_utf8_lossy(&self.buf[self.pos..self.pos + len]).to_string();
        let aligned = (len + 3) & !3;
        self.pos = (self.pos + aligned).min(self.buf.len());
        Some(s)
    }

    /// 读取 4 字节对齐的 UTF-16LE 字符串（u32 code-unit 长度 + u16*len + padding）
    fn read_string16(&mut self) -> Option<String> {
        let char_count = self.read_u32()? as usize;
        let byte_len = char_count.checked_mul(2)?;
        if self.pos + byte_len > self.buf.len() {
            return None;
        }
        let mut units = Vec::with_capacity(char_count);
        for chunk in self.buf[self.pos..self.pos + byte_len].chunks_exact(2) {
            units.push(u16::from_le_bytes([chunk[0], chunk[1]]));
        }
        let s = String::from_utf16_lossy(&units);
        let aligned = (byte_len + 3) & !3;
        self.pos = (self.pos + aligned).min(self.buf.len());
        Some(s)
    }
}

/// 解析 `kCommandUpdateTabNavigation` 的 `base::Pickle` 载荷
///
/// 布局（`SerializedNavigationEntry::WriteToPickle`）：
/// `[pickle_payload_size: u32][tab_id: i32][index: i32][virtual_url: string][title: string16]...`
fn parse_update_tab_navigation_pickle(payload: &[u8]) -> Option<(i32, i32, String, String)> {
    let mut reader = PickleReader::new(payload)?;
    let tab_id = reader.read_i32()?;
    let nav_index = reader.read_i32()?;
    let url = reader.read_string()?;
    let title = reader.read_string16().unwrap_or_default();
    Some((tab_id, nav_index, url, title))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 构造 Chromium `base::Pickle` 编码的 `kCommandUpdateTabNavigation` 载荷
    fn build_update_nav_pickle(tab_id: i32, nav_index: i32, url: &str, title: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&tab_id.to_le_bytes());
        body.extend_from_slice(&nav_index.to_le_bytes());

        // virtual_url: u32 len + UTF-8 bytes + 4-byte align
        let url_bytes = url.as_bytes();
        body.extend_from_slice(&(url_bytes.len() as u32).to_le_bytes());
        body.extend_from_slice(url_bytes);
        while body.len() % 4 != 0 {
            body.push(0);
        }

        // title: u32 char16 count + UTF-16LE bytes + 4-byte align
        let title_u16: Vec<u16> = title.encode_utf16().collect();
        body.extend_from_slice(&(title_u16.len() as u32).to_le_bytes());
        for u in title_u16 {
            body.extend_from_slice(&u.to_le_bytes());
        }
        while body.len() % 4 != 0 {
            body.push(0);
        }

        let mut pickle = Vec::with_capacity(4 + body.len());
        pickle.extend_from_slice(&(body.len() as u32).to_le_bytes());
        pickle.extend_from_slice(&body);
        pickle
    }

    fn append_snss_cmd(buf: &mut Vec<u8>, cmd_id: u8, payload: &[u8]) {
        let size = (1 + payload.len()) as u16;
        buf.extend_from_slice(&size.to_le_bytes());
        buf.push(cmd_id);
        buf.extend_from_slice(payload);
    }

    fn snss_header() -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&SNSS_MAGIC);
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf
    }

    #[test]
    fn pickle_roundtrip_ascii_and_cjk() {
        let payload = build_update_nav_pickle(42, 1, "https://evil.example/a?x=1", "测试页面 Title");
        let parsed = parse_update_tab_navigation_pickle(&payload).expect("pickle should parse");
        assert_eq!(parsed.0, 42);
        assert_eq!(parsed.1, 1);
        assert_eq!(parsed.2, "https://evil.example/a?x=1");
        assert_eq!(parsed.3, "测试页面 Title");
    }

    #[test]
    fn snss_header_validation() {
        let data = snss_header();
        let result = parse_snss_stream(&data, SnssFileKind::Session, BrowserKind::Chrome, "Default");
        assert!(result.tabs.is_empty());
        assert!(result.parse_errors.is_empty());
    }

    #[test]
    fn snss_invalid_magic_and_short() {
        let bad = vec![0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00];
        let res = parse_snss_stream(&bad, SnssFileKind::Session, BrowserKind::Chrome, "Default");
        assert!(res.parse_errors.iter().any(|e| e.contains("invalid SNSS magic")));

        let short = vec![0x53, 0x4E];
        let res2 = parse_snss_stream(&short, SnssFileKind::Session, BrowserKind::Chrome, "Default");
        assert!(res2.parse_errors.iter().any(|e| e.contains("too short")));
    }

    #[test]
    fn snss_session_replay_active_and_closed_tabs() {
        let mut data = snss_header();
        let win_id: i32 = 100;

        // Tab 10 @ index 0 (nav 0 -> nav 1, selected = 1)
        let mut p = Vec::new();
        p.extend_from_slice(&win_id.to_le_bytes());
        p.extend_from_slice(&10i32.to_le_bytes());
        append_snss_cmd(&mut data, CMD_SESSION_SET_TAB_WINDOW, &p);

        let mut idx0 = Vec::new();
        idx0.extend_from_slice(&10i32.to_le_bytes());
        idx0.extend_from_slice(&0i32.to_le_bytes());
        append_snss_cmd(&mut data, CMD_SESSION_SET_TAB_INDEX_IN_WINDOW, &idx0);
        append_snss_cmd(
            &mut data,
            CMD_SESSION_UPDATE_TAB_NAVIGATION,
            &build_update_nav_pickle(10, 0, "https://old.example/", "Old"),
        );
        append_snss_cmd(
            &mut data,
            CMD_SESSION_UPDATE_TAB_NAVIGATION,
            &build_update_nav_pickle(10, 1, "https://forum.example/post", "Forum Post"),
        );
        let mut sel_nav = Vec::new();
        sel_nav.extend_from_slice(&10i32.to_le_bytes());
        sel_nav.extend_from_slice(&1i32.to_le_bytes());
        append_snss_cmd(&mut data, CMD_SESSION_SET_SELECTED_NAVIGATION_INDEX, &sel_nav);

        // Tab 20 @ index 1 (active)
        let mut p2 = Vec::new();
        p2.extend_from_slice(&win_id.to_le_bytes());
        p2.extend_from_slice(&20i32.to_le_bytes());
        append_snss_cmd(&mut data, CMD_SESSION_SET_TAB_WINDOW, &p2);

        let mut idx1 = Vec::new();
        idx1.extend_from_slice(&20i32.to_le_bytes());
        idx1.extend_from_slice(&1i32.to_le_bytes());
        append_snss_cmd(&mut data, CMD_SESSION_SET_TAB_INDEX_IN_WINDOW, &idx1);
        append_snss_cmd(
            &mut data,
            CMD_SESSION_UPDATE_TAB_NAVIGATION,
            &build_update_nav_pickle(20, 0, "https://active.example/", "Active Tab"),
        );

        // Tab 30 @ index 2 -> then closed!
        let mut p3 = Vec::new();
        p3.extend_from_slice(&win_id.to_le_bytes());
        p3.extend_from_slice(&30i32.to_le_bytes());
        append_snss_cmd(&mut data, CMD_SESSION_SET_TAB_WINDOW, &p3);
        append_snss_cmd(
            &mut data,
            CMD_SESSION_UPDATE_TAB_NAVIGATION,
            &build_update_nav_pickle(30, 0, "https://closed.example/", "Closed"),
        );
        append_snss_cmd(&mut data, CMD_SESSION_TAB_CLOSED, &30i32.to_le_bytes());

        // Set selected tab in window = 1, active window = 100
        let mut sel_tab = Vec::new();
        sel_tab.extend_from_slice(&win_id.to_le_bytes());
        sel_tab.extend_from_slice(&1i32.to_le_bytes());
        append_snss_cmd(&mut data, CMD_SESSION_SET_SELECTED_TAB_IN_INDEX, &sel_tab);
        append_snss_cmd(&mut data, CMD_SESSION_SET_ACTIVE_WINDOW, &win_id.to_le_bytes());

        let result = parse_snss_stream(&data, SnssFileKind::Session, BrowserKind::Edge, "Default");
        assert!(result.parse_errors.is_empty());
        assert_eq!(result.tabs.len(), 2, "closed tab 30 must be excluded");
        assert_eq!(result.tabs[0].url, "https://forum.example/post");
        assert_eq!(result.tabs[0].title, "Forum Post");
        assert!(!result.tabs[0].active);
        assert_eq!(result.tabs[1].url, "https://active.example/");
        assert!(result.tabs[1].active);
    }

    #[test]
    fn find_session_files_prefers_session_over_tabs() {
        let temp_dir = tempfile::tempdir().unwrap();
        let sessions_dir = temp_dir.path().join("Sessions");
        std::fs::create_dir_all(&sessions_dir).unwrap();

        std::fs::write(sessions_dir.join("Tabs_999"), "dummy").unwrap();
        std::fs::write(sessions_dir.join("Session_100"), "dummy").unwrap();
        std::fs::write(sessions_dir.join("Session_200"), "dummy").unwrap();

        let (found, kind) = find_session_file_with_kind(temp_dir.path()).unwrap();
        assert_eq!(found.file_name().unwrap(), "Session_200");
        assert_eq!(kind, SnssFileKind::Session);
    }

    #[test]
    fn find_session_files_falls_back_to_tabs_when_no_session() {
        let temp_dir = tempfile::tempdir().unwrap();
        let sessions_dir = temp_dir.path().join("Sessions");
        std::fs::create_dir_all(&sessions_dir).unwrap();

        std::fs::write(sessions_dir.join("Tabs_100"), "dummy").unwrap();
        std::fs::write(sessions_dir.join("Tabs_200"), "dummy").unwrap();

        let (found, kind) = find_session_file_with_kind(temp_dir.path()).unwrap();
        assert_eq!(found.file_name().unwrap(), "Tabs_200");
        assert_eq!(kind, SnssFileKind::Tabs);
    }

    #[test]
    fn find_session_files_legacy_priority() {
        let temp_dir = tempfile::tempdir().unwrap();
        std::fs::write(temp_dir.path().join("Last Tabs"), "a").unwrap();
        std::fs::write(temp_dir.path().join("Current Session"), "b").unwrap();

        let found = find_session_files(temp_dir.path()).unwrap();
        assert_eq!(found.file_name().unwrap(), "Current Session");
    }

    #[test]
    fn recover_tabs_with_valid_session_file() {
        let temp_dir = tempfile::tempdir().unwrap();
        let sessions_dir = temp_dir.path().join("Sessions");
        std::fs::create_dir_all(&sessions_dir).unwrap();

        let mut snss = snss_header();
        append_snss_cmd(
            &mut snss,
            CMD_SESSION_UPDATE_TAB_NAVIGATION,
            &build_update_nav_pickle(1, 0, "https://example.com", "Example"),
        );
        std::fs::write(sessions_dir.join("Session_100"), &snss).unwrap();

        let profile = BrowserProfile {
            browser: BrowserKind::Chrome,
            name: "Default".to_string(),
            display_name: None,
            path: temp_dir.path().to_path_buf(),
        };

        let result = recover_tabs(&profile);
        assert_eq!(result.tabs.len(), 1);
        assert_eq!(result.tabs[0].url, "https://example.com");
        assert_eq!(result.tabs[0].title, "Example");
    }
}
