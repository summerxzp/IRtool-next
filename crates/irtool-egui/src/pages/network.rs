//! 网络监控页 —— P5 范式页（TableShell + 增量数据流 + i18n + risk 高亮 + 右键菜单）。
//!
//! 数据流（rework-plan §6 范式）：
//! ```text
//! EventBus ─ event_bridge drain ─▶ handle_snapshot / handle_enrichment
//!   ├─ 只改数据：store（VecDeque 环形，MAX_ROWS 弹头）
//!   ├─ 显示串（时间戳/端点等）在进 store 时格式化一次（行闭包零分配的前提）
//!   └─ 置 view_dirty
//! 渲染帧：view_dirty 才重建视图索引（过滤+排序后的 store 下标），TableShell 按索引渲染
//! ```
//!
//! 行底色优先级：选中（selected.bg）＞ risk（role.bg 软色）＞ 键盘焦点（hover）。

use std::cell::Cell;
use std::collections::VecDeque;
use std::collections::{HashMap, HashSet};

use eframe::egui;
use irtool_net_monitor::Family;
use irtool_service::context::AppContext;
use irtool_service::dto::network::{NetworkEnrichmentPayload, NetworkPollingControl, NetworkSnapshotPayload};
use irtool_service::services::network::NetworkService;
use irtool_service::types::{CmdlineStatus, ConnState, NetConn, Proto};
use rust_i18n::t;

use crate::design::icon::Icon;
use crate::design::table::{self, RowCtx, TableColumn, TableShell};
use crate::design::{theme as dtheme, tokens::Palette, widgets};
use crate::theme;
use crate::widgets::banner;

// 注：Family 暂从业务 crate 引入（irtool-service::types 未转发该类型，
// 业务层禁改；P6 可在 service 补一行 re-export 后换回统一入口）。

/// 环形缓冲上限（沿用 MAX_EVENTS = 10000 量级语义，超限弹头丢弃）。
const MAX_ROWS: usize = 10000;

/// 已知恶意 IP 列表（与工作台默认规则 default-malicious-ip-network 同源；
/// S7「恶意 IP 配置化」落地后改为读配置）。
const MALICIOUS_IPS: &[&str] = &[
    "82.23.246.148",
    "161.248.87.175",
    "202.79.169.50",
    "47.76.246.88",
    "202.95.16.13",
    "47.242.90.146",
    "202.79.171.236",
    "143.92.57.157",
    "137.220.135.15",
    "206.238.115.137",
];

// ── 过滤器 ─────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ProtoFilter {
    All,
    Tcp,
    Udp,
}

/// 连接状态多选过滤的全集。
const ALL_STATES: &[ConnState] = &[
    ConnState::Established,
    ConnState::Listen,
    ConnState::SynSent,
    ConnState::SynRcvd,
    ConnState::FinWait1,
    ConnState::FinWait2,
    ConnState::CloseWait,
    ConnState::Closing,
    ConnState::LastAck,
    ConnState::TimeWait,
    ConnState::Closed,
    ConnState::DeleteTcb,
];

// ── 风险分级（spec §2.2 role：danger/warning 软色行高亮）────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Risk {
    None,
    /// 可疑（warning.role）：CLOSE_WAIT 挂起残留。
    Warn,
    /// 危险（danger.role）：命中恶意 IP 列表。
    Danger,
}

fn risk_of(state: ConnState, remote_addr: &str) -> Risk {
    if MALICIOUS_IPS.contains(&remote_addr) {
        Risk::Danger
    } else if state == ConnState::CloseWait {
        Risk::Warn
    } else {
        Risk::None
    }
}

fn risk_bg(risk: Risk, pal: &Palette) -> Option<eframe::egui::Color32> {
    match risk {
        Risk::None => None,
        Risk::Warn => Some(pal.warning.bg),
        Risk::Danger => Some(pal.danger.bg),
    }
}

// ── 行记录（store 存储单元，显示串预格式化）────────────────────

/// 行身份键（对齐 React rowKey：proto|family|local|remote|pid）。
#[derive(Clone, PartialEq, Eq, Hash)]
struct ConnKey {
    proto: Proto,
    family: Family,
    local_addr: String,
    local_port: u16,
    remote_addr: String,
    remote_port: u16,
    pid: u32,
}

impl ConnKey {
    fn of_conn(c: &NetConn) -> Self {
        ConnKey {
            proto: c.proto,
            family: c.family,
            local_addr: c.local.addr.clone(),
            local_port: c.local.port,
            remote_addr: c.remote.addr.clone(),
            remote_port: c.remote.port,
            pid: c.pid,
        }
    }

    fn of_row(r: &NetRow) -> Self {
        ConnKey {
            proto: r.proto,
            family: r.family,
            local_addr: r.local_addr.clone(),
            local_port: r.local_port,
            remote_addr: r.remote_addr.clone(),
            remote_port: r.remote_port,
            pid: r.pid,
        }
    }

    fn matches(&self, r: &NetRow) -> bool {
        self.proto == r.proto
            && self.family == r.family
            && self.local_addr == r.local_addr
            && self.local_port == r.local_port
            && self.remote_addr == r.remote_addr
            && self.remote_port == r.remote_port
            && self.pid == r.pid
    }
}

/// 一条连接记录。原始字段用于排序/导出/详情；`d_*` 为进店时一次性格式化的
/// 显示串（表格行闭包只引用这些 &str，零分配）；`search_blob` 为小写检索串。
#[derive(Clone)]
struct NetRow {
    // 身份
    pid: u32,
    proto: Proto,
    family: Family,
    local_addr: String,
    local_port: u16,
    remote_addr: String,
    remote_port: u16,

    // 载荷
    state: ConnState,
    process_name: Option<String>,
    process_path: Option<String>,
    process_cmdline: Option<String>,
    cmdline_status: CmdlineStatus,
    first_seen: u64,
    last_seen: u64,
    is_current: bool,

    // 派生（refresh_derived 维护）
    risk: Risk,
    d_pid: String,
    d_process: String,
    d_local: String,
    d_remote: String,
    d_proto: String,
    d_family: String,
    d_first_seen: String,
    d_last_seen: String,
    search_blob: String,
}

impl NetRow {
    fn from_conn(c: &NetConn) -> Self {
        let mut row = NetRow {
            pid: c.pid,
            proto: c.proto,
            family: c.family,
            local_addr: c.local.addr.clone(),
            local_port: c.local.port,
            remote_addr: c.remote.addr.clone(),
            remote_port: c.remote.port,
            state: c.state,
            process_name: c.process_name.clone(),
            process_path: c.process_path.clone(),
            process_cmdline: c.process_cmdline.clone(),
            cmdline_status: c.cmdline_status,
            first_seen: c.first_seen,
            last_seen: c.last_seen,
            is_current: c.is_current,
            risk: Risk::None,
            d_pid: String::new(),
            d_process: String::new(),
            d_local: String::new(),
            d_remote: String::new(),
            d_proto: String::new(),
            d_family: String::new(),
            d_first_seen: String::new(),
            d_last_seen: String::new(),
            search_blob: String::new(),
        };
        row.refresh_derived();
        row
    }

    /// 用快照项原地更新载荷字段（身份字段按构造约定一致）。返回是否有变化。
    fn absorb(&mut self, c: &NetConn) -> bool {
        let mut changed = false;
        if self.state != c.state {
            self.state = c.state;
            changed = true;
        }
        if self.first_seen != c.first_seen {
            self.first_seen = c.first_seen;
            changed = true;
        }
        if self.last_seen != c.last_seen {
            self.last_seen = c.last_seen;
            changed = true;
        }
        if self.is_current != c.is_current {
            self.is_current = c.is_current;
            changed = true;
        }
        if self.cmdline_status != c.cmdline_status {
            self.cmdline_status = c.cmdline_status;
            changed = true;
        }
        if self.process_name != c.process_name {
            self.process_name.clone_from(&c.process_name);
            changed = true;
        }
        if self.process_path != c.process_path {
            self.process_path.clone_from(&c.process_path);
            changed = true;
        }
        if self.process_cmdline != c.process_cmdline {
            self.process_cmdline.clone_from(&c.process_cmdline);
            changed = true;
        }
        changed
    }

    /// 重算全部派生字段（原始字段变更后调用；仅发生在事件写入路径，不在渲染帧）。
    fn refresh_derived(&mut self) {
        self.risk = risk_of(self.state, &self.remote_addr);
        self.d_pid = self.pid.to_string();
        self.d_process = self.process_name.clone().unwrap_or_else(|| "-".into());
        self.d_local = format_endpoint(&self.local_addr, self.local_port);
        self.d_remote = format_endpoint(&self.remote_addr, self.remote_port);
        self.d_proto = match self.proto {
            Proto::Tcp => "TCP".into(),
            Proto::Udp => "UDP".into(),
        };
        self.d_family = format!("{:?}", self.family).to_uppercase();
        self.d_first_seen = theme::fmt_time(self.first_seen);
        self.d_last_seen = theme::fmt_time(self.last_seen);
        self.search_blob = format!(
            "{} {} {} {}:{} {}:{} {}",
            self.pid,
            self.process_name.as_deref().unwrap_or(""),
            self.process_path.as_deref().unwrap_or(""),
            self.local_addr,
            self.local_port,
            self.remote_addr,
            self.remote_port,
            self.state.as_str(),
        )
        .to_lowercase();
    }
}

fn format_endpoint(addr: &str, port: u16) -> String {
    let a = if addr.is_empty() || addr == "0.0.0.0" || addr == "::" {
        "*"
    } else {
        addr
    };
    let p = if port == 0 { "*".to_string() } else { port.to_string() };
    format!("{}:{}", a, p)
}

// ── 表格列定义（列 id/顺序/初始宽 对齐 React columns.tsx 默认值）──

fn columns_def() -> Vec<TableColumn> {
    vec![
        TableColumn {
            id: "first_seen",
            title_key: "network.columns.first-seen",
            width: 150.0,
            min_width: 90.0,
            max_width: 260.0,
        },
        TableColumn {
            id: "pid",
            title_key: "network.columns.pid",
            width: 48.0,
            min_width: 35.0,
            max_width: 120.0,
        },
        TableColumn {
            id: "process",
            title_key: "network.columns.process",
            width: 160.0,
            min_width: 80.0,
            max_width: 320.0,
        },
        TableColumn {
            id: "local",
            title_key: "network.columns.local",
            width: 170.0,
            min_width: 100.0,
            max_width: 360.0,
        },
        TableColumn {
            id: "remote",
            title_key: "network.columns.remote",
            width: 170.0,
            min_width: 100.0,
            max_width: 360.0,
        },
        TableColumn {
            id: "state",
            title_key: "network.columns.state",
            width: 128.0,
            min_width: 112.0,
            max_width: 200.0,
        },
        TableColumn {
            id: "proto",
            title_key: "network.columns.proto",
            width: 60.0,
            min_width: 36.0,
            max_width: 120.0,
        },
        TableColumn {
            id: "family",
            title_key: "network.columns.family",
            width: 50.0,
            min_width: 30.0,
            max_width: 120.0,
        },
        TableColumn {
            id: "path",
            title_key: "network.columns.path",
            width: 280.0,
            min_width: 100.0,
            max_width: 520.0,
        },
        TableColumn {
            id: "cmdline",
            title_key: "network.columns.cmdline",
            width: 200.0,
            min_width: 100.0,
            max_width: 520.0,
        },
        TableColumn {
            id: "last_seen",
            title_key: "network.columns.last-seen",
            width: 160.0,
            min_width: 90.0,
            max_width: 260.0,
        },
    ]
}

// ── 右键菜单动作（闭包内收集，show 之后执行）──────────────────

#[derive(Clone, Copy)]
enum MenuAction {
    None,
    CopyRow,
    Kill(u32),
}

// ── 页面状态 ───────────────────────────────────────────────────

/// 详情面板停靠位（session 内记忆；对齐 React 版可切换右/下）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DetailDock {
    Right,
    Bottom,
}

pub struct NetworkPageState {
    // 数据层：store + 主键索引 + 视图缓存
    /// 详情面板停靠位（右/底可切换）。
    pub detail_dock: DetailDock,
    store: VecDeque<NetRow>,
    index: HashMap<ConnKey, u32>,
    index_dirty: bool,
    view: Vec<u32>,
    view_dirty: bool,
    got_snapshot: bool,
    /// 工具栏下拉互斥开合槽（widgets::dropdown）。
    open_menu: Option<u8>,

    // 错误横幅
    last_error: Option<String>,

    // 过滤器（变化即置 view_dirty）
    search: String,
    proto_filter: ProtoFilter,
    state_filter: HashSet<ConnState>,
    state_dropdown_open: bool,
    show_history: bool,

    // 表格组件
    shell: TableShell,

    // 选中与详情面板
    selected: Option<ConnKey>,
    /// 选中行在 store 中的下标缓存（视图重建时解析；详情面板快速路径）。
    sel_store_idx: Option<u32>,
    pub detail_visible: bool,

    // 轮询控制
    paused: bool,
    interval_ms: u64,

    // 终止进程确认框
    kill_confirm_open: bool,
    pending_kill_pid: Option<u32>,
}

impl Default for NetworkPageState {
    fn default() -> Self {
        let mut shell = TableShell::new_with_schema("network", 3, columns_def());
        // 默认按最近出现降序：新/活跃记录恒在顶部
        shell.sort = Some(("last_seen", false));
        Self {
            store: VecDeque::new(),
            index: HashMap::new(),
            index_dirty: false,
            view: Vec::new(),
            view_dirty: true,
            got_snapshot: false,
            open_menu: None,
            last_error: None,
            search: String::new(),
            proto_filter: ProtoFilter::All,
            state_filter: ALL_STATES.iter().copied().collect(),
            state_dropdown_open: false,
            show_history: true,
            shell,
            selected: None,
            sel_store_idx: None,
            detail_visible: false,
            detail_dock: DetailDock::Right,
            paused: false,
            interval_ms: 1000,
            kill_confirm_open: false,
            pending_kill_pid: None,
        }
    }
}

impl NetworkPageState {
    // ── 表格持久化（转发 TableShell；启动恢复 / 退出保存由 app.rs 调用，
    //    渲染期变更在 render_table 内即时写盘）──────────────────────

    pub fn load_table_state(&mut self, config_dir: &std::path::Path) {
        self.shell.load_table_state(config_dir);
    }

    pub fn save_table_state(&self, config_dir: &std::path::Path) {
        self.shell.save_table_state(config_dir);
    }

    pub fn set_search(&mut self, query: String) {
        self.search = query;
        self.view_dirty = true;
    }

    // ── 数据接入（EventBus → store，只改数据不碰 UI）────────────

    pub fn handle_snapshot(&mut self, payload: NetworkSnapshotPayload) {
        self.got_snapshot = true;
        self.last_error = None;
        self.ensure_index();

        // 本轮快照命中的 store 下标（用于把消失连接翻转为历史）
        let mut touched: HashSet<u32> = HashSet::with_capacity(payload.items.len());

        for conn in &payload.items {
            let key = ConnKey::of_conn(conn);
            if let Some(idx) = self.index.get(&key).copied() {
                touched.insert(idx);
                if let Some(row) = self.store.get_mut(idx as usize) {
                    if row.absorb(conn) {
                        row.refresh_derived();
                    }
                }
            } else {
                let idx = self.store.len() as u32;
                self.store.push_back(NetRow::from_conn(conn));
                self.index.insert(key, idx);
                touched.insert(idx);
            }
        }

        // 快照中消失的连接 → 翻转为历史（必须在弹头前，下标才与 touched 对齐）
        for (i, row) in self.store.iter_mut().enumerate() {
            let i = i as u32;
            if row.is_current && !touched.contains(&i) {
                row.is_current = false;
            }
        }

        // 环形上限：超限弹头丢弃（索引整体失效，下轮快照前惰性重建）
        while self.store.len() > MAX_ROWS {
            self.store.pop_front();
            self.index_dirty = true;
        }

        self.view_dirty = true;
    }

    pub fn handle_error(&mut self, error: String) {
        self.last_error = Some(error);
    }

    pub fn handle_enrichment(&mut self, enrichment: NetworkEnrichmentPayload) {
        for row in self.store.iter_mut() {
            if row.pid == enrichment.pid {
                row.cmdline_status = enrichment.cmdline_status;
                if let Some(ref cmdline) = enrichment.process_cmdline {
                    row.process_cmdline = Some(cmdline.clone());
                }
                row.refresh_derived();
            }
        }
        self.view_dirty = true;
    }

    /// 「清空历史」按钮：本地 store 同步清空（服务端由 NetworkService.clear_history 处理）。
    fn clear_local_history(&mut self) {
        self.store.clear();
        self.index.clear();
        self.index_dirty = false; // 已清空即一致
        self.sel_store_idx = None;
        self.shell.focused = None;
        self.view_dirty = true;
    }

    /// 惰性重建主键索引（弹头/插入后失效一次，重建 O(n)）。
    fn ensure_index(&mut self) {
        if !self.index_dirty {
            return;
        }
        self.index.clear();
        self.index.extend(
            self.store
                .iter()
                .enumerate()
                .map(|(i, r)| (ConnKey::of_row(r), i as u32)),
        );
        self.index_dirty = false;
    }

    // ── 视图缓存（dirty 才重建：过滤 + 排序后的 store 下标）────

    fn rebuild_view(&mut self) {
        if !self.view_dirty {
            return;
        }
        let q = self.search.trim().to_lowercase();
        let want_history = self.show_history;
        let proto_f = self.proto_filter;

        self.view.clear();
        for (i, r) in self.store.iter().enumerate() {
            if !want_history && !r.is_current {
                continue;
            }
            let proto_ok = match proto_f {
                ProtoFilter::All => true,
                ProtoFilter::Tcp => r.proto == Proto::Tcp,
                ProtoFilter::Udp => r.proto == Proto::Udp,
            };
            if !proto_ok {
                continue;
            }
            // 无状态（NONE/空）始终放行，其余按多选集合过滤（沿用旧语义）
            if r.state != ConnState::None && !self.state_filter.contains(&r.state) {
                continue;
            }
            if !q.is_empty() && !r.search_blob.contains(&q) {
                continue;
            }
            self.view.push(i as u32);
        }

        // 排序：按列原始值比较（零格式化），稳定排序保持插入序并列
        if let Some((col, asc)) = self.shell.sort_state() {
            let store = &self.store;
            let cmp = |a: &u32, b: &u32| -> std::cmp::Ordering {
                let a = &store[*a as usize];
                let b = &store[*b as usize];
                match col {
                    "first_seen" => a.first_seen.cmp(&b.first_seen),
                    "pid" => a.pid.cmp(&b.pid),
                    "process" => a
                        .process_name
                        .as_deref()
                        .unwrap_or("")
                        .cmp(b.process_name.as_deref().unwrap_or("")),
                    "local" => a.local_addr.cmp(&b.local_addr).then(a.local_port.cmp(&b.local_port)),
                    "remote" => a
                        .remote_addr
                        .cmp(&b.remote_addr)
                        .then(a.remote_port.cmp(&b.remote_port)),
                    "state" => a.state.as_str().cmp(b.state.as_str()),
                    "proto" => proto_rank(a.proto).cmp(&proto_rank(b.proto)),
                    "family" => fam_rank(a.family).cmp(&fam_rank(b.family)),
                    "path" => a
                        .process_path
                        .as_deref()
                        .unwrap_or("")
                        .cmp(b.process_path.as_deref().unwrap_or("")),
                    "cmdline" => a
                        .process_cmdline
                        .as_deref()
                        .unwrap_or("")
                        .cmp(b.process_cmdline.as_deref().unwrap_or("")),
                    "last_seen" => a.last_seen.cmp(&b.last_seen),
                    _ => std::cmp::Ordering::Equal,
                }
            };
            if asc {
                self.view.sort_by(cmp);
            } else {
                self.view.sort_by(|a, b| cmp(a, b).reverse());
            }
        }

        // 解析选中行的 store 下标（被过滤掉也能在详情面板显示——扫全量兜底）
        self.sel_store_idx = self
            .selected
            .as_ref()
            .and_then(|k| self.store.iter().position(|r| k.matches(r)).map(|p| p as u32));

        // 视图长度变化后收敛键盘焦点
        let len = self.view.len();
        if self.shell.focused.is_some_and(|f| f >= len) {
            self.shell.focused = None;
        }
        if self.shell.selected.is_some_and(|f| f >= len) {
            self.shell.selected = None;
        }

        self.view_dirty = false;
    }

    // ── 渲染 ───────────────────────────────────────────────────

    pub fn render(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let pal = dtheme::palette();
        ui.spacing_mut().item_spacing.y = 0.0;
        widgets::toolbar_bar(ui, &pal, |ui| {
            self.render_toolbar(ui, ctx, rt);
        });

        if let Some(ref err) = self.last_error {
            let err = err.clone();
            egui::Frame::new()
                .inner_margin(egui::Margin::symmetric(12, 6))
                .show(ui, |ui| {
                    if banner::error_banner(ui, &err) {
                        self.last_error = None;
                    }
                });
        }

        self.rebuild_view();

        if self.view.is_empty() {
            self.render_empty(ui);
        } else {
            self.render_table(ui, ctx);
        }

        if self.kill_confirm_open {
            self.render_kill_confirm(ui, ctx, rt);
        }
    }

    fn render_empty(&mut self, ui: &mut egui::Ui) {
        ui.add_space(40.0);
        if !self.got_snapshot {
            ui.vertical_centered(|ui| {
                ui.spinner();
                ui.label(
                    egui::RichText::new(t!("network.empty.waiting").to_string())
                        .font(crate::design::fonts::body())
                        .color(dtheme::palette().fg_secondary),
                );
            });
        } else {
            let pal = dtheme::palette();
            table_empty_state(ui, &pal);
        }
    }

    // ── 工具栏 ────────────────────────────────────────────────

    fn render_toolbar(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let pal = dtheme::palette();

        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);
            // 暂停 / 恢复（主按钮：accent 底 + 图标，对齐 React 版）
            let (pause_label, pause_icon) = if self.paused {
                (t!("network.toolbar.resume").to_string(), Icon::Play)
            } else {
                (t!("network.toolbar.pause").to_string(), Icon::Pause)
            };
            if widgets::flat_button(
                ui,
                Some(pause_icon),
                &pause_label,
                pal.accent,
                pal.accent_hover(),
                pal.on_accent,
                None,
                true,
            )
            .clicked()
            {
                let new_paused = !self.paused;
                self.set_paused(new_paused, ctx, rt);
            }

            // 协议下拉（对齐 React「全部协议」）
            let proto_labels = [
                t!("network.toolbar.proto-all").to_string(),
                "TCP".to_string(),
                "UDP".to_string(),
            ];
            let proto_idx = match self.proto_filter {
                ProtoFilter::All => 0,
                ProtoFilter::Tcp => 1,
                ProtoFilter::Udp => 2,
            };
            if let Some(i) = widgets::dropdown(
                ui,
                "network_dd_proto",
                0,
                &mut self.open_menu,
                &proto_labels,
                proto_idx,
                104.0,
                &pal,
            ) {
                self.proto_filter = match i {
                    1 => ProtoFilter::Tcp,
                    2 => ProtoFilter::Udp,
                    _ => ProtoFilter::All,
                };
                self.view_dirty = true;
            }

            // 状态多选下拉（保留多选语义）
            self.render_state_dropdown(ui, &pal);

            // 弹性搜索框（Design v2 统一 30px 等高搜索框，1280px 单行不孤立换行，开右详情时自动折行）
            let placeholder = t!("network.toolbar.search-placeholder");
            let reserved = 610.0;
            let search_w = (ui.available_width() - reserved).clamp(150.0, 240.0);
            let search_resp = widgets::search_input(ui, &mut self.search, search_w, placeholder.as_ref(), &pal);
            if search_resp.changed() {
                self.view_dirty = true;
            }

            widgets::vsep(ui, &pal);

            // 终止进程（危险按钮，需选中行）
            let sel_pid = self
                .sel_store_idx
                .and_then(|i| self.store.get(i as usize))
                .map(|r| r.pid);
            if widgets::flat_button(
                ui,
                Some(Icon::X),
                t!("network.toolbar.kill-process").as_ref(),
                pal.danger.fg,
                pal.danger_hover(),
                pal.on_accent,
                None,
                sel_pid.is_some(),
            )
            .clicked()
            {
                if let Some(pid) = sel_pid {
                    self.request_kill(pid);
                }
            }

            // 导出 CSV（描边按钮 + 图标）
            if widgets::flat_button(
                ui,
                Some(Icon::Download),
                t!("network.toolbar.export-csv").as_ref(),
                pal.bg_elev1,
                pal.hover,
                pal.fg_primary,
                Some(pal.border_ctrl),
                !self.store.is_empty(),
            )
            .clicked()
            {
                self.export_csv(ctx, rt);
            }

            // 清空历史（描边按钮 + 图标）
            if widgets::flat_button(
                ui,
                Some(Icon::Trash),
                t!("network.toolbar.clear-history").as_ref(),
                pal.bg_elev1,
                pal.hover,
                pal.fg_primary,
                Some(pal.border_ctrl),
                true,
            )
            .clicked()
            {
                self.clear_local_history();
                let svc_ctx = ctx.clone();
                rt.spawn(async move {
                    let svc = NetworkService { ctx: &svc_ctx };
                    let _ = svc.clear_history().await;
                });
            }

            widgets::vsep(ui, &pal);

            // 显示历史（描边 toggle，开 = accent 文字 + 软底）
            {
                let hist_label = t!("network.toolbar.show-history").to_string();
                let (rest, fg, border) = if self.show_history {
                    (pal.selected.bg, pal.accent, pal.selected.border)
                } else {
                    (pal.bg_elev1, pal.fg_primary, pal.border_ctrl)
                };
                if widgets::flat_button(ui, None, &hist_label, rest, pal.hover, fg, Some(border), true).clicked() {
                    self.show_history = !self.show_history;
                    self.view_dirty = true;
                }
            }

            // 密度切换（文字胶囊，点击循环紧凑/标准）
            let density_label = t!(self.shell.density.title_key()).to_string();
            let density_tip = t!("design.table.density").to_string();
            let density_resp = widgets::flat_button(
                ui,
                None,
                &density_label,
                pal.bg_elev1,
                pal.hover,
                pal.fg_primary,
                Some(pal.border_ctrl),
                true,
            );
            if density_resp.clicked() {
                self.shell.density = match self.shell.density {
                    crate::design::table::TableDensity::Compact => crate::design::table::TableDensity::Standard,
                    crate::design::table::TableDensity::Standard => crate::design::table::TableDensity::Compact,
                };
                self.shell.save_table_state(&ctx.app_dirs.config_dir());
            }
            density_resp.on_hover_text(density_tip);
        });
    }

    fn set_paused(&mut self, paused: bool, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        self.paused = paused;
        let svc_ctx = ctx.clone();
        let interval = self.interval_ms;
        rt.spawn(async move {
            let svc = NetworkService { ctx: &svc_ctx };
            let _ = svc
                .set_polling(NetworkPollingControl {
                    interval_ms: Some(interval),
                    paused: Some(paused),
                    retention: None,
                })
                .await;
        });
    }

    fn render_state_dropdown(&mut self, ui: &mut egui::Ui, pal: &Palette) {
        let all_selected = ALL_STATES.iter().all(|s| self.state_filter.contains(s));
        let state_label = if all_selected {
            t!("network.toolbar.state-all").to_string()
        } else {
            format!("{} ({})", t!("network.toolbar.state-label"), self.state_filter.len())
        };

        let state_btn = widgets::dropdown_trigger(ui, &state_label, 108.0, self.state_dropdown_open, pal);
        let clicked = state_btn.clicked();
        if clicked {
            self.state_dropdown_open = !self.state_dropdown_open;
            if self.state_dropdown_open {
                self.open_menu = None;
            }
        }
        let btn_rect = state_btn.rect;

        if self.state_dropdown_open {
            let popup_id = egui::Id::new("net_state_popup");
            let popup_pos = egui::pos2(btn_rect.left(), btn_rect.bottom() + 5.0);
            let menu_w = btn_rect.width().max(176.0);

            let response = egui::Area::new(popup_id)
                .order(egui::Order::Foreground)
                .fixed_pos(popup_pos)
                .constrain(true)
                .show(ui.ctx(), |ui| {
                    widgets::popover_frame(pal, 6).show(ui, |ui| {
                        ui.set_width(menu_w);
                        ui.set_max_height(300.0);
                        ui.spacing_mut().item_spacing.y = 2.0;
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            if widgets::ghost_action_button(
                                ui,
                                t!("network.toolbar.select-all").as_ref(),
                                pal.accent,
                                pal,
                            )
                            .clicked()
                            {
                                self.state_filter = ALL_STATES.iter().copied().collect();
                                self.view_dirty = true;
                            }
                            if widgets::ghost_action_button(
                                ui,
                                t!("network.toolbar.clear-all").as_ref(),
                                pal.fg_secondary,
                                pal,
                            )
                            .clicked()
                            {
                                self.state_filter.clear();
                                self.view_dirty = true;
                            }
                        });
                        ui.add_space(2.0);
                        widgets::separator(ui, pal.border);
                        ui.add_space(2.0);

                        egui::ScrollArea::vertical()
                            .id_salt("net_state_popup_scroll")
                            .max_height(248.0)
                            .show(ui, |ui| {
                                ui.spacing_mut().item_spacing.y = 2.0;
                                for state in ALL_STATES {
                                    let checked = self.state_filter.contains(state);
                                    if widgets::multi_select_item(ui, state.as_str(), checked, menu_w, pal) {
                                        if checked {
                                            self.state_filter.remove(state);
                                        } else {
                                            self.state_filter.insert(*state);
                                        }
                                        self.view_dirty = true;
                                    }
                                }
                            });
                    });
                });

            // 几何矩形命中判断（点击子复选项时不误关弹层）
            let clicked_outside = !clicked
                && ui.input(|i| i.pointer.any_click())
                && ui
                    .input(|i| i.pointer.interact_pos())
                    .is_some_and(|pos| !response.response.rect.contains(pos) && !btn_rect.contains(pos));
            if clicked_outside {
                self.state_dropdown_open = false;
            }
        }
    }

    // ── 表格 ──────────────────────────────────────────────────

    fn render_table(&mut self, ui: &mut egui::Ui, ctx: &AppContext) {
        let pal = dtheme::palette();
        let config_dir = ctx.app_dirs.config_dir();

        // 字段级解构：shell 可变借用与 store/view/selected 等不可变借用并存
        let NetworkPageState {
            store,
            view,
            shell,
            selected,
            detail_visible,
            sel_store_idx,
            view_dirty,
            kill_confirm_open,
            pending_kill_pid,
            ..
        } = self;

        let menu_action = Cell::new(MenuAction::None);

        let out = shell.show(
            ui,
            view.len(),
            |row, rctx| paint_row(row, rctx, store, view, selected.as_ref(), &pal),
            |menu_ui, vidx| build_context_menu(menu_ui, store, view, vidx, &menu_action),
        );

        // ── show 后统一处理交互 ──
        if let Some(vi) = out.clicked.or(out.activated) {
            let item = &store[view[vi] as usize];
            let already = selected.as_ref().is_some_and(|k| k.matches(item));
            if already {
                // 点击已选行 → 取消选中并收起详情（旧行为）
                *selected = None;
                *detail_visible = false;
                *sel_store_idx = None;
                shell.selected = None;
            } else {
                *selected = Some(ConnKey::of_row(item));
                *detail_visible = true;
                *sel_store_idx = Some(view[vi]);
            }
        }
        if out.secondary_clicked.is_some() {
            // 右键未选行时先选中并打开详情（旧行为）
            if let Some(vi) = out.secondary_clicked {
                let item = &store[view[vi] as usize];
                if !selected.as_ref().is_some_and(|k| k.matches(item)) {
                    *selected = Some(ConnKey::of_row(item));
                    *sel_store_idx = Some(view[vi]);
                    *detail_visible = true;
                }
            }
        }

        // 排序变化 → 视图重建；持久化字段变化 → 写盘
        if out.sort_changed {
            *view_dirty = true;
        }
        if out.persist_dirty || out.sort_changed {
            shell.save_table_state(&config_dir);
        }

        // 右键菜单动作（菜单闭包内只收集，此处执行）
        match menu_action.get() {
            MenuAction::None => {}
            MenuAction::CopyRow => {
                copy_row_text(store, selected.as_ref(), ui);
            }
            MenuAction::Kill(pid) => {
                *pending_kill_pid = Some(pid);
                *kill_confirm_open = true;
            }
        }
    }

    // ── 详情面板（app.rs 在 detail_visible 时调用；自适应右侧/底部双停靠）─────

    pub fn render_detail_panel(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let pal = dtheme::palette();
        let Some(row_idx) = self.resolve_selected_idx() else {
            self.detail_visible = false;
            self.selected = None;
            return;
        };
        let conn = self.store[row_idx as usize].clone();
        let is_bottom = self.detail_dock == DetailDock::Bottom;
        let mut toggle_dock = false;
        let mut close_clicked = false;
        let mut do_kill = false;
        let mut do_refresh_cmd = false;

        ui.spacing_mut().item_spacing.y = 0.0;

        // 1. 固定 Header（bg_subtle 轻表面 + 底部 1px 齐边线；右侧两行防溢出，底栏单行省高度）
        let hdr_resp = egui::Frame::new()
            .fill(pal.bg_subtle)
            .inner_margin(egui::Margin::symmetric(14, if is_bottom { 8 } else { 10 }))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                if is_bottom {
                    let hdr_w = ui.available_width();
                    ui.allocate_ui_with_layout(
                        egui::vec2(hdr_w, 26.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            ui.label(
                                egui::RichText::new(&conn.d_process)
                                    .font(crate::design::fonts::section())
                                    .strong()
                                    .color(pal.fg_primary),
                            );
                            pid_chip(ui, conn.pid, &pal);
                            if !conn.is_current {
                                soft_badge(ui, t!("network.stats.history").as_ref(), pal.warning);
                            }
                            if conn.state != ConnState::None && !conn.state.as_str().is_empty() {
                                soft_badge(ui, conn.state.as_str(), state_roles(&conn.state, &pal));
                            }
                            soft_badge(ui, &conn.d_proto, pal.info);
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.spacing_mut().item_spacing.x = 4.0;
                                if detail_header_icon_btn(ui, Icon::X, t!("common.close").as_ref(), &pal).clicked() {
                                    close_clicked = true;
                                }
                                if detail_header_icon_btn(ui, Icon::PanelLeftOpen, "切换到右侧停靠", &pal).clicked()
                                {
                                    toggle_dock = true;
                                }
                            });
                        },
                    );
                } else {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 6.0;
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(&conn.d_process)
                                        .font(crate::design::fonts::section())
                                        .strong()
                                        .color(pal.fg_primary),
                                )
                                .truncate(),
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.spacing_mut().item_spacing.x = 4.0;
                                if detail_header_icon_btn(ui, Icon::X, t!("common.close").as_ref(), &pal).clicked() {
                                    close_clicked = true;
                                }
                                if detail_header_icon_btn(ui, Icon::PanelLeft, "切换到底部停靠", &pal).clicked()
                                {
                                    toggle_dock = true;
                                }
                            });
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                            pid_chip(ui, conn.pid, &pal);
                            if !conn.is_current {
                                soft_badge(ui, t!("network.stats.history").as_ref(), pal.warning);
                            }
                            if conn.state != ConnState::None && !conn.state.as_str().is_empty() {
                                soft_badge(ui, conn.state.as_str(), state_roles(&conn.state, &pal));
                            }
                            soft_badge(ui, &conn.d_proto, pal.info);
                        });
                    });
                }
            })
            .response;
        let ppp = ui.ctx().pixels_per_point();
        let hdr_y = (hdr_resp.rect.bottom() * ppp).round() / ppp;
        ui.painter()
            .hline(hdr_resp.rect.x_range(), hdr_y, egui::Stroke::new(1.0, pal.border));

        // 2. 固定底栏操作区（Panel::bottom 钉底，始终可见，不随正文滚走）
        egui::Panel::bottom("network_detail_footer")
            .exact_size(48.0)
            .frame(
                egui::Frame::new()
                    .fill(pal.bg_base)
                    .inner_margin(egui::Margin::symmetric(14, 0)),
            )
            .show_separator_line(true)
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    if widgets::flat_button(
                        ui,
                        Some(Icon::X),
                        t!("network.context-menu.kill").as_ref(),
                        pal.danger.bg,
                        pal.hover,
                        pal.danger.fg,
                        Some(pal.danger.border),
                        true,
                    )
                    .clicked()
                    {
                        do_kill = true;
                    }
                    if widgets::flat_button(
                        ui,
                        Some(Icon::Refresh),
                        t!("network.detail.refresh-cmdline").as_ref(),
                        pal.bg_elev1,
                        pal.hover,
                        pal.fg_primary,
                        Some(pal.border_ctrl),
                        true,
                    )
                    .clicked()
                    {
                        do_refresh_cmd = true;
                    }
                });
            });

        // 3. 自适应滚动正文（右侧：精细单列 + 细分隔线 + 路径/命令行卡片；底栏：左右双栏充分利用横宽）
        let hint = t!("network.detail.click-to-copy");
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(pal.bg_elev1).inner_margin(egui::Margin::ZERO))
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("network_detail_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        egui::Frame::new()
                            .inner_margin(egui::Margin::symmetric(14, 12))
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.spacing_mut().item_spacing.y = 0.0;
                                if is_bottom {
                                    ui.columns(2, |cols| {
                                        // 左半栏：2×3 紧凑元数据双列网格
                                        cols[0].spacing_mut().item_spacing = egui::vec2(12.0, 0.0);
                                        let left_w = cols[0].available_width();
                                        cols[0].columns(2, |sub| {
                                            detail_row(
                                                &mut sub[0],
                                                t!("network.columns.local").as_ref(),
                                                Some(&conn.d_local),
                                                true,
                                                &hint,
                                            );
                                            detail_row(
                                                &mut sub[0],
                                                t!("network.detail.first-seen").as_ref(),
                                                Some(&conn.d_first_seen),
                                                true,
                                                &hint,
                                            );
                                            detail_row(
                                                &mut sub[0],
                                                t!("network.columns.proto").as_ref(),
                                                Some(&format!("{} / {}", conn.d_proto, conn.d_family)),
                                                true,
                                                &hint,
                                            );

                                            detail_row(
                                                &mut sub[1],
                                                t!("network.columns.remote").as_ref(),
                                                Some(&conn.d_remote),
                                                true,
                                                &hint,
                                            );
                                            detail_row(
                                                &mut sub[1],
                                                t!("network.detail.last-seen").as_ref(),
                                                Some(&conn.d_last_seen),
                                                true,
                                                &hint,
                                            );
                                            detail_row(
                                                &mut sub[1],
                                                t!("network.columns.state").as_ref(),
                                                Some(conn.state.as_str()),
                                                false,
                                                &hint,
                                            );
                                        });
                                        let _ = left_w;

                                        // 右半栏：进程路径 + 命令行代码卡片
                                        cols[1].spacing_mut().item_spacing.y = 8.0;
                                        detail_code_card(
                                            &mut cols[1],
                                            t!("network.columns.path").as_ref(),
                                            conn.process_path.as_deref(),
                                            None,
                                            &hint,
                                            &pal,
                                        );
                                        let pending = t!("network.detail.command-line-pending");
                                        let cmd_text = conn.process_cmdline.as_deref().filter(|s| !s.is_empty());
                                        detail_code_card(
                                            &mut cols[1],
                                            t!("network.detail.command-line").as_ref(),
                                            cmd_text.or(Some(pending.as_ref())),
                                            Some(conn.cmdline_status),
                                            &hint,
                                            &pal,
                                        );
                                    });
                                } else {
                                    // 右侧停靠：单列精细属性表 + 路径/命令行代码卡片
                                    detail_row(
                                        ui,
                                        t!("network.columns.local").as_ref(),
                                        Some(&conn.d_local),
                                        true,
                                        &hint,
                                    );
                                    detail_row(
                                        ui,
                                        t!("network.columns.remote").as_ref(),
                                        Some(&conn.d_remote),
                                        true,
                                        &hint,
                                    );
                                    detail_row(
                                        ui,
                                        t!("network.columns.proto").as_ref(),
                                        Some(&format!("{} / {}", conn.d_proto, conn.d_family)),
                                        true,
                                        &hint,
                                    );
                                    detail_row(
                                        ui,
                                        t!("network.detail.first-seen").as_ref(),
                                        Some(&conn.d_first_seen),
                                        true,
                                        &hint,
                                    );
                                    detail_row(
                                        ui,
                                        t!("network.detail.last-seen").as_ref(),
                                        Some(&conn.d_last_seen),
                                        true,
                                        &hint,
                                    );

                                    ui.add_space(10.0);
                                    detail_code_card(
                                        ui,
                                        t!("network.columns.path").as_ref(),
                                        conn.process_path.as_deref(),
                                        None,
                                        &hint,
                                        &pal,
                                    );
                                    ui.add_space(8.0);
                                    let pending = t!("network.detail.command-line-pending");
                                    let cmd_text = conn.process_cmdline.as_deref().filter(|s| !s.is_empty());
                                    detail_code_card(
                                        ui,
                                        t!("network.detail.command-line").as_ref(),
                                        cmd_text.or(Some(pending.as_ref())),
                                        Some(conn.cmdline_status),
                                        &hint,
                                        &pal,
                                    );
                                }
                            });
                    });
            });

        if toggle_dock {
            self.detail_dock = match self.detail_dock {
                DetailDock::Right => DetailDock::Bottom,
                DetailDock::Bottom => DetailDock::Right,
            };
        }
        if close_clicked {
            self.close_detail();
        }
        if do_kill {
            self.request_kill(conn.pid);
        }
        if do_refresh_cmd {
            let svc_ctx = ctx.clone();
            let pid = conn.pid;
            rt.spawn(async move {
                let svc = NetworkService { ctx: &svc_ctx };
                let _ = svc.refresh_cmdline(pid).await;
            });
        }
    }

    /// 当前行数与历史行数（底栏计数用）。
    pub fn row_counts(&self) -> (usize, usize) {
        let hist = self.store.iter().filter(|r| !r.is_current).count();
        (self.store.len(), hist)
    }

    /// 选中行的 store 下标（缓存失效则全量扫描兜底）。
    fn resolve_selected_idx(&self) -> Option<u32> {
        let key = self.selected.as_ref()?;
        if let Some(i) = self.sel_store_idx {
            if let Some(r) = self.store.get(i as usize) {
                if key.matches(r) {
                    return Some(i);
                }
            }
        }
        self.store.iter().position(|r| key.matches(r)).map(|p| p as u32)
    }

    fn close_detail(&mut self) {
        self.detail_visible = false;
        self.selected = None;
        self.sel_store_idx = None;
        self.shell.selected = None;
    }

    fn request_kill(&mut self, pid: u32) {
        self.pending_kill_pid = Some(pid);
        self.kill_confirm_open = true;
    }

    // ── 终止进程确认框 ────────────────────────────────────────

    fn render_kill_confirm(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let mut open = self.kill_confirm_open;
        let mut confirmed = false;
        let mut cancelled = false;

        let title = t!("network.kill-confirm.title");
        let pid_val = self.pending_kill_pid;
        let proc_name = pid_val
            .and_then(|pid| {
                self.resolve_selected_idx()
                    .and_then(|i| self.store.get(i as usize))
                    .filter(|r| r.pid == pid)
                    .or_else(|| self.store.iter().find(|r| r.pid == pid))
                    .and_then(|r| r.process_name.as_deref())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "-".to_string());
        let message = t!(
            "network.kill-confirm.message",
            pid = pid_val.map(|p| p.to_string()).unwrap_or_default(),
            name = proc_name
        );
        let confirm = t!("network.kill-confirm.confirm");
        let cancel = t!("network.kill-confirm.cancel");
        let pal = dtheme::palette();

        widgets::show_modal(
            ui.ctx(),
            &pal,
            widgets::ModalConfig {
                id: "network_kill_confirm_modal",
                title: title.as_ref(),
                icon: Some(Icon::X),
                icon_color: Some(pal.danger.fg),
                width: 400.0,
                footer_hint: None,
            },
            &mut open,
            |ui| {
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(message.as_ref())
                            .font(crate::design::fonts::body())
                            .color(pal.fg_primary),
                    )
                    .wrap(),
                );
            },
            |ui| {
                if widgets::flat_button(
                    ui,
                    None,
                    confirm.as_ref(),
                    pal.danger.fg,
                    pal.danger_hover(),
                    pal.on_accent,
                    None,
                    true,
                )
                .clicked()
                {
                    confirmed = true;
                }
                if widgets::flat_button(
                    ui,
                    None,
                    cancel.as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_primary,
                    Some(pal.border_ctrl),
                    true,
                )
                .clicked()
                {
                    cancelled = true;
                }
            },
        );

        if confirmed {
            if let Some(pid) = self.pending_kill_pid {
                let svc_ctx = ctx.clone();
                rt.spawn(async move {
                    let svc = NetworkService { ctx: &svc_ctx };
                    if let Err(e) = svc.kill_process(pid).await {
                        tracing::error!("kill process failed: {}", e);
                    }
                });
            }
            open = false;
        }
        if cancelled {
            open = false;
        }

        self.kill_confirm_open = open;
        if !open {
            self.pending_kill_pid = None;
        }
    }

    // ── CSV 导出（后台线程写盘，列集沿用旧版）──────────────────

    fn export_csv(&self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let items: Vec<NetRow> = self.store.iter().cloned().collect();
        if items.is_empty() {
            return;
        }
        let dir = ctx.app_dirs.root().to_path_buf();
        let ts = chrono::Local::now().format("%Y%m%d_%H%M%S");
        let default_name = format!("network_export_{}.csv", ts);
        rt.spawn_blocking(move || {
            let Some(path) = crate::file_dialog::pick_save_csv(&dir, &default_name) else {
                return;
            };
            match write_csv(&path, &items) {
                Ok(()) => tracing::info!("exported {} connections to {}", items.len(), path.display()),
                Err(e) => tracing::error!("csv export failed: {}", e),
            }
        });
    }
}

// ── 表格行绘制（零分配热路径）──────────────────────────────────

/// 行背景优先级：选中 ＞ risk ＞ 键盘焦点。
fn paint_row(
    row: &mut egui_extras::TableRow<'_, '_>,
    rctx: RowCtx,
    store: &VecDeque<NetRow>,
    view: &[u32],
    selected: Option<&ConnKey>,
    pal: &Palette,
) {
    let item = &store[view[rctx.index] as usize];
    let is_sel = selected.is_some_and(|k| k.matches(item));
    let history = !item.is_current;

    let fg_main = if history { pal.fg_tertiary } else { pal.fg_primary };
    let fg_sec = if history { pal.fg_tertiary } else { pal.fg_secondary };

    let bg = if is_sel {
        Some(pal.selected.bg)
    } else {
        risk_bg(item.risk, pal)
    };
    let focus_bg = if rctx.focused && !is_sel { Some(pal.hover) } else { None };
    let fill = bg.or(focus_bg);

    macro_rules! cell {
        ($row:expr, $body:expr) => {{
            $row.col(|ui| {
                if let Some(c) = fill {
                    table::paint_row_bg(ui, c);
                }
                table::cell_pad(ui);
                $body(ui)
            });
        }};
    }

    // 1 first_seen / 11 last_seen（时间戳 mono，spec §3.1）
    cell!(row, |ui: &mut egui::Ui| table::cell_mono_label(
        ui,
        &item.d_first_seen,
        fg_sec
    ));
    // 2 pid
    cell!(row, |ui: &mut egui::Ui| table::cell_mono_label(
        ui,
        &item.d_pid,
        fg_main
    ));
    // 3 process
    cell!(row, |ui: &mut egui::Ui| table::cell_label(ui, &item.d_process, fg_main));
    // 4 local / 5 remote
    cell!(row, |ui: &mut egui::Ui| table::cell_mono_label(
        ui,
        &item.d_local,
        fg_main
    ));
    cell!(row, |ui: &mut egui::Ui| table::cell_mono_label(
        ui,
        &item.d_remote,
        fg_main
    ));
    // 6 state：无状态 "-"、历史灰字、当前软色徽章（spec §2.2 role 映射）
    cell!(row, |ui: &mut egui::Ui| {
        if item.state == ConnState::None || item.state.as_str().is_empty() {
            table::cell_label(ui, "-", pal.fg_tertiary);
        } else if history {
            table::cell_label(ui, item.state.as_str(), pal.fg_tertiary);
        } else {
            let roles = state_roles(&item.state, pal);
            crate::design::widgets::badge(ui, item.state.as_str(), roles.fg, roles.bg, roles.border);
        }
    });
    // 7 proto / 8 family
    cell!(row, |ui: &mut egui::Ui| table::cell_label(ui, &item.d_proto, fg_main));
    cell!(row, |ui: &mut egui::Ui| table::cell_label(ui, &item.d_family, fg_main));
    // 9 path（截断 + 悬停全文）
    {
        let (_, r) = row.col(|ui| {
            if let Some(c) = fill {
                table::paint_row_bg(ui, c);
            }
            table::cell_pad(ui);
            table::cell_mono_label(ui, item.process_path.as_deref().unwrap_or(""), fg_sec);
        });
        if let Some(path) = item.process_path.as_deref() {
            table::row_hover(r, path);
        }
    }
    // 10 cmdline（状态图标 + 内容，截断 + 悬停全文）
    {
        let cmd = item.process_cmdline.as_deref().unwrap_or("");
        let (_, r) = row.col(|ui| {
            if let Some(c) = fill {
                table::paint_row_bg(ui, c);
            }
            table::cell_pad(ui);
            if cmd.is_empty() {
                table::cell_label(ui, "-", pal.fg_tertiary);
            } else {
                table::cell_mono_label(ui, cmd, fg_sec);
            }
        });
        table::row_hover(r, cmd);
    }
    // 11 last_seen
    cell!(row, |ui: &mut egui::Ui| table::cell_mono_label(
        ui,
        &item.d_last_seen,
        fg_sec
    ));
}

/// 状态徽章的 role 映射（spec §2.2：ESTABLISHED→success / LISTEN→info /
/// TIME_WAIT→warning / CLOSE_WAIT→danger / 其余 neutral）。
fn state_roles(state: &ConnState, pal: &Palette) -> crate::design::tokens::RoleColors {
    match state {
        ConnState::Established => pal.success,
        ConnState::Listen => pal.info,
        ConnState::TimeWait => pal.warning,
        ConnState::CloseWait => pal.danger,
        _ => pal.neutral,
    }
}

/// 命令行获取状态的行内图标（React CmdlineStatusIcon 对齐）：字符 + role 色。
#[allow(dead_code)]
/// 命令行采集状态图标（lucide 纹理；用户反馈无用已停用，保留实现备查）。
fn cmdline_status_icon(ui: &mut egui::Ui, status: CmdlineStatus, pal: &Palette) {
    use crate::design::icon::Icon;
    let (icon, col) = match status {
        CmdlineStatus::Pending => (Icon::Refresh, pal.info.fg),
        CmdlineStatus::Ready => (Icon::Check, pal.success.fg),
        CmdlineStatus::Denied => (Icon::X, pal.warning.fg),
        CmdlineStatus::Exited => (Icon::X, pal.dim.fg),
        CmdlineStatus::Failed => (Icon::X, pal.danger.fg),
        CmdlineStatus::Unknown => return,
    };
    let c = ui.cursor();
    crate::design::icon::draw(ui, icon, egui::Pos2::new(c.left() + 6.0, c.center().y), 11.0, col);
    ui.add_space(13.0);
}

// ── 右键菜单（egui PopupMenu，菜单项对齐 React 版）─────────────

fn build_context_menu(
    ui: &mut egui::Ui,
    store: &VecDeque<NetRow>,
    view: &[u32],
    vidx: usize,
    action: &Cell<MenuAction>,
) {
    let item = &store[view[vidx] as usize];
    ui.set_min_width(180.0);
    ui.style_mut().spacing.button_padding = egui::vec2(8.0, 4.0);

    let copy_label = t!("network.context-menu.copy-row");
    if ui.button(copy_label.as_ref()).clicked() {
        action.set(MenuAction::CopyRow);
        ui.close();
    }

    let kill_label = t!("network.context-menu.kill");
    if ui.button(kill_label.as_ref()).clicked() {
        action.set(MenuAction::Kill(item.pid));
        ui.close();
    }

    ui.separator();

    let ws_label = t!("network.context-menu.search-workspace");
    ui.add_enabled(false, egui::Button::new(ws_label.as_ref()));
}

/// 「复制行」动作：以当前选中行拼接整行概要（对齐 React 版格式）。
fn copy_row_text(store: &VecDeque<NetRow>, selected: Option<&ConnKey>, ui: &egui::Ui) {
    let Some(key) = selected else { return };
    let Some(item) = store.iter().find(|r| key.matches(r)) else {
        return;
    };
    let text = format!(
        "{} {}:{} -> {}:{} pid={} {}",
        item.d_proto,
        item.local_addr,
        item.local_port,
        item.remote_addr,
        item.remote_port,
        item.pid,
        item.process_name.as_deref().unwrap_or(""),
    );
    ui.ctx().copy_text(text);
}

// ── 小组件 ────────────────────────────────────────────────────

/// 软色徽章（页面侧薄封装：role 三件套直接展开）。
fn soft_badge(ui: &mut egui::Ui, text: &str, role: crate::design::tokens::RoleColors) {
    crate::design::widgets::badge(ui, text, role.fg, role.bg, role.border);
}

/// 命令行获取状态徽章（详情面板；标签 i18n，颜色走 role）。
fn cmdline_status_badge(ui: &mut egui::Ui, pal: &Palette, status: CmdlineStatus) {
    let (key, role) = match status {
        CmdlineStatus::Pending => ("network.detail.cmdline-status.pending", pal.info),
        CmdlineStatus::Ready => ("network.detail.cmdline-status.ready", pal.success),
        CmdlineStatus::Denied => ("network.detail.cmdline-status.denied", pal.warning),
        CmdlineStatus::Exited => ("network.detail.cmdline-status.exited", pal.dim),
        CmdlineStatus::Failed => ("network.detail.cmdline-status.failed", pal.danger),
        CmdlineStatus::Unknown => ("network.detail.cmdline-status.unknown", pal.neutral),
    };
    let label = t!(key);
    crate::design::widgets::badge(ui, label.as_ref(), role.fg, role.bg, role.border);
}

/// 空态（有快照但过滤后为空）。
fn table_empty_state(ui: &mut egui::Ui, pal: &Palette) {
    let title = t!("network.empty.no-match");
    let hint = t!("network.empty.no-match-hint");
    crate::design::widgets::empty_state(ui, pal, Icon::Activity, title.as_ref(), hint.as_ref());
}

/// 详情头部小型 26×26 图标钮（圆角 6px + tooltip + 手型光标）。
fn detail_header_icon_btn(ui: &mut egui::Ui, icon: Icon, tip: &str, pal: &Palette) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::Vec2::splat(26.0), egui::Sense::click());
    if resp.hovered() {
        ui.painter().rect_filled(rect, egui::CornerRadius::same(6), pal.hover);
    }
    crate::design::icon::draw(
        ui,
        icon,
        rect.center(),
        13.5,
        if resp.hovered() {
            pal.fg_primary
        } else {
            pal.fg_secondary
        },
    );
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, tip));
    resp.on_hover_text(tip).on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// PID 标签胶囊（保持精确 `PID {pid}` 文本供读屏与 kittest 寻址）。
fn pid_chip(ui: &mut egui::Ui, pid: u32, pal: &Palette) {
    egui::Frame::new()
        .fill(pal.bg_elev2)
        .corner_radius(egui::CornerRadius::same(5))
        .inner_margin(egui::Margin::symmetric(7, 2))
        .show(ui, |ui| {
            ui.label(
                egui::RichText::new(format!("PID {}", pid))
                    .font(crate::design::fonts::mono_caption())
                    .color(pal.fg_secondary),
            );
        });
}

/// 明细行（Design v2：上下对称 6px 呼吸留白 + 底部 1px row_line 细线 + 点击复制）。
fn detail_row(ui: &mut egui::Ui, label: &str, value: Option<&str>, mono: bool, hint: &str) {
    let Some(value) = value else { return };
    if value.is_empty() {
        return;
    }
    let pal = dtheme::palette();
    let resp = egui::Frame::new()
        .inner_margin(egui::Margin::symmetric(0, 6))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(
                    egui::RichText::new(label)
                        .font(crate::design::fonts::caption())
                        .color(pal.fg_tertiary),
                );
                let text = if mono {
                    egui::RichText::new(value)
                        .font(crate::design::fonts::mono_table())
                        .color(pal.fg_primary)
                } else {
                    egui::RichText::new(value)
                        .font(crate::design::fonts::table())
                        .color(pal.fg_primary)
                };
                let val_resp = ui.add(egui::Label::new(text).wrap().sense(egui::Sense::click()));
                if val_resp.clicked() {
                    ui.ctx().copy_text(value.to_string());
                }
                if val_resp.hovered() {
                    val_resp
                        .on_hover_text(hint)
                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                }
            });
        })
        .response;
    let ppp = ui.ctx().pixels_per_point();
    let y = (resp.rect.bottom() * ppp).round() / ppp;
    ui.painter()
        .hline(resp.rect.x_range(), y, egui::Stroke::new(1.0, pal.row_line));
}

/// 路径 / 命令行等宽代码卡片（bg_subtle + 1px border + 圆角 6px + 点击复制）。
fn detail_code_card(
    ui: &mut egui::Ui,
    title: &str,
    content: Option<&str>,
    cmdline_status: Option<CmdlineStatus>,
    hint: &str,
    pal: &Palette,
) {
    let text = content.filter(|s| !s.is_empty()).unwrap_or("-");
    egui::Frame::new()
        .fill(pal.bg_subtle)
        .stroke(egui::Stroke::new(1.0, pal.border))
        .corner_radius(egui::CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 5.0;
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(title)
                            .font(crate::design::fonts::caption())
                            .strong()
                            .color(pal.fg_secondary),
                    );
                    if let Some(st) = cmdline_status {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            cmdline_status_badge(ui, pal, st);
                        });
                    }
                });
                let resp = ui.add(
                    egui::Label::new(
                        egui::RichText::new(text)
                            .font(crate::design::fonts::mono_caption())
                            .color(if text == "-" { pal.fg_tertiary } else { pal.fg_primary }),
                    )
                    .wrap()
                    .sense(egui::Sense::click()),
                );
                if resp.clicked() && text != "-" {
                    ui.ctx().copy_text(text.to_string());
                }
                if resp.hovered() && text != "-" {
                    resp.on_hover_text(hint).on_hover_cursor(egui::CursorIcon::PointingHand);
                }
            });
        });
}

fn proto_rank(p: Proto) -> u8 {
    match p {
        Proto::Tcp => 0,
        Proto::Udp => 1,
    }
}

fn fam_rank(f: Family) -> u8 {
    match f {
        Family::V4 => 0,
        Family::V6 => 1,
    }
}

fn write_csv(path: &std::path::Path, items: &[NetRow]) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::File::create(path)?;
    writeln!(f, "PID,Process,LocalAddr,RemoteAddr,State,Proto,Family,Path,Cmdline")?;
    for c in items {
        writeln!(
            f,
            "{},{},{},{},{},{},{},{},{}",
            c.pid,
            csv_escape(c.process_name.as_deref().unwrap_or("")),
            csv_escape(&format!("{}:{}", c.local_addr, c.local_port)),
            csv_escape(&format!("{}:{}", c.remote_addr, c.remote_port)),
            csv_escape(c.state.as_str()),
            csv_escape(&c.d_proto),
            csv_escape(&c.d_family),
            csv_escape(c.process_path.as_deref().unwrap_or("")),
            csv_escape(c.process_cmdline.as_deref().unwrap_or("")),
        )?;
    }
    Ok(())
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}
