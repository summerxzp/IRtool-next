//! 进程监控页（Process）—— P6-4 范式页迁移。
//!
//! 严格遵循 P5（`network.rs`）/ P6-2（`sysmon.rs`）/ P6-3（`autoruns.rs`）定稿范式：
//! - 数据层：`snapshot` 与预格式化 `rows: Vec<ProcessRow>` 1:1 平行维护，
//!   持久单通道 `(async_tx, async_rx)` + `detail_req_pid` 彻底消除旧版刷新/详情通道互相覆盖的竞态；
//! - 列表视图：`design::table::TableShell`（`schema = "process"`，5 列对齐 React `columns.tsx`，
//!   列宽/密度/排序持久化至 `ui-state.json`，行闭包 `paint_row` 零分配）；
//! - 树视图：扁平化可见节点 `flat_tree: Vec<FlatTreeRow>` + `ScrollArea::show_rows` 虚拟化渲染，
//!   矢量展开箭头 + 孤儿左缘警示条，彻底告别每帧递归 clone 与 Unicode 符号 tofu；
//! - 详情面板：`DetailDock::Right` / `Bottom` 切换，5 Tab 关联（进程链 / 网络 / 日志 / 持久化 / 浏览器取证），
//!   并支持跨页直跳。

use std::cell::Cell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::mpsc;
use std::time::Instant;

use eframe::egui;
use irtool_autoruns::AutorunItem;
use irtool_net_monitor::NetConn;
use irtool_process::{ProcessChain, ProcessEntry, ProcessNode, ProcessSnapshot};
use irtool_service::context::AppContext;
use irtool_service::services::process::ProcessService;
use irtool_service::types::{ConnState, SysmonEvent, SysmonEventType};
use rust_i18n::t;

use crate::design::icon::{self, Icon};
use crate::design::table::{self, RowCtx, TableColumn, TableDensity, TableShell};
use crate::design::tokens::{Palette, RoleColors};
use crate::design::{fonts, theme as dtheme, widgets};
use crate::icon_cache::IconCache;
use crate::pages::network::DetailDock;
use crate::theme;
use crate::widgets::banner;

// ── 枚举 ──────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ViewMode {
    List,
    Tree,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FilterMode {
    All,
    Suspicious,
}

impl FilterMode {
    const ALL: [Self; 2] = [Self::All, Self::Suspicious];

    fn idx(self) -> usize {
        match self {
            Self::All => 0,
            Self::Suspicious => 1,
        }
    }

    fn from_idx(i: usize) -> Self {
        Self::ALL.get(i).copied().unwrap_or(Self::All)
    }

    fn label_key(self) -> &'static str {
        match self {
            Self::All => "process.toolbar.filter.all",
            Self::Suspicious => "process.toolbar.filter.suspicious",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DetailTab {
    Chain,
    Network,
    Sysmon,
    Autoruns,
    Browser,
}

/// 跨页跳转请求（由 `app.rs` 消费并切页带入筛选条件）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProcessNavTarget {
    Network(u32),
    Sysmon(u32),
    Autoruns(String),
    BrowserForensics,
}

const AUTO_INTERVALS: [(u64, &str); 4] = [(1000, "1s"), (2000, "2s"), (5000, "5s"), (10000, "10s")];

// ── 预格式化行缓存（热路径零分配）───────────────────────────

struct ProcessRow {
    pid: u32,
    ppid: u32,
    is_suspicious: bool,
    has_exe: bool,
    d_pid: String,
    d_ppid: String,
    d_name: String,
    d_name_lower: String,
    d_exe: String,
    d_exe_lower: String,
    d_reason: String,
    search_blob: String,
}

impl ProcessRow {
    fn from_entry(e: &ProcessEntry) -> Self {
        let d_pid = e.pid.to_string();
        let d_ppid = e.ppid.to_string();
        let d_name = e.name.clone();
        let d_name_lower = e.name.to_lowercase();
        let d_exe = e.exe.clone().unwrap_or_default();
        let d_exe_lower = d_exe.to_lowercase();
        let d_reason = e.suspicious_reason.clone().unwrap_or_default();
        let search_blob = format!("{} {} {} {}", d_pid, d_name_lower, d_exe_lower, d_reason.to_lowercase());
        Self {
            pid: e.pid,
            ppid: e.ppid,
            is_suspicious: e.is_suspicious,
            has_exe: !d_exe.is_empty(),
            d_pid,
            d_ppid,
            d_name,
            d_name_lower,
            d_exe,
            d_exe_lower,
            d_reason,
            search_blob,
        }
    }
}

/// 树视图扁平化可见节点（虚拟滚动 `ScrollArea::show_rows` 直接索引）。
struct FlatTreeRow {
    row_idx: usize,
    depth: usize,
    has_children: bool,
    is_expanded: bool,
    is_orphan: bool,
}

/// 持久异步通道消息（附带 `pid` 防切换选中时的竞态覆写）。
enum AsyncMsg {
    Snapshot(ProcessSnapshot),
    Chain { pid: u32, chain: ProcessChain },
    Network { pid: u32, conns: Vec<NetConn> },
    Autoruns { pid: u32, items: Vec<AutorunItem> },
    Error { snapshot_failed: bool, message: String },
}

// ── 表格列定义（对齐 React columns.tsx）──────────────────────

fn columns_def() -> Vec<TableColumn> {
    vec![
        TableColumn {
            id: "pid",
            title_key: "process.table.pid",
            width: 74.0,
            min_width: 56.0,
            max_width: 120.0,
        },
        TableColumn {
            id: "ppid",
            title_key: "process.table.ppid",
            width: 74.0,
            min_width: 56.0,
            max_width: 120.0,
        },
        TableColumn {
            id: "name",
            title_key: "process.table.name",
            width: 190.0,
            min_width: 110.0,
            max_width: 380.0,
        },
        TableColumn {
            id: "exe",
            title_key: "process.table.path",
            width: 380.0,
            min_width: 140.0,
            max_width: 760.0,
        },
        TableColumn {
            id: "suspicious",
            title_key: "process.table.suspicious",
            width: 92.0,
            min_width: 68.0,
            max_width: 160.0,
        },
    ]
}

// ── ProcessPageState ──────────────────────────────────────

pub struct ProcessPageState {
    // 数据层（snapshot.processes 与 rows 1:1 平行维护）
    pub snapshot: Option<ProcessSnapshot>,
    rows: Vec<ProcessRow>,
    snapshot_time_str: String,
    suspicious_total: usize,
    pub last_error: Option<String>,

    // 过滤 / 视图 / 下拉互斥槽（0=自动刷新间隔, 1=筛选）
    pub search: String,
    pub filter: FilterMode,
    pub view_mode: ViewMode,
    open_menu: Option<u8>,

    // 列表视图（TableShell + view 索引缓存）
    shell: TableShell,
    view: Vec<usize>,
    view_dirty: bool,

    // 树视图（扁平可见节点缓存 + 展开集合）
    pub expanded_pids: HashSet<u32>,
    parent_pids: HashSet<u32>,
    flat_tree: Vec<FlatTreeRow>,
    tree_dirty: bool,
    initial_expand_done: bool,

    // 选中 / 详情面板（支持右/底 DetailDock 切换）
    pub selected_pid: Option<u32>,
    sel_store_idx: Option<usize>,
    pub detail_visible: bool,
    pub detail_dock: DetailDock,
    pub active_tab: DetailTab,

    // 详情异步关联数据
    pub chain: Option<ProcessChain>,
    pub chain_loading: bool,
    pub network_conns: Vec<NetConn>,
    pub network_loading: bool,
    pub autoruns_items: Vec<AutorunItem>,
    pub autoruns_loading: bool,

    // 自动刷新
    pub auto_refresh_ms: u64,
    last_refresh: Option<Instant>,
    pub refreshing: bool,

    // 持久异步通道
    async_tx: mpsc::Sender<AsyncMsg>,
    async_rx: mpsc::Receiver<AsyncMsg>,

    // 跨页跳转请求
    pending_nav: Option<ProcessNavTarget>,

    // 可执行文件图标缓存
    icon_cache: IconCache,
    icons_need_preload: bool,
}

impl Default for ProcessPageState {
    fn default() -> Self {
        let (async_tx, async_rx) = mpsc::channel();
        let shell = TableShell::new_with_schema("process", 1, columns_def());
        Self {
            snapshot: None,
            rows: Vec::new(),
            snapshot_time_str: String::new(),
            suspicious_total: 0,
            last_error: None,
            search: String::new(),
            filter: FilterMode::All,
            view_mode: ViewMode::Tree,
            open_menu: None,
            shell,
            view: Vec::new(),
            view_dirty: true,
            expanded_pids: HashSet::new(),
            parent_pids: HashSet::new(),
            flat_tree: Vec::new(),
            tree_dirty: true,
            initial_expand_done: false,
            selected_pid: None,
            sel_store_idx: None,
            detail_visible: false,
            detail_dock: DetailDock::Right,
            active_tab: DetailTab::Chain,
            chain: None,
            chain_loading: false,
            network_conns: Vec::new(),
            network_loading: false,
            autoruns_items: Vec::new(),
            autoruns_loading: false,
            auto_refresh_ms: 0,
            last_refresh: None,
            refreshing: false,
            async_tx,
            async_rx,
            pending_nav: None,
            icon_cache: IconCache::default(),
            icons_need_preload: false,
        }
    }
}

impl ProcessPageState {
    // ── 持久化（列宽 / 密度 / 排序）────────────────────────────

    pub fn load_table_state(&mut self, config_dir: &Path) {
        self.shell.load_table_state(config_dir);
    }

    pub fn save_table_state(&self, config_dir: &Path) {
        self.shell.save_table_state(config_dir);
    }

    /// 从其他页面（如 Autoruns「查看运行状态」）跳入并设置搜索词。
    pub fn set_search(&mut self, query: String) {
        self.search = query;
        self.view_dirty = true;
        self.tree_dirty = true;
    }

    /// 供 `app.rs` 消费跨页跳转请求。
    pub fn take_nav_request(&mut self) -> Option<ProcessNavTarget> {
        self.pending_nav.take()
    }

    /// 全量替换进程快照并重建预格式化缓存（亦供 kittest 喂入样本）。
    pub fn apply_snapshot(&mut self, snap: ProcessSnapshot) {
        self.snapshot_time_str = theme::fmt_time(snap.timestamp);
        self.rows = snap.processes.iter().map(ProcessRow::from_entry).collect();
        self.suspicious_total = self.rows.iter().filter(|r| r.is_suspicious).count();
        self.snapshot = Some(snap);
        self.refreshing = false;
        self.icons_need_preload = true;
        self.reconcile_selection();
        self.view_dirty = true;
        self.tree_dirty = true;

        // 首次拿到快照时默认展开父节点，便于一眼浏览进程层级
        if !self.initial_expand_done {
            self.initial_expand_done = true;
            self.rebuild_view();
            self.rebuild_tree_and_parents(true);
        }
    }

    // ── 异步数据拉取 ──────────────────────────────────────────

    pub fn trigger_refresh(&mut self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        if self.refreshing {
            return;
        }
        self.refreshing = true;
        let tx = self.async_tx.clone();
        let svc_ctx = ctx.clone();
        rt.spawn(async move {
            let svc = ProcessService { ctx: &svc_ctx };
            match svc.snapshot().await {
                Ok(snap) => {
                    let _ = tx.send(AsyncMsg::Snapshot(snap));
                }
                Err(e) => {
                    let _ = tx.send(AsyncMsg::Error {
                        snapshot_failed: true,
                        message: e.to_string(),
                    });
                }
            }
        });
    }

    fn trigger_detail_fetch(&mut self, pid: u32, exe: Option<&str>, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        self.chain = None;
        self.chain_loading = true;
        self.network_conns.clear();
        self.network_loading = true;
        self.autoruns_items.clear();
        self.autoruns_loading = true;

        let tx1 = self.async_tx.clone();
        let svc_ctx = ctx.clone();
        rt.spawn(async move {
            let svc = ProcessService { ctx: &svc_ctx };
            match svc.chain(pid).await {
                Ok(chain) => {
                    let _ = tx1.send(AsyncMsg::Chain { pid, chain });
                }
                Err(e) => {
                    let _ = tx1.send(AsyncMsg::Error {
                        snapshot_failed: false,
                        message: e.to_string(),
                    });
                }
            }
        });

        let tx2 = self.async_tx.clone();
        let net_history = ctx.net_history.clone();
        rt.spawn_blocking(move || {
            let conns = net_history.query_by_pid(pid);
            let _ = tx2.send(AsyncMsg::Network { pid, conns });
        });

        if let Some(exe_path) = exe.filter(|s| !s.is_empty()).map(str::to_string) {
            let tx3 = self.async_tx.clone();
            let autoruns_store = ctx.autoruns_store.clone();
            rt.spawn_blocking(move || {
                let items = autoruns_store.query_by_path(&exe_path);
                let _ = tx3.send(AsyncMsg::Autoruns { pid, items });
            });
        } else {
            self.autoruns_loading = false;
        }
    }

    fn select_pid(&mut self, pid: Option<u32>, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        match pid {
            None => {
                self.selected_pid = None;
                self.sel_store_idx = None;
                self.detail_visible = false;
                self.shell.selected = None;
            }
            Some(p) => {
                let idx = self.rows.iter().position(|r| r.pid == p);
                self.selected_pid = Some(p);
                self.sel_store_idx = idx;
                self.detail_visible = idx.is_some();
                if let Some(si) = idx {
                    let is_browser = browser_display_name(&self.rows[si].d_name).is_some();
                    if self.active_tab == DetailTab::Browser && !is_browser {
                        self.active_tab = DetailTab::Chain;
                    }
                    let exe = if self.rows[si].has_exe {
                        Some(self.rows[si].d_exe.clone())
                    } else {
                        None
                    };
                    self.trigger_detail_fetch(p, exe.as_deref(), ctx, rt);
                }
            }
        }
    }

    fn poll_async(&mut self) {
        while let Ok(msg) = self.async_rx.try_recv() {
            match msg {
                AsyncMsg::Snapshot(snap) => {
                    self.apply_snapshot(snap);
                }
                AsyncMsg::Chain { pid, chain } => {
                    if self.selected_pid == Some(pid) {
                        self.chain = Some(chain);
                        self.chain_loading = false;
                    }
                }
                AsyncMsg::Network { pid, conns } => {
                    if self.selected_pid == Some(pid) {
                        self.network_conns = conns;
                        self.network_loading = false;
                    }
                }
                AsyncMsg::Autoruns { pid, items } => {
                    if self.selected_pid == Some(pid) {
                        self.autoruns_items = items;
                        self.autoruns_loading = false;
                    }
                }
                AsyncMsg::Error {
                    snapshot_failed,
                    message,
                } => {
                    if snapshot_failed {
                        self.refreshing = false;
                    } else {
                        self.chain_loading = false;
                    }
                    self.last_error = Some(message);
                }
            }
        }
    }

    fn check_auto_refresh(&mut self, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        if self.auto_refresh_ms == 0 {
            return;
        }
        let should = match self.last_refresh {
            None => true,
            Some(t) => t.elapsed().as_millis() as u64 >= self.auto_refresh_ms,
        };
        if should && !self.refreshing {
            self.last_refresh = Some(Instant::now());
            self.trigger_refresh(ctx, rt);
        }
    }

    fn reconcile_selection(&mut self) {
        if let Some(pid) = self.selected_pid {
            if let Some(idx) = self.rows.iter().position(|r| r.pid == pid) {
                self.sel_store_idx = Some(idx);
            } else {
                self.sel_store_idx = None;
                self.selected_pid = None;
                self.detail_visible = false;
                self.shell.selected = None;
            }
        } else {
            self.sel_store_idx = None;
        }
    }

    fn rebuild_view(&mut self) {
        let q = self.search.trim().to_lowercase();
        let mut out: Vec<usize> = self
            .rows
            .iter()
            .enumerate()
            .filter(|(_, r)| match self.filter {
                FilterMode::All => true,
                FilterMode::Suspicious => r.is_suspicious,
            })
            .filter(|(_, r)| q.is_empty() || r.search_blob.contains(&q))
            .map(|(i, _)| i)
            .collect();

        let rows = &self.rows;
        match self.shell.sort {
            Some((col_id, asc)) => {
                out.sort_by(|&a, &b| {
                    let ra = &rows[a];
                    let rb = &rows[b];
                    let ord = match col_id {
                        "pid" => ra.pid.cmp(&rb.pid),
                        "ppid" => ra.ppid.cmp(&rb.ppid),
                        "name" => ra.d_name_lower.cmp(&rb.d_name_lower),
                        "exe" => ra.d_exe_lower.cmp(&rb.d_exe_lower),
                        "suspicious" => rb.is_suspicious.cmp(&ra.is_suspicious).then_with(|| ra.pid.cmp(&rb.pid)),
                        _ => ra.pid.cmp(&rb.pid),
                    };
                    if asc { ord } else { ord.reverse() }
                });
            }
            None => {
                // 默认排序对齐 React：可疑优先，其次 PID 升序
                out.sort_by(|&a, &b| {
                    let ra = &rows[a];
                    let rb = &rows[b];
                    rb.is_suspicious
                        .cmp(&ra.is_suspicious)
                        .then_with(|| ra.pid.cmp(&rb.pid))
                });
            }
        }

        self.shell.selected = self
            .selected_pid
            .and_then(|pid| out.iter().position(|&si| self.rows[si].pid == pid));
        self.view = out;
        self.view_dirty = false;
    }

    /// 基于当前筛选视图 `self.view` 构建父子映射并扁平化可见树节点。
    fn rebuild_tree_and_parents(&mut self, expand_all_now: bool) {
        let mut pid_to_row: HashMap<u32, usize> = HashMap::with_capacity(self.view.len());
        for &si in &self.view {
            pid_to_row.insert(self.rows[si].pid, si);
        }

        let mut children_map: HashMap<u32, Vec<usize>> = HashMap::new();
        let mut child_pids: HashSet<u32> = HashSet::new();
        for &si in &self.view {
            let r = &self.rows[si];
            if r.ppid != r.pid && pid_to_row.contains_key(&r.ppid) {
                children_map.entry(r.ppid).or_default().push(si);
                child_pids.insert(r.pid);
            }
        }

        // 子节点按可疑优先、PID 升序排列
        let rows = &self.rows;
        for list in children_map.values_mut() {
            list.sort_by(|&a, &b| {
                rows[b]
                    .is_suspicious
                    .cmp(&rows[a].is_suspicious)
                    .then_with(|| rows[a].pid.cmp(&rows[b].pid))
            });
        }

        let mut roots: Vec<usize> = self
            .view
            .iter()
            .copied()
            .filter(|&si| !child_pids.contains(&rows[si].pid))
            .collect();
        roots.sort_by(|&a, &b| {
            rows[b]
                .is_suspicious
                .cmp(&rows[a].is_suspicious)
                .then_with(|| rows[a].pid.cmp(&rows[b].pid))
        });

        self.parent_pids = children_map.keys().copied().collect();
        if expand_all_now {
            self.expanded_pids = self.parent_pids.clone();
        }

        let mut flat = Vec::with_capacity(self.view.len());
        let mut visited: HashSet<u32> = HashSet::with_capacity(self.view.len());

        #[allow(clippy::too_many_arguments)]
        fn push_subtree(
            si: usize,
            depth: usize,
            is_orphan: bool,
            rows: &[ProcessRow],
            children_map: &HashMap<u32, Vec<usize>>,
            expanded: &HashSet<u32>,
            visited: &mut HashSet<u32>,
            out: &mut Vec<FlatTreeRow>,
        ) {
            let pid = rows[si].pid;
            if !visited.insert(pid) {
                return; // 防异常数据环路
            }
            let children = children_map.get(&pid);
            let has_children = children.is_some_and(|c| !c.is_empty());
            let is_expanded = has_children && expanded.contains(&pid);
            out.push(FlatTreeRow {
                row_idx: si,
                depth,
                has_children,
                is_expanded,
                is_orphan,
            });
            if is_expanded {
                if let Some(kids) = children {
                    for &csi in kids {
                        push_subtree(csi, depth + 1, false, rows, children_map, expanded, visited, out);
                    }
                }
            }
        }

        for rsi in roots {
            let ppid = self.rows[rsi].ppid;
            let is_orphan = ppid != 0 && ppid != 4;
            push_subtree(
                rsi,
                0,
                is_orphan,
                &self.rows,
                &children_map,
                &self.expanded_pids,
                &mut visited,
                &mut flat,
            );
        }

        self.flat_tree = flat;
        self.tree_dirty = false;
    }

    // ── 主渲染入口 ──────────────────────────────────────────

    pub fn render(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &AppContext,
        rt: &tokio::runtime::Handle,
        _sysmon_events: &VecDeque<SysmonEvent>,
    ) {
        let pal = dtheme::palette();

        // 0. 排空异步通道 + 自动刷新检查
        self.poll_async();
        self.check_auto_refresh(ctx, rt);

        // 1. 图标按需预加载与主线程纹理上传
        if self.icons_need_preload {
            self.icons_need_preload = false;
            let paths: Vec<String> = self
                .rows
                .iter()
                .filter(|r| r.has_exe)
                .map(|r| r.d_exe.clone())
                .collect();
            self.icon_cache.preload(rt, paths);
        }
        self.icon_cache.poll(ui.ctx());

        if self.view_dirty {
            self.rebuild_view();
            self.tree_dirty = true;
        }
        if self.view_mode == ViewMode::Tree && self.tree_dirty {
            self.rebuild_tree_and_parents(false);
        }

        ui.spacing_mut().item_spacing.y = 0.0;
        // 2. 工具栏（Design v2 对称上下 8px 内边距 + 1px 底线）
        widgets::toolbar_bar(ui, &pal, |ui| {
            self.render_toolbar(ui, ctx, rt, &pal);
        });

        // 3. 错误横幅
        if let Some(ref err) = self.last_error {
            let err_copy = err.clone();
            if banner::error_banner(ui, &err_copy) {
                self.last_error = None;
            }
        }

        // 4. 主内容区（列表 / 树 / 空态）
        if self.snapshot.is_none() {
            render_empty_state(
                ui,
                &pal,
                Icon::Cpu,
                t!("process.table.waiting-title").as_ref(),
                t!("process.table.waiting-hint").as_ref(),
                true,
            );
        } else if self.view.is_empty() {
            render_empty_state(
                ui,
                &pal,
                Icon::Search,
                t!("process.table.no-match-title").as_ref(),
                t!("process.table.no-match-hint").as_ref(),
                false,
            );
        } else {
            match self.view_mode {
                ViewMode::List => self.render_table(ui, ctx, rt),
                ViewMode::Tree => self.render_tree(ui, ctx, rt, &pal),
            }
        }
    }

    // ── 工具栏 ──────────────────────────────────────────────

    fn render_toolbar(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle, pal: &Palette) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;

            // 1. 刷新（主色胶囊）
            let refresh_lbl = if self.refreshing {
                t!("process.toolbar.refreshing")
            } else {
                t!("process.toolbar.refresh")
            };
            if widgets::flat_button(
                ui,
                Some(Icon::Refresh),
                refresh_lbl.as_ref(),
                pal.accent,
                pal.accent_hover(),
                pal.on_accent,
                None,
                !self.refreshing,
            )
            .clicked()
                && !self.refreshing
            {
                self.trigger_refresh(ctx, rt);
            }

            // 2. 自动刷新 Play/Pause + 间隔下拉（互斥槽 0）
            let is_auto = self.auto_refresh_ms > 0;
            let (auto_ic, auto_lbl, auto_rest, auto_fg) = if is_auto {
                (Icon::Pause, t!("process.toolbar.pause"), pal.selected.bg, pal.accent)
            } else {
                (Icon::Play, t!("process.toolbar.auto"), pal.bg_elev1, pal.fg_primary)
            };
            if widgets::flat_button(
                ui,
                Some(auto_ic),
                auto_lbl.as_ref(),
                auto_rest,
                pal.hover,
                auto_fg,
                Some(pal.border),
                true,
            )
            .clicked()
            {
                if is_auto {
                    self.auto_refresh_ms = 0;
                    self.last_refresh = None;
                } else {
                    self.auto_refresh_ms = 2000;
                    self.last_refresh = Some(Instant::now());
                }
            }

            if self.auto_refresh_ms > 0 {
                let labels: [&str; 4] = [
                    AUTO_INTERVALS[0].1,
                    AUTO_INTERVALS[1].1,
                    AUTO_INTERVALS[2].1,
                    AUTO_INTERVALS[3].1,
                ];
                let cur = AUTO_INTERVALS
                    .iter()
                    .position(|(ms, _)| *ms == self.auto_refresh_ms)
                    .unwrap_or(1);
                if let Some(next_i) = widgets::dropdown(
                    ui,
                    "process_interval_dd",
                    0,
                    &mut self.open_menu,
                    &labels,
                    cur,
                    66.0,
                    pal,
                ) {
                    self.auto_refresh_ms = AUTO_INTERVALS[next_i].0;
                }
            }

            widgets::vsep(ui, pal);

            // 3. 视图切换（列表 / 树）
            let list_active = self.view_mode == ViewMode::List;
            let (l_rest, l_fg) = if list_active {
                (pal.selected.bg, pal.accent)
            } else {
                (pal.bg_elev1, pal.fg_secondary)
            };
            if widgets::flat_button(
                ui,
                None,
                t!("process.toolbar.view.list").as_ref(),
                l_rest,
                pal.hover,
                l_fg,
                Some(pal.border),
                true,
            )
            .clicked()
            {
                self.view_mode = ViewMode::List;
            }

            let tree_active = self.view_mode == ViewMode::Tree;
            let (t_rest, t_fg) = if tree_active {
                (pal.selected.bg, pal.accent)
            } else {
                (pal.bg_elev1, pal.fg_secondary)
            };
            if widgets::flat_button(
                ui,
                None,
                t!("process.toolbar.view.tree").as_ref(),
                t_rest,
                pal.hover,
                t_fg,
                Some(pal.border),
                true,
            )
            .clicked()
            {
                self.view_mode = ViewMode::Tree;
                self.tree_dirty = true;
            }

            // 4. 树视图：展开全部 / 收起全部
            if self.view_mode == ViewMode::Tree {
                let all_expanded =
                    !self.parent_pids.is_empty() && self.parent_pids.iter().all(|p| self.expanded_pids.contains(p));
                let lbl = if all_expanded {
                    t!("process.toolbar.collapse-all")
                } else {
                    t!("process.toolbar.expand-all")
                };
                if widgets::flat_button(
                    ui,
                    None,
                    lbl.as_ref(),
                    pal.bg_elev1,
                    pal.hover,
                    pal.fg_primary,
                    Some(pal.border),
                    !self.parent_pids.is_empty(),
                )
                .clicked()
                    && !self.parent_pids.is_empty()
                {
                    if all_expanded {
                        self.expanded_pids.clear();
                    } else {
                        self.expanded_pids = self.parent_pids.clone();
                    }
                    self.tree_dirty = true;
                }
            }

            widgets::vsep(ui, pal);

            // 5. 筛选下拉（全部 / 可疑，互斥槽 1）
            let filter_labels: Vec<String> = FilterMode::ALL
                .iter()
                .map(|f| t!(f.label_key()).to_string())
                .collect();
            if let Some(next_i) = widgets::dropdown(
                ui,
                "process_filter_dd",
                1,
                &mut self.open_menu,
                &filter_labels,
                self.filter.idx(),
                84.0,
                pal,
            ) {
                let next = FilterMode::from_idx(next_i);
                if next != self.filter {
                    self.filter = next;
                    self.view_dirty = true;
                    self.tree_dirty = true;
                }
            }

            // 6. 弹性搜索框（防右侧详情打开时挤压溢出）
            {
                let v = &mut ui.style_mut().visuals;
                v.extreme_bg_color = pal.bg_elev1;
                v.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, pal.border);
                v.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, pal.border_strong);
                v.widgets.active.bg_stroke = egui::Stroke::new(1.0, pal.accent);
            }
            let placeholder = t!("process.toolbar.search-placeholder");
            let right_reserve = 96.0;
            let search_w = (ui.available_width() - right_reserve).clamp(96.0, 260.0);
            let search_resp = ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .desired_width(search_w)
                    .hint_text(placeholder.as_ref()),
            );
            if search_resp.changed() {
                self.view_dirty = true;
                self.tree_dirty = true;
            }
            if !self.search.is_empty()
                && widgets::icon_button(ui, Icon::X, t!("common.clear").as_ref(), false, pal).clicked()
            {
                self.search.clear();
                self.view_dirty = true;
                self.tree_dirty = true;
            }

            // 7. 密度切换（持久化）
            let density_label = t!(self.shell.density.title_key());
            let density_tip = t!("design.table.density");
            let density_resp = widgets::flat_button(
                ui,
                None,
                density_label.as_ref(),
                pal.bg_elev1,
                pal.hover,
                pal.fg_primary,
                Some(pal.border),
                true,
            );
            if density_resp.clicked() {
                self.shell.density = match self.shell.density {
                    TableDensity::Compact => TableDensity::Standard,
                    TableDensity::Standard => TableDensity::Compact,
                };
                self.shell.save_table_state(&ctx.app_dirs.config_dir());
            }
            density_resp.on_hover_text(density_tip.as_ref());
        });
    }

    // ── 列表视图（TableShell 零分配热路径）──────────────────────

    fn render_table(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle) {
        let pal = dtheme::palette();
        let config_dir = ctx.app_dirs.config_dir();
        let susp_badge = t!("process.table.suspicious");

        let ProcessPageState {
            rows,
            view,
            shell,
            selected_pid,
            view_dirty,
            icon_cache,
            ..
        } = self;

        let menu_action = Cell::new(MenuAction::None);

        let out = shell.show(
            ui,
            view.len(),
            |row, rctx| {
                paint_row(row, rctx, rows, view, *selected_pid, icon_cache, susp_badge.as_ref(), &pal);
            },
            |menu_ui, vidx| build_context_menu(menu_ui, rows, view, vidx, &menu_action),
        );

        let mut next_select: Option<Option<u32>> = None;

        if let Some(vi) = out.clicked.or(out.activated) {
            let pid = rows[view[vi]].pid;
            if *selected_pid == Some(pid) {
                next_select = Some(None);
            } else {
                next_select = Some(Some(pid));
            }
        }

        if let Some(vi) = out.secondary_clicked {
            let pid = rows[view[vi]].pid;
            if *selected_pid != Some(pid) {
                next_select = Some(Some(pid));
            }
        }

        if out.sort_changed {
            *view_dirty = true;
        }
        if out.persist_dirty || out.sort_changed {
            shell.save_table_state(&config_dir);
        }

        if let Some(sel) = next_select {
            self.select_pid(sel, ctx, rt);
        }

        // 执行右键菜单动作
        match menu_action.get() {
            MenuAction::None => {}
            MenuAction::CopyPid => {
                if let Some(si) = self.sel_store_idx {
                    ui.ctx().copy_text(self.rows[si].d_pid.clone());
                }
            }
            MenuAction::CopyName => {
                if let Some(si) = self.sel_store_idx {
                    ui.ctx().copy_text(self.rows[si].d_name.clone());
                }
            }
            MenuAction::CopyPath => {
                if let Some(si) = self.sel_store_idx {
                    if self.rows[si].has_exe {
                        ui.ctx().copy_text(self.rows[si].d_exe.clone());
                    }
                }
            }
            MenuAction::ViewNetwork => {
                if let Some(pid) = self.selected_pid {
                    self.pending_nav = Some(ProcessNavTarget::Network(pid));
                }
            }
            MenuAction::ViewAutoruns => {
                if let Some(si) = self.sel_store_idx {
                    if self.rows[si].has_exe {
                        self.pending_nav = Some(ProcessNavTarget::Autoruns(self.rows[si].d_exe.clone()));
                    }
                }
            }
        }
    }

    // ── 树视图（扁平化 + 虚拟滚动）──────────────────────────────

    fn render_tree(&mut self, ui: &mut egui::Ui, ctx: &AppContext, rt: &tokio::runtime::Handle, pal: &Palette) {
        let row_h = self.shell.density.row_height();
        let sel_pid = self.selected_pid;
        let susp_badge = t!("process.table.suspicious");
        let orphan_tip = t!("process.chain.orphan-tip");

        let mut clicked_row: Option<(u32, bool)> = None;
        let mut toggle_only_pid: Option<u32> = None;

        egui::ScrollArea::vertical()
            .id_salt("process_tree_vscroll")
            .auto_shrink([false; 2])
            .show_rows(ui, row_h, self.flat_tree.len(), |ui, row_range| {
                ui.spacing_mut().item_spacing.y = 0.0;
                for idx in row_range {
                    let node = &self.flat_tree[idx];
                    let row = &self.rows[node.row_idx];
                    let is_sel = sel_pid == Some(row.pid);

                    let avail_w = ui.available_width();
                    let (rect, resp) = ui.allocate_exact_size(egui::vec2(avail_w, row_h), egui::Sense::click());

                    // 行底色（物理像素对齐）
                    let bg = if is_sel {
                        Some(pal.selected.bg)
                    } else if row.is_suspicious {
                        Some(pal.warning.bg)
                    } else if resp.hovered() {
                        Some(pal.hover)
                    } else {
                        None
                    };
                    if let Some(c) = bg {
                        ui.painter().rect_filled(rect, 0.0, c);
                    }

                    // 孤儿进程左缘 2px warning 指示条（对齐 React border-l-2 border-warning）
                    if node.is_orphan {
                        let strip = egui::Rect::from_min_size(rect.min, egui::vec2(2.0, rect.height()));
                        ui.painter().rect_filled(strip, 0.0, pal.warning.fg);
                    }

                    // 在行矩形内绘制内容
                    let indent = node.depth as f32 * 18.0 + 10.0;
                    let cy = rect.center().y;
                    let mut x = rect.left() + indent;

                    // 展开/收起矢量箭头（14×14 热区，单独点击只折叠不取消选中）
                    let chevron_rect = egui::Rect::from_center_size(egui::pos2(x + 7.0, cy), egui::vec2(16.0, row_h));
                    if node.has_children {
                        paint_tree_chevron(ui.painter(), chevron_rect.center(), node.is_expanded, pal.fg_tertiary);
                    }
                    x += 18.0;

                    // 图标（15px）
                    let icon_rect = egui::Rect::from_center_size(egui::pos2(x + 7.5, cy), egui::vec2(15.0, 15.0));
                    if let Some(tex) = row.has_exe.then(|| self.icon_cache.get(&row.d_exe)).flatten() {
                        let uv = egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0));
                        ui.painter().image(tex.id(), icon_rect, uv, egui::Color32::WHITE);
                    } else {
                        ui.painter().rect_filled(icon_rect, 2.0, pal.bg_elev2);
                    }
                    x += 20.0;

                    // PID（等宽次级）
                    let pid_galley = ui
                        .painter()
                        .layout_no_wrap(row.d_pid.clone(), fonts::mono_table(), pal.fg_tertiary);
                    let pid_w = pid_galley.size().x.max(40.0);
                    ui.painter()
                        .galley(egui::pos2(x, cy - pid_galley.size().y / 2.0), pid_galley, pal.fg_tertiary);
                    x += pid_w + 8.0;

                    // 进程名
                    let name_col = if row.is_suspicious {
                        pal.warning.fg
                    } else if is_sel {
                        pal.accent
                    } else {
                        pal.fg_primary
                    };
                    let name_galley = ui
                        .painter()
                        .layout_no_wrap(row.d_name.clone(), fonts::table(), name_col);
                    let name_w = name_galley.size().x;
                    ui.painter()
                        .galley(egui::pos2(x, cy - name_galley.size().y / 2.0), name_galley, name_col);
                    x += name_w + 8.0;

                    // 可疑软色徽章（无 Unicode tofu）
                    if row.is_suspicious {
                        let b_galley = ui.painter().layout_no_wrap(
                            susp_badge.as_ref().to_string(),
                            fonts::caption(),
                            pal.warning.fg,
                        );
                        let b_rect = egui::Rect::from_min_size(
                            egui::pos2(x, cy - 9.0),
                            egui::vec2(b_galley.size().x + 12.0, 18.0),
                        );
                        ui.painter().rect_filled(b_rect, 4.0, pal.warning.bg);
                        ui.painter().rect_stroke(
                            b_rect,
                            4.0,
                            egui::Stroke::new(1.0, pal.warning.border),
                            egui::StrokeKind::Inside,
                        );
                        ui.painter().galley(
                            egui::pos2(b_rect.left() + 6.0, cy - b_galley.size().y / 2.0),
                            b_galley,
                            pal.warning.fg,
                        );
                        x = b_rect.right() + 8.0;
                    }

                    // 右侧次级路径预览（空间足够时展示）
                    if row.has_exe && x + 60.0 < rect.right() {
                        let max_w = (rect.right() - x - 12.0).max(0.0);
                        let path_galley = ui.painter().layout(
                            row.d_exe.clone(),
                            fonts::mono_caption(),
                            pal.fg_tertiary,
                            max_w,
                        );
                        // 单行裁剪绘制
                        let clip = egui::Rect::from_min_max(
                            egui::pos2(x, rect.top()),
                            egui::pos2(rect.right() - 8.0, rect.bottom()),
                        );
                        ui.painter().with_clip_rect(clip).galley(
                            egui::pos2(x, cy - path_galley.size().y / 2.0),
                            path_galley,
                            pal.fg_tertiary,
                        );
                    }

                    // 无障碍 label（kittest / 读屏可按进程名点击）
                    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, &row.d_name));
                    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                    if resp.hovered() {
                        if !row.d_reason.is_empty() {
                            resp.clone().on_hover_ui(|h| {
                                h.label(egui::RichText::new(&row.d_reason).font(fonts::caption()).color(pal.warning.fg));
                            });
                        } else if node.is_orphan {
                            resp.clone().on_hover_ui(|h| {
                                h.label(egui::RichText::new(orphan_tip.as_ref()).font(fonts::caption()).color(pal.fg_secondary));
                            });
                        }
                    }

                    if resp.clicked() {
                        let hit_chevron = node.has_children
                            && resp
                                .interact_pointer_pos()
                                .is_some_and(|p| chevron_rect.contains(p));
                        if hit_chevron {
                            toggle_only_pid = Some(row.pid);
                        } else {
                            clicked_row = Some((row.pid, node.has_children));
                        }
                    }
                }
            });

        if let Some(pid) = toggle_only_pid {
            if !self.expanded_pids.remove(&pid) {
                self.expanded_pids.insert(pid);
            }
            self.tree_dirty = true;
        } else if let Some((pid, has_children)) = clicked_row {
            if sel_pid == Some(pid) {
                self.select_pid(None, ctx, rt);
            } else {
                self.select_pid(Some(pid), ctx, rt);
            }
            if has_children {
                if !self.expanded_pids.remove(&pid) {
                    self.expanded_pids.insert(pid);
                }
                self.tree_dirty = true;
            }
        }
    }

    // ── 底栏统计条 ───────────────────────────────────────────

    pub fn render_stats_bar(&self, ui: &mut egui::Ui) {
        let pal = dtheme::palette();
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 12.0;

            stat_kv(
                ui,
                t!("process.stats.current").as_ref(),
                &self.view.len().to_string(),
                pal.fg_primary,
                &pal,
            );
            stat_kv(
                ui,
                t!("process.stats.total").as_ref(),
                &self.rows.len().to_string(),
                pal.fg_primary,
                &pal,
            );
            if self.suspicious_total > 0 {
                stat_kv(
                    ui,
                    t!("process.stats.suspicious").as_ref(),
                    &self.suspicious_total.to_string(),
                    pal.warning.fg,
                    &pal,
                );
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if !self.snapshot_time_str.is_empty() {
                    let msg = t!("process.stats.snapshot", time = self.snapshot_time_str.as_str());
                    ui.label(
                        egui::RichText::new(msg.as_ref())
                            .font(fonts::caption())
                            .color(pal.fg_tertiary),
                    );
                }
            });
        });
    }

    // ── 详情面板（支持右/底 DetailDock 切换 + 5 关联 Tab）──────

    pub fn render_detail_panel(
        &mut self,
        ui: &mut egui::Ui,
        _ctx: &AppContext,
        _rt: &tokio::runtime::Handle,
        sysmon_events: &VecDeque<SysmonEvent>,
    ) {
        let pal = dtheme::palette();
        let Some(entry) = self
            .sel_store_idx
            .and_then(|i| self.snapshot.as_ref().and_then(|s| s.processes.get(i)))
            .cloned()
        else {
            self.detail_visible = false;
            return;
        };

        let browser_name = browser_display_name(&entry.name);
        let chain_count = self.chain.as_ref().map(|c| c.nodes.len()).unwrap_or(0);
        let net_count = self.network_conns.len();
        let sysmon_count = sysmon_events.iter().filter(|e| e.process_id == entry.pid).count();
        let autoruns_count = self.autoruns_items.len();

        let is_bottom = self.detail_dock == DetailDock::Bottom;
        let (dock_icon, dock_tip_key) = match self.detail_dock {
            DetailDock::Right => (Icon::PanelLeft, "process.toolbar.detail-bottom"),
            DetailDock::Bottom => (Icon::PanelLeftOpen, "process.toolbar.detail-right"),
        };
        let dock_tip = t!(dock_tip_key);
        let mut close_clicked = false;
        let mut toggle_dock = false;

        // 1. 固定 Header（bg_subtle + 底 1px 分隔线）
        widgets::detail_header_bar(ui, &pal, is_bottom, |ui| {
            if is_bottom {
                self.icon_cache.icon_or_placeholder(ui, entry.exe.as_deref(), 16.0);
                ui.label(
                    egui::RichText::new(&entry.name)
                        .font(fonts::section())
                        .strong()
                        .color(pal.fg_primary),
                );
                if entry.is_suspicious {
                    widgets::badge(
                        ui,
                        t!("process.table.suspicious").as_ref(),
                        pal.warning.fg,
                        pal.warning.bg,
                        pal.warning.border,
                    );
                }
                ui.label(
                    egui::RichText::new(format!("PID {} · PPID {}", entry.pid, entry.ppid))
                        .font(fonts::mono_caption())
                        .color(pal.fg_tertiary),
                );
                if !self.snapshot_time_str.is_empty() {
                    ui.label(
                        egui::RichText::new(&self.snapshot_time_str)
                            .font(fonts::mono_caption())
                            .color(pal.fg_tertiary),
                    );
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    if widgets::detail_header_icon_btn(ui, Icon::X, t!("common.close").as_ref(), &pal).clicked() {
                        close_clicked = true;
                    }
                    if widgets::detail_header_icon_btn(ui, dock_icon, dock_tip.as_ref(), &pal).clicked() {
                        toggle_dock = true;
                    }
                });
            } else {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 5.0;
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            if widgets::detail_header_icon_btn(ui, Icon::X, t!("common.close").as_ref(), &pal).clicked()
                            {
                                close_clicked = true;
                            }
                            if widgets::detail_header_icon_btn(ui, dock_icon, dock_tip.as_ref(), &pal).clicked() {
                                toggle_dock = true;
                            }
                            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                self.icon_cache.icon_or_placeholder(ui, entry.exe.as_deref(), 16.0);
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(&entry.name)
                                            .font(fonts::section())
                                            .strong()
                                            .color(pal.fg_primary),
                                    )
                                    .truncate(),
                                );
                                if entry.is_suspicious {
                                    widgets::badge(
                                        ui,
                                        t!("process.table.suspicious").as_ref(),
                                        pal.warning.fg,
                                        pal.warning.bg,
                                        pal.warning.border,
                                    );
                                }
                            });
                        });
                    });
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        ui.label(
                            egui::RichText::new(format!("PID {} · PPID {}", entry.pid, entry.ppid))
                                .font(fonts::mono_caption())
                                .color(pal.fg_tertiary),
                        );
                        if !self.snapshot_time_str.is_empty() {
                            ui.label(
                                egui::RichText::new("·")
                                    .font(fonts::caption())
                                    .color(pal.fg_tertiary),
                            );
                            ui.label(
                                egui::RichText::new(&self.snapshot_time_str)
                                    .font(fonts::mono_caption())
                                    .color(pal.fg_tertiary),
                            );
                        }
                    });
                });
            }
        });

        if close_clicked {
            self.detail_visible = false;
            self.selected_pid = None;
            self.sel_store_idx = None;
            self.shell.selected = None;
            return;
        }
        if toggle_dock {
            self.detail_dock = match self.detail_dock {
                DetailDock::Right => DetailDock::Bottom,
                DetailDock::Bottom => DetailDock::Right,
            };
        }

        // 2. 对称滚动正文
        egui::ScrollArea::vertical()
            .id_salt("process_detail_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(14, 12))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        if let Some(ref exe) = entry.exe {
                            if !exe.is_empty() {
                                widgets::detail_code_card(
                                    ui,
                                    t!("process.detail.path").as_ref(),
                                    Some(exe),
                                    t!("common.click-copy").as_ref(),
                                    &pal,
                                    |_| {},
                                );
                                ui.add_space(8.0);
                            }
                        }
                        if let Some(ref reason) = entry.suspicious_reason {
                            ui.label(
                                egui::RichText::new(t!("process.detail.suspicious-reason").as_ref())
                                    .font(fonts::caption())
                                    .color(pal.fg_tertiary),
                            );
                            ui.add_space(3.0);
                            widgets::badge(ui, reason, pal.warning.fg, pal.warning.bg, pal.warning.border);
                            ui.add_space(8.0);
                        }

                        // 5 Tab 栏（对齐 React ProcessDetail.tsx）
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                            if tab_pill(
                                ui,
                                t!("process.tabs.chain").as_ref(),
                                Some(chain_count),
                                self.active_tab == DetailTab::Chain,
                                &pal,
                            ) {
                                self.active_tab = DetailTab::Chain;
                            }
                            if tab_pill(
                                ui,
                                t!("process.tabs.network").as_ref(),
                                Some(net_count),
                                self.active_tab == DetailTab::Network,
                                &pal,
                            ) {
                                self.active_tab = DetailTab::Network;
                            }
                            if tab_pill(
                                ui,
                                t!("process.tabs.sysmon").as_ref(),
                                Some(sysmon_count),
                                self.active_tab == DetailTab::Sysmon,
                                &pal,
                            ) {
                                self.active_tab = DetailTab::Sysmon;
                            }
                            if tab_pill(
                                ui,
                                t!("process.tabs.autoruns").as_ref(),
                                Some(autoruns_count),
                                self.active_tab == DetailTab::Autoruns,
                                &pal,
                            ) {
                                self.active_tab = DetailTab::Autoruns;
                            }
                            if browser_name.is_some()
                                && tab_pill(
                                    ui,
                                    t!("process.tabs.browser").as_ref(),
                                    None,
                                    self.active_tab == DetailTab::Browser,
                                    &pal,
                                )
                            {
                                self.active_tab = DetailTab::Browser;
                            }
                        });

                        ui.add_space(8.0);
                        widgets::separator(ui, pal.border);
                        ui.add_space(8.0);

                        // Tab 内容区
                        match self.active_tab {
                            DetailTab::Chain => self.render_tab_chain(ui, &pal),
                            DetailTab::Network => self.render_tab_network(ui, entry.pid, &pal),
                            DetailTab::Sysmon => self.render_tab_sysmon(ui, entry.pid, sysmon_events, &pal),
                            DetailTab::Autoruns => self.render_tab_autoruns(ui, entry.exe.as_deref(), &pal),
                            DetailTab::Browser => self.render_tab_browser(ui, entry.pid, browser_name, &pal),
                        }
                    });
            });
    }

    fn render_tab_chain(&self, ui: &mut egui::Ui, pal: &Palette) {
        if self.chain_loading {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(
                    egui::RichText::new(t!("common.loading").as_ref())
                        .font(fonts::caption())
                        .color(pal.fg_tertiary),
                );
            });
            return;
        }
        let Some(ref chain) = self.chain else {
            ui.label(
                egui::RichText::new(t!("process.chain.empty").as_ref())
                    .font(fonts::table())
                    .color(pal.fg_tertiary),
            );
            return;
        };
        if chain.nodes.is_empty() {
            ui.label(
                egui::RichText::new(t!("process.chain.empty").as_ref())
                    .font(fonts::table())
                    .color(pal.fg_tertiary),
            );
            return;
        }

        // 倒序展示：root -> ... -> target
        let nodes: Vec<&ProcessNode> = chain.nodes.iter().rev().collect();
        for (i, node) in nodes.iter().enumerate() {
            let indent = i as f32 * 14.0;
            ui.horizontal(|ui| {
                ui.add_space(indent);
                self.icon_cache.icon_or_placeholder(ui, node.exe.as_deref(), 14.0);
                let name_col = if node.is_suspicious {
                    pal.warning.fg
                } else if node.is_target {
                    pal.accent
                } else {
                    pal.fg_primary
                };
                ui.label(
                    egui::RichText::new(format!("{} ({})", node.name, node.pid))
                        .font(fonts::table())
                        .strong()
                        .color(name_col),
                );
                if node.is_target {
                    widgets::badge(
                        ui,
                        t!("process.chain.target").as_ref(),
                        pal.info.fg,
                        pal.info.bg,
                        pal.info.border,
                    );
                }
                if node.is_suspicious {
                    widgets::badge(
                        ui,
                        t!("process.table.suspicious").as_ref(),
                        pal.warning.fg,
                        pal.warning.bg,
                        pal.warning.border,
                    );
                }
            });

            if node.exe.is_some() || node.cmdline.is_some() || node.create_time.is_some() {
                ui.horizontal(|ui| {
                    ui.add_space(indent + 16.0);
                    ui.vertical(|ui| {
                        detail_row(ui, t!("process.detail.path").as_ref(), node.exe.as_deref(), true, pal);
                        detail_row(ui, t!("process.detail.cmdline").as_ref(), node.cmdline.as_deref(), true, pal);
                        detail_row(
                            ui,
                            t!("process.detail.create-time").as_ref(),
                            node.create_time.as_deref(),
                            true,
                            pal,
                        );
                    });
                });
            }
            ui.add_space(4.0);
        }
    }

    fn render_tab_network(&mut self, ui: &mut egui::Ui, pid: u32, pal: &Palette) {
        if self.network_loading {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(
                    egui::RichText::new(t!("common.loading").as_ref())
                        .font(fonts::caption())
                        .color(pal.fg_tertiary),
                );
            });
        } else if self.network_conns.is_empty() {
            ui.label(
                egui::RichText::new(t!("process.association.no-network").as_ref())
                    .font(fonts::table())
                    .color(pal.fg_tertiary),
            );
        } else {
            for conn in &self.network_conns {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.label(
                        egui::RichText::new(format!("{:?}", conn.proto).to_uppercase())
                            .font(fonts::mono_caption())
                            .color(pal.fg_tertiary),
                    );
                    ui.label(
                        egui::RichText::new(format!(
                            "{} -> {}",
                            format_endpoint(&conn.local.addr, conn.local.port),
                            format_endpoint(&conn.remote.addr, conn.remote.port)
                        ))
                        .font(fonts::mono_caption())
                        .color(pal.fg_primary),
                    );
                    let r = conn_state_role(&conn.state, pal);
                    widgets::badge(ui, conn.state.as_str(), r.fg, r.bg, r.border);
                    ui.label(
                        egui::RichText::new(theme::fmt_time(conn.last_seen))
                            .font(fonts::mono_caption())
                            .color(pal.fg_tertiary),
                    );
                });
                ui.add_space(3.0);
            }
        }
        ui.add_space(8.0);
        if nav_link_button(ui, t!("process.association.view-network").as_ref(), pal) {
            self.pending_nav = Some(ProcessNavTarget::Network(pid));
        }
    }

    fn render_tab_sysmon(
        &mut self,
        ui: &mut egui::Ui,
        pid: u32,
        sysmon_events: &VecDeque<SysmonEvent>,
        pal: &Palette,
    ) {
        let total = sysmon_events.iter().filter(|e| e.process_id == pid).count();
        if total == 0 {
            ui.label(
                egui::RichText::new(t!("process.association.no-sysmon").as_ref())
                    .font(fonts::table())
                    .color(pal.fg_tertiary),
            );
        } else {
            for evt in sysmon_events.iter().filter(|e| e.process_id == pid).take(50) {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    let r = sysmon_event_role(&evt.event_type, pal);
                    widgets::badge(ui, evt.event_type.label(), r.fg, r.bg, r.border);
                    let info = sysmon_event_key_info(evt);
                    if !info.is_empty() {
                        ui.label(
                            egui::RichText::new(info)
                                .font(fonts::mono_caption())
                                .color(pal.fg_primary),
                        );
                    }
                    if !evt.timestamp.is_empty() {
                        ui.label(
                            egui::RichText::new(&evt.timestamp)
                                .font(fonts::mono_caption())
                                .color(pal.fg_tertiary),
                        );
                    }
                });
                ui.add_space(3.0);
            }
            if total > 50 {
                let more = (total - 50).to_string();
                let msg = t!("process.sysmon.more", count = more.as_str());
                ui.label(
                    egui::RichText::new(msg.as_ref())
                        .font(fonts::caption())
                        .color(pal.fg_tertiary),
                );
            }
        }
        ui.add_space(8.0);
        if nav_link_button(ui, t!("process.association.view-sysmon").as_ref(), pal) {
            self.pending_nav = Some(ProcessNavTarget::Sysmon(pid));
        }
    }

    fn render_tab_autoruns(&mut self, ui: &mut egui::Ui, exe: Option<&str>, pal: &Palette) {
        if self.autoruns_loading {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(
                    egui::RichText::new(t!("common.loading").as_ref())
                        .font(fonts::caption())
                        .color(pal.fg_tertiary),
                );
            });
            return;
        }
        let Some(exe_path) = exe.filter(|s| !s.is_empty()) else {
            ui.label(
                egui::RichText::new(t!("process.association.no-exe-path").as_ref())
                    .font(fonts::table())
                    .color(pal.fg_tertiary),
            );
            return;
        };
        if self.autoruns_items.is_empty() {
            ui.label(
                egui::RichText::new(t!("process.association.no-autoruns").as_ref())
                    .font(fonts::table())
                    .color(pal.fg_tertiary),
            );
        } else {
            for item in &self.autoruns_items {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    widgets::badge(
                        ui,
                        &item.category,
                        pal.neutral.fg,
                        pal.neutral.bg,
                        pal.neutral.border,
                    );
                    ui.label(
                        egui::RichText::new(&item.entry)
                            .font(fonts::table())
                            .color(pal.fg_primary),
                    );
                    ui.label(
                        egui::RichText::new(&item.location)
                            .font(fonts::mono_caption())
                            .color(pal.fg_tertiary),
                    );
                });
                ui.add_space(3.0);
            }
        }
        ui.add_space(8.0);
        if nav_link_button(ui, t!("process.association.view-autoruns").as_ref(), pal) {
            self.pending_nav = Some(ProcessNavTarget::Autoruns(exe_path.to_string()));
        }
    }

    fn render_tab_browser(&mut self, ui: &mut egui::Ui, pid: u32, browser_name: Option<&str>, pal: &Palette) {
        let Some(name) = browser_name else {
            ui.label(
                egui::RichText::new(t!("process.browser.not-a-browser").as_ref())
                    .font(fonts::table())
                    .color(pal.fg_tertiary),
            );
            return;
        };
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new(name)
                    .font(fonts::section())
                    .strong()
                    .color(pal.fg_primary),
            );
            ui.label(
                egui::RichText::new(format!("PID {}", pid))
                    .font(fonts::mono_caption())
                    .color(pal.fg_tertiary),
            );
        });
        ui.add_space(4.0);
        let desc = t!("process.browser.description", browser = name);
        ui.label(
            egui::RichText::new(desc.as_ref())
                .font(fonts::table())
                .color(pal.fg_secondary),
        );
        ui.add_space(8.0);
        if nav_link_button(ui, t!("process.browser.open-forensics").as_ref(), pal) {
            self.pending_nav = Some(ProcessNavTarget::BrowserForensics);
        }
    }
}

// ── 右键菜单 ───────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq)]
enum MenuAction {
    None,
    CopyPid,
    CopyName,
    CopyPath,
    ViewNetwork,
    ViewAutoruns,
}

fn build_context_menu(
    ui: &mut egui::Ui,
    rows: &[ProcessRow],
    view: &[usize],
    vidx: usize,
    action: &Cell<MenuAction>,
) {
    let Some(&si) = view.get(vidx) else { return };
    let Some(row) = rows.get(si) else { return };

    if ui.button(t!("process.context-menu.copy-pid").as_ref()).clicked() {
        action.set(MenuAction::CopyPid);
        ui.close();
    }
    if ui.button(t!("process.context-menu.copy-name").as_ref()).clicked() {
        action.set(MenuAction::CopyName);
        ui.close();
    }
    if ui
        .add_enabled(row.has_exe, egui::Button::new(t!("process.context-menu.copy-path").as_ref()))
        .clicked()
    {
        action.set(MenuAction::CopyPath);
        ui.close();
    }
    ui.separator();
    if ui.button(t!("process.context-menu.view-network").as_ref()).clicked() {
        action.set(MenuAction::ViewNetwork);
        ui.close();
    }
    if ui
        .add_enabled(
            row.has_exe,
            egui::Button::new(t!("process.context-menu.view-autoruns").as_ref()),
        )
        .clicked()
    {
        action.set(MenuAction::ViewAutoruns);
        ui.close();
    }
}

// ── 列表行绘制（零分配热路径）────────────────────────────────

#[allow(clippy::too_many_arguments)]
fn paint_row(
    row: &mut egui_extras::TableRow<'_, '_>,
    rctx: RowCtx,
    rows: &[ProcessRow],
    view: &[usize],
    selected_pid: Option<u32>,
    icon_cache: &IconCache,
    susp_badge: &str,
    pal: &Palette,
) {
    let item = &rows[view[rctx.index]];
    let is_sel = selected_pid == Some(item.pid);

    let bg = if is_sel {
        Some(pal.selected.bg)
    } else if item.is_suspicious {
        Some(pal.warning.bg)
    } else if rctx.focused {
        Some(pal.hover)
    } else {
        None
    };

    // 1. PID（等宽）
    row.col(|ui| {
        if let Some(c) = bg {
            table::paint_row_bg(ui, c);
        }
        table::cell_pad(ui);
        table::cell_mono_label(ui, &item.d_pid, pal.fg_primary);
    });

    // 2. PPID（等宽次级）
    row.col(|ui| {
        if let Some(c) = bg {
            table::paint_row_bg(ui, c);
        }
        table::cell_pad(ui);
        table::cell_mono_label(ui, &item.d_ppid, pal.fg_secondary);
    });

    // 3. 名称（15px 图标 + 进程名）
    {
        let (_, resp) = row.col(|ui| {
            if let Some(c) = bg {
                table::paint_row_bg(ui, c);
            }
            table::cell_pad(ui);
            let exe_opt = if item.has_exe { Some(item.d_exe.as_str()) } else { None };
            icon_cache.icon_or_placeholder(ui, exe_opt, 15.0);
            ui.add_space(5.0);
            let col = if item.is_suspicious {
                pal.warning.fg
            } else {
                pal.fg_primary
            };
            table::cell_label(ui, &item.d_name, col);
        });
        table::row_hover(resp, &item.d_name);
    }

    // 4. 路径（等宽截断 + 悬停全文）
    {
        let (_, resp) = row.col(|ui| {
            if let Some(c) = bg {
                table::paint_row_bg(ui, c);
            }
            table::cell_pad(ui);
            table::cell_mono_label(ui, &item.d_exe, pal.fg_secondary);
        });
        table::row_hover(resp, &item.d_exe);
    }

    // 5. 可疑标记（语义徽章 + 悬停原因）
    {
        let (_, resp) = row.col(|ui| {
            if let Some(c) = bg {
                table::paint_row_bg(ui, c);
            }
            table::cell_pad(ui);
            if item.is_suspicious {
                widgets::badge(ui, susp_badge, pal.warning.fg, pal.warning.bg, pal.warning.border);
            } else {
                table::cell_label(ui, "-", pal.fg_tertiary);
            }
        });
        table::row_hover(resp, &item.d_reason);
    }
}

// ── UI / 语义辅助函数 ───────────────────────────────────────

/// 绘制树节点矢量折叠/展开箭头（不依赖 Unicode 字符，零 tofu）。
fn paint_tree_chevron(painter: &egui::Painter, center: egui::Pos2, expanded: bool, color: egui::Color32) {
    let stroke = egui::Stroke::new(1.4, color);
    if expanded {
        let a = egui::pos2(center.x - 3.5, center.y - 1.5);
        let b = egui::pos2(center.x, center.y + 2.0);
        let c = egui::pos2(center.x + 3.5, center.y - 1.5);
        painter.line_segment([a, b], stroke);
        painter.line_segment([b, c], stroke);
    } else {
        let a = egui::pos2(center.x - 1.5, center.y - 3.5);
        let b = egui::pos2(center.x + 2.0, center.y);
        let c = egui::pos2(center.x - 1.5, center.y + 3.5);
        painter.line_segment([a, b], stroke);
        painter.line_segment([b, c], stroke);
    }
}

fn render_empty_state(ui: &mut egui::Ui, pal: &Palette, ic: Icon, title: &str, hint: &str, show_spinner: bool) {
    ui.vertical_centered(|ui| {
        ui.add_space(48.0);
        if show_spinner {
            ui.spinner();
        } else {
            let (rect, _) = ui.allocate_exact_size(egui::Vec2::splat(44.0), egui::Sense::hover());
            icon::draw(ui, ic, rect.center(), 36.0, pal.fg_tertiary.gamma_multiply(0.6));
        }
        ui.add_space(10.0);
        ui.label(
            egui::RichText::new(title)
                .font(fonts::section())
                .strong()
                .color(pal.fg_secondary),
        );
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new(hint)
                .font(fonts::body())
                .color(pal.fg_tertiary),
        );
    });
}

fn tab_pill(ui: &mut egui::Ui, label: &str, count: Option<usize>, active: bool, pal: &Palette) -> bool {
    let text = match count {
        Some(c) if c > 0 => format!("{} ({})", label, c),
        _ => label.to_string(),
    };
    let (rest, fg, outline) = if active {
        (pal.selected.bg, pal.accent, Some(pal.selected.border))
    } else {
        (pal.bg_elev1, pal.fg_secondary, Some(pal.border))
    };
    let resp = widgets::flat_button(ui, None, &text, rest, pal.hover, fg, outline, true);
    // 固定无障碍 label 为纯标签名（不随数量漂移）
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label));
    resp.clicked()
}

fn nav_link_button(ui: &mut egui::Ui, label: &str, pal: &Palette) -> bool {
    widgets::flat_button(ui, None, label, pal.bg_elev1, pal.hover, pal.accent, Some(pal.border), true).clicked()
}

fn detail_row(ui: &mut egui::Ui, label: &str, value: Option<&str>, mono: bool, pal: &Palette) {
    widgets::detail_kv_row(ui, label, value, mono, t!("common.click-copy").as_ref(), pal);
}

fn stat_kv(ui: &mut egui::Ui, label: &str, value: &str, val_color: egui::Color32, pal: &Palette) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        ui.label(
            egui::RichText::new(format!("{}:", label))
                .font(fonts::caption())
                .color(pal.fg_secondary),
        );
        ui.label(
            egui::RichText::new(value)
                .font(fonts::caption())
                .strong()
                .color(val_color),
        );
    });
}

fn browser_display_name(name: &str) -> Option<&'static str> {
    match name.to_ascii_lowercase().as_str() {
        "chrome.exe" => Some("Chrome"),
        "msedge.exe" => Some("Edge"),
        _ => None,
    }
}

fn conn_state_role(state: &ConnState, pal: &Palette) -> RoleColors {
    match state {
        ConnState::Established => pal.success,
        ConnState::Listen => pal.info,
        ConnState::TimeWait => pal.warning,
        ConnState::CloseWait => pal.danger,
        _ => pal.neutral,
    }
}

fn sysmon_event_role(event_type: &SysmonEventType, pal: &Palette) -> RoleColors {
    match event_type {
        SysmonEventType::ProcessTampering => pal.critical,
        SysmonEventType::DriverLoad
        | SysmonEventType::CreateRemoteThread
        | SysmonEventType::RawAccessRead
        | SysmonEventType::WmiEvent
        | SysmonEventType::FileDelete
        | SysmonEventType::FileDeleteDetected => pal.danger,
        SysmonEventType::FileCreateTime
        | SysmonEventType::ImageLoad
        | SysmonEventType::ProcessAccess
        | SysmonEventType::FileCreate
        | SysmonEventType::RegistryEvent
        | SysmonEventType::FileCreateStreamHash => pal.warning,
        SysmonEventType::NetworkConnect => pal.success,
        SysmonEventType::ProcessCreate
        | SysmonEventType::PipeEvent
        | SysmonEventType::Dns
        | SysmonEventType::DnsClient
        | SysmonEventType::ClipboardChange
        | SysmonEventType::TlsSni
        | SysmonEventType::DnsPcap => pal.info,
        SysmonEventType::ProcessTerminate | SysmonEventType::Unknown => pal.neutral,
    }
}

fn sysmon_event_key_info(evt: &SysmonEvent) -> String {
    match evt.event_type {
        SysmonEventType::NetworkConnect => {
            if !evt.destination_ip.is_empty() {
                format!("{}:{}", evt.destination_ip, evt.destination_port)
            } else {
                String::new()
            }
        }
        SysmonEventType::Dns | SysmonEventType::DnsClient | SysmonEventType::TlsSni | SysmonEventType::DnsPcap => {
            evt.query_name.clone()
        }
        SysmonEventType::ProcessCreate => {
            if !evt.process_path.is_empty() {
                evt.process_path.clone()
            } else {
                evt.process_name.clone()
            }
        }
        SysmonEventType::FileCreate
        | SysmonEventType::FileCreateTime
        | SysmonEventType::FileDelete
        | SysmonEventType::FileDeleteDetected => evt.target_filename.clone(),
        _ => evt.process_name.clone(),
    }
}

fn format_endpoint(addr: &str, port: u16) -> String {
    let a = if addr.is_empty() || addr == "0.0.0.0" || addr == "::" {
        "*"
    } else {
        addr
    };
    if port == 0 {
        format!("{}:*", a)
    } else {
        format!("{}:{}", a, port)
    }
}
