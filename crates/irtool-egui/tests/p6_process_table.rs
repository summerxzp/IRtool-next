//! P6-4 进程监控页（process）kittest 无头交互验收（复刻 P5/P6-2/P6-3 范式）。
//!
//! 覆盖：加载空态 → 树视图默认展开/收起全部/展开全部 → 切列表视图与表头排序 →
//! 可疑筛选下拉 → 行选中开详情（含浏览器进程「浏览器取证」Tab 与跨页跳转请求 /
//! 关联 Sysmon 事件 / 右底 dock 切换）→ 密度切换 → 右键菜单，
//! 并导出验收截图到 `target/shots-p6-process/`。

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;

use eframe::egui;
use egui_kittest::kittest::Queryable;
use egui_kittest::Harness;
use irtool_process::{ProcessChain, ProcessEntry, ProcessNode, ProcessSnapshot};
use irtool_service::context::AppContext;
use irtool_service::types::{SysmonEvent, SysmonEventType};

use irtool_egui::pages::network::DetailDock;
use irtool_egui::pages::process::{ProcessNavTarget, ProcessPageState};

/// 保护本机真实 `ui-state.json`，测试退出（含 panic）时自动恢复。
struct StateFileGuard {
    path: PathBuf,
    backup: Option<Vec<u8>>,
}

impl StateFileGuard {
    fn take() -> Self {
        let dir = irtool_core::AppDirs::detect().config_dir();
        let path = dir.join("ui-state.json");
        let backup = std::fs::read(&path).ok();
        let _ = std::fs::remove_file(&path);
        Self { path, backup }
    }
}

impl Drop for StateFileGuard {
    fn drop(&mut self) {
        if let Some(ref bytes) = self.backup {
            let _ = std::fs::write(&self.path, bytes);
        } else {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn sample_snapshot() -> ProcessSnapshot {
    ProcessSnapshot {
        timestamp: 1_787_000_000,
        processes: vec![
            ProcessEntry {
                pid: 4,
                ppid: 0,
                name: "System".into(),
                exe: None,
                is_suspicious: false,
                suspicious_reason: None,
                create_time_ft: None,
            },
            ProcessEntry {
                pid: 600,
                ppid: 4,
                name: "services.exe".into(),
                exe: Some(r"C:\Windows\System32\services.exe".into()),
                is_suspicious: false,
                suspicious_reason: None,
                create_time_ft: Some(1000),
            },
            ProcessEntry {
                pid: 1200,
                ppid: 600,
                name: "svchost.exe".into(),
                exe: Some(r"C:\Windows\System32\svchost.exe".into()),
                is_suspicious: false,
                suspicious_reason: None,
                create_time_ft: Some(1100),
            },
            ProcessEntry {
                pid: 2400,
                ppid: 4,
                name: "explorer.exe".into(),
                exe: Some(r"C:\Windows\explorer.exe".into()),
                is_suspicious: false,
                suspicious_reason: None,
                create_time_ft: Some(1200),
            },
            ProcessEntry {
                pid: 3120,
                ppid: 2400,
                name: "chrome.exe".into(),
                exe: Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".into()),
                is_suspicious: false,
                suspicious_reason: None,
                create_time_ft: Some(1300),
            },
            ProcessEntry {
                pid: 4888,
                ppid: 9999, // 孤儿进程（父进程已退出）
                name: "loader.exe".into(),
                exe: Some(r"C:\Users\Public\loader.exe".into()),
                is_suspicious: true,
                suspicious_reason: Some("运行于用户可写目录".into()),
                create_time_ft: Some(1400),
            },
        ],
    }
}

fn sample_sysmon_events() -> VecDeque<SysmonEvent> {
    let mut events = VecDeque::new();
    events.push_back(SysmonEvent {
        event_id: 22,
        event_type: SysmonEventType::Dns,
        timestamp: "2026-12-08 16:30:01".into(),
        timestamp_epoch: 1_787_000_001.0,
        timestamp_valid: true,
        record_id: Some(9001),
        raw_data: HashMap::new(),
        process_id: 4888,
        process_name: "loader.exe".into(),
        process_path: r"C:\Users\Public\loader.exe".into(),
        user: "DESKTOP\\User".into(),
        rule_name: String::new(),
        query_name: "beacon.evil.test".into(),
        query_results: "1.2.3.4".into(),
        query_status: 0,
        source_ip: String::new(),
        source_port: 0,
        destination_ip: String::new(),
        destination_port: 0,
        protocol: String::new(),
        initiated: true,
        is_external: true,
        source_process_id: 0,
        source_process_name: String::new(),
        source_process_path: String::new(),
        target_process_id: 0,
        target_process_name: String::new(),
        target_process_path: String::new(),
        start_address: String::new(),
        start_module: String::new(),
        start_function: String::new(),
        is_suspicious: true,
        target_filename: String::new(),
        creation_utc_time: String::new(),
    });
    events
}

struct Bench {
    page: ProcessPageState,
    ctx: AppContext,
    rt: tokio::runtime::Runtime,
    sysmon_events: VecDeque<SysmonEvent>,
    inited: bool,
    feed_requested: bool,
    last_nav: Option<ProcessNavTarget>,
}

impl Bench {
    fn new() -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .build()
            .expect("tokio rt");
        let app_dirs = irtool_core::AppDirs::detect();
        let ctx = AppContext::new(app_dirs);
        irtool_egui::design::theme::init(irtool_egui::design::theme::ThemeMode::Light);
        irtool_egui::design::theme::set_language(irtool_egui::design::theme::Language::ZhCn);
        let mut page = ProcessPageState::default();
        page.load_table_state(&ctx.app_dirs.config_dir());
        Self {
            page,
            ctx,
            rt,
            sysmon_events: sample_sysmon_events(),
            inited: false,
            feed_requested: false,
            last_nav: None,
        }
    }
}

fn save_shot(harness: &mut Harness<'_, Bench>, filename: &str) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("target")
        .join("shots-p6-process");
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join(filename);
    if let Ok(img) = harness.render() {
        let _ = img.save(&path);
    }
}

fn ui_frame(ui: &mut egui::Ui, bench: &mut Bench) {
    if !bench.inited {
        irtool_egui::design::theme::apply(ui.ctx());
        bench.inited = true;
    }
    if bench.feed_requested {
        bench.feed_requested = false;
        bench.page.apply_snapshot(sample_snapshot());
    }

    egui::Panel::bottom("process_stats_bar")
        .frame(
            egui::Frame::new()
                .fill(irtool_egui::design::theme::palette().bg_elev1)
                .inner_margin(egui::Margin::symmetric(12, 6)),
        )
        .show_separator_line(true)
        .show(ui, |ui| {
            bench.page.render_stats_bar(ui);
        });

    if bench.page.detail_visible && bench.page.selected_pid.is_some() {
        let frame = egui::Frame::new()
            .fill(irtool_egui::design::theme::palette().bg_elev1)
            .inner_margin(egui::Margin::symmetric(8, 4));
        match bench.page.detail_dock {
            DetailDock::Right => {
                egui::Panel::right("process_detail_right")
                    .default_size(400.0)
                    .resizable(true)
                    .frame(frame)
                    .show(ui, |ui| {
                        bench
                            .page
                            .render_detail_panel(ui, &bench.ctx, bench.rt.handle(), &bench.sysmon_events);
                    });
            }
            DetailDock::Bottom => {
                egui::Panel::bottom("process_detail_bottom")
                    .default_size(240.0)
                    .resizable(true)
                    .frame(frame)
                    .show(ui, |ui| {
                        bench
                            .page
                            .render_detail_panel(ui, &bench.ctx, bench.rt.handle(), &bench.sysmon_events);
                    });
            }
        }
    }

    ui.scope_builder(egui::UiBuilder::new().id_salt("central_panel_root"), |ui| {
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(irtool_egui::design::theme::palette().bg_base))
            .show(ui, |ui| {
                bench
                    .page
                    .render(ui, &bench.ctx, bench.rt.handle(), &bench.sysmon_events);
            });
    });

    if let Some(nav) = bench.page.take_nav_request() {
        bench.last_nav = Some(nav);
    }
}

#[test]
fn p6_process_table_interactions() {
    let _guard = StateFileGuard::take();

    let mut harness = Harness::new_ui_state(ui_frame, Bench::new());
    harness.set_size(egui::vec2(1280.0, 760.0));

    // ── 1. 初始加载空态 ──────────────────────────────────────
    harness.run_steps(2);
    assert!(
        harness.root().query_by_label("正在加载进程快照").is_some(),
        "初始无快照时应显示加载空态"
    );

    // ── 2. 注入样本并验证树视图默认展开 ───────────────────────
    harness.state_mut().feed_requested = true;
    harness.run_steps(4);
    assert!(harness.root().query_by_label("System").is_some());
    assert!(harness.root().query_by_label("svchost.exe").is_some());
    assert!(harness.root().query_by_label("chrome.exe").is_some());
    assert!(harness.root().query_by_label("loader.exe").is_some());
    save_shot(&mut harness, "kittest-process-tree.png");

    // 收起全部 → 子节点隐藏
    harness.root().get_by_label("收起全部").click();
    harness.run_steps(4);
    assert!(harness.root().query_by_label("svchost.exe").is_none());
    assert!(harness.root().query_by_label("chrome.exe").is_none());
    assert!(harness.root().query_by_label("loader.exe").is_some());

    // 展开全部 → 子节点恢复
    harness.root().get_by_label("展开全部").click();
    harness.run_steps(4);
    assert!(harness.root().query_by_label("svchost.exe").is_some());
    assert!(harness.root().query_by_label("chrome.exe").is_some());

    // 选中树中 chrome.exe → 左侧祖先链高亮 + 右侧垂直树干轨道进程链截图
    harness.root().get_by_label("chrome.exe").click();
    harness.run_steps(4);
    harness.state_mut().page.chain = Some(ProcessChain {
        nodes: vec![
            ProcessNode {
                pid: 3120,
                ppid: 2400,
                name: "chrome.exe".into(),
                exe: Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".into()),
                cmdline: Some(
                    r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --type=renderer --enable-features=NetworkServiceInProcess"#
                        .into(),
                ),
                create_time: Some("2026/12/12 12:12:23".into()),
                is_target: true,
                is_suspicious: false,
                suspicious_reason: None,
            },
            ProcessNode {
                pid: 2400,
                ppid: 11968,
                name: "explorer.exe".into(),
                exe: Some(r"C:\Windows\explorer.exe".into()),
                cmdline: Some(r"C:\WINDOWS\Explorer.EXE".into()),
                create_time: Some("2026/12/12 11:00:35".into()),
                is_target: false,
                is_suspicious: false,
                suspicious_reason: None,
            },
        ],
        broken_by_pid_reuse: false,
    });
    harness.state_mut().page.chain_loading = false;
    harness.run_steps(2);
    save_shot(&mut harness, "kittest-process-tree-chain.png");
    harness.root().get_by_label("关闭").click();
    harness.run_steps(3);

    // ── 3. 切列表视图 + 默认可疑优先排序 + 表头按 PID 排序 ────
    harness.root().get_by_label("列表").click();
    harness.run_steps(4);
    save_shot(&mut harness, "kittest-process-list.png");

    let y_loader_default = harness.root().get_by_label("loader.exe").rect().top();
    let y_system_default = harness.root().get_by_label("System").rect().top();
    assert!(y_loader_default < y_system_default, "列表默认排序应可疑进程优先");

    harness.root().get_all_by_label("PID").next().unwrap().click();
    harness.run_steps(4);
    let y_system_pid = harness.root().get_by_label("System").rect().top();
    let y_loader_pid = harness.root().get_by_label("loader.exe").rect().top();
    assert!(
        y_system_pid < y_loader_pid,
        "按 PID 升序时 System(4) 应在 loader.exe(4888) 上方"
    );

    // ── 4. 筛选下拉（可疑 → 全部）────────────────────────────
    harness.root().get_by_label("全部").click();
    harness.run_steps(3);
    harness.root().get_all_by_label("可疑").last().unwrap().click();
    harness.run_steps(4);
    assert!(harness.root().query_by_label("loader.exe").is_some());
    assert!(harness.root().query_by_label("chrome.exe").is_none());
    // 恢复全部
    harness.root().get_all_by_label("可疑").next().unwrap().click();
    harness.run_steps(3);
    harness.root().get_by_label("全部").click();
    harness.run_steps(4);
    assert!(harness.root().query_by_label("chrome.exe").is_some());

    // ── 5. 选中浏览器进程 chrome.exe → 浏览器取证 Tab 与跨页跳转 ─
    harness.root().get_by_label("chrome.exe").click();
    harness.run_steps(4);
    assert!(
        harness.root().query_by_label("浏览器取证").is_some(),
        "选中 chrome.exe 应显示「浏览器取证」Tab"
    );
    harness.root().get_by_label("浏览器取证").click();
    harness.run_steps(3);
    harness.root().get_by_label("打开浏览器取证").click();
    harness.run_steps(3);
    assert_eq!(harness.state().last_nav, Some(ProcessNavTarget::BrowserForensics));

    // ── 6. 选中可疑进程 loader.exe → 关联 Sysmon 日志 + 右/底 dock ─
    harness.root().get_by_label("loader.exe").click();
    harness.run_steps(4);
    assert!(
        harness.root().query_by_label("运行于用户可写目录").is_some(),
        "详情面板应展示可疑原因徽章"
    );
    harness.root().get_by_label("日志").click();
    harness.run_steps(4);
    assert!(
        harness.root().query_by_label("beacon.evil.test").is_some(),
        "日志 Tab 应展示该 PID 的关联 Sysmon DNS 事件"
    );
    assert_eq!(harness.state().page.detail_dock, DetailDock::Right);
    save_shot(&mut harness, "kittest-process-detail-right.png");

    // 切换到底部 dock
    harness.root().get_by_label("详情在下方").click();
    harness.run_steps(4);
    assert_eq!(harness.state().page.detail_dock, DetailDock::Bottom);
    save_shot(&mut harness, "kittest-process-detail-bottom.png");

    // 关闭详情
    harness.root().get_by_label("关闭").click();
    harness.run_steps(4);
    assert!(harness.root().query_by_label("beacon.evil.test").is_none());

    // ── 7. 密度切换（紧凑 → 标准 → 紧凑）──────────────────────
    harness.root().get_by_label("紧凑").click();
    harness.run_steps(4);
    assert!(harness.root().query_by_label("标准").is_some());
    harness.root().get_by_label("标准").click();
    harness.run_steps(4);

    // ── 8. 右键菜单 ───────────────────────────────────────────
    harness.root().get_by_label("loader.exe").click_secondary();
    harness.run_steps(4);
    save_shot(&mut harness, "kittest-process-context-menu.png");
    assert!(harness.root().query_by_label("复制 PID").is_some());
    assert!(harness.root().query_by_label("复制进程名").is_some());
    assert!(harness.root().query_by_label("复制文件路径").is_some());
    assert!(harness.root().query_by_label("查看关联网络").is_some());
    assert!(harness.root().query_by_label("查看关联持久化").is_some());
}
