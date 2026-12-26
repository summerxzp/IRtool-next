//! P6-5 数据库检索页（database）kittest 无头交互验收（复刻 P5/P6 范式）。
//!
//! 覆盖：初始空态 → `monitor_event_to_db_event` W11 一次性解析多种事件源
//! （Sysmon DNS / NetworkConnect / CreateRemoteThread / Pcap TLS SNI / NetMonitor）→
//! 表头排序 → 来源/类型下拉交互 → 行选中开详情 + 专属字段 + 右/底 dock 切换 →
//! 密度切换 → 右键菜单 → 清空确认框，并导出验收截图到 `target/shots-p6-database/`。

use std::path::PathBuf;

use eframe::egui;
use egui_kittest::kittest::Queryable;
use egui_kittest::Harness;
use irtool_service::context::AppContext;
use irtool_service::types::{EventSource, MonitorEvent};

use irtool_egui::pages::database::{monitor_event_to_db_event, DatabasePageState, DbRefresh};
use irtool_egui::pages::network::DetailDock;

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

fn sample_refresh() -> DbRefresh {
    let raw_events = [
        MonitorEvent {
            id: 101,
            timestamp: 1_787_000_010_000,
            source: EventSource::Sysmon,
            event_type: "dns".into(),
            process_name: "powershell.exe".into(),
            key_field: "c2.db-test.local".into(),
            raw_json: serde_json::json!({
                "process_id": 4100,
                "process_name": "powershell.exe",
                "process_path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "user": "DESKTOP\\Admin",
                "query_name": "c2.db-test.local",
                "query_results": "type: 5 82.23.246.148;",
                "query_status": 0,
                "timestamp_epoch": 1787000010.0
            })
            .to_string(),
        },
        MonitorEvent {
            id: 102,
            timestamp: 1_787_000_020_000,
            source: EventSource::Sysmon,
            event_type: "network_connect".into(),
            process_name: "powershell.exe".into(),
            key_field: "82.23.246.148".into(),
            raw_json: serde_json::json!({
                "process_id": 4100,
                "process_name": "powershell.exe",
                "process_path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "source_ip": "192.168.1.10",
                "source_port": 51000,
                "destination_ip": "82.23.246.148",
                "destination_port": 443,
                "protocol": "tcp",
                "initiated": true,
                "is_external": true,
                "timestamp_epoch": 1787000020.0
            })
            .to_string(),
        },
        MonitorEvent {
            id: 103,
            timestamp: 1_787_000_030_000,
            source: EventSource::Sysmon,
            event_type: "create_remote_thread".into(),
            process_name: "loader.exe".into(),
            key_field: "lsass.exe".into(),
            raw_json: serde_json::json!({
                "process_id": 4888,
                "process_name": "loader.exe",
                "process_path": r"C:\Users\Public\loader.exe",
                "source_process_id": 4888,
                "source_process_name": "loader.exe",
                "source_process_path": r"C:\Users\Public\loader.exe",
                "target_process_id": 620,
                "target_process_name": "lsass.exe",
                "target_process_path": r"C:\Windows\System32\lsass.exe",
                "start_address": "0x00007FF812340000",
                "start_module": "ntdll.dll",
                "timestamp_epoch": 1787000030.0
            })
            .to_string(),
        },
        MonitorEvent {
            id: 104,
            timestamp: 1_787_000_040_000,
            source: EventSource::Pcap,
            event_type: "tls_sni".into(),
            process_name: String::new(),
            key_field: "doh.cloudflare-dns.com".into(),
            raw_json: serde_json::json!({
                "event_kind": "tls_sni",
                "domain": "doh.cloudflare-dns.com",
                "src_ip": "192.168.1.10",
                "src_port": 55001,
                "dst_ip": "1.1.1.1",
                "dst_port": 443
            })
            .to_string(),
        },
        MonitorEvent {
            id: 105,
            timestamp: 1_787_000_050_000,
            source: EventSource::NetMonitor,
            event_type: "network_monitor".into(),
            process_name: "mstsc.exe".into(),
            key_field: "10.0.0.5:3389".into(),
            raw_json: serde_json::json!({
                "pid": 3012,
                "process_name": "mstsc.exe",
                "process_path": r"C:\Windows\System32\mstsc.exe",
                "proto": "tcp",
                "state": "ESTABLISHED",
                "local": { "addr": "192.168.1.10", "port": 52010 },
                "remote": { "addr": "10.0.0.5", "port": 3389 }
            })
            .to_string(),
        },
    ];

    let events = raw_events.iter().map(monitor_event_to_db_event).collect::<Vec<_>>();
    DbRefresh {
        events: Some(events),
        total_count: Some(5),
        matched_count: Some(5),
        type_counts: Some(vec![
            ("dns".into(), 1),
            ("network_connect".into(), 1),
            ("create_remote_thread".into(), 1),
            ("tls_sni".into(), 1),
            ("network_monitor".into(), 1),
        ]),
        db_size: Some(262_144),
        ..Default::default()
    }
}

struct Bench {
    page: DatabasePageState,
    ctx: AppContext,
    rt: tokio::runtime::Runtime,
    inited: bool,
    feed_requested: bool,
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
        let mut page = DatabasePageState::default();
        page.load_table_state(&ctx.app_dirs.config_dir());
        Self {
            page,
            ctx,
            rt,
            inited: false,
            feed_requested: false,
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
        .join("shots-p6-database");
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
        bench.page.apply_refresh(sample_refresh());
    }

    egui::Panel::bottom("db_stats_bar")
        .frame(
            egui::Frame::new()
                .fill(irtool_egui::design::theme::palette().bg_elev1)
                .inner_margin(egui::Margin::symmetric(12, 6)),
        )
        .show_separator_line(true)
        .show(ui, |ui| {
            bench.page.render_stats_bar(ui);
        });

    if bench.page.detail_visible {
        let frame = egui::Frame::new()
            .fill(irtool_egui::design::theme::palette().bg_elev1)
            .inner_margin(egui::Margin::symmetric(8, 4));
        match bench.page.detail_dock {
            DetailDock::Right => {
                egui::Panel::right("db_detail_right")
                    .default_size(400.0)
                    .resizable(true)
                    .frame(frame)
                    .show(ui, |ui| {
                        bench.page.render_detail_panel(ui, &bench.ctx, bench.rt.handle());
                    });
            }
            DetailDock::Bottom => {
                egui::Panel::bottom("db_detail_bottom")
                    .default_size(240.0)
                    .resizable(true)
                    .frame(frame)
                    .show(ui, |ui| {
                        bench.page.render_detail_panel(ui, &bench.ctx, bench.rt.handle());
                    });
            }
        }
    }

    ui.scope_builder(egui::UiBuilder::new().id_salt("central_panel_root"), |ui| {
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(irtool_egui::design::theme::palette().bg_base))
            .show(ui, |ui| {
                bench.page.render(ui, &bench.ctx, bench.rt.handle());
            });
    });
}

#[test]
fn p6_database_table_interactions() {
    let _guard = StateFileGuard::take();

    let mut harness = Harness::new_ui_state(ui_frame, Bench::new());
    harness.set_size(egui::vec2(1280.0, 760.0));

    // ── 1. 初始空态 ──────────────────────────────────────────
    harness.run_steps(2);
    assert!(
        harness.root().query_by_label("尚未查询数据库事件").is_some(),
        "初始应显示引导空态"
    );

    // ── 2. 注入解析后的 5 类事件并渲染 ────────────────────────
    harness.state_mut().feed_requested = true;
    harness.run_steps(4);
    assert!(harness.root().query_by_label("c2.db-test.local").is_some());
    assert!(harness.root().query_by_label("loader.exe -> lsass.exe").is_some());
    assert!(harness.root().query_by_label("doh.cloudflare-dns.com").is_some());
    assert!(harness.root().query_all_by_label("10.0.0.5:3389").next().is_some());
    save_shot(&mut harness, "kittest-database-overview.png");

    // ── 3. 表头点击排序（时间升序 / 降序）────────────────────
    harness.root().get_all_by_label("时间").next().unwrap().click();
    harness.run_steps(4);
    let y_dns_asc = harness.root().get_by_label("c2.db-test.local").rect().top();
    let y_mstsc_asc = harness
        .root()
        .get_all_by_label("10.0.0.5:3389")
        .next()
        .unwrap()
        .rect()
        .top();
    assert!(y_dns_asc < y_mstsc_asc, "时间升序时早期事件应在上方");

    harness.root().get_all_by_label("时间").next().unwrap().click();
    harness.run_steps(4);
    let y_dns_desc = harness.root().get_by_label("c2.db-test.local").rect().top();
    let y_mstsc_desc = harness
        .root()
        .get_all_by_label("10.0.0.5:3389")
        .next()
        .unwrap()
        .rect()
        .top();
    assert!(y_mstsc_desc < y_dns_desc, "时间降序时最新事件应在上方");

    // ── 4. 来源 / 事件类型下拉交互 ───────────────────────────
    harness.root().get_by_label("全部来源").click();
    harness.run_steps(3);
    harness.root().get_all_by_label("Sysmon").last().unwrap().click();
    harness.run_steps(3);
    assert_eq!(harness.state().page.source, "sysmon");

    harness.root().get_by_label("全部类型").click();
    harness.run_steps(3);
    harness.root().get_all_by_label("DNS查询").last().unwrap().click();
    harness.run_steps(3);
    assert_eq!(harness.state().page.event_type, "dns");

    // ── 5. 行选中开详情 + 远程线程专属字段 + 右/底 dock 切换 ──
    harness.root().get_by_label("loader.exe -> lsass.exe").click();
    harness.run_steps(4);
    assert!(
        harness.root().query_by_label("0x00007FF812340000").is_some(),
        "详情面板应展示远程线程起始地址"
    );
    assert_eq!(harness.state().page.detail_dock, DetailDock::Right);
    save_shot(&mut harness, "kittest-database-detail-right.png");

    // 切换到底部 dock
    harness.root().get_by_label("详情在下方").click();
    harness.run_steps(4);
    assert_eq!(harness.state().page.detail_dock, DetailDock::Bottom);
    save_shot(&mut harness, "kittest-database-detail-bottom.png");

    // 关闭详情
    harness.root().get_by_label("关闭").click();
    harness.run_steps(4);
    assert!(harness.root().query_by_label("0x00007FF812340000").is_none());

    // ── 6. 密度切换（紧凑 → 标准 → 紧凑）──────────────────────
    harness.root().get_by_label("紧凑").click();
    harness.run_steps(4);
    assert!(harness.root().query_by_label("标准").is_some());
    harness.root().get_by_label("标准").click();
    harness.run_steps(4);

    // ── 7. 右键菜单 ───────────────────────────────────────────
    harness.root().get_by_label("c2.db-test.local").click_secondary();
    harness.run_steps(4);
    save_shot(&mut harness, "kittest-database-context-menu.png");
    assert!(harness.root().query_by_label("复制目标").is_some());
    assert!(harness.root().query_by_label("复制远程地址").is_some());
    assert!(harness.root().query_by_label("复制路径").is_some());
    assert!(harness.root().query_by_label("复制行").is_some());

    // ── 8. 清空数据库确认弹窗 ─────────────────────────────────
    harness.root().get_by_label("清空").click();
    harness.run_steps(4);
    assert!(
        harness.root().query_by_label("确认清空数据库").is_some(),
        "点击清空应弹出确认框"
    );
    harness.root().get_by_label("取消").click();
    harness.run_steps(3);
}
