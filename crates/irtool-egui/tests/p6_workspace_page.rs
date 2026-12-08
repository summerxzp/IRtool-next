//! P6-8 应急工作台页（workspace）kittest 无头交互验收。
//!
//! 覆盖：S7 恶意 IP 外置配置编辑落盘 → S8 规则集自动持久化 → 规则扫描命中三源数据 →
//! `TableShell` 行选中打开右侧详情面板 + 匹配规则徽章 + 跨源关联分析联动切 Tab →
//! 右/底停靠切换 → 全局搜索与重置，并导出验收截图到 `target/shots-p6-workspace/`。

use std::collections::HashMap;
use std::path::PathBuf;

use eframe::egui;
use egui_kittest::kittest::Queryable;
use egui_kittest::Harness;
use irtool_net_monitor::types::{Family, NetEndpoint};
use irtool_service::context::AppContext;
use irtool_service::types::{
    AutorunItem, CmdlineStatus, ConnState, NetConn, Proto, RiskLevel, SignatureStatus, SysmonEvent, SysmonEventType,
};

use irtool_egui::pages::network::DetailDock;
use irtool_egui::pages::workspace::{WorkspacePageState, WorkspaceRefresh, WorkspaceTab};
use irtool_egui::pages::workspace_rules::{self, RULE_ID_MALICIOUS_IP_NET};

/// 保护本机 `ui-state.json` / `workspace-rules.json` / `malicious-ips.txt`，退出自动还原。
struct ConfigGuard {
    files: Vec<(PathBuf, Option<Vec<u8>>)>,
}

impl ConfigGuard {
    fn take() -> Self {
        let dir = irtool_core::AppDirs::detect().config_dir();
        let names = ["ui-state.json", "workspace-rules.json", "malicious-ips.txt"];
        let mut files = Vec::new();
        for name in names {
            let p = dir.join(name);
            let backup = std::fs::read(&p).ok();
            let _ = std::fs::remove_file(&p);
            files.push((p, backup));
        }
        Self { files }
    }
}

impl Drop for ConfigGuard {
    fn drop(&mut self) {
        for (p, backup) in &self.files {
            if let Some(bytes) = backup {
                let _ = std::fs::write(p, bytes);
            } else {
                let _ = std::fs::remove_file(p);
            }
        }
    }
}

fn base_event(record_id: u64, epoch: f64, event_id: u32, event_type: SysmonEventType) -> SysmonEvent {
    SysmonEvent {
        event_id,
        event_type,
        timestamp: String::new(),
        timestamp_epoch: epoch,
        timestamp_valid: true,
        record_id: Some(record_id),
        raw_data: HashMap::new(),
        process_id: 0,
        process_name: String::new(),
        process_path: String::new(),
        user: "DESKTOP\\Admin".to_string(),
        rule_name: String::new(),
        query_name: String::new(),
        query_results: String::new(),
        query_status: 0,
        source_ip: String::new(),
        source_port: 0,
        destination_ip: String::new(),
        destination_port: 0,
        protocol: String::new(),
        initiated: true,
        is_external: false,
        source_process_id: 0,
        source_process_name: String::new(),
        source_process_path: String::new(),
        target_process_id: 0,
        target_process_name: String::new(),
        target_process_path: String::new(),
        start_address: String::new(),
        start_module: String::new(),
        start_function: String::new(),
        is_suspicious: false,
        target_filename: String::new(),
        creation_utc_time: String::new(),
    }
}

fn sample_refresh() -> WorkspaceRefresh {
    let beacon_path = r"C:\Users\Admin\AppData\Local\Temp\updater.exe";

    let autorun_items = vec![
        AutorunItem {
            id: 1,
            entry: "SuspiciousUpdater".to_string(),
            image_path: Some(beacon_path.to_string()),
            launch_string: Some(format!("\"{}\" --silent", beacon_path)),
            location: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
            publisher: String::new(),
            description: "Temp directory autorun".to_string(),
            category: "Logon".to_string(),
            enabled: true,
            timestamp: Some("2026-08-20 10:00:00".to_string()),
            file_exists: true,
            file_size: Some(48_128),
            file_version: None,
            service_name: None,
            md5: Some("d41d8cd98f00b204e9800998ecf8427e".to_string()),
            sha256: None,
            risk: RiskLevel::HighRisk,
            signature: SignatureStatus::Unsigned,
            risk_reasons: vec!["Temp 目录持久化".to_string()],
        },
        AutorunItem {
            id: 2,
            entry: "OneDrive".to_string(),
            image_path: Some(r"C:\Program Files\Microsoft OneDrive\OneDrive.exe".to_string()),
            launch_string: None,
            location: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
            publisher: "Microsoft Corporation".to_string(),
            description: "OneDrive Sync".to_string(),
            category: "Logon".to_string(),
            enabled: true,
            timestamp: None,
            file_exists: true,
            file_size: Some(120_000),
            file_version: Some("24.0.0.1".to_string()),
            service_name: None,
            md5: None,
            sha256: None,
            risk: RiskLevel::Safe,
            signature: SignatureStatus::Valid {
                signer: "Microsoft Corporation".to_string(),
            },
            risk_reasons: vec![],
        },
    ];

    let network_items = vec![
        NetConn {
            proto: Proto::Tcp,
            family: Family::V4,
            local: NetEndpoint {
                addr: "192.168.1.25".to_string(),
                port: 54120,
            },
            remote: NetEndpoint {
                addr: "198.51.100.23".to_string(),
                port: 443,
            },
            state: ConnState::Established,
            pid: 4120,
            process_name: Some("updater.exe".to_string()),
            process_path: Some(beacon_path.to_string()),
            process_cmdline: Some(format!("\"{}\" --silent", beacon_path)),
            cmdline_status: CmdlineStatus::Ready,
            first_seen: 1_787_000_100,
            last_seen: 1_787_000_200,
            is_current: true,
        },
        NetConn {
            proto: Proto::Tcp,
            family: Family::V4,
            local: NetEndpoint {
                addr: "192.168.1.25".to_string(),
                port: 54121,
            },
            remote: NetEndpoint {
                addr: "13.107.42.14".to_string(),
                port: 443,
            },
            state: ConnState::Established,
            pid: 1800,
            process_name: Some("OneDrive.exe".to_string()),
            process_path: Some(r"C:\Program Files\Microsoft OneDrive\OneDrive.exe".to_string()),
            process_cmdline: None,
            cmdline_status: CmdlineStatus::Ready,
            first_seen: 1_787_000_050,
            last_seen: 1_787_000_150,
            is_current: true,
        },
    ];

    let mut e1 = base_event(9001, 1_787_000_200.0, 3, SysmonEventType::NetworkConnect);
    e1.timestamp = "2026-08-20T10:03:20.000Z".to_string();
    e1.process_id = 4120;
    e1.process_name = "updater.exe".to_string();
    e1.process_path = beacon_path.to_string();
    e1.destination_ip = "198.51.100.23".to_string();
    e1.destination_port = 443;
    e1.protocol = "tcp".to_string();
    e1.is_suspicious = true;

    let mut e2 = base_event(9002, 1_787_000_130.0, 22, SysmonEventType::Dns);
    e2.timestamp = "2026-08-20T10:02:10.000Z".to_string();
    e2.process_id = 1800;
    e2.process_name = "OneDrive.exe".to_string();
    e2.process_path = r"C:\Program Files\Microsoft OneDrive\OneDrive.exe".to_string();
    e2.query_name = "graph.microsoft.com".to_string();

    let event_items = vec![e1, e2];

    WorkspaceRefresh {
        autorun_items: Some(autorun_items),
        network_items: Some(network_items),
        event_items: Some(event_items),
        ..Default::default()
    }
}

struct Bench {
    page: WorkspacePageState,
    ctx: AppContext,
    rt: tokio::runtime::Runtime,
    inited: bool,
    pending_refresh: Option<WorkspaceRefresh>,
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
        let mut page = WorkspacePageState::default();
        page.load_persisted(&ctx.app_dirs.config_dir());
        Self {
            page,
            ctx,
            rt,
            inited: false,
            pending_refresh: None,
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
        .join("shots-p6-workspace");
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
    if let Some(r) = bench.pending_refresh.take() {
        bench.page.apply_refresh(r);
    }

    let pal = irtool_egui::design::theme::palette();
    egui::Panel::bottom("ws_stats_bar")
        .frame(
            egui::Frame::new()
                .fill(pal.bg_elev1)
                .inner_margin(egui::Margin::symmetric(12, 6)),
        )
        .show_separator_line(true)
        .show(ui, |ui| {
            bench.page.render_stats_bar(ui);
        });

    if bench.page.detail_visible {
        let frame = egui::Frame::new()
            .fill(pal.bg_elev1)
            .inner_margin(egui::Margin::symmetric(10, 6));
        match bench.page.detail_dock {
            DetailDock::Right => {
                egui::Panel::right("ws_detail_right")
                    .default_size(380.0)
                    .resizable(true)
                    .frame(frame)
                    .show(ui, |ui| {
                        bench.page.render_detail_panel(ui, &bench.ctx, bench.rt.handle());
                    });
            }
            DetailDock::Bottom => {
                egui::Panel::bottom("ws_detail_bottom")
                    .default_size(240.0)
                    .resizable(true)
                    .frame(frame)
                    .show(ui, |ui| {
                        bench.page.render_detail_panel(ui, &bench.ctx, bench.rt.handle());
                    });
            }
        }
    }

    egui::CentralPanel::default()
        .frame(egui::Frame::new().fill(pal.bg_base))
        .show(ui, |ui| {
            bench.page.render(ui, &bench.ctx, bench.rt.handle());
        });
}

#[test]
fn workspace_s7_s8_rules_scan_tables_and_cross_source_association() {
    let _guard = ConfigGuard::take();

    let mut harness = Harness::builder()
        .with_size(egui::vec2(1180.0, 780.0))
        .build_ui_state(ui_frame, Bench::new());

    // 1. 注入三源样例数据
    harness.state_mut().pending_refresh = Some(sample_refresh());
    harness.run_steps(3);

    harness.get_by_label("持久化项 (2)");
    harness.get_by_label("网络连接 (2)");
    harness.get_by_label("事件 (2)");

    // 2. 验证 S7：打开「规则管理」→ 展开外置恶意 IP 清单 → 写入 198.51.100.23 并保存落盘
    harness.get_by_label("规则管理").click();
    harness.run_steps(3);
    assert!(harness.state().page.rule_manager_open);

    harness.get_by_label("恶意 IP / IOC 清单（malicious-ips.txt）").click();
    harness.run_steps(3);
    harness.state_mut().page.malicious_ips_draft = "198.51.100.23".to_string();
    harness.run_steps(2);
    save_shot(&mut harness, "02_rule_manager_ioc.png");

    harness.get_by_label("保存 IOC 清单").click();
    harness.run_steps(3);

    // 验证 S7 & S8 落盘文件确实已更新
    let config_dir = harness.state().ctx.app_dirs.config_dir();
    let (reloaded_rules, reloaded_iocs) = workspace_rules::load_rules(&config_dir);
    assert_eq!(reloaded_iocs, "198.51.100.23");
    let net_rule = reloaded_rules
        .iter()
        .find(|r| r.id == RULE_ID_MALICIOUS_IP_NET)
        .unwrap();
    assert_eq!(net_rule.conditions[0].value, "198.51.100.23");

    // 关闭规则管理弹窗
    harness.state_mut().page.rule_manager_open = false;
    harness.run_steps(2);

    // 3. 点击「规则扫描」：应同时命中 Temp 持久化 + 外置恶意 IP 网络连接 + 外置恶意 IP 事件
    harness.get_by_label("规则扫描").click();
    harness.run_steps(3);
    assert_eq!(harness.state().page.autorun_matched_rules.len(), 1);
    assert_eq!(harness.state().page.network_matched_rules.len(), 1);
    assert_eq!(harness.state().page.event_matched_rules.len(), 1);

    // 4. 选中命中的持久化条目，验证右侧详情面板、匹配规则与跨源关联按钮
    harness.get_by_label("SuspiciousUpdater").click();
    harness.run_steps(3);
    assert!(harness.state().page.detail_visible);
    harness.get_by_label("Temp 目录可疑持久化");
    harness.get_by_label("关联分析");
    save_shot(&mut harness, "01_autoruns_scanned_detail.png");

    // 5. 点击跨源关联的「网络连接 (1)」按钮，验证自动切换到 Network Tab
    harness.get_by_label("网络连接 (1)").click();
    harness.run_steps(3);
    assert_eq!(harness.state().page.active_tab, WorkspaceTab::Network);

    // 选中恶意 IP 网络连接并切换详情到底部停靠
    harness.get_by_label("198.51.100.23:443").click();
    harness.run_steps(3);
    assert!(harness.state().page.detail_visible);
    harness.get_by_label("详情在下方").click();
    harness.run_steps(3);
    assert_eq!(harness.state().page.detail_dock, DetailDock::Bottom);
    save_shot(&mut harness, "03_network_tab_bottom_dock.png");

    // 6. 切到事件 Tab 并验证渲染
    harness.get_by_label("事件 (2)").click();
    harness.run_steps(3);
    assert_eq!(harness.state().page.active_tab, WorkspaceTab::Events);
    harness.get_by_label("graph.microsoft.com");
    save_shot(&mut harness, "04_events_tab.png");

    // 7. 全局搜索与重置
    harness.state_mut().page.search_query = "OneDrive".to_string();
    harness.get_by_label("搜索").click();
    harness.run_steps(2);
    assert_eq!(
        harness
            .state()
            .page
            .filtered_autorun_ids
            .as_ref()
            .map(|s| s.len()),
        Some(1)
    );
    harness.get_by_label("重置").click();
    harness.run_steps(2);
    assert!(harness.state().page.filtered_autorun_ids.is_none());
}
