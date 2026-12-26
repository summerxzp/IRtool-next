//! P6-6 后台监控与告警页（monitor）kittest 无头交互验收。
//!
//! 覆盖：4×2 遥测卡片渲染（前台 / 后台模式切换）→ 实时告警 `push_alert` 与清空 →
//! 事件类型切换胶囊 → DNS / SNI 配置弹窗（勾选开关 + 关闭）→
//! 进入后台模式确认框（打开 + 取消）→ 规则列表与「前往设置」跳转标志 →
//! 3 列快速预设卡片切换（低开销 / 均衡 / 深度捕获）+ 反馈横幅，
//! 并导出验收截图到 `target/shots-p6-monitor/`。

use std::path::PathBuf;

use eframe::egui;
use egui_kittest::kittest::Queryable;
use egui_kittest::Harness;
use irtool_service::context::AppContext;
use irtool_service::types::{Alert, MonitorConfig, MonitorRule, NotifyConfig, RuntimeMode, RuntimeTelemetry};

use irtool_egui::pages::monitor::{MonitorPageState, MonitorRefresh};

fn sample_refresh(is_background: bool) -> MonitorRefresh {
    let cfg = MonitorConfig {
        retention_days: 14,
        max_size_mb: 512,
        db_path: r"C:\IRtool\data\monitor.db".to_string(),
        persist_event_types: vec!["dns".to_string(), "network_connect".to_string()],
        enable_dns_pcap: false,
        enable_sni: false,
        rules: vec![
            MonitorRule {
                id: "rule-c2".to_string(),
                name: "可疑外连域名".to_string(),
                enabled: true,
                event_types: vec!["dns".to_string(), "tls_sni".to_string()],
                targets: vec!["*.evil.example".to_string()],
            },
            MonitorRule {
                id: "rule-inject".to_string(),
                name: "远程线程注入告警".to_string(),
                enabled: false,
                event_types: vec!["create_remote_thread".to_string()],
                targets: vec!["lsass.exe".to_string()],
            },
        ],
        notify_config: NotifyConfig {
            feishu_webhook_url: String::new(),
            popup_duration_secs: 10,
            popup_rule_ids: vec!["rule-c2".to_string()],
            feishu_rule_ids: vec!["rule-c2".to_string()],
        },
        ..Default::default()
    };

    MonitorRefresh {
        config: Some(cfg),
        telemetry: Some(RuntimeTelemetry {
            mode: if is_background {
                RuntimeMode::Background
            } else {
                RuntimeMode::Foreground
            },
            started_at: Some(1_787_000_000_000),
            events_written: 12_480,
            events_dropped: 3,
            last_event_at: Some(1_787_003_600_000),
            last_error: None,
        }),
        is_background: Some(is_background),
        event_count: Some(54_321),
        db_size: Some(4 * 1024 * 1024 + 512 * 1024),
        ..Default::default()
    }
}

fn sample_alert() -> Alert {
    Alert {
        id: 1,
        timestamp: 1_787_003_612_000,
        rule_name: "可疑外连域名".to_string(),
        event_type: "dns".to_string(),
        process_name: "powershell.exe".to_string(),
        key_field: "beacon.evil.example".to_string(),
        action_taken: "popup+feishu".to_string(),
        raw_json: String::new(),
    }
}

struct Bench {
    page: MonitorPageState,
    ctx: AppContext,
    rt: tokio::runtime::Runtime,
    inited: bool,
    pending_refresh: Option<MonitorRefresh>,
    pending_alert: Option<Alert>,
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
        Self {
            page: MonitorPageState::default(),
            ctx,
            rt,
            inited: false,
            pending_refresh: None,
            pending_alert: None,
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
        .join("shots-p6-monitor");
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
    if let Some(a) = bench.pending_alert.take() {
        bench.page.push_alert(&a);
    }

    egui::CentralPanel::default()
        .frame(egui::Frame::new().fill(irtool_egui::design::theme::palette().bg_base))
        .show(ui, |ui| {
            bench.page.render(ui, &bench.ctx, bench.rt.handle());
        });
}

#[test]
fn monitor_page_cards_alerts_dialogs_presets_and_navigation() {
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1000.0, 1180.0))
        .build_ui_state(ui_frame, Bench::new());

    // 1. 注入遥测 + 配置 + 一条实时告警
    harness.state_mut().pending_refresh = Some(sample_refresh(false));
    harness.state_mut().pending_alert = Some(sample_alert());
    harness.run_steps(3);

    // 验证运行状态卡片核心标签与数值
    harness.get_by_label("运行状态");
    harness.get_by_label("前台");
    harness.get_by_label("进入后台模式");
    harness.get_by_label("12480");
    harness.get_by_label("54321");
    harness.get_by_label("3");

    // 验证实时告警已渲染
    harness.get_by_label("实时告警");
    harness.get_by_label("beacon.evil.example");
    harness.get_by_label("powershell.exe");

    save_shot(&mut harness, "01_overview_with_alert.png");

    // 2. 清空实时告警
    harness.get_by_label("清空告警").click();
    harness.run_steps(2);
    harness.get_by_label("暂无触发的告警记录");

    // 3. 切换后台运行状态徽章
    harness.state_mut().pending_refresh = Some(MonitorRefresh {
        is_background: Some(true),
        ..Default::default()
    });
    harness.run_steps(2);
    harness.get_by_label("后台运行");
    harness.get_by_label("退出后台模式");

    // 切回前台以测试进入后台确认弹窗
    harness.state_mut().pending_refresh = Some(MonitorRefresh {
        is_background: Some(false),
        ..Default::default()
    });
    harness.run_steps(2);

    // 4. 点击「进入后台模式」打开确认框并点击「取消」
    harness.get_by_label("进入后台模式").click();
    harness.run_steps(3);
    assert!(harness.state().page.confirm_dialog_open);
    harness.get_by_label("进入后台监控模式");
    save_shot(&mut harness, "02_enter_bg_dialog.png");

    harness.get_by_label("取消").click();
    harness.run_steps(3);
    assert!(!harness.state().page.confirm_dialog_open);

    // 5. 事件类型胶囊切换：点「TLS SNI」应加入 persist_event_types
    assert!(!harness
        .state()
        .page
        .config
        .persist_event_types
        .iter()
        .any(|t| t == "tls_sni"));
    harness.get_by_label("TLS SNI").click();
    harness.run_steps(2);
    assert!(harness
        .state()
        .page
        .config
        .persist_event_types
        .iter()
        .any(|t| t == "tls_sni"));

    // 6. 打开 DNS / SNI 配置弹窗并勾选两项开关，然后关闭
    harness.get_by_label("配置").click();
    harness.run_steps(3);
    assert!(harness.state().page.dns_sni_dialog_open);
    harness.get_by_label("DNS / SNI 配置");
    harness.get_by_label("PCAP DNS 抓包").click();
    harness.run_steps(3);
    harness.get_by_label("TLS SNI 提取").click();
    harness.run_steps(3);
    assert!(harness.state().page.config.enable_dns_pcap);
    assert!(harness.state().page.config.enable_sni);
    save_shot(&mut harness, "03_dns_sni_dialog.png");

    harness.get_all_by_label("关闭").last().unwrap().click();
    harness.run_steps(3);
    assert!(!harness.state().page.dns_sni_dialog_open);

    // 7. 规则区域「前往设置」跳转标志
    assert!(!harness.state_mut().page.take_nav_settings());
    harness.get_by_label("前往设置").click();
    harness.run_steps(2);
    assert!(harness.state_mut().page.take_nav_settings());
    assert!(!harness.state_mut().page.take_nav_settings());

    // 8. 快速预设：低开销 → 深度捕获
    harness.get_by_label("低开销").click();
    harness.run_steps(2);
    assert!(!harness.state().page.config.enable_sni);
    assert!(!harness.state().page.config.enable_dns_pcap);
    assert_eq!(
        harness.state().page.config.persist_event_types,
        vec!["dns".to_string(), "network_connect".to_string()]
    );
    harness.get_by_label("已应用预设：低开销");

    harness.get_by_label("深度捕获").click();
    harness.run_steps(2);
    assert!(harness.state().page.config.enable_sni);
    assert!(harness.state().page.config.enable_dns_pcap);
    assert!(harness.state().page.config.persist_event_types.len() >= 7);
    harness.get_by_label("已应用预设：深度捕获");

    save_shot(&mut harness, "04_deep_preset_applied.png");
}
