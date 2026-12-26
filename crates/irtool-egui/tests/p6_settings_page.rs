//! P6-7 系统设置页（settings）kittest 无头交互验收。
//!
//! 覆盖：左侧 4 Tab 导航切换 → 告警规则（增/删规则、事件类型胶囊开关）→
//! 通知配置（弹窗全选/取消全选、飞书 Webhook 显隐切换）→
//! 数据源（TLS SNI / DNS 抓包开关）→ 导入导出页与语言下拉切换（并还原中文），
//! 并导出验收截图到 `target/shots-p6-settings/`。

use std::path::PathBuf;

use eframe::egui;
use egui_kittest::kittest::Queryable;
use egui_kittest::Harness;
use irtool_service::context::AppContext;
use irtool_service::types::{MonitorConfig, MonitorRule, NotifyConfig};

use irtool_egui::pages::settings::{SettingsPageState, SettingsRefresh, SettingsTab};

/// 保护本机 `ui-state.json`（语言切换会写入），测试退出自动还原。
struct StateFileGuard {
    path: PathBuf,
    backup: Option<Vec<u8>>,
}

impl StateFileGuard {
    fn take() -> Self {
        let dir = irtool_core::AppDirs::detect().config_dir();
        let path = dir.join("ui-state.json");
        let backup = std::fs::read(&path).ok();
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
        irtool_egui::design::theme::set_language(irtool_egui::design::theme::Language::ZhCn);
    }
}

fn sample_refresh() -> SettingsRefresh {
    let cfg = MonitorConfig {
        enable_sni: false,
        enable_dns_pcap: true,
        rules: vec![
            MonitorRule {
                id: "rule-c2".to_string(),
                name: "C2 域名告警".to_string(),
                enabled: true,
                event_types: vec!["dns".to_string(), "tls_sni".to_string()],
                targets: vec!["*.evil.example".to_string(), "185.220.101.0/24".to_string()],
            },
            MonitorRule {
                id: "rule-inject".to_string(),
                name: "进程注入告警".to_string(),
                enabled: false,
                event_types: vec!["create_remote_thread".to_string()],
                targets: vec!["lsass.exe".to_string()],
            },
        ],
        notify_config: NotifyConfig {
            feishu_webhook_url: "https://open.feishu.cn/open-apis/bot/v2/hook/abc123456789xyz".to_string(),
            popup_duration_secs: 10,
            popup_rule_ids: vec!["rule-c2".to_string()],
            feishu_rule_ids: vec![],
        },
        ..Default::default()
    };

    SettingsRefresh {
        config: Some(cfg),
        ..Default::default()
    }
}

struct Bench {
    page: SettingsPageState,
    ctx: AppContext,
    rt: tokio::runtime::Runtime,
    inited: bool,
    pending_refresh: Option<SettingsRefresh>,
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
            page: SettingsPageState::default(),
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
        .join("shots-p6-settings");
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
    bench.page.render(ui, &bench.ctx, bench.rt.handle());
}

#[test]
fn settings_page_all_tabs_rules_notifications_datasource_and_language() {
    let _guard = StateFileGuard::take();

    let mut harness = Harness::builder()
        .with_size(egui::vec2(1020.0, 760.0))
        .build_ui_state(ui_frame, Bench::new());

    // 1. 注入初始配置，验证告警规则页
    harness.state_mut().pending_refresh = Some(sample_refresh());
    harness.run_steps(3);

    assert_eq!(harness.state().page.active_tab, SettingsTab::AlertRules);
    assert_eq!(harness.state().page.config.rules.len(), 2);
    harness.get_by_label("添加规则");
    save_shot(&mut harness, "01_alert_rules.png");

    // 连续点击「添加规则」两次，验证唯一 ID 且规则数增长为 4
    harness.get_by_label("添加规则").click();
    harness.run_steps(2);
    harness.get_by_label("添加规则").click();
    harness.run_steps(2);
    assert_eq!(harness.state().page.config.rules.len(), 4);
    assert_ne!(
        harness.state().page.config.rules[2].id,
        harness.state().page.config.rules[3].id
    );

    // 删除最后两条新增规则，恢复到 2 条
    harness.get_all_by_label("删除").last().unwrap().click();
    harness.run_steps(2);
    harness.get_all_by_label("删除").last().unwrap().click();
    harness.run_steps(2);
    assert_eq!(harness.state().page.config.rules.len(), 2);

    // 在第一条规则中点击「文件创建」事件胶囊，应加入 event_types
    assert!(!harness.state().page.config.rules[0]
        .event_types
        .iter()
        .any(|e| e == "file_create"));
    harness.get_all_by_label("文件创建").next().unwrap().click();
    harness.run_steps(2);
    assert!(harness.state().page.config.rules[0]
        .event_types
        .iter()
        .any(|e| e == "file_create"));

    // 2. 切到「通知配置」Tab
    harness.get_by_label("通知配置").click();
    harness.run_steps(3);
    assert_eq!(harness.state().page.active_tab, SettingsTab::Notification);
    harness.get_by_label("弹窗通知");
    harness.get_by_label("飞书通知");

    // 弹窗「全选」应选中全部 2 条规则
    harness.get_all_by_label("全选").next().unwrap().click();
    harness.run_steps(2);
    assert_eq!(harness.state().page.config.notify_config.popup_rule_ids.len(), 2);

    // 飞书 Webhook 显隐切换
    assert!(!harness.state().page.revealed_feishu_url);
    harness.get_by_label("显示").click();
    harness.run_steps(2);
    assert!(harness.state().page.revealed_feishu_url);
    save_shot(&mut harness, "02_notification.png");

    harness.get_by_label("隐藏").click();
    harness.run_steps(2);
    assert!(!harness.state().page.revealed_feishu_url);

    // 3. 切到「数据源」Tab
    harness.get_by_label("数据源").click();
    harness.run_steps(3);
    assert_eq!(harness.state().page.active_tab, SettingsTab::DataSource);
    harness.get_by_label("数据源配置");

    assert!(!harness.state().page.config.enable_sni);
    assert!(harness.state().page.config.enable_dns_pcap);
    harness.get_by_label("TLS SNI 提取").click();
    harness.run_steps(2);
    harness.get_by_label("网络层 DNS 抓包").click();
    harness.run_steps(2);
    assert!(harness.state().page.config.enable_sni);
    assert!(!harness.state().page.config.enable_dns_pcap);
    save_shot(&mut harness, "03_data_source.png");

    // 4. 切到「导入导出」Tab
    harness.get_by_label("导入导出").click();
    harness.run_steps(3);
    assert_eq!(harness.state().page.active_tab, SettingsTab::ImportExport);
    harness.get_by_label("导出配置");
    harness.get_by_label("导入配置");
    save_shot(&mut harness, "04_import_export.png");

    // 5. 语言下拉切换到 English 并验证文案实时响应
    harness.get_by_label("简体中文").click();
    harness.run_steps(2);
    harness.get_by_label("English").click();
    harness.run_steps(3);
    harness.get_by_label("Export Config");
    harness.get_by_label("Import Config");
}
