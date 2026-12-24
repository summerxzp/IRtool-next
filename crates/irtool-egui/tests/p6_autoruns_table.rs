//! P6-3 持久化检测页（autoruns）kittest 无头交互验收（复刻 P5/P6-2 范式）。
//!
//! 覆盖：空态 → 多类别/多签名状态渲染 → 表头排序 → 状态/签名/分类多选过滤 →
//! 行选中开详情 + 右/底 dock 切换 + 风险原因展示 → 密度切换 → 右键菜单 →
//! 删除确认框 → 批量哈希确认框，并导出验收截图到 `target/shots-p6-autoruns/`。

use std::path::PathBuf;

use eframe::egui;
use egui_kittest::kittest::Queryable;
use egui_kittest::Harness;
use irtool_service::context::AppContext;
use irtool_service::types::{AutorunItem, RiskLevel, SignatureStatus};

use irtool_egui::pages::autoruns::AutorunsPageState;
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

fn sample_items() -> Vec<AutorunItem> {
    vec![
        AutorunItem {
            id: 1,
            category: "Logon".into(),
            entry: "SecurityHealth".into(),
            enabled: true,
            location: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".into(),
            description: "Windows Security notification icon".into(),
            publisher: "Microsoft Corporation".into(),
            image_path: Some(r"C:\Windows\System32\SecurityHealthSystray.exe".into()),
            launch_string: Some(r"C:\Windows\System32\SecurityHealthSystray.exe".into()),
            timestamp: Some("2026-08-10 08:30".into()),
            file_exists: true,
            file_size: Some(152_064),
            file_version: Some("10.0.26100.1".into()),
            service_name: None,
            md5: None,
            sha256: Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into()),
            risk: RiskLevel::Safe,
            risk_reasons: vec![],
            signature: SignatureStatus::Valid {
                signer: "Microsoft Windows".into(),
            },
        },
        AutorunItem {
            id: 2,
            category: "Logon".into(),
            entry: "UpdaterBeacon".into(),
            enabled: true,
            location: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".into(),
            description: "Suspicious user updater".into(),
            publisher: String::new(),
            image_path: Some(r"C:\Users\Public\updater_beacon.exe".into()),
            launch_string: Some(r"C:\Users\Public\updater_beacon.exe --silent".into()),
            timestamp: Some("2026-12-07 23:14".into()),
            file_exists: true,
            file_size: Some(48_128),
            file_version: None,
            service_name: None,
            md5: None,
            sha256: None,
            risk: RiskLevel::HighRisk,
            risk_reasons: vec!["文件未签名".into(), "位于用户可写目录".into()],
            signature: SignatureStatus::Unsigned,
        },
        AutorunItem {
            id: 3,
            category: "Services".into(),
            entry: "LegacyAgentSvc".into(),
            enabled: true,
            location: r"HKLM\System\CurrentControlSet\Services\LegacyAgentSvc".into(),
            description: "Legacy monitoring service".into(),
            publisher: "Acme Corp".into(),
            image_path: Some(r"C:\ProgramData\Legacy\agent.exe".into()),
            launch_string: Some(r"C:\ProgramData\Legacy\agent.exe -service".into()),
            timestamp: Some("2025-11-02 14:20".into()),
            file_exists: false,
            file_size: None,
            file_version: None,
            service_name: Some("LegacyAgentSvc".into()),
            md5: None,
            sha256: None,
            risk: RiskLevel::HighRisk,
            risk_reasons: vec!["镜像文件不存在".into()],
            signature: SignatureStatus::Invalid {
                message: "Revoked".into(),
            },
        },
        AutorunItem {
            id: 4,
            category: "Scheduled Tasks".into(),
            entry: "NightlyBackupTask".into(),
            enabled: false,
            location: r"\Microsoft\Windows\Backup\Nightly".into(),
            description: "Disabled backup job".into(),
            publisher: "Contoso Ltd".into(),
            image_path: Some(r"C:\Tools\backup.exe".into()),
            launch_string: Some(r"C:\Tools\backup.exe /quiet".into()),
            timestamp: Some("2026-01-15 03:00".into()),
            file_exists: true,
            file_size: Some(2_400_000),
            file_version: Some("2.1.0".into()),
            service_name: None,
            md5: None,
            sha256: None,
            risk: RiskLevel::Safe,
            risk_reasons: vec![],
            signature: SignatureStatus::Valid {
                signer: "Contoso Ltd".into(),
            },
        },
    ]
}

struct Bench {
    page: AutorunsPageState,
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
        let mut page = AutorunsPageState::default();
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
        .join("shots-p6-autoruns");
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
        bench.page.replace_items(sample_items());
    }

    egui::Panel::bottom("autoruns_stats_bar")
        .frame(
            egui::Frame::new()
                .fill(irtool_egui::design::theme::palette().bg_elev1)
                .inner_margin(egui::Margin::symmetric(12, 6)),
        )
        .show_separator_line(true)
        .show(ui, |ui| {
            bench.page.render_stats_bar(ui);
        });

    if bench.page.detail_visible && bench.page.selected_id.is_some() {
        let frame = egui::Frame::new()
            .fill(irtool_egui::design::theme::palette().bg_elev1)
            .inner_margin(egui::Margin::symmetric(8, 4));
        match bench.page.detail_dock {
            DetailDock::Right => {
                egui::Panel::right("autoruns_detail_right")
                    .default_size(380.0)
                    .resizable(true)
                    .frame(frame)
                    .show(ui, |ui| {
                        bench.page.render_detail_panel(ui, &bench.ctx, bench.rt.handle());
                    });
            }
            DetailDock::Bottom => {
                egui::Panel::bottom("autoruns_detail_bottom")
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
fn p6_autoruns_table_interactions() {
    let _guard = StateFileGuard::take();

    let mut harness = Harness::new_ui_state(ui_frame, Bench::new());
    harness.set_size(egui::vec2(1280.0, 760.0));

    // ── 1. 空态检查 ──────────────────────────────────────────
    harness.run_steps(2);
    assert!(
        harness.root().query_by_label("尚未扫描持久化项").is_some(),
        "空态应显示引导标题"
    );

    // ── 2. 注入样本并渲染 ────────────────────────────────────
    harness.state_mut().feed_requested = true;
    harness.run_steps(4);
    assert!(harness.root().query_by_label("SecurityHealth").is_some());
    assert!(harness.root().query_by_label("UpdaterBeacon").is_some());
    assert!(harness.root().query_by_label("LegacyAgentSvc").is_some());
    assert!(harness.root().query_by_label("NightlyBackupTask").is_some());
    save_shot(&mut harness, "kittest-autoruns-overview.png");

    // ── 3. 表头点击排序（条目列）──────────────────────────────
    harness.root().get_all_by_label("条目").next().unwrap().click();
    harness.run_steps(4);
    let y_legacy = harness.root().get_by_label("LegacyAgentSvc").rect().top();
    let y_updater = harness.root().get_by_label("UpdaterBeacon").rect().top();
    assert!(
        y_legacy < y_updater,
        "条目升序时 LegacyAgentSvc 应在 UpdaterBeacon 上方"
    );

    // ── 4. 状态下拉过滤（已禁用）──────────────────────────────
    harness.root().get_by_label("全部状态").click();
    harness.run_steps(3);
    harness.root().get_all_by_label("已禁用").next().unwrap().click();
    harness.run_steps(4);
    assert!(harness.root().query_by_label("NightlyBackupTask").is_some());
    assert!(harness.root().query_by_label("UpdaterBeacon").is_none());
    // 恢复全部状态
    harness.root().get_all_by_label("已禁用").next().unwrap().click();
    harness.run_steps(3);
    harness.root().get_by_label("全部状态").click();
    harness.run_steps(4);
    assert!(harness.root().query_by_label("UpdaterBeacon").is_some());

    // ── 5. 签名下拉过滤（未签名）──────────────────────────────
    harness.root().get_by_label("全部签名").click();
    harness.run_steps(3);
    harness.root().get_by_label("未签名").click();
    harness.run_steps(4);
    assert!(harness.root().query_by_label("UpdaterBeacon").is_some());
    assert!(harness.root().query_by_label("SecurityHealth").is_none());
    // 恢复全部签名
    harness.root().get_by_label("未签名").click();
    harness.run_steps(3);
    harness.root().get_by_label("全部签名").click();
    harness.run_steps(4);
    assert!(harness.root().query_by_label("SecurityHealth").is_some());

    // ── 6. 分类多选下拉过滤（Services）────────────────────────
    harness.root().get_by_label("分类").click();
    harness.run_steps(3);
    harness.root().get_all_by_label("Services").last().unwrap().click();
    harness.run_steps(4);
    assert!(harness.root().query_by_label("LegacyAgentSvc").is_some());
    assert!(harness.root().query_by_label("SecurityHealth").is_none());
    // 取消全选并关闭弹层
    harness.root().get_by_label("取消全选").click();
    harness.run_steps(3);
    harness.root().get_by_label("分类").click();
    harness.run_steps(3);
    assert!(harness.root().query_by_label("SecurityHealth").is_some());

    // ── 7. 行选中开详情 + 风险原因 + 右/底 dock 切换 ──────────
    harness.root().get_by_label("UpdaterBeacon").click();
    harness.run_steps(4);
    assert!(
        harness.root().query_by_label("文件未签名").is_some(),
        "详情面板应展示风险原因徽章"
    );
    assert_eq!(harness.state().page.detail_dock, DetailDock::Right);
    save_shot(&mut harness, "kittest-autoruns-detail-right.png");

    // 切换到底部 dock
    harness.root().get_by_label("详情在下方").click();
    harness.run_steps(4);
    assert_eq!(harness.state().page.detail_dock, DetailDock::Bottom);
    save_shot(&mut harness, "kittest-autoruns-detail-bottom.png");

    // 关闭详情
    harness.root().get_by_label("关闭").click();
    harness.run_steps(4);
    assert!(harness.root().query_by_label("文件未签名").is_none());

    // ── 8. 密度切换（紧凑 → 标准 → 紧凑）──────────────────────
    harness.root().get_by_label("紧凑").click();
    harness.run_steps(4);
    assert!(harness.root().query_by_label("标准").is_some());
    harness.root().get_by_label("标准").click();
    harness.run_steps(4);

    // ── 9. 右键菜单 + 删除确认框 ──────────────────────────────
    harness.root().get_by_label("LegacyAgentSvc").click_secondary();
    harness.run_steps(4);
    save_shot(&mut harness, "kittest-autoruns-context-menu.png");
    assert!(harness.root().query_by_label("复制行").is_some());
    assert!(harness.root().query_by_label("验证签名 (Sigcheck)").is_some());
    assert!(harness.root().query_by_label("打开服务管理器").is_some());

    // 点击右键菜单的删除（位于菜单中，避开详情面板的删除按钮）
    harness.root().get_all_by_label("删除").last().unwrap().click();
    harness.run_steps(4);
    assert!(
        harness.root().query_by_label("确认删除持久化项").is_some(),
        "点击删除应弹出确认框"
    );
    harness.root().get_by_label("取消").click();
    harness.run_steps(3);

    // ── 10. 批量哈希确认框 ────────────────────────────────────
    harness.root().get_by_label("批量计算Hash").click();
    harness.run_steps(4);
    assert!(
        harness.root().query_by_label("批量计算 Hash").is_some(),
        "点击批量计算Hash应弹出确认框"
    );
}
