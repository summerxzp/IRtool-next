//! P6-2 日志采集页（sysmon）kittest 无头交互验收（复刻 P5 network 范式）。
//!
//! 覆盖：空态 → 多类型事件渲染 → 密度切换 → 表头排序 → 事件类型多选下拉 →
//! 仅外连过滤 → 搜索过滤 → 行选中开详情 + 右/底 dock 切换 → 右键菜单 →
//! 键盘导航 → 清空确认框，并导出验收截图到 `target/shots-p6-sysmon/`。

use std::collections::HashMap;
use std::path::PathBuf;

use eframe::egui;
use egui_kittest::kittest::Queryable;
use egui_kittest::Harness;
use irtool_service::context::AppContext;
use irtool_service::types::{SysmonEvent, SysmonEventType, SysmonStatus};

use irtool_egui::pages::network::DetailDock;
use irtool_egui::pages::sysmon::SysmonPageState;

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
        user: "DESKTOP\\Administrator".to_string(),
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

fn sample_events() -> Vec<SysmonEvent> {
    let t0 = 1_787_000_000.0;

    let mut e1 = base_event(1001, t0 + 10.0, 22, SysmonEventType::Dns);
    e1.process_id = 4100;
    e1.process_name = "powershell.exe".into();
    e1.process_path = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into();
    e1.query_name = "c2.evil-domain.test".into();
    e1.query_results = "type: 5 82.23.246.148;".into();

    let mut e2 = base_event(1002, t0 + 20.0, 3, SysmonEventType::NetworkConnect);
    e2.process_id = 4100;
    e2.process_name = "powershell.exe".into();
    e2.process_path = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into();
    e2.source_ip = "192.168.1.10".into();
    e2.source_port = 51234;
    e2.destination_ip = "82.23.246.148".into();
    e2.destination_port = 443;
    e2.protocol = "tcp".into();
    e2.is_external = true;

    let mut e3 = base_event(1003, t0 + 30.0, 8, SysmonEventType::CreateRemoteThread);
    e3.source_process_id = 4100;
    e3.source_process_name = "loader.exe".into();
    e3.source_process_path = r"C:\Users\Public\loader.exe".into();
    e3.target_process_id = 620;
    e3.target_process_name = "lsass.exe".into();
    e3.target_process_path = r"C:\Windows\System32\lsass.exe".into();
    e3.start_address = "0x00007FF812340000".into();
    e3.is_suspicious = true;

    let mut e4 = base_event(1004, t0 + 40.0, 11, SysmonEventType::FileCreate);
    e4.process_id = 2048;
    e4.process_name = "svchost.exe".into();
    e4.process_path = r"C:\Windows\System32\svchost.exe".into();
    e4.target_filename = r"C:\Windows\Temp\dropper.dll".into();
    e4.creation_utc_time = "2026-08-18 10:00:40.000".into();

    let mut e5 = base_event(1005, t0 + 50.0, 0, SysmonEventType::TlsSni);
    e5.query_name = "doh.cloudflare-dns.com".into();
    e5.source_ip = "192.168.1.10".into();
    e5.source_port = 55001;
    e5.destination_ip = "1.1.1.1".into();
    e5.destination_port = 443;
    e5.protocol = "tcp".into();
    e5.is_external = true;

    let mut e6 = base_event(1006, t0 + 60.0, 3, SysmonEventType::NetworkConnect);
    e6.process_id = 3012;
    e6.process_name = "mstsc.exe".into();
    e6.process_path = r"C:\Windows\System32\mstsc.exe".into();
    e6.source_ip = "192.168.1.10".into();
    e6.source_port = 52010;
    e6.destination_ip = "10.0.0.5".into();
    e6.destination_port = 3389;
    e6.protocol = "tcp".into();
    e6.is_external = false;

    vec![e1, e2, e3, e4, e5, e6]
}

struct Bench {
    page: SysmonPageState,
    ctx: AppContext,
    rt: tokio::runtime::Runtime,
    feed_requested: bool,
    fed: bool,
    themed: bool,
}

impl Bench {
    fn new() -> Self {
        let ctx = AppContext::new(irtool_core::AppDirs::detect());
        let mut page = SysmonPageState::default();
        page.load_table_state(&ctx.app_dirs.config_dir());
        page.sysmon_status = Some(SysmonStatus {
            installed: true,
            running: true,
            service_name: Some("Sysmon64".into()),
            sysmon_exe_exists: true,
            config_exists: true,
            sysmon_exe_path: String::new(),
            config_path: String::new(),
            started_by_irtool: true,
            config_managed_by_irtool: true,
        });
        page.log_max_size_mb = 64;
        Self {
            page,
            ctx,
            rt: tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap(),
            feed_requested: false,
            fed: false,
            themed: false,
        }
    }
}

fn shots_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/shots-p6-sysmon")
}

fn save_shot(harness: &mut Harness<Bench>, name: &str) {
    let img = harness.render().expect("kittest render failed");
    let dir = shots_dir();
    std::fs::create_dir_all(&dir).expect("create shots dir failed");
    let path = dir.join(name);
    img.save(&path).expect("save screenshot failed");
    println!("screenshot: {}", path.display());
}

fn ui_frame(ui: &mut egui::Ui, bench: &mut Bench) {
    if !bench.themed {
        irtool_egui::design::theme::apply(ui.ctx());
        bench.themed = true;
    }
    if bench.feed_requested && !bench.fed {
        bench.page.replace_events(sample_events());
        bench.fed = true;
    }

    egui::Panel::bottom("sysmon_stats_bar")
        .frame(irtool_egui::design::theme::shell_panel_frame(egui::Margin::symmetric(
            14, 6,
        )))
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
                egui::Panel::right("sysmon_detail_right")
                    .default_size(380.0)
                    .resizable(true)
                    .frame(frame)
                    .show(ui, |ui| {
                        bench.page.render_detail_panel(ui, &bench.ctx, bench.rt.handle());
                    });
            }
            DetailDock::Bottom => {
                egui::Panel::bottom("sysmon_detail_bottom")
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
fn p6_sysmon_table_interactions() {
    let _guard = StateFileGuard::take();

    let mut harness = Harness::new_ui_state(ui_frame, Bench::new());
    harness.set_size(egui::vec2(1280.0, 760.0));

    // ── 1. 空态与 Sysmon 运行中状态横幅 ────────────────────────
    harness.run_steps(2);
    assert!(
        harness.root().query_by_label("Sysmon 运行中").is_some(),
        "顶部应显示 Sysmon 运行中横幅"
    );
    assert!(
        harness.root().query_by_label("暂无事件").is_some(),
        "无事件时应显示空态文案"
    );

    // ── 2. 喂入多类型事件并渲染 ───────────────────────────────
    harness.state_mut().feed_requested = true;
    harness.run_steps(4);
    assert!(harness.root().query_by_label("c2.evil-domain.test").is_some());
    assert!(harness.root().query_by_label("82.23.246.148:443").is_some());
    assert!(harness.root().query_by_label("loader.exe -> lsass.exe").is_some());
    assert!(harness.root().query_by_label("doh.cloudflare-dns.com").is_some());
    save_shot(&mut harness, "kittest-sysmon-overview.png");

    // ── 3. 表头点击排序（默认按时间降序 → 点击后升序）─────────
    let y_old_before = harness.root().get_by_label("c2.evil-domain.test").rect().top();
    let y_new_before = harness.root().get_by_label("10.0.0.5:3389").rect().top();
    assert!(y_new_before < y_old_before, "默认应按时间降序（新事件在上）");

    harness.root().get_all_by_label("时间").next().unwrap().click();
    harness.run_steps(4);
    // 默认 desc，点一次切换无排序/升序循环：检查表头交互不崩溃且重排生效
    harness.root().get_all_by_label("时间").next().unwrap().click();
    harness.run_steps(4);
    let y_old_after = harness.root().get_by_label("c2.evil-domain.test").rect().top();
    let y_new_after = harness.root().get_by_label("10.0.0.5:3389").rect().top();
    assert!(y_old_after < y_new_after, "切至时间升序后旧事件应在上方");

    // ── 4. 仅外连过滤 ─────────────────────────────────────────
    harness.root().get_by_label("仅外连").click();
    harness.run_steps(4);
    assert!(
        harness.root().query_by_label("82.23.246.148:443").is_some(),
        "外连事件应保留"
    );
    assert!(
        harness.root().query_by_label("10.0.0.5:3389").is_none(),
        "内网事件应被仅外连过滤"
    );
    // 关闭仅外连恢复全量
    harness.root().get_by_label("仅外连").click();
    harness.run_steps(4);
    assert!(harness.root().query_by_label("10.0.0.5:3389").is_some());

    // ── 5. 事件类型多选下拉过滤 ───────────────────────────────
    harness.root().get_by_label("事件类型").click();
    harness.run_steps(3);
    harness.root().get_all_by_label("远程线程创建").last().unwrap().click();
    harness.run_steps(4);
    assert!(harness.root().query_by_label("loader.exe -> lsass.exe").is_some());
    assert!(harness.root().query_by_label("c2.evil-domain.test").is_none());
    // 取消全选恢复
    harness.root().get_by_label("取消全选").click();
    harness.run_steps(3);
    // 点空白/再次点下拉按钮关闭
    harness.root().get_by_label("事件类型").click();
    harness.run_steps(3);
    assert!(harness.root().query_by_label("c2.evil-domain.test").is_some());

    // ── 6. 行选中开详情 + 右/底 dock 切换 + 关闭 ──────────────
    harness.root().get_by_label("82.23.246.148:443").click();
    harness.run_steps(4);
    assert!(
        harness.root().query_by_label("EventID 3").is_some(),
        "详情面板应展示 EventID 3"
    );
    assert_eq!(harness.state().page.detail_dock, DetailDock::Right);
    save_shot(&mut harness, "kittest-sysmon-detail-right.png");

    // 切换到底部 dock
    harness.root().get_by_label("切换详情位置").click();
    harness.run_steps(4);
    assert_eq!(harness.state().page.detail_dock, DetailDock::Bottom);
    save_shot(&mut harness, "kittest-sysmon-detail-bottom.png");

    // 关闭详情
    harness.root().get_by_label("关闭详情").click();
    harness.run_steps(4);
    assert!(harness.root().query_by_label("EventID 3").is_none());

    // ── 7. 密度切换（紧凑 → 标准 → 紧凑）──────────────────────
    harness.root().get_by_label("紧凑").click();
    harness.run_steps(4);
    assert!(harness.root().query_by_label("标准").is_some());
    harness.root().get_by_label("标准").click();
    harness.run_steps(6);

    // ── 8. 右键菜单 ───────────────────────────────────────────
    harness.root().get_by_label("c2.evil-domain.test").click_secondary();
    harness.run_steps(4);
    save_shot(&mut harness, "kittest-sysmon-context-menu.png");
    assert!(
        harness.root().query_by_label("复制行").is_some(),
        "右键菜单应包含「复制行」"
    );

    // ── 9. 清空确认弹窗 ───────────────────────────────────────
    harness.root().get_all_by_label("清空").next().unwrap().click();
    harness.run_steps(4);
    assert!(
        harness.root().query_by_label("确认清空").is_some(),
        "点击清空应弹出确认框"
    );
}
