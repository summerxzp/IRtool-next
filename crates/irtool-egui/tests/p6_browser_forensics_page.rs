//! P6-9 浏览器取证页（browser_forensics）kittest 无头交互验收。
//!
//! 覆盖：CDP 状态徽章与控制钮 → Helper Extension 连接状态与安装引导弹窗 →
//! Tab 1 上下文归因（实时扩展事件流 `push_extension_event`）→
//! Tab 2 扩展清单（状态/风险过滤 + 右侧详情面板权限/IOC 展示）→
//! Tab 3 历史记录（时间锚点归因 Immediate/Nearby/Recent 展示）→
//! Tab 4 下载记录（危险分级高亮 + 详情面板）→
//! Tab 5 当前标签页，并导出验收截图到 `target/shots-p6-browser-forensics/`。

use std::path::PathBuf;

use eframe::egui;
use egui_kittest::kittest::Queryable;
use egui_kittest::Harness;
use irtool_browser_forensics::extension_risk::RiskLevel;
use irtool_browser_forensics::{
    AttributionLevel, BrowserKind, BrowserProfile, DangerType, DownloadAttribution, DownloadInfo, ExtensionInfo,
    ExtensionInventory, HistoryAttribution, HistoryEntry, HistoryList, IocMatch, RecentActivity, RecoveredTab,
    SessionRecoveryResult, TimeTier,
};
use irtool_net_monitor::{Family, NetEndpoint};
use irtool_service::context::AppContext;
use irtool_service::dto::browser_forensics::ExtensionAttributionPayload;
use irtool_service::dto::network::NetworkSnapshotPayload;
use irtool_service::types::{CmdlineStatus, ConnState, NetConn, Proto};

use irtool_egui::pages::browser_forensics::{BrowserForensicsMsg, BrowserForensicsPageState, CdpUiState, SubTab};
use irtool_egui::pages::network::DetailDock;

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

struct Bench {
    page: BrowserForensicsPageState,
    ctx: AppContext,
    rt: tokio::runtime::Runtime,
    inited: bool,
    seeded: bool,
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
        let mut page = BrowserForensicsPageState::default();
        page.load_table_state(&ctx.app_dirs.config_dir());
        Self {
            page,
            ctx,
            rt,
            inited: false,
            seeded: false,
        }
    }

    fn seed_data(&mut self) {
        self.page.apply_msg(BrowserForensicsMsg::Profiles(vec![
            BrowserProfile {
                browser: BrowserKind::Chrome,
                name: "Default".to_string(),
                display_name: Some("Default".to_string()),
                path: PathBuf::from(r"C:\Users\Admin\AppData\Local\Google\Chrome\User Data\Default"),
            },
            BrowserProfile {
                browser: BrowserKind::Edge,
                name: "Profile 1".to_string(),
                display_name: Some("Work".to_string()),
                path: PathBuf::from(r"C:\Users\Admin\AppData\Local\Microsoft\Edge\User Data\Profile 1"),
            },
        ]));
        self.page.apply_msg(BrowserForensicsMsg::CdpState(CdpUiState::Running {
            port: 9222,
            browser: "chrome".to_string(),
        }));
        self.page.push_extension_event(ExtensionAttributionPayload {
            timestamp: 1_787_003_612_000,
            request_id: "req-1".to_string(),
            url: "https://c2.evil.example/exfil".to_string(),
            method: "POST".to_string(),
            resource_type: Some("Fetch".to_string()),
            initiator: Some("chrome-extension://abcdefghijklmnopabcdefghijklmnop/bg.js".to_string()),
            attribution_status: "high-confidence".to_string(),
            extension_id: Some("abcdefghijklmnopabcdefghijklmnop".to_string()),
            extension_name: Some("ShadowProxy Helper".to_string()),
            level: AttributionLevel::Confirmed,
            target_type: Some("service_worker".to_string()),
            target_title: None,
            initiator_type: Some("script".to_string()),
            tab_id: None,
            tab_url: None,
            frame_id: None,
            document_url: None,
            redirect_from: None,
            server_ip: None,
            call_stack: None,
            status_code: None,
            error_text: None,
            is_update: false,
        });
        // 模拟 onResponseStarted 异步回填状态码 200 与远端真实 IP（用于与系统网络连接自动关联）
        self.page.push_extension_event(ExtensionAttributionPayload {
            timestamp: 1_787_003_612_300,
            request_id: "req-1".to_string(),
            url: "https://c2.evil.example/exfil".to_string(),
            method: "POST".to_string(),
            resource_type: None,
            initiator: None,
            attribution_status: "page-originated".to_string(),
            extension_id: None,
            extension_name: None,
            level: AttributionLevel::Possible,
            target_type: None,
            target_title: None,
            initiator_type: None,
            tab_id: None,
            tab_url: None,
            frame_id: None,
            document_url: None,
            redirect_from: None,
            server_ip: Some("198.51.100.77".to_string()),
            call_stack: None,
            status_code: Some(200),
            error_text: None,
            is_update: true,
        });
        self.page.push_extension_event(ExtensionAttributionPayload {
            timestamp: 1_787_003_600_000,
            request_id: "req-2".to_string(),
            url: "https://docs.example.com/index.html".to_string(),
            method: "GET".to_string(),
            resource_type: Some("Document".to_string()),
            initiator: None,
            attribution_status: "page-originated".to_string(),
            extension_id: None,
            extension_name: None,
            level: AttributionLevel::Possible,
            target_type: Some("page".to_string()),
            target_title: Some("Docs".to_string()),
            initiator_type: Some("parser".to_string()),
            tab_id: Some(12),
            tab_url: Some("https://docs.example.com/index.html".to_string()),
            frame_id: Some(0),
            document_url: Some("https://docs.example.com/index.html".to_string()),
            redirect_from: None,
            server_ip: Some("93.184.216.34".to_string()),
            call_stack: None,
            status_code: Some(200),
            error_text: None,
            is_update: false,
        });
        self.page.handle_network_snapshot(&NetworkSnapshotPayload {
            timestamp: 1_787_003_613,
            items: vec![
                NetConn {
                    proto: Proto::Tcp,
                    family: Family::V4,
                    local: NetEndpoint {
                        addr: "192.168.1.10".to_string(),
                        port: 54321,
                    },
                    remote: NetEndpoint {
                        addr: "198.51.100.77".to_string(),
                        port: 443,
                    },
                    state: ConnState::Established,
                    pid: 14200,
                    process_name: Some("chrome.exe".to_string()),
                    process_path: Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".to_string()),
                    process_cmdline: Some(
                        r#"chrome.exe --type=utility --utility-sub-type=network.mojom.NetworkService"#.to_string(),
                    ),
                    cmdline_status: CmdlineStatus::Ready,
                    first_seen: 1_787_003_610,
                    last_seen: 1_787_003_613,
                    is_current: true,
                },
                NetConn {
                    proto: Proto::Tcp,
                    family: Family::V4,
                    local: NetEndpoint {
                        addr: "192.168.1.10".to_string(),
                        port: 54322,
                    },
                    remote: NetEndpoint {
                        addr: "223.5.5.5".to_string(),
                        port: 443,
                    },
                    state: ConnState::Established,
                    pid: 14200,
                    process_name: Some("chrome.exe".to_string()),
                    process_path: Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".to_string()),
                    process_cmdline: None,
                    cmdline_status: CmdlineStatus::Ready,
                    first_seen: 1_787_003_600,
                    last_seen: 1_787_003_613,
                    is_current: true,
                },
            ],
        });

        self.page.apply_msg(BrowserForensicsMsg::Extensions(ExtensionInventory {
            browser: BrowserKind::Chrome,
            profile: "Default".to_string(),
            extensions: vec![
                ExtensionInfo {
                    id: "abcdefghijklmnopabcdefghijklmnop".to_string(),
                    name: "ShadowProxy Helper".to_string(),
                    version: "1.4.2".to_string(),
                    description: Some("Side-loaded proxy injector".to_string()),
                    path: PathBuf::from(r"C:\Users\Public\ext\shadowproxy"),
                    enabled: true,
                    pref_state: Some(1),
                    disable_reasons: vec![],
                    permissions: vec!["webRequest".to_string(), "cookies".to_string(), "tabs".to_string()],
                    host_permissions: vec!["<all_urls>".to_string()],
                    has_content_scripts: true,
                    has_background: true,
                    update_url: Some("https://evil-cdn.example/update.xml".to_string()),
                    install_source: Some("unpacked".to_string()),
                    install_time: Some("2026-08-20T09:15:00Z".to_string()),
                    was_installed_by_default: Some(false),
                    preferences_tampered: true,
                    risk_flags: vec!["high_privilege_combo".to_string(), "side_loaded".to_string()],
                    ioc_matches: vec![IocMatch {
                        ioc_type: "domain".to_string(),
                        value: "evil-cdn.example".to_string(),
                        severity: "high".to_string(),
                    }],
                    risk_score: 85,
                    risk_level: RiskLevel::High,
                },
                ExtensionInfo {
                    id: "pppppppppppppppppppppppppppppppp".to_string(),
                    name: "Docs Offline".to_string(),
                    version: "1.81.0".to_string(),
                    description: Some("Official Google Docs Offline".to_string()),
                    path: PathBuf::from(r"C:\Chrome\Extensions\docs"),
                    enabled: true,
                    pref_state: Some(1),
                    disable_reasons: vec![],
                    permissions: vec!["storage".to_string()],
                    host_permissions: vec![],
                    has_content_scripts: false,
                    has_background: true,
                    update_url: None,
                    install_source: Some("webstore".to_string()),
                    install_time: Some("2025-05-01T08:00:00Z".to_string()),
                    was_installed_by_default: Some(true),
                    preferences_tampered: false,
                    risk_flags: vec![],
                    ioc_matches: vec![],
                    risk_score: 0,
                    risk_level: RiskLevel::Low,
                },
            ],
        }));

        self.page.apply_msg(BrowserForensicsMsg::HistoryList(HistoryList {
            browser: BrowserKind::Chrome,
            profile: "Default".to_string(),
            entries: vec![
                HistoryEntry {
                    url: "https://c2.evil.example/dropper.html".to_string(),
                    title: "Invoice Portal".to_string(),
                    visit_time: "2026-08-20T10:02:15Z".to_string(),
                    visit_count: 2,
                },
                HistoryEntry {
                    url: "https://github.com/rust-lang/rust".to_string(),
                    title: "Rust GitHub".to_string(),
                    visit_time: "2026-08-20T09:40:00Z".to_string(),
                    visit_count: 5,
                },
            ],
        }));

        self.page
            .apply_msg(BrowserForensicsMsg::HistoryAttribution(HistoryAttribution {
                browser: BrowserKind::Chrome,
                profile: "Default".to_string(),
                recent_browser_activity: vec![RecentActivity {
                    url: "https://c2.evil.example/dropper.html".to_string(),
                    title: "Invoice Portal".to_string(),
                    visit_time: "2026-08-20T10:02:15Z".to_string(),
                    tier: TimeTier::Immediate,
                    time_distance_ms: 1200,
                    evidence_type: "history".to_string(),
                    score: None,
                }],
                navigation_chain: vec![],
            }));

        self.page.apply_msg(BrowserForensicsMsg::Downloads(DownloadAttribution {
            browser: BrowserKind::Chrome,
            profile: "Default".to_string(),
            downloads: vec![DownloadInfo {
                filename: "invoice_2026.exe".to_string(),
                local_path: r"C:\Users\Admin\Downloads\invoice_2026.exe".to_string(),
                download_url: "https://c2.evil.example/invoice_2026.exe".to_string(),
                referrer: Some("https://c2.evil.example/dropper.html".to_string()),
                start_time: Some("2026-08-20T10:02:18Z".to_string()),
                end_time: Some("2026-08-20T10:02:20Z".to_string()),
                total_bytes: Some(1_572_864),
                danger_type: DangerType::DangerousContent,
                opened: true,
                interrupt_reason: None,
                evidence_type: "download".to_string(),
                url_chain: vec!["https://c2.evil.example/invoice_2026.exe".to_string()],
                tab_url: Some("https://c2.evil.example/dropper.html".to_string()),
                tab_referrer_url: None,
            }],
        }));

        self.page.apply_msg(BrowserForensicsMsg::Tabs(SessionRecoveryResult {
            browser: BrowserKind::Chrome,
            profile: "Default".to_string(),
            tabs: vec![
                RecoveredTab {
                    url: "https://c2.evil.example/dropper.html".to_string(),
                    title: "Invoice Portal".to_string(),
                    active: true,
                    tab_index: Some(0),
                },
                RecoveredTab {
                    url: "https://github.com/rust-lang/rust".to_string(),
                    title: "Rust GitHub".to_string(),
                    active: false,
                    tab_index: Some(1),
                },
            ],
            parse_errors: vec![],
        }));
    }
}

fn save_shot(harness: &mut Harness<'_, Bench>, filename: &str) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("target")
        .join("shots-p6-browser-forensics");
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
    if !bench.seeded {
        bench.seeded = true;
        bench.seed_data();
    }

    let pal = irtool_egui::design::theme::palette();
    egui::Panel::bottom("bf_stats_bar")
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
                egui::Panel::right("bf_detail_right")
                    .default_size(380.0)
                    .resizable(true)
                    .frame(frame)
                    .show(ui, |ui| {
                        bench.page.render_detail_panel(ui);
                    });
            }
            DetailDock::Bottom => {
                egui::Panel::bottom("bf_detail_bottom")
                    .default_size(240.0)
                    .resizable(true)
                    .frame(frame)
                    .show(ui, |ui| {
                        bench.page.render_detail_panel(ui);
                    });
            }
        }
    }

    egui::CentralPanel::default()
        .frame(egui::Frame::new().fill(pal.bg_base))
        .show(ui, |ui| {
            bench.page.show(ui, &bench.ctx, bench.rt.handle());
        });
}

#[test]
fn browser_forensics_all_tabs_cdp_helper_dialog_and_details() {
    let _guard = StateFileGuard::take();

    let mut harness = Harness::builder()
        .with_size(egui::vec2(1220.0, 800.0))
        .build_ui_state(ui_frame, Bench::new());

    harness.run_steps(3);

    // 1. 验证默认 Tab（上下文归因）+ 顶栏直达「连接扩展」按钮 + CDP 抓包状态 + 实时扩展归因事件流
    assert_eq!(harness.state().page.active_tab, SubTab::ContextAttribution);
    harness.get_by_label("连接扩展");
    harness.get_by_label("CDP 抓包中 :9222");
    harness.get_by_label("https://c2.evil.example/exfil");
    harness.get_by_label("ShadowProxy Helper");
    save_shot(&mut harness, "01_context_attribution_events.png");

    // 1b. 点击事件流某行应展开右侧「请求归因详情」面板并展示快捷下钻按钮与回填的远端 IP
    harness.get_by_label("200 · 198.51.100.77");
    harness.get_by_label("https://c2.evil.example/exfil").click();
    harness.run_steps(3);
    assert!(harness.state().page.detail_visible);
    harness.get_by_label("请求归因详情");
    harness.get_by_label("查询此域名归因");
    harness.get_by_label("查看扩展详情");
    save_shot(&mut harness, "01b_event_detail_panel.png");
    harness.state_mut().page.detail_visible = false;
    harness.state_mut().page.selected_event_seq = None;
    harness.run_steps(2);

    // 1c. 切到「实时连接」Tab，验证系统层浏览器连接自动关联 HTTP 请求域名/扩展与 DoH 加密通道
    harness.get_by_label("实时连接 (2)").click();
    harness.run_steps(3);
    assert_eq!(harness.state().page.active_tab, SubTab::LiveConnections);
    harness.get_by_label("198.51.100.77:443");
    harness.get_by_label("c2.evil.example");
    harness.get_by_label("DoH · AliDNS");
    harness.get_by_label("加密 DNS (DoH)");
    harness.get_by_label("198.51.100.77:443").click();
    harness.run_steps(3);
    assert!(harness.state().page.detail_visible);
    harness.get_by_label("浏览器网络连接详情");
    save_shot(&mut harness, "01c_live_connections.png");
    harness.state_mut().page.detail_visible = false;
    harness.state_mut().page.selected_conn_key = None;
    harness.run_steps(2);

    // 2. 打开「安装 Helper Extension」向导弹窗，验证弹窗内状态与就近提示（不被遮罩遮挡）
    harness.get_by_label("安装 Helper Extension").click();
    harness.run_steps(3);
    assert!(harness.state().page.install_dialog_open);
    harness.get_by_label("安装 Helper Extension 引导");
    harness.get_by_label("当前连接状态");
    harness.get_by_label("复制路径").click();
    harness.run_steps(2);
    assert!(harness.state().page.modal_notice().is_some());
    assert!(harness.state().page.active_notice().is_none());
    harness.get_by_label("扩展目录路径已复制到剪贴板");
    save_shot(&mut harness, "02_install_helper_dialog.png");
    harness.state_mut().page.install_dialog_open = false;
    harness.state_mut().page.dismiss_modal_notice();
    harness.run_steps(2);

    // 2b. 验证主界面提示横幅自动消失机制
    harness
        .state_mut()
        .page
        .apply_msg(BrowserForensicsMsg::Feedback("测试提示自动消失".to_string()));
    harness.run_steps(2);
    assert!(harness.state().page.active_notice().is_some());
    harness.get_by_label("测试提示自动消失");
    let future = std::time::Instant::now() + std::time::Duration::from_secs(6);
    assert!(harness.state_mut().page.expire_notices_at(future).is_none());
    assert!(harness.state().page.active_notice().is_none());
    assert!(harness.state().page.last_feedback.is_none());
    harness.run_steps(2);

    // 3. 切到「扩展清单」Tab 并选中高危扩展打开右侧详情
    harness.get_by_label("扩展清单 (2)").click();
    harness.run_steps(3);
    assert_eq!(harness.state().page.active_tab, SubTab::Extensions);
    harness.get_by_label("ShadowProxy Helper").click();
    harness.run_steps(3);
    assert!(harness.state().page.detail_visible);
    harness.get_by_label("evil-cdn.example");
    save_shot(&mut harness, "03_extensions_detail.png");

    // 关闭详情后切到「历史记录」Tab 验证时间锚点归因与历史表格
    harness.state_mut().page.detail_visible = false;
    harness.run_steps(2);
    harness.get_by_label("历史记录 (2)").click();
    harness.run_steps(3);
    assert_eq!(harness.state().page.active_tab, SubTab::History);
    harness.get_by_label("紧邻");
    harness.get_by_label("Rust GitHub");
    save_shot(&mut harness, "04_history_attribution.png");

    // 4. 切到「下载记录」Tab 并选中危险下载项
    harness.get_by_label("下载记录 (1)").click();
    harness.run_steps(3);
    assert_eq!(harness.state().page.active_tab, SubTab::Downloads);
    harness.get_by_label("invoice_2026.exe").click();
    harness.run_steps(3);
    assert!(harness.state().page.detail_visible);
    save_shot(&mut harness, "05_downloads_detail.png");

    // 5. 切到「当前标签页」Tab
    harness.state_mut().page.detail_visible = false;
    harness.run_steps(2);
    harness.get_by_label("当前标签页 (2)").click();
    harness.run_steps(3);
    assert_eq!(harness.state().page.active_tab, SubTab::Tabs);
    harness.get_by_label("Invoice Portal");
}
