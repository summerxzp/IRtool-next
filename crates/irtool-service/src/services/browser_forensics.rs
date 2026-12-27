use std::path::PathBuf;

use irtool_browser_forensics::*;
use irtool_cdp::discovery::{discover_targets, is_port_listening};
use irtool_core::IrError;

use crate::context::AppContext;
use crate::dto::browser_forensics::*;
use crate::services::cdp_capture::CdpCaptureService;
use crate::services::extension_connection::{ExtensionConnectionState, ExtensionConnectionStatus};

/// CDP 抓包服务状态（transport-agnostic，供 egui/tauri 共用）
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, specta::Type)]
pub struct CdpCaptureStatus {
    pub running: bool,
    pub browser_kind: Option<String>,
    pub port: Option<u16>,
}

/// Helper Extension 重连与连接验证结果
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, specta::Type)]
pub struct ExtensionReconnectOutcome {
    pub connected: bool,
    pub killed_processes: usize,
    pub nmh_registered: bool,
    pub status: ExtensionConnectionStatus,
}

/// 浏览器助手撤场清理结果（仅作用于扩展、NMH 注册项与浏览器取证临时配置，绝不触碰监测日志/数据库）
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct HelperCleanupOutcome {
    /// 是否向在线扩展下发了卸载信号
    pub uninstall_signal_sent: bool,
    /// 等待窗口内是否已确认扩展断开（卸载完成）
    pub extension_disconnected: bool,
    /// 已清理 NMH 注册项的浏览器名称列表（如 Chrome、Edge）
    pub nmh_removed_browsers: Vec<String>,
    /// 已清理的临时文件或空目录数量
    pub temp_entries_removed: usize,
}

pub struct BrowserForensicsService<'a> {
    pub ctx: &'a AppContext,
}

/// Windows Named Pipe 名称（与 `irtool-native-messaging` 客户端保持一致）
pub const IRTOOL_PIPE_NAME: &str = r"\\.\pipe\irtool-attribution-v1";

/// 配置变更广播通道：任何 `config.json` 写入（尤其是 `selfUninstall` / `reconnectSignal`）
/// 立即唤醒所有已连接的 Named Pipe 下行任务，毫秒级投递，无需等待 500ms 轮询周期。
fn config_watch_tx() -> &'static tokio::sync::watch::Sender<u64> {
    static TX: std::sync::OnceLock<tokio::sync::watch::Sender<u64>> = std::sync::OnceLock::new();
    TX.get_or_init(|| {
        let (tx, _rx) = tokio::sync::watch::channel(0u64);
        tx
    })
}

fn notify_config_changed() {
    config_watch_tx().send_modify(|gen| *gen = gen.wrapping_add(1));
}

/// 构建供下行通道推送给 Helper Extension 的 config JSON 字符串
fn build_downlink_config_json(include_one_shot_signals: bool) -> String {
    let config_path = native_config_path();
    let config: serde_json::Value = std::fs::read_to_string(&config_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| serde_json::json!({}));

    let filter_domains: Vec<String> = config
        .get("filterDomains")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();

    let mut msg = serde_json::json!({ "type": "config" });
    if filter_domains.is_empty() {
        msg["filterDomains"] = serde_json::Value::Null;
    } else {
        msg["filterDomains"] = serde_json::json!(filter_domains);
    }
    if let Some(timeout) = config.get("selfCleanupTimeoutMin") {
        msg["selfCleanupTimeoutMin"] = timeout.clone();
    }
    if include_one_shot_signals {
        if let Some(sig) = config.get("reconnectSignal") {
            msg["reconnectSignal"] = sig.clone();
        }
        if let Some(sig) = config.get("selfUninstall") {
            msg["selfUninstall"] = sig.clone();
        }
    }
    serde_json::to_string(&msg).unwrap_or_else(|_| r#"{"type":"config","filterDomains":null}"#.to_string())
}

#[cfg(windows)]
fn create_cross_integrity_pipe(is_first: bool) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use std::ffi::c_void;
    use tokio::net::windows::named_pipe::ServerOptions;

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_sd: *const u16,
            sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    // 允许本机已认证用户（含非提权 Medium Integrity 的 Chrome/Edge NMH 进程）连接管理员运行的主进程管道
    let sddl: Vec<u16> = "D:(A;;GRGW;;;AU)S:(ML;;NW;;;ME)\0".encode_utf16().collect();
    let mut sd: *mut c_void = std::ptr::null_mut();

    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut sd, std::ptr::null_mut())
    };

    let mut opts = ServerOptions::new();
    if is_first {
        opts.first_pipe_instance(true);
    }

    if ok != 0 && !sd.is_null() {
        let mut sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: sd,
            b_inherit_handle: 0,
        };
        let res =
            unsafe { opts.create_with_security_attributes_raw(IRTOOL_PIPE_NAME, &mut sa as *mut _ as *mut c_void) };
        unsafe {
            LocalFree(sd);
        }
        res
    } else {
        opts.create(IRTOOL_PIPE_NAME)
    }
}

#[cfg(windows)]
fn spawn_named_pipe_server(
    rt: &tokio::runtime::Handle,
    event_bus: crate::event_bus::EventBus,
    conn: std::sync::Arc<ExtensionConnectionState>,
) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    rt.spawn(async move {
        let mut server = match create_cross_integrity_pipe(true) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(pipe = IRTOOL_PIPE_NAME, error = %e, "failed to create Named Pipe server");
                return;
            }
        };
        tracing::info!(pipe = IRTOOL_PIPE_NAME, "Native Messaging Named Pipe server listening");

        loop {
            if let Err(e) = server.connect().await {
                tracing::warn!(error = %e, "Named Pipe accept failed");
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                continue;
            }
            let connected = server;
            // 立刻创建下一个实例以支持多浏览器（Chrome + Edge）同时并发连接
            server = match create_cross_integrity_pipe(false) {
                Ok(s) => s,
                Err(e) => {
                    tracing::error!(error = %e, "failed to create next Named Pipe instance");
                    return;
                }
            };

            let bus_c = event_bus.clone();
            let conn_c = conn.clone();
            conn_c.on_pipe_connected(chrono::Utc::now().timestamp_millis());
            tokio::spawn(async move {
                struct PipeConnGuard(std::sync::Arc<ExtensionConnectionState>);
                impl Drop for PipeConnGuard {
                    fn drop(&mut self) {
                        self.0.on_pipe_disconnected();
                    }
                }
                let _pipe_guard = PipeConnGuard(conn_c.clone());

                let (reader, mut writer) = tokio::io::split(connected);
                let (done_tx, mut done_rx) = tokio::sync::oneshot::channel::<()>();

                // 下行任务：建连立刻推初始 config（使扩展 Self-Cleanup 试连立即可确认主进程在线），
                // 随后同时监听 watch 即时通知（毫秒级送达 selfUninstall/reconnectSignal）与 mtime 兜底轮询。
                tokio::spawn(async move {
                    let config_path = native_config_path();
                    let mut last_mtime = std::fs::metadata(&config_path).ok().and_then(|m| m.modified().ok());
                    let mut config_rx = config_watch_tx().subscribe();
                    let init_json = build_downlink_config_json(false);
                    if writer.write_all(format!("{}\n", init_json).as_bytes()).await.is_err()
                        || writer.flush().await.is_err()
                    {
                        return;
                    }

                    let mut ticker = tokio::time::interval(std::time::Duration::from_millis(500));
                    loop {
                        tokio::select! {
                            _ = &mut done_rx => break,
                            res = config_rx.changed() => {
                                if res.is_err() {
                                    break;
                                }
                                last_mtime = std::fs::metadata(&config_path).ok().and_then(|m| m.modified().ok());
                                let json = build_downlink_config_json(true);
                                if writer.write_all(format!("{}\n", json).as_bytes()).await.is_err()
                                    || writer.flush().await.is_err()
                                {
                                    break;
                                }
                            }
                            _ = ticker.tick() => {
                                let mtime = std::fs::metadata(&config_path).ok().and_then(|m| m.modified().ok());
                                if mtime.is_some() && mtime != last_mtime {
                                    last_mtime = mtime;
                                    let json = build_downlink_config_json(true);
                                    if writer.write_all(format!("{}\n", json).as_bytes()).await.is_err()
                                        || writer.flush().await.is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                });

                // 上行任务：逐行读取 NMH 发来的 JSON 并实时分发到 EventBus
                let mut lines = BufReader::new(reader).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    match serde_json::from_str::<NativeQueueMessage>(trimmed) {
                        Ok(msg) => {
                            let now_ms = chrono::Utc::now().timestamp_millis();
                            dispatch_native_message(&msg, now_ms, &bus_c, &conn_c);
                        }
                        Err(e) => {
                            tracing::warn!("failed to parse Named Pipe message: {}", e);
                        }
                    }
                }
                let _ = done_tx.send(());
            });
        }
    });
}

impl<'a> BrowserForensicsService<'a> {
    /// 启动 Native Messaging 接收通道：
    /// - Windows 下主通道为全双工 Named Pipe（`\\.\pipe\irtool-attribution-v1`），零竞态、跨 UAC 账号、实时感知离线；
    /// - 同时保留低频文件队列兼容轮询（无文件时几乎零开销）。
    pub fn start_native_queue_polling(&self, rt: tokio::runtime::Handle) {
        let event_bus = self.ctx.event_bus.clone();
        let conn = self.ctx.extension_connection.clone();

        #[cfg(windows)]
        spawn_named_pipe_server(&rt, event_bus.clone(), conn.clone());

        rt.spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_millis(1000));
            loop {
                ticker.tick().await;
                let bus_c = event_bus.clone();
                let conn_c = conn.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    publish_native_events(&bus_c, &conn_c);
                })
                .await;
            }
        });
    }

    /// 解析用户导入的 Chromium NetLog JSON（`edge://net-export` / `chrome://net-export`），
    /// 自动结合已安装扩展清单补全扩展友好名称，并按关注域名过滤后返回结果。
    pub async fn analyze_netlog(
        &self,
        path: PathBuf,
        browser: BrowserKind,
        profile_name: Option<String>,
        domain_filters: Vec<String>,
    ) -> Result<NetLogAnalysisResult, IrError> {
        tokio::task::spawn_blocking(move || {
            let mut ext_names = std::collections::HashMap::new();
            let profiles = enumerate_profiles(browser);
            for p in profiles {
                if profile_name.as_deref().is_none_or(|n| n == p.name) {
                    let inv = scan_extensions_cached(browser, &p);
                    for ext in inv.extensions {
                        ext_names.insert(ext.id, ext.name);
                    }
                }
            }
            parse_netlog_file(&path, &domain_filters, &ext_names).map_err(IrError::Internal)
        })
        .await
        .map_err(|e| IrError::Internal(format!("join error: {}", e)))?
    }

    /// 列出所有浏览器的 Profile
    pub async fn list_profiles(&self) -> Result<Vec<BrowserProfile>, IrError> {
        tokio::task::spawn_blocking(|| Ok(enumerate_all_profiles()))
            .await
            .map_err(|e| IrError::Internal(format!("join error: {}", e)))?
    }

    /// 扫描指定 Profile 的扩展
    pub async fn scan_extensions(
        &self,
        browser: BrowserKind,
        profile_name: &str,
    ) -> Result<ExtensionInventory, IrError> {
        let profile_name = profile_name.to_string();
        tokio::task::spawn_blocking(move || {
            let profiles = enumerate_profiles(browser);
            let profile = profiles
                .into_iter()
                .find(|p| p.name == profile_name)
                .ok_or_else(|| IrError::Internal(format!("profile not found: {}", profile_name)))?;
            Ok(scan_extensions(&profile))
        })
        .await
        .map_err(|e| IrError::Internal(format!("join error: {}", e)))?
    }

    /// 扫描所有 Profile 的扩展
    pub async fn scan_all_extensions(&self, browser: BrowserKind) -> Result<Vec<ExtensionInventory>, IrError> {
        tokio::task::spawn_blocking(move || {
            let profiles = enumerate_profiles(browser);
            Ok(profiles.iter().map(scan_extensions).collect())
        })
        .await
        .map_err(|e| IrError::Internal(format!("join error: {}", e)))?
    }

    /// History 关联
    pub async fn attribute_history(
        &self,
        browser: BrowserKind,
        profile_name: &str,
        target_time: chrono::DateTime<chrono::Utc>,
    ) -> Result<HistoryAttribution, IrError> {
        let profile_name = profile_name.to_string();
        tokio::task::spawn_blocking(move || {
            let profiles = enumerate_profiles(browser);
            let profile = profiles
                .into_iter()
                .find(|p| p.name == profile_name)
                .ok_or_else(|| IrError::Internal(format!("profile not found: {}", profile_name)))?;
            Ok(attribute_history(&profile, target_time, ""))
        })
        .await
        .map_err(|e| IrError::Internal(format!("join error: {}", e)))?
    }

    /// 扫描下载记录
    pub async fn scan_downloads(
        &self,
        browser: BrowserKind,
        profile_name: &str,
    ) -> Result<DownloadAttribution, IrError> {
        let profile_name = profile_name.to_string();
        tokio::task::spawn_blocking(move || {
            let profiles = enumerate_profiles(browser);
            let profile = profiles
                .into_iter()
                .find(|p| p.name == profile_name)
                .ok_or_else(|| IrError::Internal(format!("profile not found: {}", profile_name)))?;
            Ok(irtool_browser_forensics::scan_downloads(&profile))
        })
        .await
        .map_err(|e| IrError::Internal(format!("join error: {}", e)))?
    }

    /// 扫描历史记录
    pub async fn scan_history(
        &self,
        browser: BrowserKind,
        profile_name: &str,
        since: Option<i64>,
    ) -> Result<HistoryList, IrError> {
        let profile_name = profile_name.to_string();
        tokio::task::spawn_blocking(move || {
            let profiles = enumerate_profiles(browser);
            let profile = profiles
                .into_iter()
                .find(|p| p.name == profile_name)
                .ok_or_else(|| IrError::Internal(format!("profile not found: {}", profile_name)))?;
            Ok(irtool_browser_forensics::scan_history(&profile, 500, since))
        })
        .await
        .map_err(|e| IrError::Internal(format!("join error: {}", e)))?
    }

    /// 恢复当前标签页
    pub async fn recover_tabs(
        &self,
        browser: BrowserKind,
        profile_name: &str,
    ) -> Result<SessionRecoveryResult, IrError> {
        let profile_name = profile_name.to_string();
        tokio::task::spawn_blocking(move || {
            let profiles = enumerate_profiles(browser);
            let profile = profiles
                .into_iter()
                .find(|p| p.name == profile_name)
                .ok_or_else(|| IrError::Internal(format!("profile not found: {}", profile_name)))?;
            Ok(recover_tabs(&profile))
        })
        .await
        .map_err(|e| IrError::Internal(format!("join error: {}", e)))?
    }

    /// Browser Context Attribution
    pub async fn attribute_browser_context(&self, req: ContextAttributionRequest) -> Result<EvidenceObject, IrError> {
        tokio::task::spawn_blocking(move || {
            let timestamp = chrono::DateTime::parse_from_rfc3339(&req.timestamp)
                .map_err(|e| IrError::Internal(format!("invalid timestamp: {}", e)))?
                .to_utc();
            Ok(irtool_browser_forensics::attribute_browser_context(
                &req.domain,
                req.ip.as_deref(),
                &req.process_name,
                req.pid,
                timestamp,
                req.cmdline.as_deref(),
            ))
        })
        .await
        .map_err(|e| IrError::Internal(format!("join error: {}", e)))?
    }

    /// 扩展归因 Layer 1
    pub async fn attribute_extension(
        &self,
        process_name: String,
        pid: u32,
        domain: String,
        cmdline: Option<String>,
    ) -> Result<Option<ExtensionAttribution>, IrError> {
        tokio::task::spawn_blocking(move || {
            Ok(irtool_browser_forensics::attribute_extension(
                &process_name,
                pid,
                &domain,
                cmdline.as_deref(),
            ))
        })
        .await
        .map_err(|e| IrError::Internal(format!("join error: {}", e)))?
    }

    /// 基于域名/IP 的跨源浏览器归因
    pub async fn attribute_by_domain(
        &self,
        target: String,
        browser: BrowserKind,
    ) -> Result<Vec<DomainAttribution>, IrError> {
        tokio::task::spawn_blocking(move || Ok(irtool_browser_forensics::attribute_by_domain(&target, browser)))
            .await
            .map_err(|e| IrError::Internal(format!("join error: {}", e)))?
    }

    /// 查询 Helper Extension 连接状态
    pub fn extension_status(&self) -> ExtensionConnectionStatus {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        self.ctx.extension_connection.status(now_ms)
    }

    /// 探测浏览器 CDP 调试端口（9222/9223/9229）
    pub async fn cdp_probe() -> Result<Option<CdpCaptureStatus>, IrError> {
        let targets = discover_targets().await;
        Ok(targets.into_iter().next().map(|t| CdpCaptureStatus {
            running: false,
            browser_kind: Some(format!("{:?}", t.browser).to_lowercase()),
            port: Some(t.port),
        }))
    }

    /// 启动 CDP 抓包服务
    pub async fn cdp_capture_start(&self) -> Result<CdpCaptureStatus, IrError> {
        let targets = discover_targets().await;
        let cdp_target = targets.into_iter().next().ok_or_else(|| {
            IrError::Internal(
                "no CDP target discovered (browser not running with --remote-debugging-port?)".to_string(),
            )
        })?;

        let mut guard = self.ctx.cdp_capture.lock().await;
        if let Some(old) = guard.take() {
            let _ = old.stop().await;
        }
        let service = CdpCaptureService::start(self.ctx.event_bus.clone()).await?;
        *guard = Some(service);
        drop(guard);

        Ok(CdpCaptureStatus {
            running: true,
            browser_kind: Some(format!("{:?}", cdp_target.browser).to_lowercase()),
            port: Some(cdp_target.port),
        })
    }

    /// 停止 CDP 抓包服务
    pub async fn cdp_capture_stop(&self) -> Result<(), IrError> {
        let mut guard = self.ctx.cdp_capture.lock().await;
        if let Some(service) = guard.take() {
            service.stop().await?;
        }
        Ok(())
    }

    /// 查询 CDP 抓包服务状态
    pub async fn cdp_capture_status(&self) -> Result<CdpCaptureStatus, IrError> {
        let guard = self.ctx.cdp_capture.lock().await;
        let running = guard.is_some();
        let port_browser = if running {
            let targets = discover_targets().await;
            targets
                .into_iter()
                .next()
                .map(|t| (t.port, format!("{:?}", t.browser).to_lowercase()))
        } else {
            None
        };
        Ok(CdpCaptureStatus {
            running,
            browser_kind: port_browser.as_ref().map(|(_, b)| b.clone()),
            port: port_browser.map(|(p, _)| p),
        })
    }

    /// 启动带 `--remote-debugging-port=9222` 的独立调试浏览器实例
    pub async fn launch_browser_with_debug_port(browser: BrowserKind) -> Result<(), IrError> {
        let local_chrome = std::env::var("LOCALAPPDATA")
            .map(|d| format!(r"{}\Google\Chrome\Application\chrome.exe", d))
            .unwrap_or_default();
        let (exe_candidates, browser_name) = match browser {
            BrowserKind::Chrome => (
                vec![
                    r"C:\Program Files\Google\Chrome\Application\chrome.exe".to_string(),
                    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe".to_string(),
                    local_chrome,
                ],
                "Chrome",
            ),
            BrowserKind::Edge => (
                vec![
                    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe".to_string(),
                    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe".to_string(),
                ],
                "Edge",
            ),
        };
        let exe = exe_candidates
            .into_iter()
            .find(|p| !p.is_empty() && std::path::Path::new(p).exists())
            .ok_or_else(|| IrError::Internal(format!("{} executable not found", browser_name)))?;

        if is_port_listening(9222).await {
            return Ok(());
        }

        let temp_dir = std::env::var("TEMP").unwrap_or_else(|_| r"C:\Temp".to_string());
        let debug_profile = format!(r"{}\irtool\debug-profile", temp_dir);
        std::fs::create_dir_all(&debug_profile)
            .map_err(|e| IrError::Internal(format!("failed to create debug profile dir: {}", e)))?;
        let _ = std::fs::remove_file(std::path::Path::new(&debug_profile).join("SingletonLock"));

        std::process::Command::new(&exe)
            .args([
                "--remote-debugging-port=9222",
                &format!("--user-data-dir={}", debug_profile),
                "--no-first-run",
                "--no-default-browser-check",
            ])
            .spawn()
            .map_err(|e| IrError::Internal(format!("failed to launch {}: {}", exe, e)))?;

        for _ in 0..16 {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            if is_port_listening(9222).await {
                return Ok(());
            }
        }
        Err(IrError::Internal(
            "浏览器已启动，但调试端口 9222 在 8 秒内未就绪（请先完全关闭同浏览器已有进程后重试）".to_string(),
        ))
    }

    /// 安装 Native Messaging Host 注册表项与配置清单
    pub async fn install_native_messaging_host(
        browser: BrowserKind,
        extension_id_override: Option<String>,
    ) -> Result<String, IrError> {
        tokio::task::spawn_blocking(move || {
            irtool_browser_forensics::install_helper::install_native_messaging_host(
                browser,
                extension_id_override.as_deref(),
            )
            .map_err(|e| IrError::Internal(format!("failed to install native messaging host: {}", e)))
        })
        .await
        .map_err(|e| IrError::Internal(format!("join error: {}", e)))?
    }

    /// 打开浏览器扩展管理页（chrome://extensions 或 edge://extensions）
    pub async fn open_extensions_page(browser: BrowserKind) -> Result<(), IrError> {
        tokio::task::spawn_blocking(move || {
            let local_chrome = std::env::var("LOCALAPPDATA")
                .map(|d| format!(r"{}\Google\Chrome\Application\chrome.exe", d))
                .unwrap_or_default();
            let (exe_candidates, url) = match browser {
                BrowserKind::Chrome => (
                    vec![
                        r"C:\Program Files\Google\Chrome\Application\chrome.exe".to_string(),
                        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe".to_string(),
                        local_chrome,
                    ],
                    "chrome://extensions",
                ),
                BrowserKind::Edge => (
                    vec![
                        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe".to_string(),
                        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe".to_string(),
                    ],
                    "edge://extensions",
                ),
            };
            for exe in &exe_candidates {
                if !exe.is_empty() && std::path::Path::new(exe).exists() {
                    std::process::Command::new(exe)
                        .arg(url)
                        .spawn()
                        .map_err(|e| IrError::Internal(format!("failed to launch {}: {}", exe, e)))?;
                    return Ok(());
                }
            }
            Err(IrError::Internal(format!(
                "{} executable not found in standard locations",
                browser.display_name()
            )))
        })
        .await
        .map_err(|e| IrError::Internal(format!("join error: {}", e)))?
    }

    /// 检测指定浏览器是否已注册 Native Messaging Host
    pub fn is_nmh_installed(browser: BrowserKind) -> bool {
        irtool_browser_forensics::install_helper::is_native_messaging_host_installed(browser)
    }

    /// 无损探测/重连 Helper Extension，并在限定窗口内等待并确认最终连接结果：
    /// 1. 若当前已有活跃 Named Pipe 连接：先通过下行通道无损下发 `reconnectSignal` 触发扩展刷新握手，不盲杀正常进程；
    /// 2. 若当前无连接（或握手后仍失联）：清理可能残留/卡死的旧 `irtool-native-messaging-host.exe` 进程，下发重连信号，
    ///    并轮询等待最多约 2.4 秒以确认扩展是否成功回连，返回明确的连接状态与诊断信息。
    pub async fn reconnect_extension(&self, browser: BrowserKind) -> Result<ExtensionReconnectOutcome, IrError> {
        let nmh_registered = tokio::task::spawn_blocking(move || {
            irtool_browser_forensics::install_helper::is_native_messaging_host_installed(browser)
        })
        .await
        .unwrap_or(false);

        // 阶段 1：已有活跃管道连接时，优先走无损重连握手
        if self.ctx.extension_connection.active_pipes() > 0 {
            let before_hb = self.extension_status().last_heartbeat_ms;
            send_reconnect_signal();
            for _ in 0..8 {
                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                let st = self.extension_status();
                if st.connected && st.last_heartbeat_ms > before_hb {
                    return Ok(ExtensionReconnectOutcome {
                        connected: true,
                        killed_processes: 0,
                        nmh_registered,
                        status: st,
                    });
                }
            }
            let st = self.extension_status();
            if st.connected {
                return Ok(ExtensionReconnectOutcome {
                    connected: true,
                    killed_processes: 0,
                    nmh_registered,
                    status: st,
                });
            }
        }

        // 阶段 2：当前未连接，清理残留/卡死的旧 NMH 宿主进程以唤醒浏览器 onDisconnect 重连定时器
        let killed = tokio::task::spawn_blocking(|| {
            let mut cmd = std::process::Command::new("taskkill");
            cmd.args(["/F", "/IM", "irtool-native-messaging-host.exe"])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null());
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
            }
            match cmd.output() {
                Ok(o) if o.status.success() => {
                    let stdout = String::from_utf8_lossy(&o.stdout);
                    stdout.lines().filter(|l| l.contains("PID")).count().max(1)
                }
                _ => 0,
            }
        })
        .await
        .unwrap_or(0);

        send_reconnect_signal();

        // 轮询等待扩展回连（service_worker 首次重连延迟 500ms，最多等待 2.4s）
        for _ in 0..12 {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            let st = self.extension_status();
            if st.connected {
                return Ok(ExtensionReconnectOutcome {
                    connected: true,
                    killed_processes: killed,
                    nmh_registered,
                    status: st,
                });
            }
        }

        let final_status = self.extension_status();
        Ok(ExtensionReconnectOutcome {
            connected: final_status.connected,
            killed_processes: killed,
            nmh_registered,
            status: final_status,
        })
    }

    /// 检测是否存在已注册的 NMH 或在线的 Helper 扩展（用于退出条件确认）。
    pub async fn has_browser_helper_artifacts(&self) -> bool {
        if self.extension_status().connected {
            return true;
        }
        tokio::task::spawn_blocking(irtool_browser_forensics::install_helper::has_any_native_messaging_registration)
            .await
            .unwrap_or(false)
    }

    /// 一键清理浏览器助手（仅卸载 Helper 扩展、删除 Chrome/Edge NMH 注册项与浏览器取证临时配置）。
    ///
    /// 安全保证：绝不触碰 `<app_dirs.root()>` 下的监测数据库（`data/monitor.db`）、
    /// 配置文件（`config/`）、日志文件（`logs/`）以及 `MonitorEngine` 采集状态。
    pub async fn cleanup_browser_helper(&self) -> HelperCleanupOutcome {
        let mut outcome = HelperCleanupOutcome::default();

        // 1. 若扩展在线，先经 Named Pipe 即时推送 selfUninstall 信号并短等其断开（≤800ms）
        if self.extension_status().connected {
            send_self_uninstall_signal();
            outcome.uninstall_signal_sent = true;

            for _ in 0..20 {
                tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                if !self.extension_status().connected {
                    outcome.extension_disconnected = true;
                    break;
                }
            }
        }

        // 2. 删除 Chrome / Edge 的 NMH 注册表项与 JSON 清单 + 浏览器取证临时配置文件与空目录
        let (nmh_removed, temp_removed) = tokio::task::spawn_blocking(|| {
            let mut removed_browsers = Vec::new();
            for browser in [BrowserKind::Chrome, BrowserKind::Edge] {
                match irtool_browser_forensics::install_helper::uninstall_native_messaging_host(browser) {
                    Ok(true) => removed_browsers.push(browser.display_name().to_string()),
                    Ok(false) => {}
                    Err(e) => {
                        tracing::warn!(browser = %browser.display_name(), error = %e, "uninstall NMH error");
                    }
                }
            }

            let mut temp_count = 0usize;
            let config_path = native_config_path();
            if config_path.is_file() && std::fs::remove_file(&config_path).is_ok() {
                temp_count += 1;
            }
            let queue_file = native_queue_path();
            if queue_file.is_file() && std::fs::remove_file(&queue_file).is_ok() {
                temp_count += 1;
            }
            let queue_dir = native_queue_dir();
            if queue_dir.is_dir() && std::fs::remove_dir(&queue_dir).is_ok() {
                temp_count += 1;
            }
            let irtool_temp = std::env::temp_dir().join("irtool");
            if irtool_temp.is_dir() && std::fs::remove_dir(&irtool_temp).is_ok() {
                temp_count += 1;
            }
            let sqlite_temp = std::env::temp_dir().join("irtool-browser-forensics");
            if sqlite_temp.is_dir() && std::fs::remove_dir(&sqlite_temp).is_ok() {
                temp_count += 1;
            }

            (removed_browsers, temp_count)
        })
        .await
        .unwrap_or_default();

        outcome.nmh_removed_browsers = nmh_removed;
        outcome.temp_entries_removed = temp_removed;
        tracing::info!(
            uninstall_signal_sent = outcome.uninstall_signal_sent,
            extension_disconnected = outcome.extension_disconnected,
            nmh_removed = ?outcome.nmh_removed_browsers,
            temp_entries_removed = outcome.temp_entries_removed,
            "browser helper cleanup completed"
        );
        outcome
    }

    /// 定位有效的 `helper-extension/` 目录路径（校验 `manifest.json` 存在，供用户加载已解压扩展）
    pub fn helper_extension_path(&self) -> String {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()));
        let mut candidates = Vec::with_capacity(5);
        if let Some(ref dir) = exe_dir {
            candidates.push(dir.join("resources").join("helper-extension"));
            candidates.push(dir.join("helper-extension"));
        }
        candidates.push(self.ctx.app_dirs.root().join("resources").join("helper-extension"));
        candidates.push(self.ctx.app_dirs.root().join("helper-extension"));
        candidates.push(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
                .join("helper-extension"),
        );
        for c in candidates {
            if !c.as_os_str().is_empty() && c.join("manifest.json").is_file() {
                let s = c.canonicalize().unwrap_or(c).to_string_lossy().to_string();
                return s.strip_prefix(r"\\?\").unwrap_or(&s).to_string();
            }
        }
        self.ctx
            .app_dirs
            .root()
            .join("resources")
            .join("helper-extension")
            .to_string_lossy()
            .to_string()
    }
}

// ── Native Messaging 队列读取 ───────────────────────────────

/// Native Messaging 队列文件所在目录
fn native_queue_dir() -> PathBuf {
    std::env::temp_dir().join("irtool").join("attr-queue")
}

/// Native Messaging 队列文件路径
fn native_queue_path() -> PathBuf {
    native_queue_dir().join("attr-queue.jsonl")
}

/// 读取 Native Messaging 队列文件中的消息并清空队列。
///
/// 使用 truncate 策略：直接读取原文件后清空内容，不再 rename+delete。
/// 之前的 rename 策略存在竞态：NMH 已打开 handle 期间的写入会落到重命名后的 inode，
/// 被 remove 一并删除。truncate 把 race 窗口缩短到单次 truncate 调用本身。
pub fn read_native_messaging_queue() -> Vec<NativeQueueMessage> {
    let queue_path = native_queue_path();
    if !queue_path.exists() {
        return vec![];
    }

    // 直接读取原文件（NMH 下次 append 仍写入同一文件）
    let messages = read_queue_file(&queue_path);

    // 清空文件内容，保留文件本身
    // race 窗口：read 与 truncate 之间 NMH 的写入会丢失
    // 为缩小窗口，truncate 用 OpenOptions::truncate(true) 在 open 时立即生效
    if !messages.is_empty()
        && std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&queue_path)
            .is_ok()
    {
        // truncate 已在 open 时生效，drop file handle
    }

    messages
}

/// 从指定路径读取队列文件并解析
fn read_queue_file(path: &std::path::Path) -> Vec<NativeQueueMessage> {
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("failed to read queue file {}: {}", path.display(), e);
            return vec![];
        }
    };

    content
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() {
                return None;
            }
            match serde_json::from_str::<NativeQueueMessage>(line) {
                Ok(msg) => Some(msg),
                Err(e) => {
                    tracing::warn!("failed to parse native queue message: {}", e);
                    None
                }
            }
        })
        .collect()
}

/// 根据扩展归因状态计算 AttributionLevel
///
/// Helper Extension 上报的 status 取值（见 helper-extension/service_worker.js）：
/// - "high-confidence" → 扩展 initiator 铁证，Confirmed
/// - "page-originated" → 页面 origin 发起，非扩展归因，Possible
/// - "browser-owned"  → 无 initiator，非扩展归因，Possible
///
/// 兼容历史值 "matched"（早期文档使用）。
pub fn compute_attribution_level(status: &str) -> AttributionLevel {
    if status == "matched" || status == "high-confidence" {
        AttributionLevel::Confirmed
    } else {
        AttributionLevel::Possible
    }
}

/// 分发单条来自 Helper Extension（Named Pipe 或队列文件）的消息到 EventBus
fn dispatch_native_message(
    msg: &NativeQueueMessage,
    now_ms: i64,
    event_bus: &crate::event_bus::EventBus,
    conn: &ExtensionConnectionState,
) -> usize {
    let mut event_count = 0;
    match msg.msg_type.as_str() {
        "network_batch" => {
            if let Some(events) = msg.payload.get("events").and_then(|v| v.as_array()) {
                for evt in events {
                    if let Ok(req) = serde_json::from_value::<AttributedWebRequest>(evt.clone()) {
                        tracing::info!(
                            "native attribution: {} {} → {:?}",
                            req.method,
                            req.url,
                            req.attribution.status,
                        );

                        // 发布扩展归因事件到 EventBus（携带标签页/重定向/服务端 IP 上下文）
                        event_bus.publish(crate::event_bus::AppEvent::ExtensionAttribution(Box::new(
                            ExtensionAttributionPayload {
                                timestamp: req.timestamp,
                                request_id: req.request_id,
                                url: req.url,
                                method: req.method,
                                resource_type: req.resource_type,
                                initiator: req.initiator,
                                attribution_status: req.attribution.status.clone(),
                                extension_id: req.attribution.extension_id,
                                extension_name: req.attribution.extension_name,
                                level: compute_attribution_level(&req.attribution.status),
                                target_type: req.source_target.map(|s| s.target_type),
                                target_title: req.tab_title,
                                initiator_type: None,
                                tab_id: req.tab_id,
                                tab_url: req.tab_url,
                                frame_id: req.frame_id,
                                document_url: req.document_url,
                                redirect_from: req.redirect_from,
                                server_ip: req.server_ip,
                                call_stack: None,
                                status_code: req.status_code,
                                error_text: req.error_text,
                                is_update: req.is_update,
                            },
                        )));

                        event_count += 1;
                    }
                }
            }
            conn.record_event(now_ms);
        }
        "extension_list" => {
            let mode = msg.payload.get("mode").and_then(|v| v.as_str()).unwrap_or("unknown");
            let count = msg
                .payload
                .get("extensions")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            tracing::info!("native extension list: mode={}, count={}", mode, count);

            if let Some(extensions) = msg.payload.get("extensions").and_then(|v| v.as_array()) {
                for ext in extensions {
                    if let Ok(entry) = serde_json::from_value::<ExtensionListEntry>(ext.clone()) {
                        tracing::debug!(
                            "  extension: {} (id={}, enabled={})",
                            entry.name.as_deref().unwrap_or("?"),
                            entry.id,
                            entry.enabled,
                        );
                    }
                }
            }

            event_count += count;
            conn.record_event(now_ms);
        }
        "heartbeat" => {
            tracing::debug!("native heartbeat received, extension is online");
            conn.record_heartbeat(now_ms);
            if !native_config_path().exists() {
                if let Err(e) = send_config(&[]) {
                    tracing::warn!("failed to create initial config.json on heartbeat: {}", e);
                }
            }
        }
        other => {
            tracing::debug!("native unhandled message type: {}", other);
        }
    }
    event_count
}

/// 从 Native Messaging 队列读取消息并发布到 EventBus。
pub fn publish_native_events(event_bus: &crate::event_bus::EventBus, conn: &ExtensionConnectionState) -> usize {
    let messages = read_native_messaging_queue();
    if messages.is_empty() {
        return 0;
    }

    let now_ms = chrono::Utc::now().timestamp_millis();
    let mut event_count = 0;

    for msg in &messages {
        event_count += dispatch_native_message(msg, now_ms, event_bus, conn);
    }

    event_count
}

// ── Config 下行通道 ────────────────────────────────────────

/// Native Messaging config 文件路径
fn native_config_path() -> PathBuf {
    std::env::temp_dir().join("irtool").join("config.json")
}

/// 向 Helper Extension 下发配置（下行通道）。
///
/// 写入 `%TEMP%\irtool\config.json`，NMH host 进程在事件循环中检测到此文件
/// 变化后，会通过 stdout 向扩展转发 `{"type":"config",...}` 消息。
///
/// 传递空切片可清除过滤规则（取消域名过滤）。
///
/// 返回 Err 时调用方应向 UI 报错（避免静默失败导致用户以为已下发但实际没写）。
pub fn send_config(filter_domains: &[String]) -> Result<(), String> {
    let config_path = native_config_path();
    if let Some(parent) = config_path.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            return Err(format!("failed to create config dir {:?}: {}", parent, e));
        }
    }

    // 读-改-写：保留已有配置项（如 selfCleanupTimeoutMin），避免覆盖丢失
    let mut config: serde_json::Value = std::fs::read_to_string(&config_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| serde_json::json!({}));
    if !config.is_object() {
        config = serde_json::json!({});
    }
    if let Some(obj) = config.as_object_mut() {
        obj.insert("filterDomains".to_string(), serde_json::json!(filter_domains));
    }

    let json_str = serde_json::to_string_pretty(&config).map_err(|e| format!("serialize config failed: {}", e))?;

    std::fs::write(&config_path, &json_str).map_err(|e| format!("failed to write config {:?}: {}", config_path, e))?;
    notify_config_changed();

    tracing::info!("config written to {:?} ({} domains)", config_path, filter_domains.len());
    Ok(())
}

/// 读取当前已下发的 filterDomains（用于 UI 启动时同步显示）。
///
/// 从 `%TEMP%\irtool\config.json` 中读取 `filterDomains` 字段。
/// 文件不存在、解析失败或字段缺失时返回空 Vec。
///
/// 用途：UI 重启后 store 清空，但磁盘上的 config 仍然有效，扩展仍按旧配置
/// 过滤。启动时调用此函数把已下发的域名同步回 UI，避免"已下发但 UI 看不到"
/// 的不一致。
pub fn get_native_config_filter_domains() -> Vec<String> {
    let config_path = native_config_path();
    let content = match std::fs::read_to_string(&config_path) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };

    let config: serde_json::Value = match serde_json::from_str(&content) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(
                path = ?config_path,
                error = %e,
                "failed to parse native config json, returning empty filter list"
            );
            return Vec::new();
        }
    };

    match config.get("filterDomains").and_then(|v| v.as_array()) {
        Some(arr) => arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect(),
        None => Vec::new(),
    }
}

/// 持久化关注目标列表与实时过滤开关：
/// - `watch_domains` 保存在 `watchDomains` 字段中，切换回「全量请求」模式时不会丢失；
/// - `watch_only_mode == true` 时将 `watch_domains` 同步写入 `filterDomains` 下发扩展过滤；
/// - `watch_only_mode == false` 时将 `filterDomains` 置空，扩展与 CDP 上报全量实时请求（关注目标仅作高亮标记）。
pub fn send_watch_config(watch_domains: &[String], watch_only_mode: bool) -> Result<(), String> {
    let config_path = native_config_path();
    if let Some(parent) = config_path.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            return Err(format!("failed to create config dir {:?}: {}", parent, e));
        }
    }

    let mut config: serde_json::Value = std::fs::read_to_string(&config_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| serde_json::json!({}));
    if !config.is_object() {
        config = serde_json::json!({});
    }

    let active_filters: &[String] = if watch_only_mode { watch_domains } else { &[] };
    if let Some(obj) = config.as_object_mut() {
        obj.insert("watchDomains".to_string(), serde_json::json!(watch_domains));
        obj.insert("watchOnlyMode".to_string(), serde_json::json!(watch_only_mode));
        obj.insert("filterDomains".to_string(), serde_json::json!(active_filters));
    }

    let json_str = serde_json::to_string_pretty(&config).map_err(|e| format!("serialize config failed: {}", e))?;
    std::fs::write(&config_path, &json_str).map_err(|e| format!("failed to write config {:?}: {}", config_path, e))?;
    notify_config_changed();
    Ok(())
}

/// 读取保存的 `(watch_domains, watch_only_mode)`；
/// 兼容旧版仅有 `filterDomains` 的配置文件，默认进入 `watch_only_mode = false`（全量实时请求模式）
/// 并保留原有域名列表作为高亮关注项，避免旧过滤规则静默屏蔽正常实时流量。
pub fn get_native_watch_config() -> (Vec<String>, bool) {
    let config_path = native_config_path();
    let Ok(content) = std::fs::read_to_string(&config_path) else {
        return (Vec::new(), false);
    };
    let Ok(config) = serde_json::from_str::<serde_json::Value>(&content) else {
        return (Vec::new(), false);
    };

    let watch_domains: Vec<String> = config
        .get("watchDomains")
        .and_then(|v| v.as_array())
        .or_else(|| config.get("filterDomains").and_then(|v| v.as_array()))
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();

    let watch_only = config.get("watchOnlyMode").and_then(|v| v.as_bool()).unwrap_or(false);

    // 若旧配置遗留了非空 filterDomains 但未显式开启 watchOnlyMode，自动切回全量实时模式
    if !watch_only
        && config
            .get("filterDomains")
            .and_then(|v| v.as_array())
            .is_some_and(|a| !a.is_empty())
    {
        let _ = send_watch_config(&watch_domains, false);
    }

    (watch_domains, watch_only)
}

/// 向 Helper Extension 下发重连信号（下行通道）。
///
/// 在 config.json 中写入 `reconnectSignal: true`，NMH 检测到文件变化后
/// 通过 stdout 转发给扩展。扩展收到后立即重置退避计数器并尝试重连，
/// 省去等待指数退避的时间。
///
/// 注意：此函数保留现有的 filterDomains 不变，只追加 reconnectSignal 字段。
pub fn send_reconnect_signal() {
    let config_path = native_config_path();
    if let Some(parent) = config_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    // 读取现有 config（保留 filterDomains），追加 reconnectSignal
    let mut config: serde_json::Value = std::fs::read_to_string(&config_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| serde_json::json!({}));

    // 确保是 object
    if !config.is_object() {
        config = serde_json::json!({});
    }

    // 写入 reconnectSignal（用时间戳保证 mtime 变化，即使连续点击也能触发）
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    if let Some(obj) = config.as_object_mut() {
        obj.insert("reconnectSignal".to_string(), serde_json::json!(now_ms));
    }

    match std::fs::write(
        &config_path,
        serde_json::to_string_pretty(&config).unwrap_or_else(|e| {
            tracing::error!("serialize config failed: {e}");
            "{}".to_string()
        }),
    ) {
        Ok(_) => {
            notify_config_changed();
            tracing::info!("reconnect signal written to {:?} (ts={})", config_path, now_ms);
        }
        Err(e) => tracing::error!("failed to write reconnect signal {:?}: {}", config_path, e),
    }
}

/// 向 Helper Extension 下发自我卸载信号（手动清理）。
///
/// 在 config.json 中写入 `selfUninstall: <timestamp>`，NMH 检测到文件变化后
/// 通过 stdout 转发给扩展。扩展收到后调用 `chrome.management.uninstallSelf()`
/// 立即卸载自己。
///
/// 用途：应急响应场景，用户在 IRtool UI 点击"清理扩展"按钮时调用。
/// 与自动清理（selfCleanupTimeoutMin）配合使用：
/// - 自动清理：IRtool 离线超时后扩展自动卸载
/// - 手动清理：用户主动触发立即卸载
pub fn send_self_uninstall_signal() {
    let config_path = native_config_path();
    if let Some(parent) = config_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    // 读取现有 config（保留 filterDomains / selfCleanupTimeoutMin 等），追加 selfUninstall
    let mut config: serde_json::Value = std::fs::read_to_string(&config_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| serde_json::json!({}));

    if !config.is_object() {
        config = serde_json::json!({});
    }

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    if let Some(obj) = config.as_object_mut() {
        obj.insert("selfUninstall".to_string(), serde_json::json!(now_ms));
    }

    match std::fs::write(
        &config_path,
        serde_json::to_string_pretty(&config).unwrap_or_else(|e| {
            tracing::error!("serialize config failed: {e}");
            "{}".to_string()
        }),
    ) {
        Ok(_) => {
            notify_config_changed();
            tracing::info!("self-uninstall signal written to {:?} (ts={})", config_path, now_ms);
        }
        Err(e) => tracing::error!("failed to write self-uninstall signal {:?}: {}", config_path, e),
    }
}

/// 设置扩展自我清理超时时间（分钟）。
///
/// 写入 config.json 的 `selfCleanupTimeoutMin` 字段，扩展读取后调整定时器：
/// - 0 = 禁用自动清理
/// - >0 = 启用，IRtool 离线超过该时长后扩展自动卸载
///
/// 默认值 60 分钟（在扩展端 DEFAULT_SELF_CLEANUP_TIMEOUT_MIN 常量中定义）。
/// 此函数用于用户在 IRtool UI 中修改超时时间时持久化到 config。
pub fn set_self_cleanup_timeout(timeout_min: u32) {
    let config_path = native_config_path();
    if let Some(parent) = config_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    let mut config: serde_json::Value = std::fs::read_to_string(&config_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| serde_json::json!({}));

    if !config.is_object() {
        config = serde_json::json!({});
    }

    if let Some(obj) = config.as_object_mut() {
        obj.insert("selfCleanupTimeoutMin".to_string(), serde_json::json!(timeout_min));
    }

    match std::fs::write(
        &config_path,
        serde_json::to_string_pretty(&config).unwrap_or_else(|e| {
            tracing::error!("serialize config failed: {e}");
            "{}".to_string()
        }),
    ) {
        Ok(_) => {
            notify_config_changed();
            tracing::info!(
                "self-cleanup timeout written to {:?} ({} min)",
                config_path,
                timeout_min
            );
        }
        Err(e) => tracing::error!("failed to write self-cleanup timeout {:?}: {}", config_path, e),
    }
}

/// 读取当前 selfCleanupTimeoutMin 配置（用于 UI 显示当前值）。
///
/// 文件不存在/字段缺失时返回 None，UI 可用默认值 60 显示。
pub fn get_self_cleanup_timeout() -> Option<u32> {
    let config_path = native_config_path();
    let content = std::fs::read_to_string(&config_path).ok()?;
    let config: serde_json::Value = serde_json::from_str(&content).ok()?;
    config
        .get("selfCleanupTimeoutMin")
        .and_then(|v| v.as_u64())
        .map(|v| v as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_attribution_level_matched_returns_confirmed() {
        assert_eq!(compute_attribution_level("matched"), AttributionLevel::Confirmed);
        assert_eq!(
            compute_attribution_level("high-confidence"),
            AttributionLevel::Confirmed
        );
    }

    #[test]
    fn compute_attribution_level_unmatched_returns_possible() {
        assert_eq!(compute_attribution_level("page-originated"), AttributionLevel::Possible);
        assert_eq!(compute_attribution_level("browser-owned"), AttributionLevel::Possible);
        assert_eq!(compute_attribution_level("unmatched"), AttributionLevel::Possible);
        assert_eq!(compute_attribution_level("unknown"), AttributionLevel::Possible);
        assert_eq!(compute_attribution_level(""), AttributionLevel::Possible);
    }

    // ── C3 回归测试：JS 上报 camelCase，Rust 结构体必须能正确反序列化 ──

    #[test]
    fn attributed_web_request_deserializes_camel_case() {
        // 与 service_worker.js onBeforeRequest 上报格式一致
        let json = serde_json::json!({
            "timestamp": 1719400000000u64,
            "requestId": "req-123",
            "url": "https://evil.com/payload.zip",
            "method": "GET",
            "initiator": "chrome-extension://abcdefghijklmnopqrstuvwxyz123456/",
            "attribution": {
                "status": "high-confidence",
                "extensionId": "abcdefghijklmnopqrstuvwxyz123456",
                "extensionName": "Suspicious Ext"
            }
        });
        let req: AttributedWebRequest = serde_json::from_value(json).expect("camelCase JSON should deserialize");
        assert_eq!(req.request_id, "req-123");
        assert_eq!(
            req.attribution.extension_id.as_deref(),
            Some("abcdefghijklmnopqrstuvwxyz123456")
        );
        assert_eq!(req.attribution.extension_name.as_deref(), Some("Suspicious Ext"));
        assert_eq!(req.attribution.status, "high-confidence");
    }

    #[test]
    fn attributed_web_request_old_event_without_resource_type_deserializes_as_none() {
        // 旧事件（webRequest 时代）没有 resourceType 和 sourceTarget 字段
        let json = serde_json::json!({
            "timestamp": 1719400000000u64,
            "requestId": "req-old-123",
            "url": "https://example.com/",
            "method": "GET",
            "initiator": "https://example.com/",
            "attribution": {
                "status": "page-originated",
                "extensionId": null,
                "extensionName": null
            }
        });
        let req: AttributedWebRequest = serde_json::from_value(json).expect("old event should deserialize");
        assert_eq!(req.resource_type, None, "old event resource_type should be None");
        assert_eq!(req.source_target, None, "old event source_target should be None");
        assert_eq!(req.attribution.status, "page-originated");
    }

    #[test]
    fn attributed_web_request_new_event_with_resource_type_deserializes() {
        // 新事件（debugger API 时代）有 resourceType 和 sourceTarget 字段
        let json = serde_json::json!({
            "timestamp": 1719400000001u64,
            "requestId": "req-new-456",
            "url": "https://evil.com/exfil",
            "method": "POST",
            "resourceType": "Fetch",
            "initiator": "chrome-extension://mbgpppibaejglkaklcbceckkicbhkalp/",
            "attribution": {
                "status": "high-confidence",
                "extensionId": "mbgpppibaejglkaklcbceckkicbhkalp",
                "extensionName": "Suspicious Ext"
            },
            "sourceTarget": {
                "type": "service_worker",
                "targetId": "target-abc",
                "extensionId": "mbgpppibaejglkaklcbceckkicbhkalp"
            }
        });
        let req: AttributedWebRequest = serde_json::from_value(json).expect("new event should deserialize");
        assert_eq!(req.resource_type.as_deref(), Some("Fetch"));
        assert_eq!(
            req.source_target.as_ref().map(|s| s.target_type.as_str()),
            Some("service_worker")
        );
        assert_eq!(
            req.source_target.as_ref().and_then(|s| s.extension_id.as_deref()),
            Some("mbgpppibaejglkaklcbceckkicbhkalp")
        );
    }

    #[test]
    fn extension_list_entry_deserializes_camel_case() {
        // 与 service_worker.js reportExtensionListFull 上报格式一致
        let json = serde_json::json!({
            "id": "extid",
            "name": "Test Extension",
            "version": "1.0.0",
            "enabled": true,
            "hostPermissions": ["<all_urls>"],
            "installType": "development"
        });
        let entry: ExtensionListEntry = serde_json::from_value(json).expect("camelCase JSON should deserialize");
        assert_eq!(entry.install_type, "development");
        assert_eq!(entry.host_permissions.as_deref(), Some(&["<all_urls>".to_string()][..]));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn named_pipe_e2e_uplink_and_downlink() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};

        // 使用独立测试管道名，避免与运行中的 IRtool 实例冲突
        let test_pipe = format!(r"\\.\pipe\irtool-attribution-test-{}", std::process::id());
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&test_pipe)
            .expect("create test pipe server");

        let event_bus = crate::event_bus::EventBus::new();
        let mut rx = event_bus.subscribe();
        let conn = std::sync::Arc::new(ExtensionConnectionState::new());

        let bus_c = event_bus.clone();
        let conn_c = conn.clone();
        let srv_task = tokio::spawn(async move {
            server.connect().await.expect("accept client");
            let (reader, mut writer) = tokio::io::split(server);
            // 下行推送初始 config
            let init_cfg = build_downlink_config_json(false);
            writer.write_all(format!("{}\n", init_cfg).as_bytes()).await.unwrap();
            writer.flush().await.unwrap();

            // 上行读取 2 条消息（heartbeat + network_batch）
            let mut lines = BufReader::new(reader).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if let Ok(msg) = serde_json::from_str::<NativeQueueMessage>(line.trim()) {
                    dispatch_native_message(&msg, chrono::Utc::now().timestamp_millis(), &bus_c, &conn_c);
                }
            }
        });

        let client = ClientOptions::new().open(&test_pipe).expect("connect client");
        let (cli_r, mut cli_w) = tokio::io::split(client);

        // 验证客户端收到下行 config
        let mut cli_lines = BufReader::new(cli_r).lines();
        let downlink = tokio::time::timeout(std::time::Duration::from_secs(2), cli_lines.next_line())
            .await
            .expect("downlink timeout")
            .expect("downlink io")
            .expect("downlink line");
        assert!(downlink.contains(r#""type":"config""#));

        // 上行发送 heartbeat + network_batch（使用良性测试域名 ip138.com）
        let hb = r#"{"type":"heartbeat","timestamp":1734160000000}"#;
        let batch = r#"{"type":"network_batch","batch_id":"b1","events":[{"timestamp":1734160000500,"requestId":"r1","url":"https://ip138.com/favicon.ico","method":"GET","resourceType":"image","initiator":"https://example.org","tabId":7,"tabUrl":"https://example.org/post","tabTitle":"Test Forum","frameId":0,"serverIp":"112.124.202.181","attribution":{"status":"page-originated","extensionId":null,"extensionName":null}}]}"#;
        cli_w
            .write_all(format!("{}\n{}\n", hb, batch).as_bytes())
            .await
            .unwrap();
        cli_w.flush().await.unwrap();
        // Windows Named Pipe 在读写两端全部 drop 后才关闭底层句柄并向服务端触发 EOF
        drop(cli_w);
        drop(cli_lines);

        // 验证 EventBus 收到带 tabId / tabUrl / serverIp 的完整归因事件
        let ev = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
            .await
            .expect("event timeout")
            .expect("event recv");
        match ev {
            crate::event_bus::AppEvent::ExtensionAttribution(p) => {
                assert_eq!(p.url, "https://ip138.com/favicon.ico");
                assert_eq!(p.tab_id, Some(7));
                assert_eq!(p.tab_url.as_deref(), Some("https://example.org/post"));
                assert_eq!(p.server_ip.as_deref(), Some("112.124.202.181"));
            }
            other => panic!("unexpected event: {:?}", other),
        }

        let status = conn.status(chrono::Utc::now().timestamp_millis());
        assert!(
            status.connected,
            "heartbeat via Named Pipe should mark extension connected"
        );
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn config_watch_notifies_waiters_immediately() {
        let mut rx1 = config_watch_tx().subscribe();
        let mut rx2 = config_watch_tx().subscribe();
        let before = *rx1.borrow();

        notify_config_changed();

        tokio::time::timeout(std::time::Duration::from_millis(100), rx1.changed())
            .await
            .expect("rx1 should wake immediately")
            .expect("watch channel open");
        tokio::time::timeout(std::time::Duration::from_millis(100), rx2.changed())
            .await
            .expect("rx2 should wake immediately")
            .expect("watch channel open");
        assert_ne!(*rx1.borrow(), before);
        assert_eq!(*rx1.borrow(), *rx2.borrow());
    }
}
