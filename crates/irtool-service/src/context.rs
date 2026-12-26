use irtool_autoruns::{AutorunsScanner, AutorunsStore};
use irtool_core::{AppDirs, TaskRegistry};
use irtool_net_monitor::{CmdlineEnricher, HistoryStore, RetentionPolicy, WindowsNetCollector};
use parking_lot::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tokio::sync;
use tokio_util::sync::CancellationToken;

use crate::event_bus::EventBus;
use crate::services::browser_ip_index::{BrowserIpIndex, SharedBrowserIpIndex};
use crate::services::cdp_capture::CdpCaptureService;
use crate::services::extension_connection::ExtensionConnectionState;

/// Transport-agnostic application context.
///
/// Holds all shared state (collectors, stores, engines) and the [`EventBus`].
/// Both Tauri and egui frontends reference the same `AppContext`.
#[derive(Clone)]
pub struct AppContext {
    pub tasks: Arc<TaskRegistry>,
    pub net_collector: Arc<WindowsNetCollector>,
    pub net_history: Arc<HistoryStore>,
    pub net_polling: Arc<Mutex<NetworkPollingState>>,
    pub net_enricher: Arc<CmdlineEnricher>,
    // --- P2 ---
    pub autoruns_scanner: Arc<Mutex<Option<Arc<AutorunsScanner>>>>,
    pub autoruns_store: Arc<AutorunsStore>,
    pub autoruns_scanning: Arc<AtomicBool>,
    // --- P4 ---
    pub sysmon_reader: Arc<irtool_sysmon::SysmonReader>,
    pub sysmon_config: Arc<irtool_sysmon::SysmonConfigManager>,
    pub dns_client_manager: Arc<Mutex<irtool_sysmon::DnsClientLogManager>>,
    // --- P5 ---
    pub monitor_engine: Arc<sync::Mutex<irtool_monitor::MonitorEngine>>,
    // --- P6 ---
    pub pcap_collector: Arc<sync::Mutex<irtool_pcap::PcapCollector>>,
    // --- AppDirs ---
    pub app_dirs: Arc<AppDirs>,
    // --- EventBus ---
    pub event_bus: EventBus,
    // --- T3: 远程 IP → 浏览器进程时序索引（pcap 域名事件反查） ---
    pub browser_ip_index: SharedBrowserIpIndex,
    // --- Helper Extension 连接状态（无锁，高频更新） ---
    pub extension_connection: Arc<ExtensionConnectionState>,
    // --- CDP 远程调试抓包服务句柄（用户手动启停） ---
    pub cdp_capture: Arc<sync::Mutex<Option<CdpCaptureService>>>,
}

pub struct NetworkPollingState {
    pub interval_ms: u64,
    pub paused: bool,
    pub retention: RetentionPolicy,
    pub cancel: Option<CancellationToken>,
}

impl Default for NetworkPollingState {
    fn default() -> Self {
        Self {
            interval_ms: 1000,
            paused: false,
            retention: RetentionPolicy::default(),
            cancel: None,
        }
    }
}

impl AppContext {
    pub fn new(app_dirs: AppDirs) -> Self {
        let root = app_dirs.root().to_path_buf();
        let autoruns_scanner = match AutorunsScanner::with_tools_dir(&app_dirs.tools_dir()) {
            Ok(s) => Some(Arc::new(s)),
            Err(e) => {
                tracing::warn!(
                    "autoruns scanner init failed (tools_dir={}): {} — will retry lazily on scan",
                    app_dirs.tools_dir().display(),
                    e
                );
                None
            }
        };

        Self {
            tasks: Arc::new(TaskRegistry::new()),
            net_collector: Arc::new(WindowsNetCollector::new()),
            net_history: Arc::new(HistoryStore::new()),
            net_polling: Arc::new(Mutex::new(NetworkPollingState::default())),
            net_enricher: Arc::new(CmdlineEnricher::new()),
            autoruns_scanner: Arc::new(Mutex::new(autoruns_scanner)),
            autoruns_store: Arc::new(AutorunsStore::new()),
            autoruns_scanning: Arc::new(AtomicBool::new(false)),
            sysmon_reader: Arc::new(irtool_sysmon::SysmonReader::new()),
            sysmon_config: Arc::new(irtool_sysmon::SysmonConfigManager::new(None, None, &root)),
            dns_client_manager: Arc::new(Mutex::new(irtool_sysmon::DnsClientLogManager::new())),
            monitor_engine: Arc::new(sync::Mutex::new(irtool_monitor::MonitorEngine::new(&root))),
            pcap_collector: Arc::new(sync::Mutex::new(irtool_pcap::PcapCollector::new())),
            app_dirs: Arc::new(app_dirs),
            event_bus: EventBus::new(),
            browser_ip_index: Arc::new(sync::Mutex::new(BrowserIpIndex::new())),
            extension_connection: Arc::new(ExtensionConnectionState::new()),
            cdp_capture: Arc::new(sync::Mutex::new(None)),
        }
    }
}
