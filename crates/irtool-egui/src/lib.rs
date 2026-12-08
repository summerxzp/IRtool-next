// i18n（P4）：编译期嵌入 crate 根 locales/{zh-CN,en-US}.json；
// en 缺键回退 zh-CN。键名与 React ui/src/locales 一致（scripts/i18n-egui-sync.mjs 同步）。
rust_i18n::i18n!("locales", fallback = "zh-CN");

pub mod alert_popup;
pub mod cpu_backend;
pub mod design;
pub mod uac;

mod app;
mod event_bridge;
mod file_dialog;
mod icon_cache;
mod layout;
pub mod nav;
// pub：供集成测试（tests/p5_network_table.rs kittest 交互验证）访问页面状态类型
pub mod pages;
mod single_instance;
mod theme;
mod widgets;

use std::sync::Arc;

use eframe::egui_wgpu::{WgpuConfiguration, WgpuSetup, WgpuSetupCreateNew};
use eframe::wgpu;
use irtool_core::AppDirs;
use irtool_service::context::AppContext;
use irtool_service::services::network::NetworkService;
use tracing::{error, info, warn};

/// 启动模式：区分独立运行与 WebView2 缺失时的 fallback。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StartupMode {
    /// 独立运行（irtool-egui 二进制直接启动）
    Normal,
    /// 作为 WebView2 缺失的 fallback 启动
    Fallback,
}

/// 渲染后端偏好（可通过 CLI `--renderer=auto|wgpu|warp|cpu` 或环境变量 `IRTOOL_RENDERER` 指定）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RendererPreference {
    /// 自动探测三级降级：wgpu 硬件 -> wgpu WARP 软件 -> 纯 CPU softbuffer
    Auto,
    /// 仅尝试默认 wgpu（无强制降级；用于排障）
    Wgpu,
    /// 强制 wgpu 软件适配器（Windows D3D12 WARP）
    Warp,
    /// 强制纯 CPU softbuffer（GDI/DIB，零 GPU / DirectX / OpenGL 依赖）
    Cpu,
}

impl RendererPreference {
    fn from_args_and_env() -> Self {
        let mut raw: Option<String> = None;
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            if let Some(val) = arg.strip_prefix("--renderer=") {
                raw = Some(val.to_string());
            } else if arg == "--renderer" {
                raw = args.next();
            } else if arg == "--software" {
                raw = Some("warp".to_string());
            } else if arg == "--cpu" {
                raw = Some("cpu".to_string());
            }
        }
        if raw.is_none() {
            raw = std::env::var("IRTOOL_RENDERER").ok();
        }
        match raw.as_deref().map(str::trim).map(str::to_ascii_lowercase).as_deref() {
            Some("wgpu") => Self::Wgpu,
            Some("warp") | Some("software") => Self::Warp,
            Some("cpu") | Some("softbuffer") => Self::Cpu,
            _ => Self::Auto,
        }
    }
}

/// 轻量探测当前系统可用的 wgpu 适配器情况（不创建窗口或 EventLoop）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WgpuProbe {
    /// 存在硬件/虚拟 GPU 适配器
    HasHardware,
    /// 仅有软件适配器（如 Windows D3D12 WARP）
    SoftwareOnly,
    /// 无任何可用 wgpu 适配器（如 Server 2012 R2 无 D3D12）
    None,
}

/// 验证指定 wgpu 适配器是否能实际创建逻辑 Device（排除"枚举可见但驱动损坏无法初始化"的假阳性）。
fn can_create_wgpu_device(rt: &tokio::runtime::Runtime, adapter: &wgpu::Adapter) -> bool {
    let desc = wgpu::DeviceDescriptor {
        label: Some("irtool-probe"),
        ..Default::default()
    };
    match rt.block_on(adapter.request_device(&desc)) {
        Ok((_device, _queue)) => true,
        Err(e) => {
            warn!(adapter = %adapter.get_info().name, error = %e, "wgpu probe request_device failed");
            false
        }
    }
}

fn probe_wgpu_adapters(rt: &tokio::runtime::Runtime) -> WgpuProbe {
    let backends = wgpu::Backends::from_env().unwrap_or(wgpu::Backends::PRIMARY);
    let instance = wgpu::Instance::new(wgpu::InstanceDescriptor {
        backends,
        ..wgpu::InstanceDescriptor::new_without_display_handle()
    });
    let adapters = rt.block_on(instance.enumerate_adapters(backends));
    if adapters.is_empty() {
        warn!(?backends, "wgpu probe found 0 adapters; will use pure-CPU fallback");
        return WgpuProbe::None;
    }

    let mut hw_candidates = Vec::new();
    let mut cpu_candidates = Vec::new();
    for (idx, adapter) in adapters.into_iter().enumerate() {
        let info = adapter.get_info();
        info!(
            idx,
            name = %info.name,
            device_type = ?info.device_type,
            backend = ?info.backend,
            driver = %info.driver,
            "wgpu adapter detected"
        );
        match info.device_type {
            wgpu::DeviceType::Cpu => cpu_candidates.push(adapter),
            _ => hw_candidates.push(adapter),
        }
    }

    if hw_candidates.iter().any(|a| can_create_wgpu_device(rt, a)) {
        return WgpuProbe::HasHardware;
    }
    if cpu_candidates.iter().any(|a| can_create_wgpu_device(rt, a)) {
        warn!("no working hardware GPU adapter; falling back to wgpu WARP software adapter");
        return WgpuProbe::SoftwareOnly;
    }
    warn!("all detected wgpu adapters failed device creation; falling back to pure-CPU softbuffer");
    WgpuProbe::None
}

fn build_viewport(icon: egui::IconData) -> egui::ViewportBuilder {
    egui::ViewportBuilder::default()
        .with_title("IRtool")
        .with_decorations(false) // 自绘标题栏（顶栏即标题栏，对齐 React 版）
        .with_inner_size([1400.0, 900.0])
        .with_min_inner_size([800.0, 600.0])
        .with_icon(Arc::new(icon))
}

fn build_wgpu_options(force_warp: bool) -> WgpuConfiguration {
    let mut setup = WgpuSetupCreateNew::without_display_handle();
    if force_warp {
        setup.native_adapter_selector = Some(Arc::new(|adapters, surface| {
            let compatible = |a: &wgpu::Adapter| surface.is_none_or(|s| a.is_surface_supported(s));
            if let Some(cpu) = adapters
                .iter()
                .find(|a| a.get_info().device_type == wgpu::DeviceType::Cpu && compatible(a))
            {
                return Ok(cpu.clone());
            }
            Err("no compatible wgpu software (WARP/CPU) adapter found".to_string())
        }));
    }
    WgpuConfiguration {
        wgpu_setup: WgpuSetup::CreateNew(setup),
        ..Default::default()
    }
}

fn run_eframe_wgpu(
    mut app: app::IrtoolApp,
    viewport: egui::ViewportBuilder,
    force_warp: bool,
) -> Result<(), eframe::Error> {
    let native_options = eframe::NativeOptions {
        viewport,
        wgpu_options: build_wgpu_options(force_warp),
        ..Default::default()
    };

    eframe::run_native(
        "IRtool",
        native_options,
        Box::new(move |cc| {
            if let Some(rs) = cc.wgpu_render_state.as_ref() {
                let info = rs.adapter.get_info();
                let is_sw = info.device_type == wgpu::DeviceType::Cpu;
                app.set_software_renderer(is_sw);
                info!(
                    adapter = %info.name,
                    device_type = ?info.device_type,
                    backend = ?info.backend,
                    software_throttle = is_sw,
                    "eframe wgpu renderer initialized"
                );
            }
            Ok(Box::new(app))
        }),
    )
}

/// Entry point for the egui frontend.
/// Called directly from `main()` or from `irtool-tauri` as a WebView2 fallback.
pub fn run(mode: StartupMode) {
    let app_dirs = AppDirs::detect();

    // Initialize logger (reuse irtool-tauri's logger pattern)
    let log_guard = init_logger(app_dirs.logs_dir());
    let pref = RendererPreference::from_args_and_env();

    info!("============================================");
    info!("IRtool v{} starting (egui frontend)", env!("CARGO_PKG_VERSION"));
    info!("Root: {}", app_dirs.root().display());
    info!("Startup mode: {:?}, Renderer preference: {:?}", mode, pref);

    // Check for existing instance (guard must be held for process lifetime)
    let single_instance_guard = match single_instance::check_and_acquire() {
        Some(g) => g,
        None => std::process::exit(1),
    };

    info!("============================================");

    // Create tokio runtime in a dedicated thread
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .expect("failed to create tokio runtime");

    // 预检 wgpu 适配器（不建窗口与 EventLoop），决定是否直接进入纯 CPU 兜底
    let probe = match pref {
        RendererPreference::Auto => probe_wgpu_adapters(&rt),
        RendererPreference::Wgpu => WgpuProbe::HasHardware,
        RendererPreference::Warp => WgpuProbe::SoftwareOnly,
        RendererPreference::Cpu => WgpuProbe::None,
    };

    // Create AppContext
    let ctx = AppContext::new(app_dirs);

    // Start default network polling
    NetworkService { ctx: &ctx }.start_default_polling(rt.handle().clone());

    // Create EventBus bridge
    let bridge = event_bridge::EventBridge::new(&ctx, rt.handle());

    // Build egui app
    let app_ctx = ctx.clone();
    let app = app::IrtoolApp::new(app_ctx, bridge, rt, mode, log_guard, single_instance_guard);
    let icon = load_icon();

    // 1) 直接走纯 CPU 兜底（用户指定 --renderer=cpu 或系统无可用 wgpu 适配器，如 Server 2012 R2）
    if probe == WgpuProbe::None {
        info!("launching pure-CPU softbuffer backend directly");
        if let Err(e) = cpu_backend::run_cpu_backend(app, build_viewport(icon)) {
            error!("pure-CPU backend failed: {}", e);
            std::process::exit(1);
        }
        return;
    }

    // 2) 优先走 eframe + wgpu（硬件或 WARP 软件适配器）
    let force_warp = probe == WgpuProbe::SoftwareOnly;
    if let Err(e) = run_eframe_wgpu(app, build_viewport(icon), force_warp) {
        warn!(error = %e, force_warp, "eframe wgpu failed at runtime");

        // 3) 极端情况：预检通过但 Surface/Swapchain 运行期失败；此时 app（含单实例锁）已释放，
        //    在 Auto 模式下以 --renderer=cpu 重拉新进程进入纯 CPU 兜底（避免 winit 同线程重入与 TrayIcon 跨线程问题）。
        if pref == RendererPreference::Auto {
            if let Ok(exe) = std::env::current_exe() {
                warn!(exe = %exe.display(), "respawning with --renderer=cpu for pure-CPU fallback");
                let mut cmd = std::process::Command::new(exe);
                cmd.arg("--renderer=cpu");
                for arg in std::env::args_os().skip(1) {
                    cmd.arg(arg);
                }
                if let Err(spawn_err) = cmd.spawn() {
                    error!("failed to respawn with --renderer=cpu: {}", spawn_err);
                    std::process::exit(1);
                }
                return;
            }
        }
        error!("eframe error: {} (tip: retry with --renderer=cpu)", e);
        std::process::exit(1);
    }
}

fn init_logger(log_dir: std::path::PathBuf) -> tracing_appender::non_blocking::WorkerGuard {
    use tracing_appender::rolling::{RollingFileAppender, Rotation};
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    use tracing_subscriber::{fmt, EnvFilter, Layer};

    /// 本地时间计时器（UTC+8），用于日志时间戳格式化。
    struct LocalTimer;

    impl fmt::time::FormatTime for LocalTimer {
        fn format_time(&self, w: &mut fmt::format::Writer<'_>) -> std::fmt::Result {
            let now = chrono::Local::now();
            write!(w, "{}", now.format("%Y/%m/%d %H:%M:%S%.3f"))
        }
    }

    if !log_dir.exists() {
        let _ = std::fs::create_dir_all(&log_dir);
    }

    let app_appender = RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix("irtool-egui-app")
        .filename_suffix("log")
        .max_log_files(7)
        .build(&log_dir)
        .unwrap_or_else(|e| {
            eprintln!("FATAL: failed to create log appender: {}", e);
            std::process::exit(1);
        });

    let (app_nb, guard) = tracing_appender::non_blocking(app_appender);

    let app_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info,irtool=debug"));

    let app_layer = fmt::layer()
        .with_writer(app_nb)
        .with_ansi(false)
        .with_target(true)
        .with_file(false)
        .with_line_number(false)
        .with_timer(LocalTimer)
        .with_filter(app_filter);

    let console_layer = if cfg!(debug_assertions) {
        Some(
            fmt::layer()
                .with_target(true)
                .with_ansi(true)
                .with_timer(LocalTimer)
                .compact()
                .with_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("debug,wmi=warn"))),
        )
    } else {
        None
    };

    tracing_subscriber::registry()
        .with(app_layer)
        .with(console_layer)
        .init();

    guard
}

/// 加载窗口图标：编译时嵌入 icon.png，运行时解码为 RGBA 像素数据。
fn load_icon() -> egui::IconData {
    const ICON_BYTES: &[u8] = include_bytes!("../../irtool-tauri/icons/icon.png");
    match image::load_from_memory(ICON_BYTES) {
        Ok(img) => {
            let rgba = img.to_rgba8();
            let (w, h) = rgba.dimensions();
            egui::IconData {
                rgba: rgba.into_raw(),
                width: w,
                height: h,
            }
        }
        Err(e) => {
            tracing::warn!("failed to load icon: {}", e);
            egui::IconData::default()
        }
    }
}
