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
use irtool_service::services::browser_forensics::BrowserForensicsService;
use irtool_service::services::network::NetworkService;
use tracing::{error, info, warn};

/// 默认初始窗口逻辑尺寸（会在建窗前按主屏工作区自适应收敛并居中）。
const DEFAULT_WINDOW_WIDTH: f32 = 1400.0;
const DEFAULT_WINDOW_HEIGHT: f32 = 900.0;
const MIN_WINDOW_WIDTH: f32 = 800.0;
const MIN_WINDOW_HEIGHT: f32 = 600.0;

/// 渲染后端偏好（可通过 CLI `--renderer=auto|wgpu|gl|warp|cpu` 或环境变量 `IRTOOL_RENDERER` 指定）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RendererPreference {
    /// 自动探测三级降级：wgpu 硬件(DX12/Vulkan) -> wgpu 硬件 OpenGL(WGL 3.3+，适配 VMware 3D) -> 优化纯 CPU softbuffer(GDI)
    Auto,
    /// 仅尝试默认 wgpu（无强制降级；用于排障）
    Wgpu,
    /// 强制 wgpu OpenGL/WGL 后端
    Gl,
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
            Some("gl") | Some("opengl") => Self::Gl,
            Some("warp") | Some("software") => Self::Warp,
            Some("cpu") | Some("softbuffer") => Self::Cpu,
            _ => Self::Auto,
        }
    }
}

/// 轻量探测当前系统可用的 wgpu 硬件适配器情况（不创建窗口或 EventLoop）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WgpuProbe {
    /// 存在可用硬件 DX12 / Vulkan 适配器
    HardwarePrimary,
    /// 存在可用硬件 OpenGL 3.3+ (WGL) 适配器（如开启 3D 加速的 VMware SVGA 3D）
    HardwareGl,
    /// 无可用硬件 GPU（仅有 WARP/软件驱动或无 wgpu 适配器），走优化后的纯 CPU softbuffer 后端
    NoHardwareGpu,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WgpuRunMode {
    Default,
    Gl,
    Warp,
}

fn is_software_adapter_info(info: &wgpu::AdapterInfo) -> bool {
    if info.device_type == wgpu::DeviceType::Cpu {
        return true;
    }
    let name = info.name.to_ascii_lowercase();
    name.contains("microsoft basic")
        || name.contains("gdi generic")
        || name.contains("llvmpipe")
        || name.contains("swiftshader")
        || name.contains("softpipe")
        || name.contains("mesa offscreen")
}

/// 验证指定 wgpu 适配器是否能实际创建逻辑 Device（与 `egui-wgpu` 的 Limits 保持一致，
/// 排除"枚举可见但驱动损坏/能力不足无法初始化"的假阳性）。
fn can_create_wgpu_device(rt: &tokio::runtime::Runtime, adapter: &wgpu::Adapter) -> bool {
    let info = adapter.get_info();
    let base_limits = if info.backend == wgpu::Backend::Gl {
        wgpu::Limits::downlevel_webgl2_defaults()
    } else {
        wgpu::Limits::default()
    };
    let desc = wgpu::DeviceDescriptor {
        label: Some("irtool-probe"),
        required_limits: wgpu::Limits {
            max_texture_dimension_2d: 8192,
            ..base_limits
        },
        ..Default::default()
    };
    match rt.block_on(adapter.request_device(&desc)) {
        Ok((_device, _queue)) => true,
        Err(e) => {
            warn!(
                adapter = %info.name,
                backend = ?info.backend,
                error = %e,
                "wgpu probe request_device failed"
            );
            false
        }
    }
}

fn enumerate_and_log_adapters(rt: &tokio::runtime::Runtime, backends: wgpu::Backends) -> Vec<wgpu::Adapter> {
    let instance = wgpu::Instance::new(wgpu::InstanceDescriptor {
        backends,
        ..wgpu::InstanceDescriptor::new_without_display_handle()
    });
    let adapters = rt.block_on(instance.enumerate_adapters(backends));
    for (idx, adapter) in adapters.iter().enumerate() {
        let info = adapter.get_info();
        info!(
            idx,
            name = %info.name,
            device_type = ?info.device_type,
            backend = ?info.backend,
            driver = %info.driver,
            driver_info = %info.driver_info,
            "wgpu adapter detected"
        );
    }
    adapters
}

fn probe_wgpu_adapters(rt: &tokio::runtime::Runtime) -> WgpuProbe {
    // 1. 若用户显式设置了 WGPU_BACKEND，仅探测对应后端
    if let Some(env_backends) = wgpu::Backends::from_env() {
        let adapters = enumerate_and_log_adapters(rt, env_backends);
        for adapter in &adapters {
            let info = adapter.get_info();
            if !is_software_adapter_info(&info) && can_create_wgpu_device(rt, adapter) {
                return if info.backend == wgpu::Backend::Gl {
                    WgpuProbe::HardwareGl
                } else {
                    WgpuProbe::HardwarePrimary
                };
            }
        }
        warn!(
            ?env_backends,
            "no working hardware adapter for WGPU_BACKEND; using optimized pure-CPU backend"
        );
        return WgpuProbe::NoHardwareGpu;
    }

    // 2. 优先探测 PRIMARY（Windows 下为 DX12 / Vulkan），有硬件 GPU 时无需触碰 WGL/OpenGL
    let primary_adapters = enumerate_and_log_adapters(rt, wgpu::Backends::PRIMARY);
    if primary_adapters
        .iter()
        .any(|a| !is_software_adapter_info(&a.get_info()) && can_create_wgpu_device(rt, a))
    {
        return WgpuProbe::HardwarePrimary;
    }

    // 3. 无 DX12/Vulkan 硬件 GPU（如 VMware SVGA 3D）：探测硬件 OpenGL 3.3+（wgpu-hal WGL 自动过滤 <3.3）
    info!("no hardware DX12/Vulkan adapter; probing OpenGL (WGL 3.3+) hardware adapter");
    let gl_adapters = enumerate_and_log_adapters(rt, wgpu::Backends::GL);
    if gl_adapters
        .iter()
        .any(|a| !is_software_adapter_info(&a.get_info()) && can_create_wgpu_device(rt, a))
    {
        info!("hardware OpenGL (WGL) adapter available; launching eframe wgpu-gl");
        return WgpuProbe::HardwareGl;
    }

    // 4. 纯无硬件 GPU 环境（未开 3D 加速的虚拟机 / Hyper-V / RDP / Windows Server）：
    //    直接启用优化后的纯 CPU softbuffer(GDI) 后端，避免 D3D12 WARP 拖动/缩放重绘卡顿。
    //    如需强制 WARP，仍可通过 --renderer=warp 或 IRTOOL_RENDERER=warp 指定。
    warn!("no hardware GPU adapter (DX12/Vulkan/OpenGL 3.3+); using optimized pure-CPU GDI backend");
    WgpuProbe::NoHardwareGpu
}

/// 根据主屏工作区（扣除任务栏，单位：逻辑点）计算自适应初始尺寸、最小尺寸与居中坐标。
pub(crate) fn compute_initial_window_geometry(
    work_left: f32,
    work_top: f32,
    work_w: f32,
    work_h: f32,
) -> ([f32; 2], [f32; 2], [f32; 2]) {
    if !work_w.is_finite() || !work_h.is_finite() || work_w <= 0.0 || work_h <= 0.0 {
        return (
            [DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT],
            [MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT],
            [0.0, 0.0],
        );
    }

    let max_w = if work_w >= 1000.0 {
        (work_w * 0.92).min(work_w - 32.0)
    } else {
        (work_w - 24.0).max(work_w * 0.94)
    }
    .clamp(320.0_f32.min(work_w), work_w);

    let max_h = if work_h >= 720.0 {
        (work_h * 0.92).min(work_h - 32.0)
    } else {
        (work_h - 24.0).max(work_h * 0.94)
    }
    .clamp(240.0_f32.min(work_h), work_h);

    let w = DEFAULT_WINDOW_WIDTH.min(max_w).round();
    let h = DEFAULT_WINDOW_HEIGHT.min(max_h).round();
    let min_w = MIN_WINDOW_WIDTH.min(w);
    let min_h = MIN_WINDOW_HEIGHT.min(h);
    let x = (work_left + (work_w - w) * 0.5).max(work_left).round();
    let y = (work_top + (work_h - h) * 0.5).max(work_top).round();

    ([w, h], [min_w, min_h], [x, y])
}

/// 查询主显示器工作区（已扣除任务栏）并换算为逻辑坐标 `(left, top, width, height, scale)`。
/// 须在 `winit` EventLoop 初始化 Per-Monitor V2 DPI 感知之后调用（如 `window_builder` 或 `resumed`）。
#[cfg(windows)]
fn query_primary_work_area_logical() -> Option<(f32, f32, f32, f32, f32)> {
    use windows::Win32::Foundation::POINT;
    use windows::Win32::Graphics::Gdi::{GetMonitorInfoW, MonitorFromPoint, MONITORINFO, MONITOR_DEFAULTTOPRIMARY};
    use windows::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};

    unsafe {
        let hmon = MonitorFromPoint(POINT { x: 0, y: 0 }, MONITOR_DEFAULTTOPRIMARY);
        if hmon.0.is_null() {
            return None;
        }
        let mut mi = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        if !GetMonitorInfoW(hmon, &mut mi).as_bool() {
            return None;
        }
        let mut dpi_x: u32 = 96;
        let mut dpi_y: u32 = 96;
        let scale = if GetDpiForMonitor(hmon, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y).is_ok() && dpi_x >= 48 {
            dpi_x as f32 / 96.0
        } else {
            1.0
        };
        let rc = mi.rcWork;
        let left = rc.left as f32 / scale;
        let top = rc.top as f32 / scale;
        let width = (rc.right - rc.left) as f32 / scale;
        let height = (rc.bottom - rc.top) as f32 / scale;
        if width > 0.0 && height > 0.0 {
            Some((left, top, width, height, scale))
        } else {
            None
        }
    }
}

#[cfg(not(windows))]
fn query_primary_work_area_logical() -> Option<(f32, f32, f32, f32, f32)> {
    None
}

/// 将 `ViewportBuilder` 的初始尺寸、最小尺寸与位置自适应约束并居中到主屏工作区。
/// 在 `eframe::NativeOptions::window_builder` 与 `cpu_backend` 的 `resumed()` 中共享调用。
pub(crate) fn fit_viewport_to_work_area(vb: egui::ViewportBuilder) -> egui::ViewportBuilder {
    let Some((wl, wt, ww, wh, scale)) = query_primary_work_area_logical() else {
        return vb;
    };
    let (inner_size, min_size, pos) = compute_initial_window_geometry(wl, wt, ww, wh);
    info!(
        work_area = ?(wl, wt, ww, wh),
        scale,
        inner_size = ?inner_size,
        position = ?pos,
        "fitted initial window geometry to primary work area"
    );
    vb.with_inner_size(inner_size)
        .with_min_inner_size(min_size)
        .with_position(pos)
}

fn build_viewport(icon: egui::IconData) -> egui::ViewportBuilder {
    egui::ViewportBuilder::default()
        .with_title("IRtool")
        .with_decorations(false) // 自绘标题栏（顶栏即标题栏，对齐 React 版）
        .with_inner_size([DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT])
        .with_min_inner_size([MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT])
        .with_icon(Arc::new(icon))
}

fn build_wgpu_options(mode: WgpuRunMode) -> WgpuConfiguration {
    let mut setup = WgpuSetupCreateNew::without_display_handle();
    match mode {
        WgpuRunMode::Default => {}
        WgpuRunMode::Gl => {
            setup.instance_descriptor.backends = wgpu::Backends::GL;
            setup.native_adapter_selector = Some(Arc::new(|adapters, surface| {
                let compatible = |a: &wgpu::Adapter| surface.is_none_or(|s| a.is_surface_supported(s));
                if let Some(gl) = adapters.iter().find(|a| {
                    let info = a.get_info();
                    info.backend == wgpu::Backend::Gl && !is_software_adapter_info(&info) && compatible(a)
                }) {
                    return Ok(gl.clone());
                }
                Err("no compatible hardware OpenGL (WGL) adapter found".to_string())
            }));
        }
        WgpuRunMode::Warp => {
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
    }
    WgpuConfiguration {
        wgpu_setup: WgpuSetup::CreateNew(setup),
        ..Default::default()
    }
}

fn run_eframe_wgpu(
    mut app: app::IrtoolApp,
    viewport: egui::ViewportBuilder,
    mode: WgpuRunMode,
) -> Result<(), eframe::Error> {
    let native_options = eframe::NativeOptions {
        viewport,
        wgpu_options: build_wgpu_options(mode),
        window_builder: Some(Box::new(fit_viewport_to_work_area)),
        // 软件渲染（WARP）关闭每像素噪点抖动以减少着色器开销
        dithering: mode != WgpuRunMode::Warp,
        ..Default::default()
    };

    eframe::run_native(
        "IRtool",
        native_options,
        Box::new(move |cc| {
            if let Some(rs) = cc.wgpu_render_state.as_ref() {
                let info = rs.adapter.get_info();
                let is_sw = is_software_adapter_info(&info);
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

/// Entry point for the IRtool desktop application (pure egui frontend).
pub fn run() {
    let app_dirs = AppDirs::detect();

    // Initialize rolling file logger
    let log_guard = init_logger(app_dirs.logs_dir());
    let pref = RendererPreference::from_args_and_env();

    info!("============================================");
    info!("IRtool v{} starting (egui frontend)", env!("CARGO_PKG_VERSION"));
    info!("Root: {}", app_dirs.root().display());
    info!("Renderer preference: {:?}", pref);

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

    // 预检硬件 GPU（不建窗口与 EventLoop），决定走 wgpu(DX12/Vulkan/GL) 还是优化纯 CPU 后端
    let run_mode = match pref {
        RendererPreference::Auto => match probe_wgpu_adapters(&rt) {
            WgpuProbe::HardwarePrimary => Some(WgpuRunMode::Default),
            WgpuProbe::HardwareGl => Some(WgpuRunMode::Gl),
            WgpuProbe::NoHardwareGpu => None,
        },
        RendererPreference::Wgpu => Some(WgpuRunMode::Default),
        RendererPreference::Gl => Some(WgpuRunMode::Gl),
        RendererPreference::Warp => Some(WgpuRunMode::Warp),
        RendererPreference::Cpu => None,
    };

    // Create AppContext
    let ctx = AppContext::new(app_dirs);

    // Start default network polling
    NetworkService { ctx: &ctx }.start_default_polling(rt.handle().clone());

    // Start Native Messaging queue polling (Helper Extension → EventBus)
    BrowserForensicsService { ctx: &ctx }.start_native_queue_polling(rt.handle().clone());

    // Create EventBus bridge
    let bridge = event_bridge::EventBridge::new(&ctx, rt.handle());

    // Build egui app
    let app_ctx = ctx.clone();
    let app = app::IrtoolApp::new(app_ctx, bridge, rt, log_guard, single_instance_guard);
    let icon = load_icon();

    // 1) 无硬件 GPU 或显式 --renderer=cpu → 直接走优化后的纯 CPU softbuffer(GDI) 后端
    let Some(wgpu_mode) = run_mode else {
        info!("launching optimized pure-CPU softbuffer backend (GDI/DIB)");
        if let Err(e) = cpu_backend::run_cpu_backend(app, build_viewport(icon)) {
            error!("pure-CPU backend failed: {}", e);
            std::process::exit(1);
        }
        return;
    };

    // 2) 有硬件 GPU（DX12/Vulkan 或 OpenGL 3.3+）或显式指定 wgpu/gl/warp → 走 eframe + wgpu
    if let Err(e) = run_eframe_wgpu(app, build_viewport(icon), wgpu_mode) {
        warn!(error = %e, ?wgpu_mode, "eframe wgpu failed at runtime");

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
    const ICON_BYTES: &[u8] = include_bytes!("../assets/icon.png");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_window_geometry_fits_and_centers_across_resolutions() {
        // 1) 1920x1080 @ 100%（底任务栏 40px → work 1920x1040）：保持默认 1400x900 并居中
        let (size, min_s, pos) = compute_initial_window_geometry(0.0, 0.0, 1920.0, 1040.0);
        assert_eq!(size, [1400.0, 900.0]);
        assert_eq!(min_s, [800.0, 600.0]);
        assert_eq!(pos, [260.0, 70.0]);

        // 2) 1920x1080 @ 125%（work 1536x824）：高收敛进工作区，左右上下完全可见
        let (size, _, pos) = compute_initial_window_geometry(0.0, 0.0, 1536.0, 824.0);
        assert!(size[0] <= 1536.0 && size[1] <= 824.0);
        assert!(pos[0] >= 0.0 && pos[0] + size[0] <= 1536.0);
        assert!(pos[1] >= 0.0 && pos[1] + size[1] <= 824.0);

        // 3) 1920x1080 @ 150% / 1280x720 VM（work 1280x680）：不顶出屏幕
        let (size, _, pos) = compute_initial_window_geometry(0.0, 0.0, 1280.0, 680.0);
        assert!(size[0] < 1280.0 && size[1] < 680.0);
        assert!(pos[0] > 0.0 && pos[0] + size[0] < 1280.0);
        assert!(pos[1] > 0.0 && pos[1] + size[1] < 680.0);

        // 4) 极小屏幕 800x560：min_inner_size 同步下调，不强制撑出工作区
        let (size, min_s, pos) = compute_initial_window_geometry(0.0, 0.0, 800.0, 560.0);
        assert!(size[0] <= 800.0 && size[1] <= 560.0);
        assert!(min_s[0] <= size[0] && min_s[1] <= size[1]);
        assert!(pos[0] >= 0.0 && pos[1] >= 0.0);

        // 5) 顶部任务栏偏移（work_top = 40）：窗口 y 严格 >= 40
        let (size, _, pos) = compute_initial_window_geometry(0.0, 40.0, 1920.0, 1040.0);
        assert_eq!(size, [1400.0, 900.0]);
        assert_eq!(pos, [260.0, 110.0]);
    }
}
