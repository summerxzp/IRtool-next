//! 纯 CPU 兜底运行壳：`winit 0.30` + `egui-winit 0.36` + `softbuffer 0.4`。
//!
//! 复用 `egui-winit` 官方窗口创建、输入转发、剪贴板、IME、无边框窗口拖拽/边缘缩放
//! (`ViewportCommand::StartDrag` / `BeginResize`) 能力，使纯 CPU 兜底模式与 `eframe` 主模式
//! 保持高度一致的窗口交互体验。

use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant};

use egui::{ViewportBuilder, ViewportCommand, ViewportEvent, ViewportId, ViewportInfo};
use softbuffer::{Context as SoftbufferContext, Surface as SoftbufferSurface};
use winit::application::ApplicationHandler;
use winit::event::WindowEvent;
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy};
use winit::window::{Window, WindowId};

use super::rasterizer::CpuRasterizer;
use crate::app::IrtoolApp;
use crate::theme;

/// 隐藏/最小化窗口的心跳重绘间隔（对齐 `eframe` 0.36 `INVISIBLE_WINDOW_REPAINT_INTERVAL`）。
const INVISIBLE_WINDOW_REPAINT_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Debug)]
enum CpuUserEvent {
    Repaint(Duration),
}

struct CpuWindowState {
    window: Arc<Window>,
    // Surface 引用 Context 持有的底层句柄；保留 Context 生命周期不早于 Surface 释放
    _sb_ctx: SoftbufferContext<Arc<Window>>,
    surface: SoftbufferSurface<Arc<Window>, Arc<Window>>,
    egui_state: egui_winit::State,
    viewport_info: ViewportInfo,
    surface_size: (u32, u32),
}

struct CpuAppRunner {
    app: IrtoolApp,
    egui_ctx: egui::Context,
    viewport_builder: ViewportBuilder,
    rasterizer: CpuRasterizer,
    win: Option<CpuWindowState>,
    next_repaint: Option<Instant>,
    shut_down: bool,
}

impl CpuAppRunner {
    fn new(app: IrtoolApp, egui_ctx: egui::Context, viewport_builder: ViewportBuilder) -> Self {
        Self {
            app,
            egui_ctx,
            viewport_builder,
            rasterizer: CpuRasterizer::new(),
            win: None,
            next_repaint: Some(Instant::now()),
            shut_down: false,
        }
    }

    fn schedule_repaint(&mut self, delay: Duration) {
        let target = Instant::now() + delay;
        self.next_repaint = Some(match self.next_repaint {
            Some(existing) => existing.min(target),
            None => target,
        });
    }

    fn shutdown_once(&mut self) {
        if !self.shut_down {
            self.shut_down = true;
            self.app.shutdown();
        }
    }

    fn render_frame(&mut self, event_loop: &ActiveEventLoop) {
        let Some(win) = self.win.as_mut() else {
            return;
        };

        egui_winit::update_viewport_info(&mut win.viewport_info, &self.egui_ctx, &win.window, false);

        let mut raw_input = win.egui_state.take_egui_input(&win.window);
        raw_input.viewports.insert(ViewportId::ROOT, win.viewport_info.clone());

        let mut full_output = self.egui_ctx.run_ui(raw_input, |ui| {
            self.app.render_ui(ui);
        });

        win.egui_state
            .handle_platform_output(&win.window, full_output.platform_output);

        // 处理根 viewport 命令（包括 Close / CancelClose / StartDrag / BeginResize / Visible 等）
        let mut should_close = false;
        let mut cancel_close = false;
        let mut repaint_delay = Duration::MAX;

        if let Some(vp_out) = full_output.viewport_output.get(&ViewportId::ROOT) {
            repaint_delay = vp_out.repaint_delay;
            let mut forward_cmds = Vec::with_capacity(vp_out.commands.len());
            for cmd in &vp_out.commands {
                match cmd {
                    ViewportCommand::Close => should_close = true,
                    ViewportCommand::CancelClose => cancel_close = true,
                    _ => forward_cmds.push(cmd.clone()),
                }
            }
            let mut actions_requested = Vec::new();
            egui_winit::process_viewport_commands(
                &self.egui_ctx,
                &mut win.viewport_info,
                forward_cmds,
                &win.window,
                &mut actions_requested,
            );
            for action in actions_requested {
                match action {
                    egui_winit::ActionRequested::Cut
                    | egui_winit::ActionRequested::Copy
                    | egui_winit::ActionRequested::Paste
                    | egui_winit::ActionRequested::Screenshot(_) => {}
                }
            }
        }

        // 若本帧收到 CloseRequested 且未被 app 取消，则关闭退出
        let close_requested = win
            .viewport_info
            .events
            .iter()
            .any(|e| matches!(e, ViewportEvent::Close));
        win.viewport_info.events.clear();

        if (close_requested || should_close) && !cancel_close {
            self.shutdown_once();
            event_loop.exit();
            return;
        }

        // 应用纹理增量
        self.rasterizer.apply_textures_delta(&mut full_output.textures_delta);

        // 光栅化并呈现（窗口最小化或尺寸为 0 时跳过呈现）
        let size = win.window.inner_size();
        if size.width > 0 && size.height > 0 && win.window.is_visible().unwrap_or(true) {
            let primitives = self
                .egui_ctx
                .tessellate(full_output.shapes, full_output.pixels_per_point);

            if win.surface_size != (size.width, size.height) {
                if let (Some(w), Some(h)) = (NonZeroU32::new(size.width), NonZeroU32::new(size.height)) {
                    if let Err(e) = win.surface.resize(w, h) {
                        tracing::warn!("cpu backend surface resize failed: {}", e);
                    } else {
                        win.surface_size = (size.width, size.height);
                    }
                }
            }

            match win.surface.buffer_mut() {
                Ok(mut buffer) => {
                    self.rasterizer.render(
                        &primitives,
                        full_output.pixels_per_point,
                        theme::bg_primary(),
                        &mut buffer,
                        size.width as usize,
                        size.height as usize,
                    );
                    if let Err(e) = buffer.present() {
                        tracing::warn!("cpu backend present failed: {}", e);
                    }
                }
                Err(e) => {
                    tracing::warn!("cpu backend buffer_mut failed: {}", e);
                }
            }
        }

        if repaint_delay < Duration::from_secs(3600) {
            self.schedule_repaint(repaint_delay);
        }
    }
}

impl ApplicationHandler<CpuUserEvent> for CpuAppRunner {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.win.is_some() {
            return;
        }

        let window = match egui_winit::create_window(&self.egui_ctx, event_loop, &self.viewport_builder) {
            Ok(w) => Arc::new(w),
            Err(e) => {
                tracing::error!("cpu backend failed to create window: {}", e);
                self.shutdown_once();
                event_loop.exit();
                return;
            }
        };

        let sb_ctx = match SoftbufferContext::new(window.clone()) {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("cpu backend failed to create softbuffer context: {}", e);
                self.shutdown_once();
                event_loop.exit();
                return;
            }
        };

        let surface = match SoftbufferSurface::new(&sb_ctx, window.clone()) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("cpu backend failed to create softbuffer surface: {}", e);
                self.shutdown_once();
                event_loop.exit();
                return;
            }
        };

        let egui_state = egui_winit::State::new(
            self.egui_ctx.clone(),
            ViewportId::ROOT,
            event_loop,
            Some(window.scale_factor() as f32),
            window.theme(),
            Some(4096),
        );

        let mut viewport_info = ViewportInfo::default();
        egui_winit::update_viewport_info(&mut viewport_info, &self.egui_ctx, &window, true);

        tracing::info!(
            scale_factor = window.scale_factor(),
            inner_size = ?window.inner_size(),
            "CPU softbuffer fallback backend initialized (GDI/DIB, zero GPU dependency)"
        );

        window.request_redraw();
        self.win = Some(CpuWindowState {
            window,
            _sb_ctx: sb_ctx,
            surface,
            egui_state,
            viewport_info,
            surface_size: (0, 0),
        });
    }

    fn user_event(&mut self, _event_loop: &ActiveEventLoop, event: CpuUserEvent) {
        let CpuUserEvent::Repaint(delay) = event;
        self.schedule_repaint(delay);
    }

    fn window_event(&mut self, event_loop: &ActiveEventLoop, _window_id: WindowId, event: WindowEvent) {
        match &event {
            WindowEvent::CloseRequested => {
                if let Some(win) = self.win.as_mut() {
                    win.viewport_info.events.push(ViewportEvent::Close);
                    win.window.request_redraw();
                }
                return;
            }
            WindowEvent::RedrawRequested => {
                self.render_frame(event_loop);
                return;
            }
            _ => {}
        }

        if let Some(win) = self.win.as_mut() {
            let resp = win.egui_state.on_window_event(&win.window, &event);
            if resp.repaint {
                self.schedule_repaint(Duration::ZERO);
            }
        }
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        let now = Instant::now();
        if let Some(target) = self.next_repaint {
            if now >= target {
                self.next_repaint = None;
                let invisible = self.win.as_ref().is_some_and(|w| {
                    !w.window.is_visible().unwrap_or(true) || w.window.is_minimized().unwrap_or(false)
                });
                if invisible {
                    // Windows 隐藏/最小化窗口不发 RedrawRequested，直接驱动一帧并低频节流
                    self.render_frame(event_loop);
                    self.schedule_repaint(INVISIBLE_WINDOW_REPAINT_INTERVAL);
                } else if let Some(win) = self.win.as_ref() {
                    win.window.request_redraw();
                }
            }
        }

        match self.next_repaint {
            Some(t) => event_loop.set_control_flow(ControlFlow::WaitUntil(t)),
            None => event_loop.set_control_flow(ControlFlow::Wait),
        }
    }

    fn exiting(&mut self, _event_loop: &ActiveEventLoop) {
        self.shutdown_once();
    }
}

/// 启动纯 CPU 软件渲染后端（零 GPU / DirectX / OpenGL 依赖）。
pub fn run_cpu_backend(mut app: IrtoolApp, viewport_builder: ViewportBuilder) -> Result<(), String> {
    app.set_software_renderer(true);

    let event_loop = EventLoop::<CpuUserEvent>::with_user_event()
        .build()
        .map_err(|e| format!("failed to build winit event loop: {e}"))?;

    let proxy: EventLoopProxy<CpuUserEvent> = event_loop.create_proxy();
    let egui_ctx = egui::Context::default();
    egui_ctx.set_request_repaint_callback(move |info| {
        let _ = proxy.send_event(CpuUserEvent::Repaint(info.delay));
    });

    let mut runner = CpuAppRunner::new(app, egui_ctx, viewport_builder);
    event_loop
        .run_app(&mut runner)
        .map_err(|e| format!("cpu backend event loop error: {e}"))
}
