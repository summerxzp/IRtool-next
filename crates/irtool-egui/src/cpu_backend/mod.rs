//! 纯 CPU 软件渲染兜底后端（`egui-winit 0.36` + `softbuffer` + 自研 2D 光栅化器）。
//!
//! ## 设计目的
//! 当目标环境连 `wgpu`（含 D3D12 WARP）都无法初始化时——例如：
//! - Windows Server 2012 R2 / Win 8.1（无 D3D12）
//! - 极老或残缺虚拟显卡驱动的隔离 VM / RDP 环境
//! - 用户通过 `--renderer=cpu` 或 `IRTOOL_RENDERER=cpu` 显式指定
//!
//! 本后端直接通过 `softbuffer`（Windows 下纯 GDI `BitBlt`）把 `egui` 网格光栅化到
//! CPU 像素缓冲并上屏，**零 DirectX / OpenGL / Vulkan 依赖**，完全复用 `IrtoolApp::render_ui`。

pub mod rasterizer;
pub mod runner;

pub use runner::run_cpu_backend;
