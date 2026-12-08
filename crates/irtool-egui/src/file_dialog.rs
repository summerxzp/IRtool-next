//! P7 统一系统文件保存/打开对话框封装（基于 `rfd`）。
//!
//! 对齐 React 版 `@tauri-apps/plugin-dialog` + `ui/src/lib/csv.ts`：
//! - 所有 CSV 导出统一弹出 Windows 原生「另存为」对话框（默认目录 + 建议文件名 + `.csv` 过滤器）；
//! - 规则/配置 JSON 导入导出统一弹出原生保存/打开对话框（`.json` 过滤器）；
//! - 用户取消返回 `None`，调用方静默中止，不产生误报错误。

use std::path::{Path, PathBuf};

/// 弹出原生 CSV 保存对话框（建议在 `spawn_blocking` 线程调用避免阻塞 UI）。
pub fn pick_save_csv(default_dir: &Path, default_name: &str) -> Option<PathBuf> {
    rfd::FileDialog::new()
        .add_filter("CSV", &["csv"])
        .set_directory(default_dir)
        .set_file_name(default_name)
        .save_file()
}

/// 弹出原生 JSON 保存对话框。
pub fn pick_save_json(default_dir: &Path, default_name: &str) -> Option<PathBuf> {
    rfd::FileDialog::new()
        .add_filter("JSON", &["json"])
        .set_directory(default_dir)
        .set_file_name(default_name)
        .save_file()
}

/// 弹出原生 JSON 打开对话框。
pub fn pick_open_json(default_dir: &Path) -> Option<PathBuf> {
    rfd::FileDialog::new()
        .add_filter("JSON", &["json"])
        .set_directory(default_dir)
        .pick_file()
}
