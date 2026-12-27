# IRTool 打包指南

## 前置要求

- Rust toolchain (stable)
- Windows SDK（MSVC 链接器嵌入 `app-manifest.xml` 与 `app.rc` 图标资源）
- 零 Node.js / WebView2 依赖

## 快速打包

```powershell
powershell -ExecutionPolicy Bypass -File scripts/build-portable.ps1
```

## 打包前清理

Release 构建前建议清理旧的编译产物，避免增量编译残留导致产物不一致，同时释放磁盘空间：

```powershell
cargo clean
```

`cargo clean` 仅删除 `target/` 目录下的编译缓存，不影响源码和配置，重新构建即可恢复。

## 打包流程

`build-portable.ps1` 自动执行以下步骤：

1. **Rust 构建**：`cargo build --release -p irtool-egui -p irtool-native-messaging`
2. **打包目录准备**：创建 `dist/IRTool-v{version}-portable/` 目录
   - 复制 `target/release/irtool-egui.exe` 为根目录 `IRtool.exe`（唯一用户入口可执行文件）
   - 复制 `target/release/irtool-native-messaging-host.exe` 到 `bin/irtool-native-messaging-host.exe`
   - 复制 `helper-extension/` 到 `resources/helper-extension/`
   - 创建 `portable.flag`（便携模式标识）
   - 创建空目录：`config/`、`data/`、`logs/`、`tools/`
3. **ZIP 压缩**：生成 `dist/IRTool-v{version}-portable.zip`

## 版本号管理

版本号在 `Cargo.toml`（workspace）的 `[workspace.package] version` 中统一管理。

修改版本号后，运行同步脚本将版本号传播到所有配置文件：

```powershell
powershell -ExecutionPolicy Bypass -File scripts/sync-version.ps1
```

同步目标：
- `crates/irtool-egui/app-manifest.xml`（`assemblyIdentity version`）
- `README.md` 版本徽章

## 管理员权限与 UAC 自提升

- `crates/irtool-egui/app-manifest.xml` 声明 `asInvoker`（`build.rs` 通过 `/MANIFEST:EMBED` 嵌入），配合 `uac.rs` 启动时检测权限：
  - 非管理员态默认通过 `ShellExecuteW("runas")` 请求 UAC 提权重启；
  - 若用户拒绝 UAC（或指定 `--no-elevate` / `IRTOOL_NO_ELEVATE=1`），应用自动回退到非管理员模式继续运行（功能按权限降级）。

## 三级渲染降级

程序内置三级渲染自适应降级（支持 `--renderer=auto|wgpu|warp|cpu` 或 `IRTOOL_RENDERER` 环境变量）：
1. `wgpu` 硬件加速（D3D12）
2. `wgpu` WARP 软件适配器（无 GPU 虚拟机 / RDP）
3. 纯 CPU `softbuffer`（GDI/DIB，零 DirectX/OpenGL/Vulkan 依赖，适配老 Windows Server）

## 开发模式

```powershell
# 运行桌面端（可附加 --no-elevate 跳过 UAC 弹窗）
cargo run -p irtool-egui -- --no-elevate

# 指定纯 CPU 渲染测试
cargo run -p irtool-egui -- --no-elevate --renderer=cpu
```

## 产物说明

| 文件/目录 | 说明 |
|-----------|------|
| `IRtool.exe` | 主程序（纯 Rust / egui 原生单文件，根目录唯一可执行入口） |
| `portable.flag` | 便携模式标识（存在时使用相对路径） |
| `bin/` | 内置辅助二进制目录（`irtool-native-messaging-host.exe`，供浏览器扩展通信） |
| `resources/` | 内置随包静态资源（`helper-extension/` 浏览器取证助手扩展） |
| `config/` | 配置文件目录（`ui-state.json`、`workspace-rules.json`、`malicious-ips.txt` 等） |
| `data/` | 数据文件目录（SQLite 数据库等） |
| `logs/` | 日志目录（按天滚动：`irtool-app.*.log`、`nmh.*.log`） |
| `tools/` | 外部按需下载工具目录（`autorunsc64.exe`、`sigcheck64.exe`、`Sysmon64.exe` 等） |
