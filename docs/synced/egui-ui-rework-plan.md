# 前端统一 egui 重构方案

> 状态：定稿待执行 · 分支 `egui-ui` · 2026-08-23
> 结论先行：React/Tauri 前端退役，`irtool-egui` 从降级 UI 升级为唯一主力前端。
> 策略：**双轨制** —— 风格在 demo 从零探索，页面在主项目渐进迁移，任何时刻主分支可用。

---

## 1. 背景与选型结论

### 1.1 为什么要动前端

- React 前端依赖 WebView2，部分 Win10 机器未预装，被迫维护双前端（`irtool-tauri` 19.3k 行 + `irtool-egui` 14.2k 行），长期成本不可接受。
- 应急响应场景要求：**单绿色 exe、体积 ≤50MB、Win10 全系 + RDP 远程桌面可用、大量记录实时渲染**。

### 1.2 为什么是 egui（调查结论摘要）

| 维度 | 结论 |
|---|---|
| 兼容性 | eframe wgpu 后端走 D3D12，Win10 全系 + RDP 实测可用（glow/OpenGL 在 RDP 下崩溃，egui issue #2573） |
| 体积 | 纯 egui 单 exe 实测 19.7MB（wgpu 版，P1）；参照：旧 glow 双前端便携 exe 19.2MB |
| 性能 | demo 实测 500 行滚动流畅，--stress 连续重绘 207FPS；数据量级（万条缓冲、百条/秒）远低于 egui 验证上限（rerun.io 百万点级） |
| 表格生态 | `egui_extras::TableBuilder` 内建虚拟化/固定表头/列宽拖拽，与工具形态（多列大表格）完全匹配 |
| 复用资产 | 主项目已有 14.2k 行、9 页全覆盖，业务层 `irtool-service` 与 UI 解耦 |
| 许可 | MIT/Apache 零义务 |

淘汰项速记：Slint（无官方 TableView 须自研、滚动帧率波动 72–180、skia 后端 Windows 需装 LLVM、免费版须署名）；CEF/WebView2 Fixed Runtime（超体积 3 倍+）；Sciter（商业收费 + 不兼容现有 React 栈）；Qt/CXX-Qt（工具链+LGPL 负担）；Flutter（放弃 service 直连，双语言栈）；Blitz/Dioxus-native（beta，CSS WPT 通过率 ~20%，保持关注）。

### 1.3 已确认的关键技术事实

- 主项目 egui 栈为 0.31.1 + **glow(OpenGL) 后端**，存在 RDP 崩溃风险，必须切 wgpu。
- demo（`E:\Code\solo\ir-ui-demos\egui-demo`）已是 eframe **0.36**，默认 wgpu 后端，且已有 light/dark 双主题、msyh/consolas 字体链、组件雏形 —— 但 0.31→0.36 有 API 变化（如 `egui::Panel`），**主项目版本对齐是 demo 组件搬运的前提**。
- Slint 对照实验中的教训同样适用于 egui 侧：数据刷新严禁全量重建（demo 曾每次 `refresh()` 重建整个 `VecModel`），必须增量更新。

## 2. 目标 / 非目标

**目标**

1. 单 exe ≤25MB（实测锚定 ~20MB，P1 实测纯 egui 入口 19.7MB 含 wgpu），零外部运行时依赖，Win10 全系 + RDP + 无 GPU 虚拟机可用（P1 已实测通过）。
2. 视觉与交互对齐现 React 版水准：复刻为起点，满意后统一演化出自有风格。
3. 功能对齐 React 版清单（见 §6 范式与附录 B），含深浅主题、zh/en 双语、告警弹窗、表格高级能力。
4. 工具链收敛为纯 cargo（退役 Node/pnpm/Vite/Tauri 链）。

**非目标**

- Win7 支持（glow 后端唯一的存在理由，放弃）。
- Linux/macOS（未来再说）。
- React 版新增功能（React 进入冻结维护，仅修严重 bug，作为视觉基准保留到 P8）。

## 3. 总体策略：双轨制

```
┌─ 风格轨道（沙盒）────────────────────────────┐
│ ir-ui-demos/egui-demo（独立仓库，秒级编译）      │
│ 职责：风格迭代、组件孵化、截图对比              │
│ 产物：定稿的 token/组件 → 搬入主项目 design 模块 │
└──────────────────────────────────────────────┘
                    ↓ 定稿搬运
┌─ 迁移轨道（主干）────────────────────────────┐
│ IRtool-next @ egui-ui 分支（16 crates）        │
│ 职责：渐进迁移 9 个页面 + 横向能力              │
│ 约束：任何提交点 cargo build --release 可过     │
└──────────────────────────────────────────────┘
```

- demo 不迁业务逻辑，只养"皮肤"；主项目不试新风格，只接定稿组件。
- 每个阶段独立可交付、可停；React 版全程保底，无"工具不可用"窗口。

## 4. 阶段计划

每阶段一个 PR 粒度；验收通过才进下一阶段。

### P0 分支与基线（本文件）✅

- [x] 建立 `egui-ui` 分支
- [x] 方案文档评审通过

### P1 渲染底座升级（egui 0.31.1 → 0.36+，glow → wgpu）— 技术项完成，实测待用户

一次性吸收版本 breaking（demo 已验证 0.36 可行）。**这是后续一切搬运的前置条件。**

- [x] `irtool-egui` 依赖升级到 0.36 系，feature 从 glow 切 wgpu，逐页修 API 编译错误（提交 `dd3c24e`，egui/eframe/egui_extras 0.36.1 + wgpu 30.0.1，`egui_glow` 已移出依赖图）
- [x] RDP 会话实测（2026-08-23 用户实测通过：Win10 VM 未开 VT-x/未开 3D 加速，RDP 远程执行，9 页点击/滚动无闪退）
- [x] 无 GPU 虚拟机实测（wgpu WARP 软件回退可用，同上环境）
- [x] 记录 release 体积基线：`irtool-egui.exe`（纯 egui 独立入口）19.7MB ← **P8 目标形态实测锚点**；`irtool-tauri.exe`（双前端含 wgpu）27.5MB；参照系：旧 glow 双前端便携 exe 19.2MB（dist/IRTool-v2.0.3-portable），wgpu 增重约 7MB，P8 删 tauri 后预计 ~20MB（方案早期"8–14MB"预期偏乐观，以实测为准）
- [x] 纯 CPU 兜底后端 POC 与三级渲染降级（2026-12-08）：新增 `cpu_backend/`（`winit 0.30` + `egui-winit 0.36` + `softbuffer 0.4` 纯 GDI 绘屏 + 自研 MIT CPU 光栅化器），实现 `wgpu 硬件 → wgpu WARP → 纯 CPU softbuffer` 三级自动降级（支持 `--renderer=auto|wgpu|warp|cpu` / `IRTOOL_RENDERER`）；补全 `design/fonts.rs` 便携目录与多 CJK 字体候选链+命中日志；`event_bridge.rs` 接入软件渲染 66ms 合并节流。实测 `--renderer=cpu` 可用（零 DirectX/OpenGL/Vulkan 依赖），满足老 Win Server / 极端无 GPU 环境保底。
- 已验收：release 双目标构建零警告、diff review 无行为/样式变更、运行冒烟 8s 无 panic、RDP/VM 实测通过 ✅（2026-08-23 P1 完结；2026-12-08 增补纯 CPU 兜底 POC 通过 ✅）
- 已知行为差异（0.31→0.36，观察即可）：默认字号 12.5→13.0（未补偿，P2 字号阶梯统一处理）；面板出现动画；pixels_per_point→zoom 映射基准微差
- P1 实测发现的功能问题（转 P7）：① autoruns 采集"扫描中"卡住（VM 普通权限复现，疑似无提权相关，UAC 落地后复测）；② egui 独立入口无 UAC manifest（requireAdministrator 仅嵌在 tauri exe）

### P2 design 模块入库（不动任何页面）✅

- [x] 前置：按 [ui-design-spec.md](ui-design-spec.md) 校准 demo 色值（以 tokens.css 为准覆盖，含 ok/listen/tw/cw/mute → success/info/warning/danger/neutral 改名），补齐语义角色三件套（fg + bg@12% + border@25% 派生）
- [x] `crates/irtool-egui/src/design/` 新模块：`tokens.rs`（Palette 双主题 + 8 角色三件套，值严格取自 tokens.css）、`fonts.rs`（msyh/consolas 兜底链 + 字号阶梯，内建 TextStyle + Name 扩展档）、`widgets.rs`（badge 两态/chip/empty_state/panel_frame/separator，无硬编码色）、`preview.rs`（design_board 样板）+ `examples/design_board.rs` 预览入口（main.rs 零改动，lib.rs 仅 +2 行）
- [x] demo 与主项目渲染同一设计样板，截图对照：像素残差 light 1.68% / dark 1.18%，全部集中于窗口标题栏文字与 DWM 阴影边缘，正文/色板/组件零结构差异（截图存 `ir-ui-demos/shots-p2/`）
- 验收通过（2026-08-23）：release 构建零警告；`git diff` 除新增文件外仅 lib.rs +2 行，9 个现有页面零改动 ✅
- 备注：demo 仓库（E:\Code\solo\ir-ui-demos）无版本管理，建议 git init（待用户决定）；spec §7 已回填字重降级/取整规则，遗留 4 个待定稿项转 P3

### P3 全局壳切换 + 主题三态 ✅

- [x] 主题运行时（`design/theme.rs`）：Light/Dark/System 三态（默认 System，注册表 AppsUseLightTheme 判定），OnceLock+RwLock 全局态，持久化 `<数据目录>/config/ui-state.json`（serde_json 原子写，跟随 portable 机制）；已登记限制：运行期不监听系统主题变化
- [x] 旧 `theme.rs` 运行时化：const→fn（363 处机械替换，映射表注释齐全，9 页面 365+/364- 纯机械），全 app 主题一致，无"黑壳白页"割裂
- [x] 壳切换：顶栏/侧栏/状态栏接 design 模块（视觉复刻 demo 壳），顶栏主题切换按钮（浅色→深色→跟随系统循环）
- [x] 图标方案落地：lucide SVG 内嵌 + egui_extras svg 管线（`design/icon.rs` + `assets/`，tint 着色缓存，无新增直接依赖）
- [x] spec 三项裁决定稿：selected.bg 15%（P5 落地目检）/ hover 与 bg-elev-2 收窄并存 / 交互态 18% 派生（见 spec §7）
- 验收记录（2026-08-23）：release 双目标构建零警告；真实采集数据下深色全 app 一致（顶栏/侧栏图标/表格/语义徽章），持久化写入→重启→生效链路验证通过；截图 `target/shots-p3/`

### P4 i18n 就位（必须在逐页迁移前，避免每页摸两遍）✅

- [x] rust-i18n 3.x 接入（编译期宏，locales 嵌入二进制）
- [x] 键表搬运：`scripts/i18n-egui-sync.mjs`（React locale → egui locales 同步 + `scripts/egui-locales-extra/` egui 特有键 merge 源）；zh/en 各 743 键、差集为空；键名沿用 React 原键名（P6 直接用）
- [x] 全局壳接线（app 31 / nav 9 / layout 6 处 t!）；settings 页全量接线（含事件类型标签动态化、异步消息占位符 %{e}/%{path}），非注释中文残留 0
- [x] 语言切换：settings 侧栏沉底 ComboBox（各语言自称 native_label），UiState.language 持久化（ui-state.json），切换即时生效
- 验收记录（2026-08-25）：双目标 release 构建零警告；写 en-US → 重启 → 全英文壳（顶栏/工具栏/状态栏）截图验证通过（`target/shots-p4/`）；其余 8 页零 diff（P6 迁移时接线）
- 备注：React locale 自身有键不齐现象（如 ioc-matches 缺 en），搬运时已修补；后续 React 侧补键建议同步回脚本源

### P5 reference 页迁移：network（1,292 行）✅

定死迁移范式（§6），产出范式文档片段回填本文档。

- [x] 表格新组件 `design/table.rs`（481 行）首次实战：TableShell（列定义/表头点击排序 asc→desc→无/列宽拖拽/密度 28·34px/键盘 ↑↓+Enter+scroll 跟随/行选中/右键菜单挂载点）+ 列宽/密度/排序持久化（ui-state.json `tables.{id}`，serde default 向后兼容）
- [x] 数据侧增量更新：VecDeque 环形（10000 上限）+ index/view 双脏标记，行显示字符串进 store 时格式化一次，行闭包零分配（paint_row review 通过）
- [x] i18n 全量接线（network.* 键）；risk 行高亮（role.bg 软色）；右键菜单（复制行/终止进程/工作台搜索禁用项）
- [x] 视觉返工（用户反馈驱动）：工具栏移植 demo 胶囊组件语言（flat_button/dropdown/icon_button/vsep 入 design/widgets.rs；暂停蓝底/终止红底/导出清空描边+图标/弹性搜索框），侧栏对齐 React 规格（64px rail/42px 钮/20px 图标），图标集扩至 20 个 lucide
- [x] kittest 无头渲染集成测试（`tests/p5_network_table.rs`）：密度/排序/选中/详情/右键菜单/确认框/键盘导航/搜索过滤全链路自动化 ✅；自绘控件经 `Response::widget_info` 注册无障碍 label（kittest/读屏可寻址——自绘组件必须遵循的范式约束，已补入 §6）
- 验收记录（2026-08-25）：双目标构建零警告；kittest 全绿；实机截图 `target/shots-p5/`（深色实机 + kittest 系列）；迁移中发现并修复：右键未选行未开详情（迁移遗漏）、表头 accesskit label 随排序态漂移
- 验收：与 React 版并排对照由用户复验（基准图 `crates/原tarui-ui参考/网络监控/`）

### P6 逐页迁移（按使用频率排序，复杂度递增）

顺序与预估（行数为现状）：

| 序 | 页面 | 行数 | 备注 |
|---|---|---|---|
| 1 | network | 1292 | P5 完成 ✅ |
| 2 | sysmon | 1367 | P6-2 完成 ✅（TableShell + EventRow 零分配 store + Sysmon 状态横幅 + 右/底详情停靠 + 22 类事件 role 对齐 + 全量 i18n + `tests/p6_sysmon_table.rs` kittest 全绿） |
| 3 | autoruns | 1345 | P6-3 完成 ✅（TableShell + AutorunRow 零分配 store + 分类多选/状态/签名筛选 + 右/底详情停靠 + 批量哈希/Sigcheck/CSV + 进度回传 + 全量 i18n + `tests/p6_autoruns_table.rs` kittest 全绿；同时根治非管理员/非便携模式扫描卡住问题） |
| 4 | process | 1365 | P6-4 完成 ✅（TableShell 列表 + 扁平化 `show_rows` 虚拟树视图 + 持久单通道去竞态 + 右/底详情 5 Tab 关联与跨页直跳 + 全量 i18n + `tests/p6_process_table.rs` kittest 全绿） |
| 5 | database | 1180 | P6-5 完成 ✅（清零 W11：`spawn_blocking` 一次性解析 `raw_json` + `DbRow` 零分配预格式化；`TableShell` + 两行胶囊筛选栏 + 修正 `has_more` 分页双计 + 语义色对齐 §7 + 右/底详情停靠 + 全量 i18n + `tests/p6_database_table.rs` kittest 全绿） |
| 6 | monitor | 1365 | P6-6 完成 ✅（7 卡片仪表盘 + 4×2 遥测格 + `AppEvent::MonitorAlert` 实时告警 200 环形缓冲 + 持久化草稿输入 + 事件胶囊开关 + 居中 DNS/SNI 弹窗与进入后台确认框 + 规则直跳设置 + 3 列快速预设 + 全量 i18n + `tests/p6_monitor_page.rs` kittest 全绿） |
| 7 | settings | 730 | P6-7 完成 ✅（左侧 176px Lucide 导航栏 + 底部 `widgets::dropdown` 语言切换 + 4 Tab 卡片表单重构 + 唯一规则 ID 防碰撞 + React/egui 双格式 JSON 兼容导入 + 持久草稿输入与飞书 Webhook 显隐聚焦编辑 + 全量 i18n + `tests/p6_settings_page.rs` kittest 全绿） |
| 8 | workspace | 1245 + 485 | P6-8 完成 ✅（清零 S7 恶意 IP 硬编码 → `malicious-ips.txt` 外置配置 + 规则管理器内置 IOC 编辑；清零 S8 规则不持久化 → `workspace-rules.json` 自动落盘 + 兼容 React/旧 IOC 双格式导入；三源全迁 `TableShell` 零分配行闭包 + 右/底详情停靠 + 跨源关联分析联动切 Tab + 全量 i18n + `workspace_rules` 单测 & `tests/p6_workspace_page.rs` kittest 全绿） |
| 9 | browser_forensics | 1120 | P6-9 完成 ✅（补齐 React 核心差距：CDP 远程调试抓包控制/探测/启动调试浏览器、Helper Extension 心跳徽章与 6 步安装/清理向导、上下文归因主视图 + Watch Targets + 实时扩展事件流 + 接通 `BrowserMaliciousConnection`/`ExtensionAttribution`、时间锚点历史归因；5 张表全迁 `TableShell` 零分配行闭包 + 右/底详情停靠 + 全量 i18n + `tests/p6_browser_forensics_page.rs` kittest 全绿） |

- 验收（每页相同）：功能对齐清单 + 截图对照 + 该页 i18n 接线完成

### P7 横向能力补齐 ✅

- [x] 独立告警弹窗（`alert_popup.rs`：eframe `show_viewport_immediate` 原生置顶无边框 360×128 弹窗 + CPU/无头模式 `EmbeddedWindow` 自动兜底；左侧 3px `pal.danger.fg` 竖条、配置化自动关闭、点击恢复/聚焦主窗并按事件类型跳转网络/Sysmon/后台监控预填搜索；`tests/p7_alert_popup.rs` kittest 全绿）
- [x] 表格列宽/密度/排序 localStorage 等价持久化（`ui-state.json` `tables.{id}` 已覆盖全部 9 页表格）
- [x] CSV/JSON 导出导入路径统一（`file_dialog.rs` 接入 `rfd 0.16` 原生系统文件对话框，覆盖 network/sysmon/autoruns/database/workspace 5 页 CSV 导出与 settings/workspace JSON 导入导出，替代硬编码 `exports/` 目录）
- [x] UAC 自提升：`app-manifest.xml` 声明 `asInvoker`（`build.rs` 嵌入 MSVC 可执行文件）+ `uac.rs` 启动检测非提权时 `ShellExecuteW("runas")` 自提权重启（`--elevated-retry` 防环、`--no-elevate`/`IRTOOL_NO_ELEVATE=1` 可显式跳过）；用户拒绝 UAC 则静默退回普通模式继续运行
- [x] autoruns 采集"扫描中"卡住排查（根因：`find_autorunsc`/`find_sigcheck` 未查 `AppDirs::tools_dir()` 致安装态 `%APPDATA%\IRtool\tools\` 命中失败 + `AppContext` 仅启动探测一次 + `autoruns.rs` 吞掉同步 `Err` 未重置 `scanning`；已修复为 `AppDirs::tools_dir()` 优先 + 惰性重探 + 失败事件回传；实测非管理员 `autorunsc64.exe` 正常返回 1,794 条）
- [x] deferred 审查遗留清零（删除废弃 `widgets/{badge,detail_row,table}.rs`，替换 `layout.rs` 最后一处旧 badge 调用，重构 `widgets/banner.rs` 对齐 `design::tokens/fonts/icon`；S3/S7/S8/W11/进度条全清零）

### P8 切换默认前端与退役 ✅

- [x] `irtool-egui` 升级为唯一前端：移除 `StartupMode::Fallback` / WebView2 降级弹窗与 `webbrowser` 依赖；应用图标（`icon.png`/`icon.ico`）迁入 `crates/irtool-egui/assets/`，`build.rs` 同步嵌入 `app.rc` 图标与 `app-manifest.xml`（`asInvoker`）
- [x] 删除 `crates/irtool-tauri/`、`ui/`、`pnpm-lock.yaml`、`pnpm-workspace.yaml`、`scripts/i18n-egui-sync.mjs`、`scripts/egui-locales-extra/`、`scripts/sync-version.js`；根 `Cargo.toml` 移除 Tauri 成员与依赖，workspace 收敛为 15 crates；`scripts/build-portable.ps1`、`scripts/pre-commit.ps1`、`scripts/sync-version.ps1` 及 `.github/workflows/{ci,audit}.yml` 全面切至纯 Cargo/PowerShell
- [x] 终验实测（2026-12-08）：全 workspace `cargo clippy --workspace --all-targets -- -D warnings` 零警告、`irtool-egui` 14 项单测 + 10 套 P5/P6/P7 kittest 全绿；`scripts/build-portable.ps1` 生成 `dist/IRTool-v2.0.3-portable.zip`（单 exe **22.1 MB**，ZIP **10.24 MB**，零外部运行时依赖）；便携版 Release 实机冒烟 `wgpu`（自动硬件加速）与 `--renderer=cpu`（185ms 启动、GDI/DIB 纯 CPU）双通过
- [ ] 可选发布项（待发版前由作者决定）：MSIX/NSIS 安装包（如有需要）与 VirusTotal 误报抽查

## 5. 风格探索与定稿流程

### 5.0 规范前置（已建立，见 ui-design-spec.md）

先行固化结构与约束（令牌三层架构、语义角色三件套、字体阶梯、组件公共样式、图标颜色分级、硬约束），具体值以 React 版为基准源，经 §5.2 流程在 demo 定稿后回填 spec §7。**页面迁移（P5+）开始前 spec 必须达 v1.0**（色值对齐 + role 枚举映射全表 + 字号校准）。

方法论框架沿用作者 UI 知识库（审计→原则→视觉探索→token→页面生产→多页演化）：

- "先复刻后演化"对应：审计（tokens.css/截图）→ token（翻译）→ 生产（逐页迁移）→ 演化（统一一轮风格升级）。
- Pattern 目录（Table / Investigation / Work Queue / State 三态 / 图表一图一问）作为页面结构选型参考——IRtool 9 页全部落在 Table 为主 Pattern、Investigation 为详情面板辅助、State Pattern 全局适用的组合上。

### 5.1 原则：先复刻，后演化

- 第一阶段**逐像素复刻 React 版**（它已是满意的基准）：色板/间距/圆角/字号/交互节奏全部以 React 版截图为准。
- 复刻达标后，再统一做一轮"自有风格演化"（一次改 token 全局生效，不做单页特例）。

### 5.2 demo 迭代循环

```
改 demo → capture.ps1 截图 → 与 React 版并排对照 → 不满意继续改（秒级迭代）
   → 满意 → 组件搬入主项目 design/ → 主项目截图复核 → 定稿记录
```

- 风格决策记录在 demo 仓库 `POLISH-PLAN.md`（已存在），定稿条目同步到本文档 §5.5。

### 5.3 设计 token 基线（来源 `ui/src/styles/tokens.css`）

- 双套色板：`--bg-base / bg-elev-1 / bg-elev-2 / border / fg-primary / fg-secondary / fg-tertiary / accent / success / warning / danger / critical` + color-mix 派生背景 → 翻译为 `tokens.rs` 的 dark/light 两组 `Color32` 常量 + 派生函数。
- 字体：Proportional = 微软雅黑（`msyh.ttc` 候选链），Monospace = Consolas → 雅黑兜底（demo main.rs 已实现，直接搬）。
- 新增 token 必须先进 demo 定稿，禁止在主项目页面里直接写 `Color32` 字面量。

### 5.4 组件清单（design/widgets 范围）

Button / IconButton / Badge(severity 五级，对齐主项目 severity 规范) / Chip(env/count) / Toolbar / Select / SearchInput / EmptyState / DetailRow / Banner / TableShell（列宽拖拽、排序表头、密度切换、键盘导航、行选中/右键、虚拟滚动、空状态）。

### 5.5 定稿记录（迁移过程中回填）

- （空，待 demo 定稿后登记）

## 6. 迁移范式（P5 定稿，全页强制）

- 页面骨架：每页一个 `pages/*.rs` 模块，页面状态集中 struct，禁止跨页共享可变全局。
- 数据流：`EventBus → event_bridge（已有）→ 页面 store（Mutex + VecDeque 环形）→ request_repaint 驱动`，事件到达只改数据不碰 UI。
- 性能红线（每页 PR 自查项）：
  1. 行渲染闭包**零分配**：进表格前预格式化列字符串（修 S3 类问题），渲染闭包内禁止 `format!`/`clone`；
  2. 环形缓冲上限（沿用 `MAX_EVENTS = 10000` 模式），超限弹头丢弃；
  3. 表格用 `TableBody::rows`（固定行高），禁用 `heterogeneous_rows`；
  4. 刷新增量更新，禁止整表/整模型重建；
  5. 查询解析结果缓存（修 W11 类问题）。
- i18n：键名 `page.widget.key` 对齐 React locale 文件，迁移该页时同步接线。
- 交互对齐清单（每页核对 React 版）：排序/过滤/搜索/右键菜单/详情面板/导出/空状态/加载态/键盘导航。

### P5 定稿的范式细则（P6 各页照抄）

1. **标准步骤**：① 读 React 对应 feature 目录，列列集/工具栏/详情能力清单 → ② store 化数据层（VecDeque 环形 + index/view 双脏标记，显示字符串进 store 时格式化）→ ③ `design::table::TableShell` 接表格（列 id 用 React columns 键名）→ ④ 工具栏用 `design::widgets::{flat_button, dropdown, icon_button, vsep}` 组装（顺序对照 React 版）→ ⑤ i18n 全量 t! → ⑥ kittest 交互测试（抄 `tests/p5_network_table.rs` 骨架）→ ⑦ 实机截图对照。
2. **自绘控件无障碍约束**：凡 `allocate_exact_size + painter` 自绘的控件，必须 `resp.widget_info(|| WidgetInfo::labeled(..))` 注册 label——kittest 自动化与读屏都靠它寻址；egui 内建 widget（Button 等）自带可忽略。
3. **accesskit label 稳定性**：可点击节点的 label 不得随状态拼接变化（如表头"列名 ▲▼"），状态指示用独立节点渲染。
4. **同名节点**：工具栏与右键菜单/详情面板可能出现同名按钮，kittest 用 `get_all_by_label` + rect 位置区分，新页测试注意。
5. **工具栏互斥下拉**：页面状态持 `open_menu: Option<u8>` 槽传给 `widgets::dropdown`，同屏只开一个。

## 7. 风险与对策

| 风险 | 对策 |
|---|---|
| wgpu 在老 GPU / RDP / VM / 无 D3D12 服务器失败 | 三级自动降级：`wgpu` 预检硬件适配器 → 显式 `WARP` 软件适配器 → 纯 CPU `softbuffer`（GDI/DIB，零 DirectX/OpenGL 依赖）；支持 `--renderer=auto\|wgpu\|warp\|cpu` 与 `IRTOOL_RENDERER`；软件模式下 `EventBridge` 自动 66ms 合并节流 |
| CJK 字体缺失（LTSC / 英文 Win Server） | 便携 `<exe>/fonts/` 优先 + 系统候选链（msyh → msyhbd → simhei → simsun → msjh → msgothic → egui 默认），启动日志记录实际命中字体（已在 `design/fonts.rs` 落地） |
| AV / EDR 误报 | 不加壳（禁 UPX）、不嵌可疑资源、终验 VT 抽查；如条件允许申请代码签名证书 |
| 0.31→0.36 升级 breaking 面超预期 | demo 已在 0.36 验证核心 API；P1 独立 PR，可整体回退 |
| 单人迁移疲劳（9 页 × 范式执行） | 每页独立 PR、React 保底可随时停；P5 范式固化后机械执行 |
| 风格反复（demo 长期不定稿） | §5.1 强制"先复刻后演化"，复刻即 P5 验收标准，演化另起一轮 |

## 8. 度量与里程碑

| 里程碑 | 度量 |
|---|---|
| P1 完成 | RDP/VM 实测通过，体积基线记录 |
| P1 完成 | RDP/VM 实测通过，体积基线记录 ✅（2026-08-23，见 §4-P1） |
| P5 完成 | network 页与 React 版并排对照通过，范式文档回填 |
| P8 完成 | 单 exe ≤25MB（实测 22.1MB / ZIP 10.24MB ✅）、启动 0.18s~1.26s ✅、全 workspace clippy/10 套 kittest 全绿 ✅、双后端实机冒烟通过 ✅ |

## 9. 文档体系

重构期间长出的文档按 [INDEX.md](INDEX.md) 的结构分布（synced 进库方案规范 / wiki 领域知识 / superpowers 过程产物 / archived 归档）；AI 协作红线沉淀在根目录 AGENTS.md。新增文档必须登记 INDEX.md。

重构相关核心文档链：本方案（总控）→ [ui-design-spec.md](ui-design-spec.md)（设计规范）→ demo 仓库 `POLISH-PLAN.md`（风格迭代现场）。

---

## 附录 A：选型证据索引

- egui RDP 崩溃（glow）与 wgpu 可用：emilk/egui#2573、#2545
- egui_extras 虚拟化：docs.rs/egui_extras TableBody
- Slint 大列表 a11y 性能：slint-ui/slint#3867；femtovg 文本渲染弱：#6365；无 TableView：#4561
- 性能实测记录（本机，2026-08-23）：egui --stress 207fps；Slint femtovg（关 a11y）滚动 96–180 波动
- 体积对照：CEF ~150–200MB / WebView2 Fixed Runtime ~+150MB / egui 预计 8–14MB

## 附录 B：现状资产清单（迁移输入）

- egui 侧：`crates/irtool-egui/` 24 文件 14,240 行；theme.rs 204 行（硬编码浅色）；widgets ~160 行；DESIGN.md 功能矩阵全 ✅
- React 侧（基准）：`ui/src` 19,250 行；tokens.css 72 行；DataTable.tsx 379 行（能力基准）；locales 817 键 ×2；浏览器取证 3,963 行为最大差距页
- 桥接：`event_bus.rs`（broadcast 1024）、`event_bridge.rs`（mpsc + request_repaint）
- 已知遗留（迁移时清零）：~~S3 每帧 format!~~ ✅（全部 9 页已清零）、~~S7 恶意 IP 硬编码~~ ✅、~~S8 规则不持久化~~ ✅、~~W11 raw_json 重复解析~~ ✅、~~签名/哈希扫描进度条未实现~~ ✅
