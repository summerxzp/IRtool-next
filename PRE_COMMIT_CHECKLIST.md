# Pre-Commit Checklist

提交到远程仓库前，按顺序执行以下检查。全部通过即可提交或推送。

## 快速一键检查（推荐）

```powershell
# 在项目根目录执行
powershell -ExecutionPolicy Bypass -File scripts/pre-commit.ps1
```

---

## 检查清单

| # | 检查项 | 命令 | 对应 CI Job | 常见失败原因 |
|---|--------|------|-------------|-------------|
| 1 | **Rust 格式化** | `cargo fmt --all -- --check` | `rust` | 代码不符合 rustfmt 规范 |
| 2 | **Clippy 静态分析** | `cargo clippy --workspace --all-targets -- -D warnings` | `rust` | 警告被 `-D warnings` 提升为错误 |
| 3 | **Rust 测试** | `cargo test --workspace --no-fail-fast` | `rust` | 单元测试或 kittest 集成测试失败 |
| 4 | **桌面端编译检查** | `cargo check -p irtool-egui` | `egui-build` | 链接错误、资源/manifest 嵌入或 i18n 键错误 |

> CI 中启用 `RUSTFLAGS="-D warnings"`，务必在本地通过 clippy `-D warnings`。

---

## Release 发布流程

### 1. 构建便携版

```powershell
powershell -ExecutionPolicy Bypass -File scripts/build-portable.ps1
```

产物位于 `dist/IRTool-v{version}-portable.zip`。

### 2. 创建 GitHub Release

```powershell
gh release create v{version} dist/IRTool-v{version}-portable.zip --title "v{version}" --notes "## v{version} 更新"
```

### 3. 同步到 Gitee

```powershell
git push git@gitee.com:summerxzp/IRtool-next.git v{version} --force
git push git@gitee.com:summerxzp/IRtool-next.git HEAD:main

$token = [System.EnvironmentVariableTarget]::User | ForEach-Object { [System.Environment]::GetEnvironmentVariable('GITEE_TOKEN', $_) }
$releases = Invoke-RestMethod "https://gitee.com/api/v5/repos/summerxzp/IRtool-next/releases?access_token=$token"
$releases | ForEach-Object { "$($_.id) | $($_.tag_name)" }

curl.exe -X POST "https://gitee.com/api/v5/repos/summerxzp/IRtool-next/releases/{release_id}/attach_files" -F "access_token=$token" -F "file=@dist/IRTool-v{version}-portable.zip"
```
