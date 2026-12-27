# IRTool Portable Build Script (Pure Rust / egui)
# Usage: powershell -ExecutionPolicy Bypass -File scripts/build-portable.ps1

$ErrorActionPreference = "Stop"

$projectRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$version = (Get-Content "$projectRoot\Cargo.toml" | Select-String 'version = "([^"]+)"' | Select-Object -First 1).Matches.Groups[1].Value
$packageName = "IRTool-v$version-portable"
$outputDir = "$projectRoot\dist\$packageName"

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Building IRTool v$version Portable (egui)" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan

# Step 1: Build release binaries (GUI + Native Messaging Host)
Write-Host "`n[1/3] Building release binaries (irtool-egui + irtool-native-messaging)..." -ForegroundColor Yellow
Set-Location $projectRoot
cargo build --release -p irtool-egui -p irtool-native-messaging
if ($LASTEXITCODE -ne 0) { throw "Cargo release build failed" }

# Step 2: Prepare package directory
Write-Host "`n[2/3] Preparing package..." -ForegroundColor Yellow
if (Test-Path $outputDir) { Remove-Item -Recurse -Force $outputDir }
New-Item -ItemType Directory -Path $outputDir -Force | Out-Null

$exePath = "$projectRoot\target\release\irtool-egui.exe"
if (-not (Test-Path $exePath)) {
    throw "EXE not found at $exePath"
}
Copy-Item $exePath "$outputDir\IRtool.exe"

# Copy Native Messaging Host binary into bin/ (asInvoker, required by Helper Extension)
$nmhPath = "$projectRoot\target\release\irtool-native-messaging-host.exe"
if (-not (Test-Path $nmhPath)) {
    throw "NMH EXE not found at $nmhPath"
}
New-Item -ItemType Directory -Path "$outputDir\bin" -Force | Out-Null
Copy-Item $nmhPath "$outputDir\bin\irtool-native-messaging-host.exe"

# Copy Helper Extension directory into resources/ (for browser forensics unpacked loading)
$extSrcDir = "$projectRoot\helper-extension"
if (-not (Test-Path $extSrcDir)) {
    throw "helper-extension directory not found at $extSrcDir"
}
New-Item -ItemType Directory -Path "$outputDir\resources" -Force | Out-Null
Copy-Item -Recurse -Force $extSrcDir "$outputDir\resources\helper-extension"

# Create portable.flag
New-Item -ItemType File -Path "$outputDir\portable.flag" -Force | Out-Null

# Create empty directories for portable mode
New-Item -ItemType Directory -Path "$outputDir\config" -Force | Out-Null
New-Item -ItemType Directory -Path "$outputDir\data" -Force | Out-Null
New-Item -ItemType Directory -Path "$outputDir\logs" -Force | Out-Null
New-Item -ItemType Directory -Path "$outputDir\tools" -Force | Out-Null

# Step 3: Create ZIP
Write-Host "`n[3/3] Creating ZIP archive..." -ForegroundColor Yellow
$distDir = "$projectRoot\dist"
if (-not (Test-Path $distDir)) { New-Item -ItemType Directory -Path $distDir -Force | Out-Null }

$zipPath = "$distDir\$packageName.zip"
if (Test-Path $zipPath) { Remove-Item -Force $zipPath }

Compress-Archive -Path "$outputDir\*" -DestinationPath $zipPath -CompressionLevel Optimal

# Report
$exeSize = (Get-Item "$outputDir\IRtool.exe").Length / 1MB
$zipSize = (Get-Item $zipPath).Length / 1MB

Write-Host "`n========================================" -ForegroundColor Green
Write-Host "Build complete!" -ForegroundColor Green
Write-Host "  EXE:  $([math]::Round($exeSize, 2)) MB" -ForegroundColor White
Write-Host "  ZIP:  $([math]::Round($zipSize, 2)) MB" -ForegroundColor White
Write-Host "  Path: $zipPath" -ForegroundColor White
Write-Host "========================================" -ForegroundColor Green

Write-Host "`nPackage contents:" -ForegroundColor Cyan
Get-ChildItem $outputDir | ForEach-Object { Write-Host "  $($_.Name)" }
