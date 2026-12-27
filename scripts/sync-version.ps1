# Sync workspace version from Cargo.toml to app-manifest.xml, helper-extension/manifest.json, and README.md
# Usage: powershell -ExecutionPolicy Bypass -File scripts/sync-version.ps1

$ErrorActionPreference = "Stop"
$projectRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

$cargoText = [System.IO.File]::ReadAllText("$projectRoot\Cargo.toml", $utf8NoBom)
if ($cargoText -notmatch '(?m)^version\s*=\s*"([^"]+)"') {
    throw "Cannot find version in Cargo.toml"
}
$version = $Matches[1]
Write-Host "Version from Cargo.toml: $version" -ForegroundColor Cyan

# 1. crates/irtool-egui/app-manifest.xml (assemblyIdentity version="x.y.z.0")
$manifestPath = "$projectRoot\crates\irtool-egui\app-manifest.xml"
$manifestText = [System.IO.File]::ReadAllText($manifestPath, $utf8NoBom)
$manifestVersion = "$version.0"
$newManifest = [regex]::Replace($manifestText, '(<assemblyIdentity\s+version=")[^"]+(")', "`${1}$manifestVersion`${2}")
[System.IO.File]::WriteAllText($manifestPath, $newManifest, $utf8NoBom)
Write-Host "crates/irtool-egui/app-manifest.xml -> $manifestVersion" -ForegroundColor Green

# 2. README.md version badge (UTF-8 without BOM to avoid GBK mojibake in PowerShell 5.1)
$readmePath = "$projectRoot\README.md"
$readmeText = [System.IO.File]::ReadAllText($readmePath, $utf8NoBom)
$newReadme = [regex]::Replace($readmeText, 'badge/v[^"-]+-blue', "badge/v$version-blue")
[System.IO.File]::WriteAllText($readmePath, $newReadme, $utf8NoBom)
Write-Host "README.md badge -> v$version" -ForegroundColor Green

# 3. helper-extension/manifest.json
$extManifestPath = "$projectRoot\helper-extension\manifest.json"
if (Test-Path $extManifestPath) {
    $extText = [System.IO.File]::ReadAllText($extManifestPath, $utf8NoBom)
    $newExt = [regex]::Replace($extText, '("version"\s*:\s*")[^"]+(")', "`${1}$version`${2}")
    [System.IO.File]::WriteAllText($extManifestPath, $newExt, $utf8NoBom)
    Write-Host "helper-extension/manifest.json -> $version" -ForegroundColor Green
}

Write-Host "`nVersion sync complete!" -ForegroundColor Green
