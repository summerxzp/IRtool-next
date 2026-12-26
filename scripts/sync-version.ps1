# Sync workspace version from Cargo.toml to app-manifest.xml and README.md
# Usage: powershell -ExecutionPolicy Bypass -File scripts/sync-version.ps1

$ErrorActionPreference = "Stop"
$projectRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)

$cargoText = Get-Content "$projectRoot\Cargo.toml" -Raw
if ($cargoText -notmatch '(?m)^version\s*=\s*"([^"]+)"') {
    throw "Cannot find version in Cargo.toml"
}
$version = $Matches[1]
Write-Host "Version from Cargo.toml: $version" -ForegroundColor Cyan

# 1. crates/irtool-egui/app-manifest.xml (assemblyIdentity version="x.y.z.0")
$manifestPath = "$projectRoot\crates\irtool-egui\app-manifest.xml"
$manifestText = Get-Content $manifestPath -Raw
$manifestVersion = "$version.0"
$newManifest = [regex]::Replace($manifestText, '(<assemblyIdentity\s+version=")[^"]+(")', "`${1}$manifestVersion`${2}")
Set-Content -Path $manifestPath -Value $newManifest -NoNewline -Encoding UTF8
Write-Host "crates/irtool-egui/app-manifest.xml -> $manifestVersion" -ForegroundColor Green

# 2. README.md version badge
$readmePath = "$projectRoot\README.md"
$readmeText = Get-Content $readmePath -Raw
$newReadme = [regex]::Replace($readmeText, 'badge/v[^"-]+-blue', "badge/v$version-blue")
Set-Content -Path $readmePath -Value $newReadme -NoNewline -Encoding UTF8
Write-Host "README.md badge -> v$version" -ForegroundColor Green

Write-Host "`nVersion sync complete!" -ForegroundColor Green
