param([switch]$Demo)
$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
try {
    $output = if ($Demo) { 'publish/demo' } else { 'publish/desktop' }
    $assets = if (!$Demo) { & (Join-Path $PSScriptRoot 'get-development-assets.ps1') }
    & dotnet publish src/VPSPanel.Desktop -c Release --self-contained false -o $output "-p:RecoveryAssetsDirectory=$assets" --nologo
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'desktop-demo.cmd') -Destination (Join-Path $output '本地演示.cmd') -Force
} finally { Pop-Location }
