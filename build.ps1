[CmdletBinding()]
param(
    [int]$MaxPinnedItems = -1,
    [int]$MaxHistoryItems = -1,
    [int]$MaxItemSizeMB = -1,
    [int]$MaxDiskItemSizeMB = -1,
    [int]$MaxTotalSizeMB = -1,
    [switch]$PersistUnpinned,
    [switch]$DisableUnpinnedArchive,
    [int]$MaxArchiveItems = -1,
    [int]$OpenRetryMs = -1,
    [switch]$NoRegistryOverrides,
    [string]$Version = ""
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$SrcDir = Join-Path $Root "src"
$DistDir = Join-Path $Root "dist"

function Resolve-ZigPath {
    $cmd = Get-Command zig -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }

    $wingetLink = Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Links\zig.exe"
    if (Test-Path $wingetLink) { return $wingetLink }

    $pkg = Get-ChildItem (Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Packages") -Filter "zig.exe" -Recurse -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($pkg) { return $pkg.FullName }

    Write-Host "Zig compiler not found. Installing zig.zig via winget..."
    & winget install -e --id zig.zig --accept-source-agreements --accept-package-agreements
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to install zig via winget. Install Zig manually and re-run build.ps1."
    }

    if (Test-Path $wingetLink) { return $wingetLink }
    $pkg = Get-ChildItem (Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Packages") -Filter "zig.exe" -Recurse -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($pkg) { return $pkg.FullName }
    throw "Zig installed but zig.exe was not found."
}

$zig = Resolve-ZigPath
New-Item -ItemType Directory -Path $DistDir -Force | Out-Null

$defines = @()
if ($MaxPinnedItems -gt 0)     { $defines += "-DDEFAULT_MAX_PINNED_ITEMS=$($MaxPinnedItems)U" }
if ($MaxHistoryItems -gt 0)    { $defines += "-DDEFAULT_MAX_HISTORY_ITEMS=$($MaxHistoryItems)U" }
if ($MaxItemSizeMB -gt 0)      { $defines += "-DDEFAULT_MAX_ITEM_SIZE_MB=$($MaxItemSizeMB)U" }
if ($MaxDiskItemSizeMB -gt 0)  { $defines += "-DDEFAULT_MAX_DISK_ITEM_SIZE_MB=$($MaxDiskItemSizeMB)U" }
if ($MaxTotalSizeMB -gt 0)     { $defines += "-DDEFAULT_MAX_TOTAL_SIZE_MB=$($MaxTotalSizeMB)U" }
if ($PersistUnpinned)          { $defines += "-DDEFAULT_PERSIST_UNPINNED_HISTORY=1" }
if ($DisableUnpinnedArchive)   { $defines += "-DDEFAULT_ARCHIVE_UNPINNED=0" }
if ($MaxArchiveItems -ge 0)    { $defines += "-DDEFAULT_MAX_ARCHIVE_ITEMS=$($MaxArchiveItems)U" }
if ($OpenRetryMs -ge 0)        { $defines += "-DDEFAULT_OPEN_CLIPBOARD_RETRY_MS=$($OpenRetryMs)U" }
if ($NoRegistryOverrides)      { $defines += "-DALLOW_REGISTRY_OVERRIDES=0" }
if (-not [string]::IsNullOrWhiteSpace($Version)) {
    $cleanVer = $Version.Trim().TrimStart('v')
    if ($cleanVer -notmatch '^[0-9A-Za-z._-]+$') {
        throw "Invalid -Version value '$Version'."
    }
    $defines += "-DAPP_VERSION=\`"$cleanVer\`""
}

$commonFlags = @(
    "-target", "x86_64-windows-gnu",
    "-std=c11",
    "-O2",
    "-s",
    "-fstack-protector-strong",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-I$SrcDir"
) + $defines

$modOut = Join-Path $DistDir "cbdhsvc_mod.dll"
$ctlOut = Join-Path $DistDir "cbdhsvc_ctl.exe"

Write-Host "Building $modOut ..."
$modArgs = @("cc") + $commonFlags + @(
    "-shared",
    (Join-Path $SrcDir "config.c"),
    (Join-Path $SrcDir "patcher.c"),
    (Join-Path $SrcDir "vault.c"),
    (Join-Path $SrcDir "cbdhsvc_mod.c"),
    (Join-Path $SrcDir "cbdhsvc_mod.def"),
    "-o", $modOut,
    "-lkernel32", "-luser32", "-ladvapi32", "-lshell32"
)
& $zig @modArgs
if ($LASTEXITCODE -ne 0) { throw "Failed to compile cbdhsvc_mod.dll" }

Write-Host "Building $ctlOut ..."
$ctlArgs = @("cc") + $commonFlags + @(
    (Join-Path $SrcDir "config.c"),
    (Join-Path $SrcDir "patcher.c"),
    (Join-Path $SrcDir "vault.c"),
    (Join-Path $SrcDir "cbdhsvc_ctl.c"),
    "-o", $ctlOut,
    "-lkernel32", "-ladvapi32", "-lshell32"
)
& $zig @ctlArgs
if ($LASTEXITCODE -ne 0) { throw "Failed to compile cbdhsvc_ctl.exe" }

Get-Item $modOut, $ctlOut | Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize
Write-Host "Build succeeded cleanly."
