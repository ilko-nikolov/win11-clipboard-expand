[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$SrcDir = Join-Path $Root "src"
$DistDir = Join-Path $Root "dist"
$TestSrc = Join-Path $Root "tests\test_core.c"
$TestExe = Join-Path $DistDir "test_core.exe"
$CtlExe = Join-Path $DistDir "cbdhsvc_ctl.exe"

$zig = (Get-Command zig -ErrorAction SilentlyContinue).Source
if (-not $zig) {
    $zigLink = Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Links\zig.exe"
    if (Test-Path $zigLink) { $zig = $zigLink }
}
if (-not $zig) {
    throw "Zig compiler not found. Run .\build.ps1 first."
}

New-Item -ItemType Directory -Path $DistDir -Force | Out-Null

Write-Host "Building $TestExe ..."
$args = @(
    "cc",
    "-target", "x86_64-windows-gnu",
    "-std=c11",
    "-O2",
    "-s",
    "-fstack-protector-strong",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-I$SrcDir",
    (Join-Path $SrcDir "config.c"),
    (Join-Path $SrcDir "patcher.c"),
    (Join-Path $SrcDir "vault.c"),
    $TestSrc,
    "-o", $TestExe,
    "-lkernel32", "-ladvapi32", "-lshell32"
)
& $zig @args
if ($LASTEXITCODE -ne 0) { throw "Failed to compile test_core.exe" }

Write-Host "Running C core unit tests..."
& $TestExe
$rc = $LASTEXITCODE
Remove-Item -Path $TestExe, (Join-Path $DistDir "test_core.pdb") -Force -ErrorAction SilentlyContinue
if ($rc -ne 0) {
    throw "Unit tests failed with exit code $rc"
}

# Verify CLI ergonomics & JSON contracts when cbdhsvc_ctl.exe is built
if (Test-Path $CtlExe) {
    Write-Host "Running CLI JSON & contract tests..."

    $null = & $CtlExe --help
    if ($LASTEXITCODE -ne 0) { throw "--help returned $LASTEXITCODE (expected 0)" }

    $verJson = (& $CtlExe --version --json | Out-String) | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or -not $verJson.ok -or [string]::IsNullOrWhiteSpace($verJson.version)) {
        throw "--version --json contract failed"
    }

    $cfgJson = (& $CtlExe config get --json | Out-String) | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or -not $cfgJson.ok -or $cfgJson.config.maxPinned -lt 1) {
        throw "config get --json contract failed"
    }

    $stJson = (& $CtlExe status --json | Out-String) | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or -not $stJson.ok -or -not $stJson.vault) {
        throw "status --json contract failed"
    }

    $archJson = (& $CtlExe archive-list --json | Out-String) | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or -not $archJson.ok) {
        throw "archive-list --json contract failed"
    }

    $badCmd = (& $CtlExe not-a-real-cmd --json | Out-String) | ConvertFrom-Json
    if ($LASTEXITCODE -eq 0 -or $badCmd.ok -ne $false) {
        throw "unknown command --json contract failed"
    }

    $badKey = (& $CtlExe config set invalid-key 123 --json | Out-String) | ConvertFrom-Json
    if ($LASTEXITCODE -eq 0 -or $badKey.ok -ne $false) {
        throw "invalid config key --json contract failed"
    }

    Write-Host "ALL CLI JSON TESTS PASSED!"
}

$global:LASTEXITCODE = 0
exit 0
