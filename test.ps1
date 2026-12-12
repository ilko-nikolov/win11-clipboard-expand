[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$SrcDir = Join-Path $Root "src"
$DistDir = Join-Path $Root "dist"
$TestSrc = Join-Path $Root "tests\test_core.c"
$TestExe = Join-Path $DistDir "test_core.exe"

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

Write-Host "Running unit tests..."
& $TestExe
$rc = $LASTEXITCODE
Remove-Item -Path $TestExe, (Join-Path $DistDir "test_core.pdb") -Force -ErrorAction SilentlyContinue
if ($rc -ne 0) {
    throw "Unit tests failed with exit code $rc"
}
