[CmdletBinding()]
param(
    [switch]$PurgeVault,
    [string]$InstallDir = (Join-Path $env:ProgramFiles "Win11ClipboardExpand")
)

$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "uninstall.ps1 must run in an Administrator PowerShell prompt."
}

$RegSubKey = "SYSTEM\CurrentControlSet\Services\cbdhsvc\Parameters"
$RegPath = "HKLM:\$RegSubKey"
$origRecorded = ""
$hklmKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($RegSubKey, $false)
try {
    if ($hklmKey) {
        $origRecorded = [string]$hklmKey.GetValue("OriginalServiceDll", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    }
} finally {
    if ($hklmKey) { $hklmKey.Dispose() }
}
$stockDll = if (-not [string]::IsNullOrEmpty($origRecorded)) { $origRecorded } else { "%SystemRoot%\System32\cbdhsvc.dll" }

$svcs = @(Get-Service "cbdhsvc_*" -ErrorAction SilentlyContinue)
$wasRunningNames = @()
foreach ($s in $svcs) {
    if ($s.Status -ne "Stopped") {
        $wasRunningNames += $s.Name
        Write-Host "Stopping $($s.Name)..."
        Stop-Service -Name $s.Name -Force
        $s.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(10))
    }
}

Set-ItemProperty -Path $RegPath -Name "ServiceDll" -Value $stockDll -Type ExpandString
Remove-ItemProperty -Path $RegPath -Name "OriginalServiceDll" -ErrorAction SilentlyContinue
Write-Host "Restored ServiceDll -> $stockDll"

$TaskName = "Win11ClipboardExpand-SelfHeal"
if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "Removed scheduled task '$TaskName'."
}

if (Test-Path $InstallDir) {
    Remove-Item -Path $InstallDir -Recurse -Force
    Write-Host "Removed $InstallDir"
}

$VaultDir = Join-Path $env:LOCALAPPDATA "ClipboardVault"
if ($PurgeVault -and (Test-Path $VaultDir)) {
    Remove-Item -Path $VaultDir -Recurse -Force
    Write-Host "Removed Vault directory $VaultDir"
} elseif (Test-Path $VaultDir) {
    Write-Host "NOTE: Vault backup preserved at $VaultDir (stock cbdhsvc.dll auto-prunes >25 pinned items on start)."
}

if ($wasRunningNames.Count -gt 0) {
    foreach ($name in $wasRunningNames) {
        Write-Host "Starting $name..."
        Start-Service -Name $name
        (Get-Service -Name $name).WaitForStatus("Running", [TimeSpan]::FromSeconds(10))
    }
} else {
    $svc = Get-Service "cbdhsvc_*" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($svc) {
        Write-Host "Starting $($svc.Name)..."
        Start-Service -Name $svc.Name
        $svc.WaitForStatus("Running", [TimeSpan]::FromSeconds(10))
    }
}

Write-Host "Uninstall complete."
