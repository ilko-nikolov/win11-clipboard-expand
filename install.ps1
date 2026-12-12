[CmdletBinding()]
param(
    [switch]$Rebuild,
    [switch]$NoPath,
    [string]$InstallDir = (Join-Path $env:ProgramFiles "Win11ClipboardExpand")
)

$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "install.ps1 must run in an Administrator PowerShell prompt."
}

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$DistDir = Join-Path $Root "dist"
$BuildScript = Join-Path $Root "build.ps1"

# Support both flat Release archives (binaries next to install.ps1) and source repo layout (dist\)
$FlatModDll = Join-Path $Root "cbdhsvc_mod.dll"
$FlatCtlExe = Join-Path $Root "cbdhsvc_ctl.exe"
if (-not $Rebuild -and (Test-Path $FlatModDll) -and (Test-Path $FlatCtlExe)) {
    $SrcModDll = $FlatModDll
    $SrcCtlExe = $FlatCtlExe
} else {
    $SrcModDll = Join-Path $DistDir "cbdhsvc_mod.dll"
    $SrcCtlExe = Join-Path $DistDir "cbdhsvc_ctl.exe"
}

if ($Rebuild -or -not (Test-Path $SrcModDll) -or -not (Test-Path $SrcCtlExe)) {
    if (-not (Test-Path $BuildScript)) {
        throw "Prebuilt binaries not found next to install.ps1 (or in '$DistDir') and build.ps1 is not present. Download a full release archive or clone the repository to build from source."
    }
    & $BuildScript
    $SrcModDll = Join-Path $DistDir "cbdhsvc_mod.dll"
    $SrcCtlExe = Join-Path $DistDir "cbdhsvc_ctl.exe"
}

# Strip Mark-of-the-Web (Zone.Identifier) from downloaded release binaries before running/installing
Unblock-File -Path $SrcModDll, $SrcCtlExe -ErrorAction SilentlyContinue

function Add-DirectoryToMachinePath([string]$DirPath) {
    $envSubKey = "SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($envSubKey, $true)
    if (-not $key) { return $false }
    try {
        $rawPath = [string]$key.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $targetNorm = $DirPath.Trim().TrimEnd('\')
        $parts = @($rawPath -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        foreach ($p in $parts) {
            if ($p.Trim().TrimEnd('\') -ieq $targetNorm) {
                return $false
            }
        }
        $newPath = if ([string]::IsNullOrWhiteSpace($rawPath)) {
            $targetNorm
        } elseif ($rawPath.EndsWith(';')) {
            "$rawPath$targetNorm"
        } else {
            "$rawPath;$targetNorm"
        }
        $key.SetValue("Path", $newPath, [Microsoft.Win32.RegistryValueKind]::ExpandString)
        if (($env:Path -split ';') -notcontains $targetNorm) {
            $env:Path = "$env:Path;$targetNorm"
        }
        try {
            $sig = '[DllImport("user32.dll", SetLastError=true, CharSet=CharSet.Auto)] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);'
            $type = Add-Type -MemberDefinition $sig -Name "Win32EnvNotifyInstall" -Namespace "Win11ClipExpand" -PassThru -ErrorAction SilentlyContinue
            if ($type) {
                $res = [UIntPtr]::Zero
                [void]$type::SendMessageTimeout([IntPtr]0xffff, 0x001A, [UIntPtr]::Zero, "Environment", 2, 3000, [ref]$res)
            }
        } catch {}
        return $true
    } finally {
        $key.Dispose()
    }
}

# Step 1: Back up current user pinned clipboard history BEFORE touching service state
Write-Host "Backing up current pinned clipboard items to %LOCALAPPDATA%\ClipboardVault..."
& $SrcCtlExe vault-backup

# Step 2: Stop running user cbdhsvc_<LUID> service(s) so target binaries can be updated cleanly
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

# Step 3: Install binaries to Program Files
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
$DstModDll = Join-Path $InstallDir "cbdhsvc_mod.dll"
$DstCtlExe = Join-Path $InstallDir "cbdhsvc_ctl.exe"
Copy-Item -Path $SrcModDll -Destination $DstModDll -Force
Copy-Item -Path $SrcCtlExe -Destination $DstCtlExe -Force
Unblock-File -Path $DstModDll, $DstCtlExe -ErrorAction SilentlyContinue
Write-Host "Installed binaries to $InstallDir"

if (-not $NoPath) {
    if (Add-DirectoryToMachinePath $InstallDir) {
        Write-Host "Added $InstallDir to system PATH (open a new terminal to invoke 'cbdhsvc_ctl' directly)."
    }
}

# Step 4: Configure ServiceDll in HKLM\SYSTEM\CurrentControlSet\Services\cbdhsvc\Parameters
$RegSubKey = "SYSTEM\CurrentControlSet\Services\cbdhsvc\Parameters"
$RegPath = "HKLM:\$RegSubKey"
$hklmKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($RegSubKey, $false)
try {
    # Read without expanding REG_EXPAND_SZ so %SystemRoot%\System32\cbdhsvc.dll is preserved verbatim
    $existing = [string]$hklmKey.GetValue("ServiceDll", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $origRecorded = [string]$hklmKey.GetValue("OriginalServiceDll", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
} finally {
    if ($hklmKey) { $hklmKey.Dispose() }
}
if ([string]::IsNullOrEmpty($origRecorded) -and ($existing -notlike "*cbdhsvc_mod.dll")) {
    Set-ItemProperty -Path $RegPath -Name "OriginalServiceDll" -Value $existing -Type ExpandString
}
Set-ItemProperty -Path $RegPath -Name "ServiceDll" -Value $DstModDll -Type ExpandString
Write-Host "Updated ServiceDll -> $DstModDll"

# Step 5: Register one-shot Self-Heal Scheduled Task (exits immediately unless Windows Update reset ServiceDll)
$TaskName = "Win11ClipboardExpand-SelfHeal"
$Action = New-ScheduledTaskAction -Execute $DstCtlExe -Argument "self-heal"
$Triggers = @(
    (New-ScheduledTaskTrigger -AtLogOn),
    (New-ScheduledTaskTrigger -AtStartup)
)
$Principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $Action `
    -Trigger $Triggers `
    -Principal $Principal `
    -Settings $Settings `
    -Description "Restores Win11ClipboardExpand ServiceDll registration if reset by a Windows Feature Update." `
    -Force | Out-Null
Write-Host "Registered scheduled task '$TaskName'."

# Step 6: Start cbdhsvc_<LUID> cleanly (also performs pre-start Vault restore under user token)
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

Write-Host ""
& $DstCtlExe status
