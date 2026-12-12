---
name: win11-clipboard-expand
description: Install, inspect, configure, troubleshoot, and manage Win11 Clipboard Expand (Windows 11 Win + V screenshot size and pinned item limit expander) via its non-interactive JSON CLI (cbdhsvc_ctl.exe). Use when a user wants to install, check status, raise clipboard limits, fix dropped full-screen screenshots, restore archived pinned items, or uninstall Win11 Clipboard Expand on Windows 11 x64.
---

# Win11 Clipboard Expand (Agent Skill)

Use this skill to manage `win11-clipboard-expand` non-interactively on Windows 11 x64 through `cbdhsvc_ctl.exe` (`--json` mode) and PowerShell scripts.

## Locate the CLI

After installation, `cbdhsvc_ctl.exe` is added to system `PATH` and lives at:
- `C:\Program Files\Win11ClipboardExpand\cbdhsvc_ctl.exe`

Verify availability:

```powershell
$ctl = (Get-Command cbdhsvc_ctl.exe -ErrorAction SilentlyContinue).Source
if (-not $ctl) { $ctl = "C:\Program Files\Win11ClipboardExpand\cbdhsvc_ctl.exe" }
& $ctl --version --json
```

## Check live status (read-only)

Always start with `status --json` before changing anything:

```powershell
& $ctl status --json
```

Healthy output criteria:
- `ok`: `true`
- `service.running`: `true`
- `proxyLoaded`: `true`
- `liveLimits.constructor`: `"PATCHED"`
- `liveLimits.maxPinned.state`, `maxHistory.state`, `maxItemSizeBytes.state`, `maxDiskItemSizeBytes.state`, `maxTotalSizeBytes.state`: all `"PATCHED"`
- `openClipboardHook.hooked`: `true`
- `vault.systemPinnedCount` matches `vault.vaultPinnedCount`

If `liveLimits.inspected` is `false` with `adminRequired: true`, the service belongs to a different security context or requires an elevated Administrator shell.

## Install from the latest GitHub Release (no compiler required)

Requires an **Administrator** PowerShell session. Downloading via `Invoke-WebRequest` avoids browser Mark-of-the-Web prompts; always verify `SHA256SUMS.txt` before running `install.ps1`:

```powershell
$rel = Invoke-RestMethod "https://api.github.com/repos/ilko-nikolov/win11-clipboard-expand/releases/latest" -Headers @{ "User-Agent" = "PowerShell" }
$zipAsset = $rel.assets | Where-Object { $_.name -like "*-win-x64.zip" } | Select-Object -First 1
$sumAsset = $rel.assets | Where-Object { $_.name -eq "SHA256SUMS.txt" } | Select-Object -First 1

$tmp = Join-Path $env:TEMP ("win11-clipboard-expand-" + $rel.tag_name)
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$zipPath = Join-Path $tmp $zipAsset.name
$sumPath = Join-Path $tmp "SHA256SUMS.txt"
Invoke-WebRequest -Uri $zipAsset.browser_download_url -OutFile $zipPath -UseBasicParsing
Invoke-WebRequest -Uri $sumAsset.browser_download_url -OutFile $sumPath -UseBasicParsing

$expected = (Select-String -Path $sumPath -Pattern ([regex]::Escape($zipAsset.name)) | Select-Object -First 1).Line.Split(' ')[0].Trim()
$actual = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash
if ($actual -ine $expected) { throw "SHA256 mismatch: expected $expected, got $actual" }

$extractDir = Join-Path $tmp "pkg"
Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force
powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $extractDir "install.ps1")
```

To verify build provenance attestation (optional, if `gh` is installed):

```powershell
gh attestation verify $zipPath --repo ilko-nikolov/win11-clipboard-expand
```

## Read and change settings (no recompile needed)

Inspect effective settings:

```powershell
& $ctl config get --json
```

Change a setting (validated automatically, written to `HKCU\Software\Microsoft\Clipboard\Mod*`):

```powershell
& $ctl config set max-item-mb 256 --json
& $ctl config set max-pinned 1000 --json
& $ctl config set persist-unpinned true --json
```

Valid keys for `config set` and `config reset`:
- `max-pinned` (`1..100000`, default `500`)
- `max-history` (`1..100000`, default `500`)
- `max-item-mb` (`4..2048`, default `128`)
- `max-disk-mb` (`4..4096`, default `256`)
- `max-total-mb` (`4..8192`, default `512`)
- `persist-unpinned` (`0|1|true|false|on|off`, default `false`)
- `archive-unpinned` (`0|1|true|false|on|off`, default `true`)
- `max-archive` (`0..10000`, default `50`)
- `open-retry-ms` (`0..10000`, default `1000`; `0` disables retries)
- `vault-subpath` (relative path under `%LOCALAPPDATA%` or absolute drive path; `..` rejected)

Reset one key or all overrides back to compiled defaults:

```powershell
& $ctl config reset max-item-mb --json
& $ctl config reset all --json
```

Apply config changes:
- For full reload (all settings including `open-retry-ms` and Vault options): run `& $ctl restart-service --json` (Administrator rights may be required; check `adminRequired` in JSON error output).
- For in-memory limit updates only (no service restart): `& $ctl live-patch --json`.

## Vault backup, recovery, and UnpinnedArchive

- Manual backup: `& $ctl vault-backup --json`
- Restore missing Vault items to Windows Pinned dir: `& $ctl vault-restore --json`
- List archived (previously unpinned) items: `& $ctl archive-list --json`
- Restore one archived item (or `all`) and reload in `Win + V`:

```powershell
& $ctl archive-restore "{ITEM-GUID-HERE}" --json
& $ctl restart-service --json
```

## Troubleshooting

1. Check `& $ctl status --json`.
2. Inspect the runtime log (64 KiB rotating): `%LOCALAPPDATA%\ClipboardVault\service.log`.
3. Inspect the `SYSTEM` self-heal log (created only on Windows Update repairs or errors): `%ProgramData%\Win11ClipboardExpand\selfheal.log`.
4. If `ServiceDll` was reset after a Windows Feature Update, run `& $ctl self-heal --json` in an elevated prompt.
5. If `OpenClipboard` timeouts appear in `service.log`, the warning line prints the blocking `pid` and `proc` name. Raise `open-retry-ms` (up to `10000`) if needed.

## Uninstall

Run non-interactively in an Administrator PowerShell prompt from the extracted release folder or repo root (avoid `uninstall.bat`, which pauses for keypress; keeps `%LOCALAPPDATA%\ClipboardVault` unless `-PurgeVault` is passed):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\uninstall.ps1
```
