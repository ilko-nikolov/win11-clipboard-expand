# Win11 Clipboard Expand

[![Windows 11 x64](https://img.shields.io/badge/Windows%2011-x64-0078D4?style=flat-square)](https://github.com/ilko-nikolov/win11-clipboard-expand)
[![Language](https://img.shields.io/badge/C11-Zig%20cc-F7A41D?style=flat-square)](https://ziglang.org/)
[![Background apps](https://img.shields.io/badge/extra%20processes-0-2EA043?style=flat-square)](#how-it-works-under-the-hood)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)

[Българска версия](docs/README.bg.md) | [Agent Skill](skills/win11-clipboard-expand/SKILL.md) | [Technical & agent guide](AGENTS.md)

Fix two built-in limits of Windows 11 Clipboard History (`Win + V`): full-screen screenshots getting silently dropped, and pinned items stopping at 25.

This extension runs inside Windows' existing clipboard service (`cbdhsvc`). It adds no tray icon, no extra background `.exe`, and no replacement UI. You keep using the normal `Win + V` menu, except large screenshots actually save and you can pin hundreds of items.

> [!NOTE]
> AI-written codebase: this project (reverse engineering, C implementation, PowerShell scripts, tests, and documentation) was written by AI, most recently audited and refined with Gemini 4 Neon (Extra High), under human direction and verified on a live Windows 11 machine.

## What problem this solves

If you press `PrintScreen` on a 1440p or 4K monitor, Windows copies an uncompressed bitmap that is roughly 14 MiB to 32 MiB. Windows 11's clipboard service rejects anything over 4 MiB, so the screenshot disappears from `Win + V` with no error message. Even when the size limit is raised, Phone Link (`CrossDeviceService.exe`) often locks the clipboard at the exact same millisecond Windows tries to read it, causing the capture to be dropped anyway.

On top of that, `Win + V` hard-caps pinned items at 25, and stock Windows automatically deletes extra pinned folders on startup if it ever finds more than 25 on disk.

| Behavior | Stock Windows 11 | With Win11 Clipboard Expand |
| :--- | :--- | :--- |
| Max pinned items (`Win + V`) | 25 | 500 |
| Max unpinned history items | 25 | 500 |
| Max single item size | 4 MiB (drops 1440p and 4K screenshots) | 128 MiB |
| Max disk-persisted item size | 10 MiB | 256 MiB |
| Max unpinned memory buffer | 5 MiB | 512 MiB |
| Phone Link clipboard race | Drops full-screen screenshots silently | Retries up to 1000 ms automatically |
| Pinned items after Windows Update | Auto-pruned back to 25 / <= 4 MiB | Backed up in Vault and auto-restored |
| Extra background apps or tray icons | None | None |

## Safety by design

- `C:\Windows\System32\cbdhsvc.dll` is never modified on disk, so `sfc /scannow` and Windows Updates stay clean.
- Pinned items are mirrored to `%LOCALAPPDATA%\ClipboardVault\Pinned`. If a Windows Feature Update resets the service back to stock, a lightweight one-shot task (`Win11ClipboardExpand-SelfHeal`) restores the registration and recovers your pins before Windows can prune them.
- Intentionally unpinned items go into `%LOCALAPPDATA%\ClipboardVault\UnpinnedArchive` (last 50 items by default) and can be listed or restored later.
- If a future Windows build changes internal signatures and patching cannot apply cleanly, Vault switches to read-only mode so stock Windows cannot wipe your backup.
- Everything installs to `C:\Program Files\Win11ClipboardExpand` and rolls back cleanly with `uninstall.ps1`.

## Quick start

Requirements: Windows 11 (x64) and an Administrator PowerShell prompt for installation.

### Option 1: Install from GitHub Releases (recommended, no compiler needed)

1. Download the latest `win11-clipboard-expand-v*-win-x64.zip` from [GitHub Releases](https://github.com/ilko-nikolov/win11-clipboard-expand/releases/latest) and extract it.
2. Double-click `install.bat` and accept the Administrator prompt (or for PowerShell / AI-agent installs, run `powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1` in an Administrator terminal).

> [!NOTE]
> Windows SmartScreen notice: prebuilt release binaries are compiled automatically on GitHub Actions from this repository, but they are not signed with a paid Authenticode certificate. If you download the `.zip` via a web browser, Windows SmartScreen may show an "Unknown publisher" warning (click `More info` -> `Run anyway`). Every release includes `SHA256SUMS.txt` and a GitHub Build Provenance Attestation (`gh attestation verify <zip> --repo ilko-nikolov/win11-clipboard-expand`). Downloading via PowerShell (`Invoke-WebRequest`) or building from source below avoids browser Mark-of-the-Web prompts.

### Option 2: Build from source

If Zig is not installed, `build.ps1` installs it automatically via `winget`.

```powershell
# 1. Build dist\cbdhsvc_mod.dll and dist\cbdhsvc_ctl.exe (regular PowerShell)
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1

# 2. Install and restart the clipboard service (Administrator PowerShell)
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

After installation, `C:\Program Files\Win11ClipboardExpand` is added to system `PATH` (pass `-NoPath` to `install.ps1` to skip). Verify everything is active from any new terminal:

```powershell
cbdhsvc_ctl status
```

Optional unit and CLI tests (verifies signature scanning on your installed `cbdhsvc.dll`, patching round-trips, Vault integrity, mass-deletion guard, and JSON CLI contracts without touching your live service):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\test.ps1
```

## For AI agents

This project is designed to be inspected, configured, and maintained cleanly by local AI coding/desktop agents without interactive prompts or manual registry editing:

- Every command in `cbdhsvc_ctl.exe` accepts `--json` for structured machine-readable output (including `adminRequired` error hints), plus `--help` and `--version`.
- Runtime settings can be inspected and modified through `cbdhsvc_ctl config get --json`, `cbdhsvc_ctl config set <key> <value> --json`, and `cbdhsvc_ctl config reset [<key>|all] --json`.
- A ready-to-use Agent Skill is bundled at [skills/win11-clipboard-expand/SKILL.md](skills/win11-clipboard-expand/SKILL.md) (and included as `SKILL.md` in every Release archive), covering automated download with SHA-256 verification, status checks, limit tuning, archive recovery, and troubleshooting.

## Uninstall

Double-click `uninstall.bat` (or run in an Administrator PowerShell prompt):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\uninstall.ps1
```

This restores the original `ServiceDll` registry value, removes the scheduled task, deletes `%ProgramFiles%\Win11ClipboardExpand`, and restarts `cbdhsvc`. Your backup at `%LOCALAPPDATA%\ClipboardVault` stays untouched unless you pass `-PurgeVault`.

> [!IMPORTANT]
> Stock `cbdhsvc.dll` automatically deletes pinned items beyond 25 or larger than 4 MiB on startup. Keep `%LOCALAPPDATA%\ClipboardVault` if you plan to reinstall later.

---

## Customization and management

<details>
<summary>Compile-time constants and build.ps1 flags</summary>

Default values live in `src/config.h` and can be edited there or overridden directly via `build.ps1`:

```powershell
.\build.ps1 -MaxPinnedItems 1000 -MaxHistoryItems 1000 -MaxItemSizeMB 256
```

| Setting | Default | Constant in `src/config.h` | `build.ps1` flag |
| :--- | :--- | :--- | :--- |
| Max pinned items | `500` | `DEFAULT_MAX_PINNED_ITEMS` | `-MaxPinnedItems <int>` |
| Max unpinned history items | `500` | `DEFAULT_MAX_HISTORY_ITEMS` | `-MaxHistoryItems <int>` |
| Max single item size | `128 MiB` | `DEFAULT_MAX_ITEM_SIZE_MB` | `-MaxItemSizeMB <int>` |
| Max disk persisted item size | `256 MiB` | `DEFAULT_MAX_DISK_ITEM_SIZE_MB` | `-MaxDiskItemSizeMB <int>` |
| Max unpinned buffer size | `512 MiB` | `DEFAULT_MAX_TOTAL_SIZE_MB` | `-MaxTotalSizeMB <int>` |
| Keep unpinned across reboots | `0` (clear) | `DEFAULT_PERSIST_UNPINNED_HISTORY` | `-PersistUnpinned` |
| Archive unpinned items | `1` (on) | `DEFAULT_ARCHIVE_UNPINNED` | `-DisableUnpinnedArchive` |
| Max archived items | `50` | `DEFAULT_MAX_ARCHIVE_ITEMS` | `-MaxArchiveItems <int>` |
| `OpenClipboard` retry budget | `1000 ms` | `DEFAULT_OPEN_CLIPBOARD_RETRY_MS` | `-OpenRetryMs <int>` (`0..10000`, `0` disables) |
| Runtime registry overrides | `1` (on) | `ALLOW_REGISTRY_OVERRIDES` | `-NoRegistryOverrides` |
| Vault backup subpath | `ClipboardVault\Pinned` | `DEFAULT_VAULT_SUBPATH` | Edit `src/config.h` |

`build.ps1` also accepts `-Version <semver>`, and `install.ps1` accepts `-Rebuild`, `-NoPath`, and `-InstallDir <path>`.

</details>

<details>
<summary>Runtime settings via CLI or registry (no recompile needed)</summary>

When `ALLOW_REGISTRY_OVERRIDES` is `1` (default), you can adjust settings directly via `cbdhsvc_ctl` without editing the registry by hand:

```powershell
cbdhsvc_ctl config get
cbdhsvc_ctl config set max-item-mb 256
cbdhsvc_ctl config set max-pinned 1000
cbdhsvc_ctl config set persist-unpinned true
cbdhsvc_ctl config reset all
cbdhsvc_ctl restart-service
```

Supported keys (`config set` / `config reset`): `max-pinned`, `max-history`, `max-item-mb`, `max-disk-mb`, `max-total-mb`, `persist-unpinned`, `archive-unpinned`, `max-archive`, `open-retry-ms`, `vault-subpath`.

Underlying registry values under `HKCU\Software\Microsoft\Clipboard`:
- `DWORD`: `ModMaxPinnedItems`, `ModMaxHistoryItems`, `ModMaxItemSizeMB`, `ModMaxDiskItemSizeMB`, `ModMaxTotalSizeMB`, `ModPersistUnpinnedHistory`, `ModArchiveUnpinned`, `ModMaxArchiveItems`, `ModOpenClipboardRetryMs`
- `REG_SZ` or `REG_EXPAND_SZ`: `ModVaultSubpath` (relative to `%LOCALAPPDATA%` or an absolute drive path)

</details>

<details>
<summary>CLI commands and log files (cbdhsvc_ctl.exe)</summary>

After installation, `cbdhsvc_ctl.exe` is on system `PATH` at `C:\Program Files\Win11ClipboardExpand\cbdhsvc_ctl.exe`. Every command accepts `--json` for structured output:

```powershell
cbdhsvc_ctl status [--json]                        # Inspect ServiceDll, live RAM limits, ole32 IAT hook, and Vault
cbdhsvc_ctl config get [--json]                    # Show effective settings (defaults + HKCU overrides)
cbdhsvc_ctl config set <key> <value> [--json]      # Write a validated runtime override
cbdhsvc_ctl config reset [<key>|all] [--json]      # Remove override(s) back to compiled defaults
cbdhsvc_ctl vault-backup [--json]                  # Copy new/updated System Pinned items to Vault manually
cbdhsvc_ctl vault-restore [--json]                 # Restore missing/incomplete Vault items to System Pinned
cbdhsvc_ctl archive-list [--json]                  # List items saved in UnpinnedArchive with timestamps and sizes
cbdhsvc_ctl archive-restore <{GUID}|all> [--json]  # Restore archived item(s) back into Vault and System Pinned
cbdhsvc_ctl live-patch [--json]                    # Patch running cbdhsvc in RAM without restarting
cbdhsvc_ctl restart-service [--json]               # Stop service, restore Vault, start service
cbdhsvc_ctl self-heal [--json]                     # Verify/repair ServiceDll registration after Windows Updates
cbdhsvc_ctl --version [--json]                     # Print version info
cbdhsvc_ctl --help                                 # Show full usage
```

Logs rotate automatically at 64 KiB:
- Runtime service log: `%LOCALAPPDATA%\ClipboardVault\service.log`
- Scheduled `SYSTEM` self-heal log (written only on repairs or errors): `%ProgramData%\Win11ClipboardExpand\selfheal.log`

</details>

## How it works under the hood

<details>
<summary>Technical details and architecture diagram</summary>

```mermaid
flowchart LR
    SCM["svchost.exe (ClipboardSvcGroup)"] --> Mod["cbdhsvc_mod.dll (Proxy ServiceDll)"]
    Mod -->|"1. Pre-start restore"| Vault["%LOCALAPPDATA%\\ClipboardVault"]
    Mod -->|"2. Patch limits in RAM"| Stock["System32\\cbdhsvc.dll"]
    Mod -->|"3. Hook OpenClipboard IAT"| Ole["ole32.dll"]
    Mod -->|"4. Background watcher"| Pinned["Windows\\Clipboard\\Pinned"]
    Stock <-->|"WinRT ClipboardSettings"| UI["Win + V UI (TextInputHost.exe)"]
```

Why stock Windows 11 has these limits:

1. Hardcoded caps in `ClipboardSettingsImpl`: `C:\Windows\System32\cbdhsvc.dll` compiles `4 MiB` per item, `5 MiB` total unpinned buffer, `10 MiB` on disk, and `25` items directly into its constructor and getters. Disassembly of `ClipboardSettingsImpl::LoadRegValues` confirms Windows never reads count or byte limits from the registry. Existing community mods (such as Windhawk's `expanded-clipboard` v0.7.5) patch `MaxItemsCount`, `MaxItemSizeInBytes`, and `MaxSizeInBytes`, but miss `get_ClipboardHistoryMaxPinnedItemsCount` (`vtable + 0x160`) and `get_ClipboardHistoryMaxDiskItemSizeInBytes` (`vtable + 0xD0`).
2. `OpenClipboard` collision with Phone Link: `cbdhsvc.dll!ClipboardMonitor::LocalContentsChanged` waits 200 ms before reading the clipboard. `CrossDeviceService.exe` (Phone Link) opens the clipboard around `+201..+209 ms` and holds it for ~0.5 ms on small snips, but ~6.3 ms on full-screen `2560 x 1440` bitmaps. `ole32.dll!ClipboardOpenClipboard` does only a single `Sleep(0)` before returning `CLIPBRD_E_CANT_OPEN` (`0x800401d0`). `Windows.ApplicationModel.DataTransfer.dll` swallows that error and returns `S_OK` with an empty `DataPackageView`, so `cbdhsvc` treats the clipboard as cleared and drops the screenshot.
3. Startup auto-pruning in `RestorePinnedItems`: on service startup, `cbdhsvc.dll` deletes any folder under `%LOCALAPPDATA%\Microsoft\Windows\Clipboard\Pinned` beyond `min(MaxPinnedItemsCount, MaxItemsCount)` or larger than `MaxItemSizeInBytes`, along with its entry in container-level `metadata.json`.

How `cbdhsvc_mod.dll` handles each part:

- Proxy `ServiceDll`: `HKLM\SYSTEM\CurrentControlSet\Services\cbdhsvc\Parameters\ServiceDll` points to `cbdhsvc_mod.dll`, loaded directly by Windows' per-user `svchost.exe -k ClipboardSvcGroup -p`.
- Dynamic RAM patching: before forwarding `ServiceMain` to stock `System32\cbdhsvc.dll`, `cbdhsvc_mod.dll` locates the `ClipboardSettingsImpl` constructor, extracts member offsets dynamically, resolves all five limit getters via its vtable (with `.text` scan fallback), and patches them in place (CFG-safe). `TextInputHost.exe` reads limits from `cbdhsvc` over WinRT, so the `Win + V` UI reflects the new caps automatically.
- `OpenClipboard` retry hook: `cbdhsvc_mod.dll` hooks `USER32.dll!OpenClipboard` in `ole32.dll`'s IAT using high-resolution waitable timers (`2..20 ms` stepped backoff up to `1000 ms`), deduplicating `ole32`'s immediate `Sleep(0)` re-call so a stuck owner never blocks twice.
- Vault sync and circuit breaker: pre-start restore recovers missing/incomplete folders with original NTFS creation timestamps and merges container `metadata.json` atomically. Active sync stages copies under `.staging`, verifies every payload file's size and timestamp, blocks archiving if a sudden mass wipe occurs, and keeps metadata entries for archived items in `UnpinnedArchive`.

See [AGENTS.md](AGENTS.md) for reverse-engineered RVAs, signatures, and contributor safety rules.

</details>
