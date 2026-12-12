# Win11 Clipboard Expand

[Bulgarian documentation](docs/README.bg.md) | [Agent guide](AGENTS.md)

Native extension for Windows 11 Clipboard History (`Win + V`) that raises the hardcoded item count and byte size limits in `cbdhsvc.dll` without extra background processes, tray icons, or modified files in `C:\Windows\System32`.

## Why Windows 11 drops full-screen screenshots and stops at 25 pins

Two size/count caps are compiled directly into `ClipboardSettingsImpl` inside `C:\Windows\System32\cbdhsvc.dll`, alongside a third clipboard-contention race in Windows itself:

1. Size limit (`4 MiB` per item, `5 MiB` total unpinned buffer, `10 MiB` on disk): uncompressed 32-bit BGRA bitmaps captured by PrintScreen or Snipping Tool (`CF_DIB` / `CF_DIBV5`) easily exceed `4 MiB`. For example, a `2560 x 1440` screenshot is `14,745,600` bytes (`14.06 MiB`), and a `3840 x 2160` screenshot is `31.64 MiB`. `ClipboardHistoryBuffer::AddHistoryItem` drops any item above `get_ClipboardHistoryMaxItemSizeInBytes()`.
2. `OpenClipboard` timer collision with Phone Link (`CrossDeviceService.exe`): `cbdhsvc.dll!ClipboardMonitor::LocalContentsChanged` debounces clipboard notifications by `200 ms`. Windows' Phone Link host (`CrossDeviceService.exe`) also opens the clipboard around `+201..+209 ms` and holds it for only `~0.5 ms` on small snips, but `~6.3 ms` on full-screen `2560 x 1440` bitmaps. Meanwhile, `ole32.dll` (`ClipboardOpenClipboard`) only calls `Sleep(0)` once before returning `CLIPBRD_E_CANT_OPEN` (`0x800401d0`), and `Windows.ApplicationModel.DataTransfer.dll` (`CClipboardStatics::GetContent`) swallows that error and returns `S_OK` with an empty `DataPackageView`, so `cbdhsvc` records `ClipboardCleared` and drops the screenshot.
3. Pinned count limit (`25` items): `ClipboardHistoryBuffer::PinHistoryItemInternal` and `RestorePinnedItems` enforce `get_ClipboardHistoryMaxPinnedItemsCount()`. Existing community patches (including Windhawk's `expanded-clipboard` v0.7.5) patch `MaxItemsCount`, `MaxItemSizeInBytes`, and `MaxSizeInBytes`, but miss `get_ClipboardHistoryMaxPinnedItemsCount` (`vtable + 0x160`) and `get_ClipboardHistoryMaxDiskItemSizeInBytes` (`vtable + 0xD0`).
4. Registry tweaks do not work: disassembly of `ClipboardSettingsImpl::LoadRegValues` confirms Windows does not read count or byte limits from the registry.
5. Auto-deletion hazard in `RestorePinnedItems`: on startup, if `cbdhsvc` sees more than `min(MaxPinnedItemsCount, MaxItemsCount)` folders or any pinned item larger than `MaxItemSizeInBytes` inside `%LOCALAPPDATA%\Microsoft\Windows\Clipboard\Pinned`, it passes them to `ClearDataForItemsAsync` and deletes them from disk.

## How this project solves it

- Proxy `ServiceDll`: `HKLM\SYSTEM\CurrentControlSet\Services\cbdhsvc\Parameters\ServiceDll` points to `cbdhsvc_mod.dll`. Windows' per-user clipboard service (`svchost.exe -k ClipboardSvcGroup -p`) loads our small 64-bit DLL directly instead of spawning another background application.
- Runtime signature patching and `OpenClipboard` contention recovery: before forwarding to `ServiceMain` in `C:\Windows\System32\cbdhsvc.dll`, `cbdhsvc_mod.dll` locates the `ClipboardSettingsImpl` constructor, dynamically extracts struct offsets, resolves all five limit getters through its vtable (with `.text` fallback), and patches them in RAM. The `Win + V` UI (`TextInputHost.exe`) reads its limits over WinRT from `cbdhsvc`, so the UI updates automatically. `cbdhsvc_mod.dll` also hooks `USER32.dll!OpenClipboard` in `ole32.dll`'s IAT (`Hook_OpenClipboard`) using high-resolution waitable timers (`2` to `20 ms` stepped backoff, up to `1000 ms` by default, deduplicating `ole32`'s immediate `Sleep(0)` re-call) so `OleGetClipboard` waits cleanly when another listener such as `CrossDeviceService.exe` holds the clipboard instead of returning an empty screenshot.
- Vault backup and recovery: before `cbdhsvc.dll` starts, `cbdhsvc_mod.dll` restores any missing or incomplete items from `%LOCALAPPDATA%\ClipboardVault\Pinned` back into `%LOCALAPPDATA%\Microsoft\Windows\Clipboard\Pinned` with original NTFS creation timestamps preserved and atomic container `metadata.json` merging so pinned sort order stays intact. While running patched, a filesystem watcher backs up newly pinned or updated items via staging (comparing every payload file's size and timestamp), protects against sudden mass wipes with a circuit breaker, and moves intentionally unpinned items (with their container metadata entry preserved) to `%LOCALAPPDATA%\ClipboardVault\UnpinnedArchive` (up to 50 recent items by default). If patching ever fails on a future Windows build, Vault deletion mirroring is disabled so backups stay read-only.
- Update self-heal: a lightweight one-shot scheduled task (`Win11ClipboardExpand-SelfHeal`) runs `cbdhsvc_ctl.exe self-heal` at logon and startup. If a major Windows Feature Update resets `ServiceDll` back to `System32\cbdhsvc.dll`, `self-heal` restores the key, restarts active user `cbdhsvc_*` instances, and logs the repair to `%ProgramData%\Win11ClipboardExpand\selfheal.log`. Otherwise it exits immediately without disk writes.
- Zero hardcoded usernames: all user paths resolve dynamically via `%LOCALAPPDATA%` (`LOCALAPPDATA` environment variable with `SHGetFolderPathW` fallback).

## Default limits

| Setting | Stock Windows 11 | Project default | Constant in `src/config.h` |
| :--- | :--- | :--- | :--- |
| Max pinned items | `25` | `500` | `DEFAULT_MAX_PINNED_ITEMS` |
| Max unpinned history items | `25` | `500` | `DEFAULT_MAX_HISTORY_ITEMS` |
| Max single item size | `4 MiB` | `128 MiB` | `DEFAULT_MAX_ITEM_SIZE_MB` |
| Max disk persisted item size | `10 MiB` | `256 MiB` | `DEFAULT_MAX_DISK_ITEM_SIZE_MB` |
| Max unpinned buffer size | `5 MiB` | `512 MiB` | `DEFAULT_MAX_TOTAL_SIZE_MB` |
| Keep unpinned across reboots | `0` (clear) | `0` (clear) | `DEFAULT_PERSIST_UNPINNED_HISTORY` |
| Archive intentionally unpinned items | off | on (last 50) | `DEFAULT_ARCHIVE_UNPINNED`, `DEFAULT_MAX_ARCHIVE_ITEMS` |
| `OpenClipboard` contention retry | one `Sleep(0)` | `1000 ms` | `DEFAULT_OPEN_CLIPBOARD_RETRY_MS` |
| Protected pinned Vault path | none | `ClipboardVault\Pinned` under `%LOCALAPPDATA%` | `DEFAULT_VAULT_SUBPATH` |

## Customizing constants before building

Edit the `#define` values in `src/config.h`, or pass overrides directly to `build.ps1`:

```powershell
.\build.ps1 -MaxPinnedItems 1000 -MaxHistoryItems 1000 -MaxItemSizeMB 256
```

Available flags in `build.ps1`:
- `-MaxPinnedItems <int>`
- `-MaxHistoryItems <int>`
- `-MaxItemSizeMB <int>`
- `-MaxDiskItemSizeMB <int>`
- `-MaxTotalSizeMB <int>`
- `-PersistUnpinned` (sets `DEFAULT_PERSIST_UNPINNED_HISTORY=1` so unpinned history survives reboots)
- `-DisableUnpinnedArchive`
- `-MaxArchiveItems <int>`
- `-OpenRetryMs <int>` (`0` disables `OpenClipboard` contention retries; default `1000`, clamped to `0..10000`)
- `-NoRegistryOverrides` (ignores `HKCU\Software\Microsoft\Clipboard\Mod*` overrides and locks strictly to compiled constants)

If `ALLOW_REGISTRY_OVERRIDES` is `1` (default), you can also adjust limits without recompiling under `HKCU\Software\Microsoft\Clipboard`: `ModMaxPinnedItems`, `ModMaxHistoryItems`, `ModMaxItemSizeMB`, `ModMaxDiskItemSizeMB`, `ModMaxTotalSizeMB`, `ModPersistUnpinnedHistory`, `ModArchiveUnpinned`, `ModMaxArchiveItems`, `ModOpenClipboardRetryMs`, and `ModVaultSubpath` (`DWORD` values except `ModVaultSubpath`, which is `REG_SZ`), then run `cbdhsvc_ctl.exe restart-service`.

## Build and install

Requirements: Windows 11 x64, Administrator PowerShell for installation. If the Zig compiler (`zig.zig`) is not installed, `build.ps1` installs it via `winget`.

```powershell
# Build dist\cbdhsvc_mod.dll and dist\cbdhsvc_ctl.exe
.\build.ps1

# Optional: run core unit tests (patcher, metadata merge, Vault integrity, circuit breaker)
.\test.ps1

# Install in an elevated (Administrator) PowerShell terminal (supports -Rebuild and -InstallDir)
.\install.ps1
```

## Management commands (`cbdhsvc_ctl.exe`)

After installation, `cbdhsvc_ctl.exe` is in `C:\Program Files\Win11ClipboardExpand\cbdhsvc_ctl.exe`. Runtime diagnostics are logged to `%LOCALAPPDATA%\ClipboardVault\service.log` (rotating at `64 KiB`), and `SYSTEM` self-heal actions/errors are logged to `%ProgramData%\Win11ClipboardExpand\selfheal.log`:

```powershell
cbdhsvc_ctl.exe status                         # Inspect ServiceDll, live RAM limits, ole32 IAT hook, and Vault
cbdhsvc_ctl.exe vault-backup                   # Copy new/updated System Pinned items to Vault manually
cbdhsvc_ctl.exe vault-restore                  # Restore missing/incomplete Vault items to System Pinned
cbdhsvc_ctl.exe archive-list                   # List items saved in UnpinnedArchive with timestamps and sizes
cbdhsvc_ctl.exe archive-restore <{GUID}|all>   # Restore archived item(s) back into Vault and System Pinned
cbdhsvc_ctl.exe live-patch                     # Patch running cbdhsvc in RAM without restart
cbdhsvc_ctl.exe restart-service                # Stop service, restore Vault, start service
cbdhsvc_ctl.exe self-heal                      # Verify/repair ServiceDll registration after Windows Updates
```

## Uninstall

Run in an Administrator PowerShell terminal:

```powershell
.\uninstall.ps1
```

This restores the original `ServiceDll` registry value, removes the scheduled task, deletes `%ProgramFiles%\Win11ClipboardExpand`, and restarts `cbdhsvc`. Your Vault backup at `%LOCALAPPDATA%\ClipboardVault` is kept intact unless you pass `-PurgeVault`.
