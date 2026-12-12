# Agent Instructions (AGENTS.md)

This document defines the architecture, technical invariants, reverse-engineered offsets/signatures, and modification rules for AI coding agents working on `win11-clipboard-expand`.

## Project goal and design constraints

Expand Windows 11 Clipboard History (`Win + V`) limits for bitmap sizes and pinned item counts while preserving native UX and minimal overhead:
1. No persistent external daemon `.exe`, tray icon, or overlay window. All runtime code executes inside Windows' existing clipboard per-user service host (`svchost.exe -k ClipboardSvcGroup -p`) via a tiny proxy `ServiceDll` (`cbdhsvc_mod.dll`).
2. Never patch `C:\Windows\System32\cbdhsvc.dll` on disk (`sfc /scannow` and Windows Update safe).
3. Zero hardcoded usernames or user-specific paths. All storage paths must resolve dynamically via `LOCALAPPDATA` (`GetEnvironmentVariableW` + `SHGetFolderPathW(CSIDL_LOCAL_APPDATA)` fallback).
4. Protect pinned history from `RestorePinnedItems` auto-pruning across Windows Updates using `%LOCALAPPDATA%\ClipboardVault`.
5. Keep compile-time tunables in `src/config.h` (`#ifndef` macros overridable cleanly via `build.ps1`).

## Reverse-engineered Windows internals (`cbdhsvc.dll`)

Verified against `C:\Windows\System32\cbdhsvc.dll` (`10.0.26100.8117`, Windows 11 Build `26300.9974`) with Microsoft PDB `CBDHSvc.pdb`:

- Host process mitigations (`svchost.exe -k ClipboardSvcGroup -p`):
  - `BlockDynamicCode = OFF`, `MicrosoftSignedOnly = OFF`, `UserShadowStack = OFF`.
  - `Cfg.Enable = ON` with `StrictControlFlowGuard = OFF` and `SuppressExports = OFF`.
  - Important CFG rule: always patch functions **in-place** at their existing entry RVAs so CFG indirect call target validation remains valid. Never redirect a vtable entry to non-CFG memory without updating CFG metadata.
- Exports of `cbdhsvc.dll`:
  - `@1 ServiceMain`
  - `@2 SvchostPushServiceGlobals`
- `ClipboardSettingsImpl` constructor (`0x01980C`, signature block at `0x0198A7..0x0198C9`):
  - Initializes `[r?+0x58] = 0xA00000` (`MaxDiskItemSizeInBytes`, 10 MiB)
  - Initializes `[r?+0x60] = 0x400000` (`MaxItemSizeInBytes`, 4 MiB)
  - Initializes `[r?+0x68] = 0x500000` (`MaxSizeInBytes`, 5 MiB)
  - Initializes `eax = 0x19` (25) -> `[r?+0x70]` (`MaxItemsCount`) and `[r?+0x74]` (`MaxPinnedItemsCount`)
  - x86-64 invariant: `mov qword ptr [reg+disp8], imm32` sign-extends bit 31, so constructor `imm32` values must be clamped at `<= 0x7FFFFFFF`. Getters handle full `uint64_t` values up to 64 bits.
- `ClipboardSettingsImpl` virtual getters (`vtable` at `0x9D718`):
  - `get_ClipboardHistoryForceDataDiskSerialization`: `vtable + 0x0C0`, RVA `0x01EDE0`, offset `+0x45`
  - `get_ClipboardHistoryMaxDiskItemSizeInBytes`: `vtable + 0x0D0`, RVA `0x01EE00`, offset `+0x58` (`uint64`)
  - `get_ClipboardHistoryMaxItemSizeInBytes`: `vtable + 0x0E0`, RVA `0x01EE20`, offset `+0x60` (`uint64`)
  - `get_ClipboardHistoryMaxSizeInBytes`: `vtable + 0x0F0`, RVA `0x01EE60`, offset `+0x68` (`uint64`)
  - `get_ClipboardHistoryMaxItemsCount`: `vtable + 0x100`, RVA `0x01EE40`, offset `+0x70` (`uint32`)
  - `get_ClipboardHistoryMaxPinnedItemsCount`: `vtable + 0x160`, RVA `0x01EE50`, offset `+0x74` (`uint32`)
- How `Win + V` UI enforces limits:
  - `TextInputHost.exe` (`WindowsInternal.ComposableShell.Experiences.SuggestionUIUndocked.dll` -> `windowsudk.shellcommon.dll`) queries the out-of-process WinRT singleton `Windows.ApplicationModel.Internal.DataTransfer.ClipboardSettings` (`Server = CBDHSvc`) over COM/WinRT (`vtable + 0x160`), so patching `cbdhsvc.dll` controls both storage and UI caps.
- `OpenClipboard` contention race (`ole32.dll` + `Windows.ApplicationModel.DataTransfer.dll` + `CrossDeviceService.exe`):
  - `ClipboardMonitor::LocalContentsChanged` (`0x02fe08`) waits a `200 ms` (`r8d=0xc8`) debounce before calling `ProcessLocalContentChange` (`0x030738`).
  - Phone Link (`CrossDeviceService.exe`, window class `CDEHClipboardListenerModule`) listens on its own `~201-205 ms` timer, holding `OpenClipboard` for `0.419-0.513 ms` on `400x300` bitmaps vs `6.329-6.351 ms` on full-screen `2559x1439` `CF_DIB` (~14 MiB).
  - Neither `cbdhsvc.dll` nor `Windows.ApplicationModel.DataTransfer.dll` imports `OpenClipboard` directly; `ole32.dll` (`ClipboardOpenClipboard` at `0x8348`, calling `USER32.dll!OpenClipboard` via IAT at `0x8379` and again at `0x83D1` after one `Sleep(0)`) returns `0x800401d0` (`CLIPBRD_E_CANT_OPEN`).
  - `cbdhsvc.dll` (`0x030b1d` -> `0x02cdc8..0x02ce18`) tries to retry `0x800401d0` three times (`10 ms` each), but `WAMDT!CClipboardStatics::GetContent` (`0x06c190`) catches `0x800401d0` first and converts it into `S_OK` + an empty `DataPackageView` (`vecSize=0`), causing `cbdhsvc.dll` (`0x030c84`) to record `ClipboardCleared` and discard the capture.
  - `cbdhsvc_mod.dll` fixes this inside the existing service host by pinning `ole32.dll` and hooking `USER32.dll!OpenClipboard` in `ole32.dll`'s IAT (`Hook_OpenClipboard`), retrying with stepped backoff (`2..20 ms` up to `g_cfg.openClipboardRetryMs`, default `DEFAULT_OPEN_CLIPBOARD_RETRY_MS=1000`) driven by `CreateWaitableTimerExW(..., CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, ...)` and `QueryPerformanceCounter` (avoiding the default `15.6 ms` wait quantization), deduplicating `ole32!ClipboardOpenClipboard`'s immediate `Sleep(0)` second call on the same thread/owner after an exhausted timeout (preventing 2x blocking), capping waits at `min(openClipboardRetryMs, 15) ms` when `GetOpenClipboardWindow() == NULL`, aborting immediately on same-thread ownership, unexpected errors (`!= ERROR_ACCESS_DENIED && != ERROR_BUSY && != 0`), or service stop (`g_stopping` / `g_hStopEvent`), resolving the owner process name on failure warnings, tracking active callers (`g_openClipActive`), and restoring IAT slots outside Loader Lock on `SERVICE_STOPPED`.
- Data loss trap in `RestorePinnedItems` (`0x057520`):
  - On service initialization, `cbdhsvc.dll` reads the container index `%LOCALAPPDATA%\Microsoft\Windows\Clipboard\Pinned\{CONTAINER_GUID}\metadata.json` (`{"items":{"{ITEM_GUID}":{"timestamp":"...","source":"Local"},...}}`) alongside each `{ITEM_GUID}` subfolder.
  - Any item beyond `min(MaxPinnedItemsCount, MaxItemsCount)` or larger than `MaxItemSizeInBytes` is passed to `ClearDataForItemsAsync`, which deletes both the `{ITEM_GUID}` subfolder and its entry inside container-level `metadata.json`. Therefore, Vault must synchronize and merge container-level `metadata.json` in addition to `{ITEM_GUID}` directories.

## Repository layout

- `src/config.h`, `src/config.c`: `APP_VERSION`, compile-time defaults, universal `%LOCALAPPDATA%` resolution, validated `HKCU\Software\Microsoft\Clipboard\Mod*` read/write/reset helpers (`Config_SetOverrideByKey`, `Config_ResetOverrideByKey`, expanding `REG_EXPAND_SZ`), safety clamps (`maxPinnedItems`/`maxHistoryItems` `1..100000`, `maxItemSizeBytes` `4..2048 MiB`, `maxDiskItemSizeBytes` `maxItem..4096 MiB`, `maxTotalSizeBytes` `maxItem..8192 MiB`, `openClipboardRetryMs` `0..10000`), bounded wide-string helpers, and SRW-synchronized rotating logger (`%LOCALAPPDATA%\ClipboardVault\service.log` and `%ProgramData%\Win11ClipboardExpand\selfheal.log`, max 64 KiB, `FILE_SHARE_DELETE` safe).
- `src/patcher.h`, `src/patcher.c`: Dynamic signature scanner that extracts `ClipboardSettingsImpl` member offsets from the constructor and resolves getters via its primary vtable (`lea r?, [rip+disp32]; mov [r_base], r?`) with unique `.text` fallback, byte-level slot-capacity verification (10-byte `<= 2 GiB - 1`, 11-byte `2..4 GiB - 1`, 16-byte `> 4 GiB - 1`), reversible `ForceDiskPersist`, remote thread suspension during `live-patch`, and remote IAT verification (`Patcher_VerifyRemoteIatHook`).
- `src/vault.h`, `src/vault.c`: Full per-file size/mtime comparison, staged copy into `<vaultRoot>\.staging`, atomic container `metadata.json` merge/replacement, mass-deletion circuit breaker, pre-start restore (`Vault_RestoreBeforeServiceStart`), active unpin archiving preserving container metadata (`Vault_SyncActiveSession`), and archive inspection/recovery (`Vault_ListArchive`, `Vault_RestoreFromArchive`).
- `src/cbdhsvc_mod.c`, `src/cbdhsvc_mod.def`: Proxy `ServiceDll`. Pre-restores Vault and patches `System32\cbdhsvc.dll` inside `InitOnceExecuteOnce` before `ServiceMain`, manages `VaultWatcherThreadProc` via `FreeLibraryAndExitThread` with bounded retry backoff, hooks `SetServiceStatus` IAT (unhooking and draining active callers cleanly on `SERVICE_STOPPED` with zero `FreeLibrary` in `DllMain`) and `ole32.dll!OpenClipboard` IAT (`Hook_OpenClipboard`).
- `src/cbdhsvc_ctl.c`: Agent-friendly CLI (`status`, `config get|set|reset`, `vault-backup`, `vault-restore`, `archive-list`, `archive-restore`, `live-patch`, `restart-service`, `self-heal`, `--version`, `--help`) with `--json` output across all commands, `adminRequired` error hints, locale-independent `WinLocalSystemSid` detection, session-LUID service matching, multi-session SYSTEM self-heal, and live `ole32.dll` IAT verification.
- `tests/test_core.c`, `test.ps1`: Unit and CLI contract tests covering string/log rotation, live `System32\cbdhsvc.dll` vtable scan (auto-skipping gracefully on Windows Server runners), synthetic shifted-offset PE patching/decoding round-trips, Vault staged backup/integrity, archive metadata round-trip, mass-deletion circuit breaker, and `--json` CLI contracts.
- `skills/win11-clipboard-expand/SKILL.md`: Portable Agent Skill for external AI agents operating `win11-clipboard-expand` via GitHub Releases and `cbdhsvc_ctl --json`.
- `.github/workflows/ci.yml`, `.github/workflows/release.yml`: Automated GitHub-hosted Windows builds (`Zig 0.17.1`), DLL import audit, tests, flat Release `.zip` packaging (`install.bat`, `uninstall.bat`, `install.ps1`, `uninstall.ps1`, `cbdhsvc_mod.dll`, `cbdhsvc_ctl.exe`, `README.md`, `SKILL.md`), `SHA256SUMS.txt`, and `actions/attest-build-provenance@v4`.
- `build.ps1`, `install.ps1`, `uninstall.ps1`, `install.bat`, `uninstall.bat`: Build (`zig cc` C11 toolchain with `-fstack-protector-strong` and optional `-Version`; `cbdhsvc_mod.dll` links `kernel32`, `user32`, `advapi32`, `shell32`), double-click auto-elevating `.bat` wrappers, deployment to `%ProgramFiles%\Win11ClipboardExpand` supporting both flat release archives and `dist\` repo layouts with `Unblock-File`, safe `REG_EXPAND_SZ` machine `PATH` registration (`-NoPath` opt-out) + `WM_SETTINGCHANGE` broadcast, unexpanded `OriginalServiceDll`, `Win11ClipboardExpand-SelfHeal` scheduled task registration, and clean rollback.

## Strict safety rules when editing

1. Never execute `Vault_SyncActiveSession` (which mirrors deletions to `UnpinnedArchive`) unless `g_patchReport.allCoreSucceeded` is `true`. If a future Windows update breaks a signature match, Vault must remain strictly read-only so unpatched `cbdhsvc.dll` pruning cannot wipe the backup.
2. When writing to `%LOCALAPPDATA%\Microsoft\Windows\Clipboard\Pinned\{CONTAINER_GUID}`, preserve directory `CreationTime` / `LastWriteTime` after copying files inside (`SetFileTime` with `FILE_FLAG_BACKUP_SEMANTICS`), and never leave `.tmp` folders inside `System Pinned` (stage temporary files under `<vaultRoot>\.staging`).
3. Never spawn threads, acquire locks that other threads need, or call `LoadLibrary` / `FreeLibrary` inside `DllMain`. Use `InitOnceExecuteOnce` in `ServiceMain` / `SvchostPushServiceGlobals`, unhook/drain inside `Hook_SetServiceStatus` on `SERVICE_STOPPED`, and use `FreeLibraryAndExitThread` for the watcher thread.
4. Keep `Hook_OpenClipboard` deadlock-safe and shutdown-safe: abort immediately when `GetWindowThreadProcessId(GetOpenClipboardWindow(), ...)` equals the calling thread, track active callers with `g_openClipActive`, respect `g_stopping` / `g_hStopEvent`, and never hold a lock across timer/sleep waits.
5. Keep `self-heal` aware of token context via `IsWellKnownSid(..., WinLocalSystemSid)` (never compare localized user names): when run by Task Scheduler as `NT AUTHORITY\SYSTEM`, `LOCALAPPDATA` points to `systemprofile`, so `SYSTEM` self-heal must only repair `HKLM\...\ServiceDll`, restart all active `cbdhsvc_*` instances (letting `cbdhsvc_mod.dll` restore each user's Vault inside their session token), and log actions/errors to `%ProgramData%\Win11ClipboardExpand\selfheal.log`.
6. Synchronize documentation on every change: whenever source code, compile-time constants, `build.ps1` / `install.ps1` / `uninstall.ps1` flags, `HKCU` registry overrides, CLI commands, or reverse-engineered behavior change, review and update `README.md`, `docs/README.bg.md`, and `AGENTS.md` before finishing so all three stay accurate and aligned.
7. Always verify `build.ps1` (`-Wall -Wextra -Werror`), `test.ps1`, and `cbdhsvc_ctl.exe status` after modifying C code.

## Verification workflow

1. Build cleanly and run unit tests: `.\build.ps1` and `.\test.ps1`
2. Verify DLL dependencies: confirm `dist\cbdhsvc_mod.dll` imports only standard Windows system DLLs (`KERNEL32.dll`, `USER32.dll`, `ADVAPI32.dll`, `SHELL32.dll`, and Windows UCRT API sets `api-ms-win-crt-*`), never external compiler runtime DLLs (`libwinpthread-1.dll`, `libgcc`).
3. Install & verify status: run elevated `.\install.ps1` and check `cbdhsvc_ctl.exe status` reports `Target Discovery : Vtable + Dynamic Ctor`, `Live Constructor : PATCHED`, `PATCHED` for all 5 limit getters, `OpenClipboard Hook : HOOKED (ole32.dll IAT)`, and `Proxy DLL Loaded : YES (cbdhsvc_mod.dll)`. Also confirm `%LOCALAPPDATA%\ClipboardVault\service.log` records `IAT hooks: setServiceStatus=1 openClipboard=1`.
4. Functional verification:
   - Place an uncompressed full-screen 32-bit DIB (`>= 2560 x 1440`, ~14.06 MiB) and a flushed WinRT `DataPackage` bitmap on the clipboard and verify they persist in Clipboard History (`Windows.ApplicationModel.DataTransfer.Clipboard.GetHistoryItemsAsync()`) even while Phone Link (`CrossDeviceService.exe`) is running.
   - Pin item #26+ via `Win + V` or WinRT internal `PinHistoryItemAsync` and verify pinning succeeds beyond the stock 25-item cap.
   - Restart `cbdhsvc_*` (`cbdhsvc_ctl.exe restart-service`) and confirm all >25 items and >4 MiB pinned items remain intact.
