#include "config.h"
#include "patcher.h"
#include "vault.h"
#include <stdio.h>
#include <string.h>

typedef VOID(WINAPI *PFN_ServiceMain)(DWORD dwArgc, LPWSTR *lpszArgv);
typedef VOID(WINAPI *PFN_SvchostPushServiceGlobals)(PVOID lpGlobalData);
typedef BOOL(WINAPI *PFN_SetServiceStatus)(SERVICE_STATUS_HANDLE hServiceStatus, LPSERVICE_STATUS lpServiceStatus);
typedef BOOL(WINAPI *PFN_OpenClipboard)(HWND hWndNewOwner);

static HMODULE                      g_hSelfModule          = NULL;
static HMODULE                      g_hRealDll             = NULL;
static HMODULE                      g_hOle32               = NULL;
static PFN_ServiceMain              g_realServiceMain      = NULL;
static PFN_SvchostPushServiceGlobals g_realPushGlobals     = NULL;
static PFN_SetServiceStatus         g_origSetServiceStatus = NULL;
static ULONGLONG                   *g_iatSetServiceStatus  = NULL;
static bool                         g_iatHooked            = false;
static PFN_OpenClipboard            g_origOpenClipboard    = NULL;
static ULONGLONG                   *g_iatOpenClipboard     = NULL;
static bool                         g_openClipHooked       = false;
static volatile LONG                g_stopping             = 0;

static INIT_ONCE      g_initOnce       = INIT_ONCE_STATIC_INIT;
static UnlockerConfig g_cfg            = {0};
static PatchReport    g_patchReport    = {0};
static CRITICAL_SECTION g_watcherLock;
static bool           g_watcherLockInit = false;
static HANDLE         g_hStopEvent      = NULL;
static HANDLE         g_hWatcherThread  = NULL;

// Searches cbdhsvc.dll's Import Address Table by function name (API-set name agnostic).
static bool HookIatByName(HMODULE hMod, const char *funcName, void *hookFn, void **outOrigFn, ULONGLONG **outIatSlot) {
    if (!hMod || !funcName || !hookFn) return false;
    uint8_t *base = (uint8_t *)hMod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const IMAGE_NT_HEADERS64 *nt = (const IMAGE_NT_HEADERS64 *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    const IMAGE_DATA_DIRECTORY *dir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir->VirtualAddress || !dir->Size) return false;

    const IMAGE_IMPORT_DESCRIPTOR *imp = (const IMAGE_IMPORT_DESCRIPTOR *)(base + dir->VirtualAddress);
    for (; imp->Name != 0; imp++) {
        if (!imp->OriginalFirstThunk || !imp->FirstThunk) continue;
        const IMAGE_THUNK_DATA64 *origThunk = (const IMAGE_THUNK_DATA64 *)(base + imp->OriginalFirstThunk);
        IMAGE_THUNK_DATA64 *iatThunk        = (IMAGE_THUNK_DATA64 *)(base + imp->FirstThunk);

        for (; origThunk->u1.AddressOfData != 0; origThunk++, iatThunk++) {
            if (IMAGE_SNAP_BY_ORDINAL64(origThunk->u1.Ordinal)) continue;
            const IMAGE_IMPORT_BY_NAME *byName = (const IMAGE_IMPORT_BY_NAME *)(base + origThunk->u1.AddressOfData);
            if (strcmp((const char *)byName->Name, funcName) == 0) {
                DWORD oldProt = 0;
                if (!VirtualProtect(&iatThunk->u1.Function, sizeof(ULONGLONG), PAGE_READWRITE, &oldProt)) {
                    return false;
                }
                if (outOrigFn)  *outOrigFn  = (void *)(uintptr_t)iatThunk->u1.Function;
                if (outIatSlot) *outIatSlot = &iatThunk->u1.Function;
                iatThunk->u1.Function = (ULONGLONG)(uintptr_t)hookFn;
                DWORD unused = 0;
                VirtualProtect(&iatThunk->u1.Function, sizeof(ULONGLONG), oldProt, &unused);
                return true;
            }
        }
    }
    return false;
}

static DWORD WINAPI VaultWatcherThreadProc(LPVOID param) {
    (void)param;
    Dir_CreateRecursiveW(g_cfg.systemPinnedDir);

    HANDLE hChange = FindFirstChangeNotificationW(
        g_cfg.systemPinnedDir,
        TRUE,
        FILE_NOTIFY_CHANGE_DIR_NAME | FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE
    );
    if (hChange == INVALID_HANDLE_VALUE) {
        Unlocker_Log(&g_cfg, "Watcher: FindFirstChangeNotificationW failed (err=%lu)", GetLastError());
        return 0;
    }

    // Perform an initial active sync shortly after startup completes
    if (WaitForSingleObject(g_hStopEvent, 1500) == WAIT_TIMEOUT) {
        VaultStats st = {0};
        bool retry = false;
        Vault_SyncActiveSession(&g_cfg, &st, &retry);
        if (st.backedUpToVault > 0 || st.archivedFromVault > 0) {
            Unlocker_Log(
                &g_cfg,
                "Watcher initial sync: backed_up=%u archived=%u (sys=%u vault=%u)",
                st.backedUpToVault, st.archivedFromVault, st.systemPinnedCount, st.vaultPinnedCount
            );
        }
    }

    bool needRetry = false;
    HANDLE handles[2] = { g_hStopEvent, hChange };

    for (;;) {
        DWORD timeoutMs = needRetry ? 700U : INFINITE;
        DWORD waitRes = WaitForMultipleObjects(2, handles, FALSE, timeoutMs);
        if (waitRes == WAIT_OBJECT_0 || waitRes == WAIT_FAILED) {
            break;
        }

        if (waitRes == WAIT_OBJECT_0 + 1) {
            // Debounce burst file creation writes from cbdhsvc before copying
            if (WaitForSingleObject(g_hStopEvent, 500) == WAIT_OBJECT_0) {
                break;
            }
            for (int drain = 0; drain < 6; drain++) {
                if (!FindNextChangeNotification(hChange)) break;
                if (WaitForSingleObject(hChange, 0) != WAIT_OBJECT_0) break;
            }
        } else if (waitRes == WAIT_TIMEOUT) {
            // Fall through to retry items that had transient sharing violations
        }

        // Re-arm BEFORE scanning so changes arriving during copy aren't missed
        FindNextChangeNotification(hChange);

        VaultStats st = {0};
        needRetry = false;
        Vault_SyncActiveSession(&g_cfg, &st, &needRetry);
        if (st.backedUpToVault > 0 || st.archivedFromVault > 0) {
            Unlocker_Log(
                &g_cfg,
                "Watcher sync: backed_up=%u archived=%u (sys=%u vault=%u archive=%u)",
                st.backedUpToVault, st.archivedFromVault,
                st.systemPinnedCount, st.vaultPinnedCount, st.archiveCount
            );
        }
    }

    FindCloseChangeNotification(hChange);
    return 0;
}

static void StartVaultWatcherOnce(void) {
    if (!g_watcherLockInit) return;
    EnterCriticalSection(&g_watcherLock);
    if (g_patchReport.allCoreSucceeded && g_hWatcherThread == NULL) {
        if (!g_hStopEvent) {
            g_hStopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        } else {
            ResetEvent(g_hStopEvent);
        }
        if (g_hStopEvent) {
            g_hWatcherThread = CreateThread(NULL, 0, VaultWatcherThreadProc, NULL, 0, NULL);
        }
    }
    LeaveCriticalSection(&g_watcherLock);
}

static void StopVaultWatcher(void) {
    if (!g_watcherLockInit) return;
    EnterCriticalSection(&g_watcherLock);
    HANDLE hThread = g_hWatcherThread;
    g_hWatcherThread = NULL;
    if (g_hStopEvent) {
        SetEvent(g_hStopEvent);
    }
    LeaveCriticalSection(&g_watcherLock);

    if (hThread) {
        WaitForSingleObject(hThread, 4000);
        CloseHandle(hThread);
    }
}

static HMODULE LoadSystem32DllW(const WCHAR *dllName) {
    WCHAR sysDir[MAX_PATH];
    WCHAR fullPath[MAX_UNLOCKER_PATH];
    UINT n = GetSystemDirectoryW(sysDir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH || !Path_JoinW(fullPath, MAX_UNLOCKER_PATH, sysDir, dllName)) {
        return NULL;
    }
    HMODULE hMod = LoadLibraryExW(fullPath, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!hMod) {
        hMod = LoadLibraryW(fullPath);
    }
    return hMod;
}

static void RestoreIatSlot(ULONGLONG **iatSlotPtr, void *origFn) {
    if (!iatSlotPtr || !*iatSlotPtr || !origFn) return;
    DWORD oldProt = 0;
    if (VirtualProtect(*iatSlotPtr, sizeof(ULONGLONG), PAGE_READWRITE, &oldProt)) {
        **iatSlotPtr = (ULONGLONG)(uintptr_t)origFn;
        DWORD unused = 0;
        VirtualProtect(*iatSlotPtr, sizeof(ULONGLONG), oldProt, &unused);
    }
    *iatSlotPtr = NULL;
}

// Retries OpenClipboard when another clipboard listener (e.g. CrossDeviceService)
// briefly holds the lock at the ~200 ms debounce mark, preventing WAMDT from
// swallowing CLIPBRD_E_CANT_OPEN into an empty DataPackageView (ClipboardCleared).
static BOOL WINAPI Hook_OpenClipboard(HWND hWndNewOwner) {
    if (!g_origOpenClipboard) {
        return OpenClipboard(hWndNewOwner);
    }
    if (g_origOpenClipboard(hWndNewOwner)) {
        return TRUE;
    }

    DWORD lastErr = GetLastError();
    if (g_cfg.openClipboardRetryMs == 0 || InterlockedCompareExchange(&g_stopping, 0, 0) != 0) {
        SetLastError(lastErr);
        return FALSE;
    }

    HWND owner = GetOpenClipboardWindow();
    if (owner != NULL) {
        DWORD ownerPid = 0;
        DWORD ownerTid = GetWindowThreadProcessId(owner, &ownerPid);
        if (ownerTid != 0 && ownerTid == GetCurrentThreadId()) {
            SetLastError(lastErr);
            return FALSE;
        }
    } else {
        if (lastErr != ERROR_ACCESS_DENIED && lastErr != ERROR_BUSY && lastErr != 0) {
            SetLastError(lastErr);
            return FALSE;
        }
        // Catch a concurrent close between OpenClipboard and GetOpenClipboardWindow immediately.
        if (g_origOpenClipboard(hWndNewOwner)) {
            return TRUE;
        }
        lastErr = GetLastError();
        owner = GetOpenClipboardWindow();
    }

    static const DWORD kRetryStepsMs[] = { 2U, 4U, 6U, 8U, 12U, 16U, 20U };
    const uint64_t maxOwnedBudget = (uint64_t)g_cfg.openClipboardRetryMs;
    const uint64_t maxUnownedBudget = (maxOwnedBudget < 15ULL) ? maxOwnedBudget : 15ULL;
    uint64_t startMs = GetTickCount64();
    uint32_t attempt = 0;

    for (;;) {
        uint64_t elapsed = GetTickCount64() - startMs;
        uint64_t budget = (owner != NULL) ? maxOwnedBudget : maxUnownedBudget;
        if (elapsed >= budget || InterlockedCompareExchange(&g_stopping, 0, 0) != 0) {
            break;
        }

        size_t idx = attempt < (sizeof(kRetryStepsMs) / sizeof(kRetryStepsMs[0]))
            ? (size_t)attempt
            : (sizeof(kRetryStepsMs) / sizeof(kRetryStepsMs[0]) - 1U);
        DWORD stepMs = kRetryStepsMs[idx];
        uint64_t remaining = budget - elapsed;
        if ((uint64_t)stepMs > remaining) {
            stepMs = (DWORD)remaining;
        }
        if (stepMs == 0) stepMs = 1U;

        HANDLE stopEv = g_hStopEvent;
        if (stopEv) {
            if (WaitForSingleObject(stopEv, stepMs) == WAIT_OBJECT_0) {
                break;
            }
        } else {
            Sleep(stepMs);
        }

        attempt++;
        if (g_origOpenClipboard(hWndNewOwner)) {
            uint64_t waited = GetTickCount64() - startMs;
            if (waited >= 2ULL) {
                Unlocker_Log(
                    &g_cfg,
                    "OpenClipboard contention recovered after %llu ms (%u retries)",
                    (unsigned long long)waited,
                    attempt
                );
            }
            return TRUE;
        }

        lastErr = GetLastError();
        owner = GetOpenClipboardWindow();
        if (owner != NULL) {
            DWORD ownerPid = 0;
            DWORD ownerTid = GetWindowThreadProcessId(owner, &ownerPid);
            if (ownerTid != 0 && ownerTid == GetCurrentThreadId()) {
                break;
            }
        } else if (lastErr != ERROR_ACCESS_DENIED && lastErr != ERROR_BUSY && lastErr != 0) {
            break;
        }
    }

    Unlocker_Log(
        &g_cfg,
        "WARNING: OpenClipboard still failing after %u retries (err=%lu owner=0x%llx)",
        attempt,
        (unsigned long)lastErr,
        (unsigned long long)(uintptr_t)owner
    );
    SetLastError(lastErr);
    return FALSE;
}

static BOOL WINAPI Hook_SetServiceStatus(SERVICE_STATUS_HANDLE hServiceStatus, LPSERVICE_STATUS lpServiceStatus) {
    if (lpServiceStatus) {
        if (lpServiceStatus->dwCurrentState == SERVICE_RUNNING) {
            StartVaultWatcherOnce();
        } else if (lpServiceStatus->dwCurrentState == SERVICE_STOP_PENDING ||
                   lpServiceStatus->dwCurrentState == SERVICE_STOPPED) {
            InterlockedExchange(&g_stopping, 1);
            StopVaultWatcher();
        }
    }
    if (g_origSetServiceStatus) {
        return g_origSetServiceStatus(hServiceStatus, lpServiceStatus);
    }
    return SetServiceStatus(hServiceStatus, lpServiceStatus);
}

static BOOL CALLBACK InitModOnce(PINIT_ONCE InitOnce, PVOID Parameter, PVOID *Context) {
    (void)InitOnce; (void)Parameter; (void)Context;

    InitializeCriticalSection(&g_watcherLock);
    g_watcherLockInit = true;

    Config_LoadEffective(&g_cfg);

    // Phase 1: Always restore missing pinned items from Vault BEFORE real cbdhsvc runs RestorePinnedItems.
    VaultStats st = {0};
    Vault_RestoreBeforeServiceStart(&g_cfg, &st);
    Unlocker_Log(
        &g_cfg,
        "Init: pre-start Vault sync restored=%u backed_up=%u (sys=%u vault=%u)",
        st.restoredToSystem, st.backedUpToVault, st.systemPinnedCount, st.vaultPinnedCount
    );

    // Phase 2: Load stock C:\Windows\System32\cbdhsvc.dll safely by full System32 path.
    g_hRealDll = LoadSystem32DllW(L"cbdhsvc.dll");
    if (!g_hRealDll) {
        Unlocker_Log(&g_cfg, "ERROR: Failed to load real cbdhsvc.dll (err=%lu)", GetLastError());
        return FALSE;
    }

    g_realServiceMain = (PFN_ServiceMain)(void *)GetProcAddress(g_hRealDll, "ServiceMain");
    g_realPushGlobals = (PFN_SvchostPushServiceGlobals)(void *)GetProcAddress(g_hRealDll, "SvchostPushServiceGlobals");

    // Phase 3: Apply in-memory limits patch before ServiceMain / RestorePinnedItems executes.
    if (Patcher_ApplyInProcess(g_hRealDll, &g_cfg, &g_patchReport)) {
        Unlocker_Log(
            &g_cfg,
            "Patched OK: maxPinned=%u maxHistory=%u maxItem=%lluMB maxDisk=%lluMB maxTotal=%lluMB persistUnpinned=%d openRetry=%ums",
            g_cfg.maxPinnedItems,
            g_cfg.maxHistoryItems,
            (unsigned long long)(g_cfg.maxItemSizeBytes / (1024ULL * 1024ULL)),
            (unsigned long long)(g_cfg.maxDiskItemSizeBytes / (1024ULL * 1024ULL)),
            (unsigned long long)(g_cfg.maxTotalSizeBytes / (1024ULL * 1024ULL)),
            g_cfg.persistUnpinnedHistory ? 1 : 0,
            g_cfg.openClipboardRetryMs
        );
    } else {
        // Keep Vault read-only if patching ever fails on an unfamiliar Windows build!
        Unlocker_Log(
            &g_cfg,
            "WARNING: Patcher incomplete (err=%lu ctor=%d disk=%d item=%d total=%d hist=%d pin=%d). Running stock limits; Vault kept read-only.",
            g_patchReport.lastError,
            g_patchReport.ctorPatched, g_patchReport.maxDiskPatched, g_patchReport.maxItemPatched,
            g_patchReport.maxTotalSizePatched, g_patchReport.maxItemsCountPatched, g_patchReport.maxPinnedCountPatched
        );
    }

    // Hook SetServiceStatus IAT so we cleanly start/stop Vault watcher outside DllMain Loader Lock.
    g_iatHooked = HookIatByName(
        g_hRealDll,
        "SetServiceStatus",
        (void *)Hook_SetServiceStatus,
        (void **)&g_origSetServiceStatus,
        &g_iatSetServiceStatus
    );

    // Pin ole32.dll and guard OpenClipboard against transient cross-process contention.
    g_hOle32 = LoadSystem32DllW(L"ole32.dll");
    if (g_hOle32) {
        g_openClipHooked = HookIatByName(
            g_hOle32,
            "OpenClipboard",
            (void *)Hook_OpenClipboard,
            (void **)&g_origOpenClipboard,
            &g_iatOpenClipboard
        );
    }
    Unlocker_Log(
        &g_cfg,
        "IAT hooks: setServiceStatus=%d openClipboard=%d",
        g_iatHooked ? 1 : 0,
        g_openClipHooked ? 1 : 0
    );

    return TRUE;
}

static void EnsureInitialized(void) {
    PVOID ctx = NULL;
    InitOnceExecuteOnce(&g_initOnce, InitModOnce, NULL, &ctx);
}

VOID WINAPI SvchostPushServiceGlobals(PVOID lpGlobalData) {
    EnsureInitialized();
    if (g_realPushGlobals) {
        g_realPushGlobals(lpGlobalData);
    }
}

VOID WINAPI ServiceMain(DWORD dwArgc, LPWSTR *lpszArgv) {
    EnsureInitialized();
    if (g_realServiceMain) {
        g_realServiceMain(dwArgc, lpszArgv);
    }
    if (!g_iatHooked) {
        StartVaultWatcherOnce();
    }
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        g_hSelfModule = hinstDLL;
        DisableThreadLibraryCalls(hinstDLL);
    } else if (fdwReason == DLL_PROCESS_DETACH) {
        InterlockedExchange(&g_stopping, 1);
        if (g_hStopEvent) {
            SetEvent(g_hStopEvent);
        }
        // Only perform cleanup on explicit FreeLibrary (lpvReserved == NULL), not process exit.
        if (lpvReserved == NULL) {
            RestoreIatSlot(&g_iatOpenClipboard, (void *)g_origOpenClipboard);
            g_origOpenClipboard = NULL;
            RestoreIatSlot(&g_iatSetServiceStatus, (void *)g_origSetServiceStatus);
            g_origSetServiceStatus = NULL;
            if (g_hOle32) {
                FreeLibrary(g_hOle32);
                g_hOle32 = NULL;
            }
            if (g_hRealDll) {
                FreeLibrary(g_hRealDll);
                g_hRealDll = NULL;
            }
            if (g_hStopEvent) {
                CloseHandle(g_hStopEvent);
                g_hStopEvent = NULL;
            }
            if (g_watcherLockInit) {
                DeleteCriticalSection(&g_watcherLock);
                g_watcherLockInit = false;
            }
        }
    }
    return TRUE;
}
