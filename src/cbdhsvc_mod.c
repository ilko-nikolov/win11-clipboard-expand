#include "config.h"
#include "patcher.h"
#include "vault.h"
#include <stdio.h>
#include <string.h>

#ifndef CREATE_WAITABLE_TIMER_HIGH_RESOLUTION
#define CREATE_WAITABLE_TIMER_HIGH_RESOLUTION 0x00000002
#endif

typedef VOID(WINAPI *PFN_ServiceMain)(DWORD dwArgc, LPWSTR *lpszArgv);
typedef VOID(WINAPI *PFN_SvchostPushServiceGlobals)(PVOID lpGlobalData);
typedef BOOL(WINAPI *PFN_SetServiceStatus)(SERVICE_STATUS_HANDLE hServiceStatus, LPSERVICE_STATUS lpServiceStatus);
typedef BOOL(WINAPI *PFN_OpenClipboard)(HWND hWndNewOwner);

static HMODULE                       g_hSelfModule          = NULL;
static HMODULE                       g_hRealDll             = NULL;
static HMODULE                       g_hOle32               = NULL;
static PFN_ServiceMain               g_realServiceMain      = NULL;
static PFN_SvchostPushServiceGlobals g_realPushGlobals      = NULL;
static PFN_SetServiceStatus          g_origSetServiceStatus = NULL;
static ULONGLONG                    *g_iatSetServiceStatus  = NULL;
static bool                          g_iatHooked            = false;
static PFN_OpenClipboard             g_origOpenClipboard    = NULL;
static ULONGLONG                    *g_iatOpenClipboard     = NULL;
static bool                          g_openClipHooked       = false;
static volatile LONG                 g_stopping             = 0;
static volatile LONG                 g_stoppedOnce          = 0;
static volatile LONG                 g_openClipActive       = 0;
static LARGE_INTEGER                 g_qpcFreq              = {0};

static INIT_ONCE        g_initOnce        = INIT_ONCE_STATIC_INIT;
static UnlockerConfig   g_cfg             = {0};
static PatchReport      g_patchReport     = {0};
static SRWLOCK          g_watcherLock     = SRWLOCK_INIT;
static SRWLOCK          g_iatLock         = SRWLOCK_INIT;
static HANDLE           g_hStopEvent      = NULL;
static HANDLE           g_hWatcherThread  = NULL;

// Per-thread recent-timeout deduplication so ole32!ClipboardOpenClipboard's immediate
// Sleep(0) second OpenClipboard call does not burn a second full retry budget against
// the exact same stuck clipboard owner.
typedef struct RecentFailEntry {
    DWORD    tid;
    HWND     owner;
    uint64_t failQpc;
} RecentFailEntry;

static SRWLOCK         g_recentFailLock = SRWLOCK_INIT;
static RecentFailEntry g_recentFails[8] = {0};
static uint32_t        g_recentFailNext = 0;

static uint64_t NowQpc(void) {
    LARGE_INTEGER li;
    QueryPerformanceCounter(&li);
    return (uint64_t)li.QuadPart;
}

static uint64_t QpcElapsedMs(uint64_t startQpc, uint64_t endQpc) {
    if (endQpc <= startQpc || g_qpcFreq.QuadPart <= 0) return 0;
    return ((endQpc - startQpc) * 1000ULL) / (uint64_t)g_qpcFreq.QuadPart;
}

static bool WasRecentThreadTimeout(DWORD tid, HWND owner, uint64_t nowQpc, uint64_t windowMs) {
    if (!owner) return false;
    bool hit = false;
    AcquireSRWLockShared(&g_recentFailLock);
    for (size_t i = 0; i < sizeof(g_recentFails) / sizeof(g_recentFails[0]); i++) {
        if (g_recentFails[i].tid == tid &&
            g_recentFails[i].owner == owner &&
            QpcElapsedMs(g_recentFails[i].failQpc, nowQpc) <= windowMs) {
            hit = true;
            break;
        }
    }
    ReleaseSRWLockShared(&g_recentFailLock);
    return hit;
}

static void RecordThreadTimeout(DWORD tid, HWND owner, uint64_t nowQpc) {
    if (!owner) return;
    AcquireSRWLockExclusive(&g_recentFailLock);
    for (size_t i = 0; i < sizeof(g_recentFails) / sizeof(g_recentFails[0]); i++) {
        if (g_recentFails[i].tid == tid) {
            g_recentFails[i].owner   = owner;
            g_recentFails[i].failQpc = nowQpc;
            ReleaseSRWLockExclusive(&g_recentFailLock);
            return;
        }
    }
    uint32_t idx = g_recentFailNext++ % (uint32_t)(sizeof(g_recentFails) / sizeof(g_recentFails[0]));
    g_recentFails[idx].tid     = tid;
    g_recentFails[idx].owner   = owner;
    g_recentFails[idx].failQpc = nowQpc;
    ReleaseSRWLockExclusive(&g_recentFailLock);
}

static void ResolveProcessBasenameA(DWORD pid, char *outName, size_t outChars) {
    if (!outName || outChars == 0) return;
    snprintf(outName, outChars, "<unknown>");
    if (pid == 0) return;

    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProc) return;

    WCHAR fullPath[MAX_PATH] = {0};
    DWORD len = MAX_PATH;
    if (QueryFullProcessImageNameW(hProc, 0, fullPath, &len) && len > 0) {
        const WCHAR *base = fullPath;
        for (const WCHAR *p = fullPath; *p; p++) {
            if (*p == L'\\' || *p == L'/') base = p + 1;
        }
        int n = WideCharToMultiByte(CP_UTF8, 0, base, -1, outName, (int)outChars, NULL, NULL);
        if (n <= 0) {
            snprintf(outName, outChars, "<unknown>");
        }
    }
    CloseHandle(hProc);
}

// Searches a loaded PE module's Import Address Table by function name (API-set name agnostic).
static bool HookIatByName(HMODULE hMod, const char *funcName, void *hookFn, void **outOrigFn, ULONGLONG **outIatSlot) {
    if (!hMod || !funcName || !hookFn) return false;
    uint8_t *base = (uint8_t *)hMod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0) return false;
    const IMAGE_NT_HEADERS64 *nt = (const IMAGE_NT_HEADERS64 *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }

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
                LONG64 prev = InterlockedExchange64(
                    (volatile LONG64 *)&iatThunk->u1.Function,
                    (LONG64)(uintptr_t)hookFn
                );
                DWORD unused = 0;
                VirtualProtect(&iatThunk->u1.Function, sizeof(ULONGLONG), oldProt, &unused);
                if (outOrigFn)  *outOrigFn  = (void *)(uintptr_t)prev;
                if (outIatSlot) *outIatSlot = &iatThunk->u1.Function;
                return true;
            }
        }
    }
    return false;
}

// Restores an IAT slot atomically only if it still points to expectedHookFn.
static bool RestoreIatSlotIfMatches(ULONGLONG **iatSlotPtr, void *expectedHookFn, void *origFn) {
    if (!iatSlotPtr || !*iatSlotPtr || !origFn) return false;
    ULONGLONG *slot = *iatSlotPtr;
    bool restored = false;
    DWORD oldProt = 0;
    if (VirtualProtect(slot, sizeof(ULONGLONG), PAGE_READWRITE, &oldProt)) {
        LONG64 prev = InterlockedCompareExchange64(
            (volatile LONG64 *)slot,
            (LONG64)(uintptr_t)origFn,
            (LONG64)(uintptr_t)expectedHookFn
        );
        restored = ((uintptr_t)prev == (uintptr_t)expectedHookFn);
        DWORD unused = 0;
        VirtualProtect(slot, sizeof(ULONGLONG), oldProt, &unused);
    }
    *iatSlotPtr = NULL;
    return restored;
}

static DWORD WINAPI VaultWatcherThreadProc(LPVOID param) {
    HMODULE hSelfRef = (HMODULE)param;
    Dir_CreateRecursiveW(g_cfg.systemPinnedDir);

    HANDLE hChange = FindFirstChangeNotificationW(
        g_cfg.systemPinnedDir,
        TRUE,
        FILE_NOTIFY_CHANGE_DIR_NAME | FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE
    );
    if (hChange == INVALID_HANDLE_VALUE) {
        Unlocker_Log(&g_cfg, "Watcher: FindFirstChangeNotificationW failed (err=%lu)", GetLastError());
        if (hSelfRef) FreeLibraryAndExitThread(hSelfRef, 0);
        return 0;
    }

    static const DWORD kRetryBackoffMs[] = { 700U, 1500U, 3000U, 6000U, 12000U };
    const uint32_t kMaxConsecutiveRetries = (uint32_t)(sizeof(kRetryBackoffMs) / sizeof(kRetryBackoffMs[0]));

    bool needRetry = false;
    uint32_t consecutiveRetries = 0;
    bool massDeleteWarned = false;

    // Perform an initial active sync shortly after startup completes
    if (WaitForSingleObject(g_hStopEvent, 1500) == WAIT_TIMEOUT) {
        VaultStats st = {0};
        Vault_SyncActiveSession(&g_cfg, &st, &needRetry);
        if (st.massDeleteBlocked && !massDeleteWarned) {
            massDeleteWarned = true;
            Unlocker_Log(
                &g_cfg,
                "WARNING: Mass-deletion guard blocked archiving (%u of %u items missing from System Pinned). Vault Pinned kept intact.",
                st.missingOnSystemCount, st.vaultPinnedCount
            );
        }
        if (st.backedUpToVault > 0 || st.archivedFromVault > 0) {
            Unlocker_Log(
                &g_cfg,
                "Watcher initial sync: backed_up=%u archived=%u (sys=%u vault=%u)",
                st.backedUpToVault, st.archivedFromVault, st.systemPinnedCount, st.vaultPinnedCount
            );
        }
    }

    HANDLE handles[2] = { g_hStopEvent, hChange };

    for (;;) {
        DWORD timeoutMs = INFINITE;
        if (needRetry && consecutiveRetries < kMaxConsecutiveRetries) {
            timeoutMs = kRetryBackoffMs[consecutiveRetries];
        }

        DWORD waitRes = WaitForMultipleObjects(2, handles, FALSE, timeoutMs);
        if (waitRes == WAIT_OBJECT_0 || waitRes == WAIT_FAILED) {
            break;
        }

        if (waitRes == WAIT_OBJECT_0 + 1) {
            consecutiveRetries = 0;
            // Debounce burst file creation writes from cbdhsvc before copying
            if (WaitForSingleObject(g_hStopEvent, 500) == WAIT_OBJECT_0) {
                break;
            }
            // Drain queued change notifications and leave hChange cleanly armed BEFORE scanning
            bool armed = false;
            for (int drain = 0; drain < 8; drain++) {
                if (!FindNextChangeNotification(hChange)) {
                    armed = false;
                    break;
                }
                armed = true;
                if (WaitForSingleObject(hChange, 0) != WAIT_OBJECT_0) {
                    break;
                }
            }
            if (!armed) {
                FindNextChangeNotification(hChange);
            }
        } else if (waitRes == WAIT_TIMEOUT) {
            consecutiveRetries++;
        }

        VaultStats st = {0};
        needRetry = false;
        Vault_SyncActiveSession(&g_cfg, &st, &needRetry);

        if (!needRetry) {
            consecutiveRetries = 0;
        } else if (consecutiveRetries >= kMaxConsecutiveRetries) {
            Unlocker_Log(
                &g_cfg,
                "Watcher: pausing retries after %u attempts for incomplete/locked item; will re-check on next change.",
                consecutiveRetries
            );
            needRetry = false;
        }

        if (st.massDeleteBlocked) {
            if (!massDeleteWarned) {
                massDeleteWarned = true;
                Unlocker_Log(
                    &g_cfg,
                    "WARNING: Mass-deletion guard blocked archiving (%u of %u items missing from System Pinned). Vault Pinned kept intact.",
                    st.missingOnSystemCount, st.vaultPinnedCount
                );
            }
        } else {
            massDeleteWarned = false;
        }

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
    if (hSelfRef) {
        FreeLibraryAndExitThread(hSelfRef, 0);
    }
    return 0;
}

static void StartVaultWatcherOnce(void) {
    AcquireSRWLockExclusive(&g_watcherLock);
    if (g_patchReport.allCoreSucceeded && g_hWatcherThread == NULL && g_hStopEvent != NULL) {
        ResetEvent(g_hStopEvent);
        HMODULE hSelfRef = NULL;
        // Take an extra module reference released via FreeLibraryAndExitThread on watcher exit
        if (GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                (LPCWSTR)(uintptr_t)VaultWatcherThreadProc,
                &hSelfRef)) {
            g_hWatcherThread = CreateThread(NULL, 0, VaultWatcherThreadProc, hSelfRef, 0, NULL);
            if (!g_hWatcherThread) {
                FreeLibrary(hSelfRef);
            }
        }
    }
    ReleaseSRWLockExclusive(&g_watcherLock);
}

static void SignalVaultWatcherStop(void) {
    if (g_hStopEvent) {
        SetEvent(g_hStopEvent);
    }
}

static void StopAndJoinVaultWatcher(DWORD waitMs) {
    AcquireSRWLockExclusive(&g_watcherLock);
    HANDLE hThread = g_hWatcherThread;
    g_hWatcherThread = NULL;
    if (g_hStopEvent) {
        SetEvent(g_hStopEvent);
    }
    ReleaseSRWLockExclusive(&g_watcherLock);

    if (hThread) {
        WaitForSingleObject(hThread, waitMs);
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

static bool WaitWithHighResTimer(HANDLE hTimer, HANDLE stopEv, DWORD stepMs) {
    if (hTimer) {
        LARGE_INTEGER due;
        due.QuadPart = -((LONGLONG)stepMs * 10000LL);
        if (SetWaitableTimer(hTimer, &due, 0, NULL, NULL, FALSE)) {
            if (stopEv) {
                HANDLE handles[2] = { stopEv, hTimer };
                DWORD w = WaitForMultipleObjects(2, handles, FALSE, stepMs + 50U);
                return (w == WAIT_OBJECT_0);
            } else {
                WaitForSingleObject(hTimer, stepMs + 50U);
                return false;
            }
        }
    }
    if (stopEv) {
        return (WaitForSingleObject(stopEv, stepMs) == WAIT_OBJECT_0);
    }
    Sleep(stepMs);
    return false;
}

// Retries OpenClipboard when another clipboard listener (e.g. CrossDeviceService)
// briefly holds the lock at the ~200 ms debounce mark, preventing WAMDT from
// swallowing CLIPBRD_E_CANT_OPEN into an empty DataPackageView (ClipboardCleared).
static BOOL WINAPI Hook_OpenClipboard(HWND hWndNewOwner) {
    InterlockedIncrement(&g_openClipActive);

    PFN_OpenClipboard origFn = g_origOpenClipboard;
    if (!origFn) {
        BOOL r = OpenClipboard(hWndNewOwner);
        InterlockedDecrement(&g_openClipActive);
        return r;
    }
    if (origFn(hWndNewOwner)) {
        InterlockedDecrement(&g_openClipActive);
        return TRUE;
    }

    DWORD lastErr = GetLastError();
    if (g_cfg.openClipboardRetryMs == 0 || InterlockedCompareExchange(&g_stopping, 0, 0) != 0) {
        SetLastError(lastErr);
        InterlockedDecrement(&g_openClipActive);
        return FALSE;
    }

    DWORD curTid = GetCurrentThreadId();
    HWND owner = GetOpenClipboardWindow();
    if (owner != NULL) {
        DWORD ownerPid = 0;
        DWORD ownerTid = GetWindowThreadProcessId(owner, &ownerPid);
        if (ownerTid != 0 && ownerTid == curTid) {
            SetLastError(lastErr);
            InterlockedDecrement(&g_openClipActive);
            return FALSE;
        }
        // ole32!ClipboardOpenClipboard calls OpenClipboard twice back-to-back separated only
        // by Sleep(0). If this exact thread already exhausted its retry budget against the same
        // stuck owner within the last 50 ms, avoid burning a second full retry budget.
        if (WasRecentThreadTimeout(curTid, owner, NowQpc(), 50ULL)) {
            SetLastError(lastErr);
            InterlockedDecrement(&g_openClipActive);
            return FALSE;
        }
    } else {
        if (lastErr != ERROR_ACCESS_DENIED && lastErr != ERROR_BUSY && lastErr != 0) {
            SetLastError(lastErr);
            InterlockedDecrement(&g_openClipActive);
            return FALSE;
        }
        // Catch a concurrent close between OpenClipboard and GetOpenClipboardWindow immediately.
        if (origFn(hWndNewOwner)) {
            InterlockedDecrement(&g_openClipActive);
            return TRUE;
        }
        lastErr = GetLastError();
        owner = GetOpenClipboardWindow();
    }

    static const DWORD kRetryStepsMs[] = { 2U, 4U, 6U, 8U, 12U, 16U, 20U };
    const uint64_t maxOwnedBudget = (uint64_t)g_cfg.openClipboardRetryMs;
    const uint64_t maxUnownedBudget = (maxOwnedBudget < 15ULL) ? maxOwnedBudget : 15ULL;
    uint64_t startQpc = NowQpc();
    uint32_t attempt = 0;

    HANDLE hTimer = CreateWaitableTimerExW(
        NULL, NULL, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_MODIFY_STATE | SYNCHRONIZE
    );

    for (;;) {
        uint64_t elapsed = QpcElapsedMs(startQpc, NowQpc());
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

        if (WaitWithHighResTimer(hTimer, g_hStopEvent, stepMs)) {
            break;
        }

        attempt++;
        if (origFn(hWndNewOwner)) {
            uint64_t waited = QpcElapsedMs(startQpc, NowQpc());
            if (hTimer) CloseHandle(hTimer);
            // Only log slow contention recoveries to avoid unnecessary disk writes on brief ~6 ms handoffs
            if (waited >= 25ULL || attempt >= 4U) {
                Unlocker_Log(
                    &g_cfg,
                    "OpenClipboard contention recovered after %llu ms (%u retries)",
                    (unsigned long long)waited,
                    attempt
                );
            }
            InterlockedDecrement(&g_openClipActive);
            return TRUE;
        }

        lastErr = GetLastError();
        owner = GetOpenClipboardWindow();
        if (owner != NULL) {
            DWORD ownerPid = 0;
            DWORD ownerTid = GetWindowThreadProcessId(owner, &ownerPid);
            if (ownerTid != 0 && ownerTid == curTid) {
                break;
            }
        } else if (lastErr != ERROR_ACCESS_DENIED && lastErr != ERROR_BUSY && lastErr != 0) {
            break;
        }
    }

    if (hTimer) CloseHandle(hTimer);

    uint64_t endQpc = NowQpc();
    uint64_t totalWaited = QpcElapsedMs(startQpc, endQpc);
    if (InterlockedCompareExchange(&g_stopping, 0, 0) == 0) {
        RecordThreadTimeout(curTid, owner, endQpc);
        DWORD ownerPid = 0;
        if (owner) {
            GetWindowThreadProcessId(owner, &ownerPid);
        }
        char procName[128];
        ResolveProcessBasenameA(ownerPid, procName, sizeof(procName));
        Unlocker_Log(
            &g_cfg,
            "WARNING: OpenClipboard still failing after %u retries (%llu ms, err=%lu owner=0x%llx pid=%lu proc=%s)",
            attempt,
            (unsigned long long)totalWaited,
            (unsigned long)lastErr,
            (unsigned long long)(uintptr_t)owner,
            (unsigned long)ownerPid,
            procName
        );
    }

    SetLastError(lastErr);
    InterlockedDecrement(&g_openClipActive);
    return FALSE;
}

static BOOL WINAPI Hook_SetServiceStatus(SERVICE_STATUS_HANDLE hServiceStatus, LPSERVICE_STATUS lpServiceStatus);

static void InstallRuntimeIatHooks(void) {
    AcquireSRWLockExclusive(&g_iatLock);
    if (!g_iatHooked && g_hRealDll) {
        g_iatHooked = HookIatByName(
            g_hRealDll,
            "SetServiceStatus",
            (void *)Hook_SetServiceStatus,
            (void **)&g_origSetServiceStatus,
            &g_iatSetServiceStatus
        );
    }
    if (!g_openClipHooked && g_hOle32) {
        g_openClipHooked = HookIatByName(
            g_hOle32,
            "OpenClipboard",
            (void *)Hook_OpenClipboard,
            (void **)&g_origOpenClipboard,
            &g_iatOpenClipboard
        );
    }
    ReleaseSRWLockExclusive(&g_iatLock);
}

static void UnhookAndDrainBeforeStop(void) {
    // 1. Signal shutdown so watcher and any sleeping OpenClipboard retry exit promptly
    InterlockedExchange(&g_stopping, 1);
    InterlockedExchange(&g_stoppedOnce, 1);
    SignalVaultWatcherStop();

    // 2. Restore IAT hooks outside Loader Lock so no new threads enter our hooks
    AcquireSRWLockExclusive(&g_iatLock);
    if (g_openClipHooked) {
        RestoreIatSlotIfMatches(&g_iatOpenClipboard, (void *)Hook_OpenClipboard, (void *)g_origOpenClipboard);
        g_openClipHooked = false;
    }
    if (g_iatHooked) {
        RestoreIatSlotIfMatches(&g_iatSetServiceStatus, (void *)Hook_SetServiceStatus, (void *)g_origSetServiceStatus);
        g_iatHooked = false;
    }
    ReleaseSRWLockExclusive(&g_iatLock);

    // 3. Join watcher thread cleanly
    StopAndJoinVaultWatcher(8000);

    // 4. Wait briefly for any in-flight Hook_OpenClipboard callers to unwind
    for (int i = 0; i < 200; i++) {
        if (InterlockedCompareExchange(&g_openClipActive, 0, 0) == 0) {
            break;
        }
        Sleep(5);
    }

    // Safety net: if a thread is still blocked inside USER32!OpenClipboard when SCM unloads us,
    // pin cbdhsvc_mod.dll so svchost.exe cannot unmap code pages under that thread.
    if (InterlockedCompareExchange(&g_openClipActive, 0, 0) != 0) {
        HMODULE hPinned = NULL;
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
            (LPCWSTR)(uintptr_t)Hook_OpenClipboard,
            &hPinned
        );
    }
}

static BOOL WINAPI Hook_SetServiceStatus(SERVICE_STATUS_HANDLE hServiceStatus, LPSERVICE_STATUS lpServiceStatus) {
    PFN_SetServiceStatus origFn = g_origSetServiceStatus;

    if (lpServiceStatus) {
        if (lpServiceStatus->dwCurrentState == SERVICE_RUNNING) {
            InterlockedExchange(&g_stopping, 0);
            StartVaultWatcherOnce();
        } else if (lpServiceStatus->dwCurrentState == SERVICE_STOP_PENDING) {
            // Signal early without blocking SCM notification
            InterlockedExchange(&g_stopping, 1);
            SignalVaultWatcherStop();
        } else if (lpServiceStatus->dwCurrentState == SERVICE_STOPPED) {
            // Unhook IATs, join watcher, and drain hooks BEFORE telling SCM we are stopped
            // (so ServiceDllUnloadOnStop=1 unloads cleanly outside Loader Lock).
            UnhookAndDrainBeforeStop();
        }
    }

    if (origFn) {
        return origFn(hServiceStatus, lpServiceStatus);
    }
    return SetServiceStatus(hServiceStatus, lpServiceStatus);
}

static BOOL CALLBACK InitModOnce(PINIT_ONCE InitOnce, PVOID Parameter, PVOID *Context) {
    (void)InitOnce; (void)Parameter; (void)Context;

    QueryPerformanceFrequency(&g_qpcFreq);
    g_hStopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);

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

    // Pin ole32.dll and install runtime IAT hooks outside Loader Lock.
    g_hOle32 = LoadSystem32DllW(L"ole32.dll");
    InstallRuntimeIatHooks();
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

    // If the service is restarted inside the same svchost.exe without DLL unload,
    // reload config, re-sync Vault before ServiceMain, reset stop state, and re-arm IAT hooks.
    if (InterlockedExchange(&g_stoppedOnce, 0) != 0) {
        Config_LoadEffective(&g_cfg);
        VaultStats st = {0};
        Vault_RestoreBeforeServiceStart(&g_cfg, &st);
        Unlocker_Log(
            &g_cfg,
            "Restart: pre-start Vault sync restored=%u backed_up=%u (sys=%u vault=%u)",
            st.restoredToSystem, st.backedUpToVault, st.systemPinnedCount, st.vaultPinnedCount
        );
        if (g_hStopEvent) ResetEvent(g_hStopEvent);
        InterlockedExchange(&g_stopping, 0);
        InstallRuntimeIatHooks();
    }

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
        // Never call FreeLibrary or acquire cross-thread locks inside DllMain (Loader Lock).
        // IAT unhooking and watcher join already ran cleanly on SERVICE_STOPPED; only do
        // minimal safe cleanup here on explicit FreeLibrary when no threads remain active.
        if (lpvReserved == NULL) {
            if (g_openClipHooked && g_iatOpenClipboard) {
                RestoreIatSlotIfMatches(&g_iatOpenClipboard, (void *)Hook_OpenClipboard, (void *)g_origOpenClipboard);
                g_openClipHooked = false;
            }
            if (g_iatHooked && g_iatSetServiceStatus) {
                RestoreIatSlotIfMatches(&g_iatSetServiceStatus, (void *)Hook_SetServiceStatus, (void *)g_origSetServiceStatus);
                g_iatHooked = false;
            }
            if (g_hStopEvent && InterlockedCompareExchange(&g_openClipActive, 0, 0) == 0 && g_hWatcherThread == NULL) {
                CloseHandle(g_hStopEvent);
                g_hStopEvent = NULL;
            }
        }
    }
    return TRUE;
}
