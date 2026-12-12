#include "config.h"
#include "patcher.h"
#include "vault.h"
#include <shellapi.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <tlhelp32.h>
#include <wchar.h>

typedef struct CbdhServiceInfo {
    WCHAR name[128];
    DWORD pid;
    DWORD state;
} CbdhServiceInfo;

static const char *StateStr(PatchSlotState s) {
    switch (s) {
        case PATCH_STATE_STOCK:   return "STOCK";
        case PATCH_STATE_PATCHED: return "PATCHED";
        default:                  return "UNKNOWN";
    }
}

static bool ReadServiceDllReg(WCHAR *outRaw, DWORD outChars, WCHAR *outExpanded, DWORD expChars) {
    HKEY hKey = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, SERVICE_PARAMS_REG_KEY, 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0;
    DWORD byteSz = (outChars - 1) * sizeof(WCHAR);
    LSTATUS st = RegQueryValueExW(hKey, L"ServiceDll", NULL, &type, (LPBYTE)outRaw, &byteSz);
    RegCloseKey(hKey);
    if (st != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ) || byteSz < sizeof(WCHAR)) {
        return false;
    }
    size_t chars = byteSz / sizeof(WCHAR);
    if (chars >= outChars) chars = outChars - 1;
    outRaw[chars] = L'\0';
    DWORD exp = ExpandEnvironmentStringsW(outRaw, outExpanded, expChars);
    if (exp == 0 || exp > expChars) {
        Str_CopyW(outExpanded, expChars, outRaw);
    } else {
        outExpanded[expChars - 1] = L'\0';
    }
    return true;
}

static bool WriteServiceDllReg(const WCHAR *newPath, DWORD *outErr) {
    HKEY hKey = NULL;
    LSTATUS st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, SERVICE_PARAMS_REG_KEY, 0, KEY_SET_VALUE, &hKey);
    if (st != ERROR_SUCCESS) {
        if (outErr) *outErr = (DWORD)st;
        return false;
    }
    DWORD byteSz = (DWORD)((wcslen(newPath) + 1) * sizeof(WCHAR));
    st = RegSetValueExW(hKey, L"ServiceDll", 0, REG_EXPAND_SZ, (const BYTE *)newPath, byteSz);
    RegCloseKey(hKey);
    if (st != ERROR_SUCCESS) {
        if (outErr) *outErr = (DWORD)st;
        return false;
    }
    return true;
}

// Locale-independent check against the well-known LocalSystem SID (S-1-5-18).
static bool IsProcessRunningAsSystem(void) {
    HANDLE hToken = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
        return false;
    }
    DWORD needed = 0;
    GetTokenInformation(hToken, TokenUser, NULL, 0, &needed);
    bool isSystem = false;
    if (needed > 0 && needed <= 4096) {
        BYTE *buf = (BYTE *)malloc(needed);
        if (buf) {
            if (GetTokenInformation(hToken, TokenUser, buf, needed, &needed)) {
                const TOKEN_USER *tu = (const TOKEN_USER *)buf;
                isSystem = (IsWellKnownSid(tu->User.Sid, WinLocalSystemSid) != FALSE);
            }
            free(buf);
        }
    }
    CloseHandle(hToken);
    return isSystem;
}

static bool GetCurrentSessionServiceName(WCHAR *outName, size_t outChars) {
    if (!outName || outChars == 0) return false;
    outName[0] = L'\0';

    HANDLE hToken = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
        return false;
    }
    TOKEN_STATISTICS stats = {0};
    DWORD retLen = 0;
    bool ok = false;
    if (GetTokenInformation(hToken, TokenStatistics, &stats, sizeof(stats), &retLen)) {
        int n = _snwprintf(outName, outChars, L"cbdhsvc_%lx", (unsigned long)stats.AuthenticationId.LowPart);
        outName[outChars - 1] = L'\0';
        ok = (n > 0 && (size_t)n < outChars);
    }
    CloseHandle(hToken);
    return ok;
}

static bool EnumerateCbdhServices(CbdhServiceInfo **outList, DWORD *outCount) {
    if (!outList || !outCount) return false;
    *outList = NULL;
    *outCount = 0;

    SC_HANDLE hScm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
    if (!hScm) return false;

    DWORD bytesNeeded = 0;
    DWORD servicesReturned = 0;
    DWORD resumeHandle = 0;
    EnumServicesStatusExW(
        hScm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
        NULL, 0, &bytesNeeded, &servicesReturned, &resumeHandle, NULL
    );

    if (bytesNeeded == 0) {
        CloseServiceHandle(hScm);
        return false;
    }

    BYTE *buf = (BYTE *)malloc(bytesNeeded);
    if (!buf) {
        CloseServiceHandle(hScm);
        return false;
    }

    resumeHandle = 0;
    if (EnumServicesStatusExW(
            hScm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
            buf, bytesNeeded, &bytesNeeded, &servicesReturned, &resumeHandle, NULL)) {
        const ENUM_SERVICE_STATUS_PROCESSW *svcs = (const ENUM_SERVICE_STATUS_PROCESSW *)buf;
        DWORD count = 0;
        for (DWORD i = 0; i < servicesReturned; i++) {
            if (_wcsnicmp(svcs[i].lpServiceName, L"cbdhsvc_", 8) == 0) {
                count++;
            }
        }
        if (count > 0) {
            CbdhServiceInfo *list = (CbdhServiceInfo *)calloc(count, sizeof(CbdhServiceInfo));
            if (list) {
                DWORD idx = 0;
                for (DWORD i = 0; i < servicesReturned && idx < count; i++) {
                    if (_wcsnicmp(svcs[i].lpServiceName, L"cbdhsvc_", 8) == 0) {
                        Str_CopyW(list[idx].name, 128, svcs[i].lpServiceName);
                        list[idx].pid   = svcs[i].ServiceStatusProcess.dwProcessId;
                        list[idx].state = svcs[i].ServiceStatusProcess.dwCurrentState;
                        idx++;
                    }
                }
                *outList  = list;
                *outCount = idx;
            }
        }
    }

    free(buf);
    CloseServiceHandle(hScm);
    return (*outCount > 0);
}

static bool FindUserCbdhService(WCHAR *outName, size_t outNameChars, DWORD *outPid, DWORD *outState) {
    if (outName && outNameChars > 0) outName[0] = L'\0';
    if (outPid) *outPid = 0;
    if (outState) *outState = 0;

    CbdhServiceInfo *list = NULL;
    DWORD count = 0;
    if (!EnumerateCbdhServices(&list, &count)) {
        return false;
    }

    WCHAR preferredName[128] = {0};
    bool hasPreferred = !IsProcessRunningAsSystem() && GetCurrentSessionServiceName(preferredName, 128);

    DWORD pick = 0;
    bool matchedPreferred = false;
    if (hasPreferred) {
        for (DWORD i = 0; i < count; i++) {
            if (_wcsicmp(list[i].name, preferredName) == 0) {
                pick = i;
                matchedPreferred = true;
                break;
            }
        }
    }
    if (!matchedPreferred) {
        for (DWORD i = 0; i < count; i++) {
            if (list[i].state == SERVICE_RUNNING) {
                pick = i;
                break;
            }
        }
    }

    if (outName && outNameChars > 0) Str_CopyW(outName, outNameChars, list[pick].name);
    if (outPid) *outPid = list[pick].pid;
    if (outState) *outState = list[pick].state;

    free(list);
    return true;
}

static bool FindRemoteModuleInfo(DWORD pid, const WCHAR *moduleName, uintptr_t *outBase, uint32_t *outSize) {
    if (!pid || !moduleName || !outBase) return false;
    *outBase = 0;
    if (outSize) *outSize = 0;

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (hSnap == INVALID_HANDLE_VALUE) return false;

    MODULEENTRY32W me;
    me.dwSize = sizeof(me);
    bool found = false;
    if (Module32FirstW(hSnap, &me)) {
        do {
            if (_wcsicmp(me.szModule, moduleName) == 0) {
                *outBase = (uintptr_t)me.modBaseAddr;
                if (outSize) *outSize = me.modBaseSize;
                found = true;
                break;
            }
        } while (Module32NextW(hSnap, &me));
    }
    CloseHandle(hSnap);
    return found;
}

static bool ResolveSystemCbdhsvcPath(WCHAR *outPath, size_t outChars) {
    WCHAR sysDir[MAX_PATH];
    UINT n = GetSystemDirectoryW(sysDir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return false;
    return Path_JoinW(outPath, outChars, sysDir, L"cbdhsvc.dll");
}

static bool ResolveSiblingModDllPath(WCHAR *outPath, size_t outChars) {
    WCHAR exePath[MAX_UNLOCKER_PATH];
    DWORD len = GetModuleFileNameW(NULL, exePath, MAX_UNLOCKER_PATH);
    if (len == 0 || len >= MAX_UNLOCKER_PATH) return false;
    WCHAR dir[MAX_UNLOCKER_PATH];
    if (!Path_ParentDirW(dir, MAX_UNLOCKER_PATH, exePath)) return false;
    return Path_JoinW(outPath, outChars, dir, L"cbdhsvc_mod.dll");
}

static void LogSelfHealMsg(const UnlockerConfig *cfg, bool isSystem, const char *fmt, ...) {
    char msg[768];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    if (n < 0) msg[sizeof(msg) - 1] = '\0';

    if (isSystem) {
        WCHAR sysLog[MAX_UNLOCKER_PATH];
        if (Config_GetSystemLogPathW(sysLog, MAX_UNLOCKER_PATH)) {
            Unlocker_LogToFile(sysLog, "%s", msg);
        }
    } else if (cfg) {
        Unlocker_Log(cfg, "%s", msg);
    }
}

static bool StopAndRestartServiceWithVault(const WCHAR *svcName, const UnlockerConfig *cfg, bool touchUserVault, DWORD *outErr) {
    SC_HANDLE hScm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!hScm) {
        if (outErr) *outErr = GetLastError();
        return false;
    }

    SC_HANDLE hSvc = OpenServiceW(hScm, svcName, SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS);
    if (!hSvc) {
        if (outErr) *outErr = GetLastError();
        CloseServiceHandle(hScm);
        return false;
    }

    SERVICE_STATUS_PROCESS ssp = {0};
    DWORD bytes = 0;
    if (QueryServiceStatusEx(hSvc, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &bytes)) {
        if (ssp.dwCurrentState != SERVICE_STOPPED) {
            SERVICE_STATUS dummy = {0};
            ControlService(hSvc, SERVICE_CONTROL_STOP, &dummy);
            for (int i = 0; i < 60; i++) {
                Sleep(150);
                if (!QueryServiceStatusEx(hSvc, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &bytes)) break;
                if (ssp.dwCurrentState == SERVICE_STOPPED) break;
            }
        }
    }

    // Restore Vault before starting the service so cbdhsvc sees all pinned items safely.
    // Skip when running in SYSTEM context because user %LOCALAPPDATA% belongs to the logged-in user,
    // and cbdhsvc_mod.dll itself runs Vault_RestoreBeforeServiceStart inside that user's session.
    if (touchUserVault && cfg) {
        VaultStats st = {0};
        Vault_RestoreBeforeServiceStart(cfg, &st);
    }

    BOOL started = StartServiceW(hSvc, 0, NULL);
    if (!started && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) {
        if (outErr) *outErr = GetLastError();
        CloseServiceHandle(hSvc);
        CloseServiceHandle(hScm);
        return false;
    }

    for (int i = 0; i < 40; i++) {
        Sleep(150);
        if (!QueryServiceStatusEx(hSvc, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &bytes)) break;
        if (ssp.dwCurrentState == SERVICE_RUNNING) break;
    }

    CloseServiceHandle(hSvc);
    CloseServiceHandle(hScm);
    return (ssp.dwCurrentState == SERVICE_RUNNING);
}

static int CmdStatus(const UnlockerConfig *cfg) {
    WCHAR regRaw[MAX_UNLOCKER_PATH] = {0};
    WCHAR regExp[MAX_UNLOCKER_PATH] = {0};
    bool hasReg = ReadServiceDllReg(regRaw, MAX_UNLOCKER_PATH, regExp, MAX_UNLOCKER_PATH);

    WCHAR svcName[128] = {0};
    DWORD svcPid = 0, svcState = 0;
    bool hasSvc = FindUserCbdhService(svcName, 128, &svcPid, &svcState);

    wprintf(L"=== Win11 Clipboard Expand Status ===\n");
    wprintf(L"Registry ServiceDll : %ls\n", hasReg ? regExp : L"<unreadable>");

    if (!hasSvc) {
        wprintf(L"Clipboard Service   : <not found for current session>\n");
    } else {
        const WCHAR *stateText = (svcState == SERVICE_RUNNING) ? L"Running" :
                                 (svcState == SERVICE_STOPPED) ? L"Stopped" : L"Transitioning";
        wprintf(L"Clipboard Service   : %ls (State=%ls, PID=%lu)\n", svcName, stateText, svcPid);
    }

    if (hasSvc && svcPid != 0) {
        uintptr_t modModBase = 0, realBase = 0, ole32Base = 0;
        uint32_t modModSize = 0;
        bool hasProxy = FindRemoteModuleInfo(svcPid, L"cbdhsvc_mod.dll", &modModBase, &modModSize);
        bool hasReal  = FindRemoteModuleInfo(svcPid, L"cbdhsvc.dll", &realBase, NULL);
        bool hasOle32 = FindRemoteModuleInfo(svcPid, L"ole32.dll", &ole32Base, NULL);
        wprintf(L"Proxy DLL Loaded    : %ls\n", hasProxy ? L"YES (cbdhsvc_mod.dll)" : L"NO");

        WCHAR sysCbdh[MAX_UNLOCKER_PATH];
        PatchTargetRvas targets;
        if (hasReal && ResolveSystemCbdhsvcPath(sysCbdh, MAX_UNLOCKER_PATH) &&
            Patcher_FindTargetsFromFile(sysCbdh, &targets)) {
            HANDLE hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, svcPid);
            if (hProc) {
                LiveLimitsStatus live;
                if (Patcher_InspectRemote(hProc, realBase, &targets, &live)) {
                    printf("Target Discovery    : %s (offsets: disk=+0x%02X item=+0x%02X total=+0x%02X hist=+0x%02X pin=+0x%02X)\n",
                        targets.resolvedViaVtable ? "Vtable + Dynamic Ctor" : "Dynamic Ctor + .text",
                        targets.offMaxDiskSize, targets.offMaxItemSize, targets.offMaxTotalSize,
                        targets.offMaxItemsCount, targets.offMaxPinnedCount);
                    printf("Live Constructor    : %s\n", StateStr(live.ctorState));
                    printf("MaxPinnedItemsCount : %u (%s)\n", live.maxPinnedValue, StateStr(live.maxPinnedState));
                    printf("MaxItemsCount       : %u (%s)\n", live.maxHistoryValue, StateStr(live.maxHistoryState));
                    printf("MaxItemSizeInBytes  : %llu MiB (%llu bytes, %s)\n",
                        (unsigned long long)(live.maxItemSizeValue / (1024ULL * 1024ULL)),
                        (unsigned long long)live.maxItemSizeValue,
                        StateStr(live.maxItemSizeState));
                    printf("MaxDiskItemSize     : %llu MiB (%llu bytes, %s)\n",
                        (unsigned long long)(live.maxDiskSizeValue / (1024ULL * 1024ULL)),
                        (unsigned long long)live.maxDiskSizeValue,
                        StateStr(live.maxDiskSizeState));
                    printf("MaxTotalBufferSize  : %llu MiB (%llu bytes, %s)\n",
                        (unsigned long long)(live.maxTotalSizeValue / (1024ULL * 1024ULL)),
                        (unsigned long long)live.maxTotalSizeValue,
                        StateStr(live.maxTotalSizeState));
                    printf("ForceDiskPersist    : %s (%s)\n",
                        live.forceDiskValue ? "ON" : "OFF (clear unpinned on reboot)",
                        StateStr(live.forceDiskState));
                } else {
                    wprintf(L"Live Inspection     : Failed to inspect remote memory.\n");
                }

                if (hasOle32 && hasProxy) {
                    bool hooked = false;
                    if (Patcher_VerifyRemoteIatHook(hProc, ole32Base, "OpenClipboard", modModBase, modModSize, &hooked, NULL)) {
                        printf("OpenClipboard Hook  : %s (config retry=%u ms)\n",
                            hooked ? "HOOKED (ole32.dll IAT)" : "NOT HOOKED",
                            cfg->openClipboardRetryMs);
                    } else {
                        printf("OpenClipboard Hook  : UNKNOWN (failed to inspect ole32.dll IAT, config retry=%u ms)\n",
                            cfg->openClipboardRetryMs);
                    }
                } else {
                    printf("OpenClipboard Hook  : %s (config retry=%u ms)\n",
                        hasProxy ? "ole32.dll not loaded" : "NOT HOOKED",
                        cfg->openClipboardRetryMs);
                }
                CloseHandle(hProc);
            } else {
                wprintf(L"Live Inspection     : OpenProcess failed (err=%lu).\n", GetLastError());
            }
        }
    }

    VaultStats vs = {0};
    Vault_GetCounts(cfg, &vs);
    wprintf(L"System Pinned Dir   : %ls (items=%u)\n", cfg->systemPinnedDir, vs.systemPinnedCount);
    wprintf(L"Vault Pinned Dir    : %ls (items=%u)\n", cfg->vaultPinnedDir, vs.vaultPinnedCount);
    wprintf(L"Unpinned Archive    : %ls (items=%u)\n", cfg->vaultArchiveDir, vs.archiveCount);
    return 0;
}

static int CmdVaultBackup(const UnlockerConfig *cfg) {
    VaultStats st = {0};
    Vault_BackupOnly(cfg, &st);
    wprintf(L"Vault backup complete: newly_backed_up=%u (system=%u, vault=%u)\n",
        st.backedUpToVault, st.systemPinnedCount, st.vaultPinnedCount);
    return 0;
}

static int CmdVaultRestore(const UnlockerConfig *cfg) {
    VaultStats st = {0};
    Vault_RestoreBeforeServiceStart(cfg, &st);
    wprintf(L"Vault restore complete: restored_to_system=%u, backed_up=%u (system=%u, vault=%u)\n",
        st.restoredToSystem, st.backedUpToVault, st.systemPinnedCount, st.vaultPinnedCount);
    return 0;
}

static int CmdArchiveList(const UnlockerConfig *cfg) {
    VaultArchiveItem *items = NULL;
    uint32_t count = 0;
    if (!Vault_ListArchive(cfg, &items, &count)) {
        wprintf(L"ERROR: Failed to enumerate UnpinnedArchive.\n");
        return 1;
    }
    wprintf(L"=== UnpinnedArchive (%u items) ===\n", count);
    if (count == 0) {
        wprintf(L"(empty)\n");
        free(items);
        return 0;
    }
    for (uint32_t i = 0; i < count; i++) {
        SYSTEMTIME stUtc = {0}, stLoc = {0};
        FILETIME localFt = {0};
        WCHAR archDate[32] = L"<unknown>";
        if (FileTimeToLocalFileTime(&items[i].archivedTime, &localFt) &&
            FileTimeToSystemTime(&localFt, &stLoc)) {
            _snwprintf(archDate, 32, L"%04u-%02u-%02u %02u:%02u:%02u",
                stLoc.wYear, stLoc.wMonth, stLoc.wDay, stLoc.wHour, stLoc.wMinute, stLoc.wSecond);
            archDate[31] = L'\0';
        } else if (FileTimeToSystemTime(&items[i].archivedTime, &stUtc)) {
            _snwprintf(archDate, 32, L"%04u-%02u-%02u %02u:%02u:%02u",
                stUtc.wYear, stUtc.wMonth, stUtc.wDay, stUtc.wHour, stUtc.wMinute, stUtc.wSecond);
            archDate[31] = L'\0';
        }

        double kb = (double)items[i].totalBytes / 1024.0;
        const char *pinTs = items[i].pinTimestamp[0] ? items[i].pinTimestamp : "<legacy/none>";
        if (kb >= 1024.0) {
            wprintf(L"  %ls  archived=%ls  pin_ts=%hs  size=%.2f MiB\n",
                items[i].itemGuid, archDate, pinTs, kb / 1024.0);
        } else {
            wprintf(L"  %ls  archived=%ls  pin_ts=%hs  size=%.1f KiB\n",
                items[i].itemGuid, archDate, pinTs, kb);
        }
    }
    free(items);
    return 0;
}

static int CmdArchiveRestore(const UnlockerConfig *cfg, const WCHAR *target) {
    if (!target || !*target) {
        wprintf(L"Usage: cbdhsvc_ctl.exe archive-restore <{ITEM_GUID}|all>\n");
        return 1;
    }
    uint32_t restored = 0;
    if (!Vault_RestoreFromArchive(cfg, target, &restored)) {
        wprintf(L"ERROR: Failed to restore from UnpinnedArchive.\n");
        return 1;
    }
    if (restored == 0) {
        wprintf(L"No matching item found in UnpinnedArchive for '%ls'.\n", target);
        return 1;
    }
    wprintf(L"Restored %u item(s) from UnpinnedArchive into Vault and System Pinned.\n", restored);
    wprintf(L"Run 'cbdhsvc_ctl.exe restart-service' so Win + V loads the restored item(s).\n");
    return 0;
}

static int CmdLivePatch(const UnlockerConfig *cfg) {
    WCHAR svcName[128] = {0};
    DWORD pid = 0, state = 0;
    if (!FindUserCbdhService(svcName, 128, &pid, &state) || pid == 0) {
        wprintf(L"ERROR: Could not find a running cbdhsvc_<LUID> process.\n");
        return 1;
    }
    uintptr_t realBase = 0;
    if (!FindRemoteModuleInfo(pid, L"cbdhsvc.dll", &realBase, NULL)) {
        wprintf(L"ERROR: cbdhsvc.dll is not loaded in PID %lu.\n", pid);
        return 1;
    }

    WCHAR sysCbdh[MAX_UNLOCKER_PATH];
    PatchTargetRvas targets;
    if (!ResolveSystemCbdhsvcPath(sysCbdh, MAX_UNLOCKER_PATH) ||
        !Patcher_FindTargetsFromFile(sysCbdh, &targets)) {
        wprintf(L"ERROR: Failed to match signatures in System32\\cbdhsvc.dll.\n");
        return 1;
    }

    HANDLE hProc = OpenProcess(
        PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION,
        FALSE, pid
    );
    if (!hProc) {
        wprintf(L"ERROR: OpenProcess(%lu) failed (err=%lu).\n", pid, GetLastError());
        return 1;
    }

    PatchReport rep = {0};
    bool ok = Patcher_ApplyRemote(hProc, pid, realBase, &targets, cfg, &rep);
    CloseHandle(hProc);

    if (!ok) {
        wprintf(L"ERROR: Live patch incomplete (err=%lu).\n", rep.lastError);
        return 1;
    }

    Unlocker_Log(cfg, "CLI live-patch applied to PID %lu", pid);
    wprintf(L"Live patch applied successfully to %ls (PID %lu).\n", svcName, pid);
    return 0;
}

static int CmdRestartService(const UnlockerConfig *cfg) {
    WCHAR svcName[128] = {0};
    DWORD pid = 0, state = 0;
    if (!FindUserCbdhService(svcName, 128, &pid, &state)) {
        wprintf(L"ERROR: Could not find cbdhsvc_<LUID> service.\n");
        return 1;
    }
    DWORD err = 0;
    if (!StopAndRestartServiceWithVault(svcName, cfg, !IsProcessRunningAsSystem(), &err)) {
        wprintf(L"ERROR: Failed to restart %ls (err=%lu).\n", svcName, err);
        return 1;
    }
    wprintf(L"Restarted %ls cleanly with Vault pre-sync.\n", svcName);
    return 0;
}

static int CmdSelfHeal(const UnlockerConfig *cfg) {
    bool isSystem = IsProcessRunningAsSystem();
    WCHAR expectedModDll[MAX_UNLOCKER_PATH];
    if (!ResolveSiblingModDllPath(expectedModDll, MAX_UNLOCKER_PATH) ||
        GetFileAttributesW(expectedModDll) == INVALID_FILE_ATTRIBUTES) {
        LogSelfHealMsg(cfg, isSystem, "SelfHeal ERROR: Missing cbdhsvc_mod.dll next to cbdhsvc_ctl.exe");
        return 1;
    }

    WCHAR regRaw[MAX_UNLOCKER_PATH] = {0};
    WCHAR regExp[MAX_UNLOCKER_PATH] = {0};
    bool hasReg = ReadServiceDllReg(regRaw, MAX_UNLOCKER_PATH, regExp, MAX_UNLOCKER_PATH);
    bool needsRegFix = !hasReg || (_wcsicmp(regExp, expectedModDll) != 0);

    CbdhServiceInfo *svcs = NULL;
    DWORD svcCount = 0;
    EnumerateCbdhServices(&svcs, &svcCount);

    if (needsRegFix) {
        DWORD err = 0;
        if (!WriteServiceDllReg(expectedModDll, &err)) {
            LogSelfHealMsg(cfg, isSystem, "SelfHeal ERROR: Failed to restore ServiceDll registry (err=%lu)", err);
            free(svcs);
            return 1;
        }
        LogSelfHealMsg(
            cfg, isSystem,
            "SelfHeal: ServiceDll was reset (likely Windows Update). Restored registry; restarting %lu service instance(s).",
            (unsigned long)svcCount
        );

        bool anyRestarted = false;
        for (DWORD i = 0; i < svcCount; i++) {
            // In user context only restart our own session or all if single; as SYSTEM restart all active user sessions
            if (svcs[i].state == SERVICE_RUNNING || svcCount == 1) {
                DWORD rErr = 0;
                if (!StopAndRestartServiceWithVault(svcs[i].name, cfg, !isSystem, &rErr)) {
                    LogSelfHealMsg(cfg, isSystem, "SelfHeal WARNING: Failed to restart %ls (err=%lu)", svcs[i].name, rErr);
                } else {
                    anyRestarted = true;
                }
            }
        }
        if (!anyRestarted && !isSystem) {
            Vault_RestoreBeforeServiceStart(cfg, NULL);
        }
        free(svcs);
        return 0;
    }

    // ServiceDll already points to cbdhsvc_mod.dll; verify all running service instances
    bool anyRunning = false;
    for (DWORD i = 0; i < svcCount; i++) {
        if (svcs[i].state == SERVICE_RUNNING && svcs[i].pid != 0) {
            anyRunning = true;
            uintptr_t proxyBase = 0;
            if (!FindRemoteModuleInfo(svcs[i].pid, L"cbdhsvc_mod.dll", &proxyBase, NULL)) {
                DWORD rErr = 0;
                LogSelfHealMsg(
                    cfg, isSystem,
                    "SelfHeal: Running service %ls (PID %lu) lacks cbdhsvc_mod.dll; restarting.",
                    svcs[i].name, (unsigned long)svcs[i].pid
                );
                if (!StopAndRestartServiceWithVault(svcs[i].name, cfg, !isSystem, &rErr)) {
                    LogSelfHealMsg(cfg, isSystem, "SelfHeal WARNING: Failed to restart %ls (err=%lu)", svcs[i].name, rErr);
                }
            }
        }
    }

    if (!anyRunning && !isSystem) {
        // Ensure any Vault items are synced even before the service first starts
        Vault_RestoreBeforeServiceStart(cfg, NULL);
    }

    free(svcs);
    return 0;
}

static void PrintUsage(void) {
    wprintf(L"Usage: cbdhsvc_ctl.exe <command>\n"
            L"Commands:\n"
            L"  status                           Inspect active ServiceDll, live RAM limits, IAT hook, and Vault\n"
            L"  vault-backup                     Copy new/updated System Pinned items to Vault\n"
            L"  vault-restore                    Restore missing items from Vault to System Pinned\n"
            L"  archive-list                     List items stored in UnpinnedArchive\n"
            L"  archive-restore <{GUID}|all>     Restore archived item(s) back into Vault and System Pinned\n"
            L"  live-patch                       Patch running cbdhsvc_<LUID> process in-memory\n"
            L"  restart-service                  Stop cbdhsvc_<LUID>, restore Vault, and restart service\n"
            L"  self-heal                        Verify/repair ServiceDll registration after Windows Updates\n");
}

int main(void) {
    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return 1;

    UnlockerConfig cfg;
    Config_LoadEffective(&cfg);

    int rc = 0;
    if (argc < 2) {
        rc = CmdStatus(&cfg);
    } else if (_wcsicmp(argv[1], L"status") == 0) {
        rc = CmdStatus(&cfg);
    } else if (_wcsicmp(argv[1], L"vault-backup") == 0) {
        rc = CmdVaultBackup(&cfg);
    } else if (_wcsicmp(argv[1], L"vault-restore") == 0) {
        rc = CmdVaultRestore(&cfg);
    } else if (_wcsicmp(argv[1], L"archive-list") == 0) {
        rc = CmdArchiveList(&cfg);
    } else if (_wcsicmp(argv[1], L"archive-restore") == 0) {
        rc = CmdArchiveRestore(&cfg, (argc >= 3) ? argv[2] : NULL);
    } else if (_wcsicmp(argv[1], L"live-patch") == 0) {
        rc = CmdLivePatch(&cfg);
    } else if (_wcsicmp(argv[1], L"restart-service") == 0) {
        rc = CmdRestartService(&cfg);
    } else if (_wcsicmp(argv[1], L"self-heal") == 0) {
        rc = CmdSelfHeal(&cfg);
    } else {
        PrintUsage();
        rc = 1;
    }

    LocalFree(argv);
    return rc;
}
