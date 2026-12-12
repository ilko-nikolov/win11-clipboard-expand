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

static void PrintJsonStrA(const char *s) {
    putchar('"');
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            switch (*p) {
                case '"':  fputs("\\\"", stdout); break;
                case '\\': fputs("\\\\", stdout); break;
                case '\b': fputs("\\b", stdout);  break;
                case '\f': fputs("\\f", stdout);  break;
                case '\n': fputs("\\n", stdout);  break;
                case '\r': fputs("\\r", stdout);  break;
                case '\t': fputs("\\t", stdout);  break;
                default:
                    if (*p < 0x20) {
                        printf("\\u%04x", (unsigned int)*p);
                    } else {
                        putchar((int)*p);
                    }
                    break;
            }
        }
    }
    putchar('"');
}

static void PrintJsonStrW(const WCHAR *ws) {
    if (!ws || !*ws) {
        fputs("\"\"", stdout);
        return;
    }
    int need = WideCharToMultiByte(CP_UTF8, 0, ws, -1, NULL, 0, NULL, NULL);
    if (need <= 0) {
        fputs("\"\"", stdout);
        return;
    }
    char *u8 = (char *)malloc((size_t)need);
    if (!u8) {
        fputs("\"\"", stdout);
        return;
    }
    WideCharToMultiByte(CP_UTF8, 0, ws, -1, u8, need, NULL, NULL);
    PrintJsonStrA(u8);
    free(u8);
}

static void PrintErrorResult(bool asJson, const char *cmd, DWORD winErr, const char *msg) {
    bool adminRequired = (winErr == ERROR_ACCESS_DENIED);
    if (asJson) {
        printf("{\"ok\":false,\"command\":");
        PrintJsonStrA(cmd ? cmd : "");
        printf(",\"error\":");
        PrintJsonStrA(msg ? msg : "Operation failed");
        printf(",\"errorCode\":%lu,\"adminRequired\":%s}\n",
            (unsigned long)winErr, adminRequired ? "true" : "false");
    } else {
        if (winErr != 0) {
            printf("ERROR: %s (err=%lu%s)\n",
                msg ? msg : "Operation failed",
                (unsigned long)winErr,
                adminRequired ? ", Administrator privileges required" : "");
        } else {
            printf("ERROR: %s\n", msg ? msg : "Operation failed");
        }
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
            if (!ControlService(hSvc, SERVICE_CONTROL_STOP, &dummy)) {
                DWORD e = GetLastError();
                if (e != ERROR_SERVICE_NOT_ACTIVE && outErr) *outErr = e;
            }
            for (int i = 0; i < 60; i++) {
                Sleep(150);
                if (!QueryServiceStatusEx(hSvc, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &bytes)) break;
                if (ssp.dwCurrentState == SERVICE_STOPPED) break;
            }
        }
    }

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
    if (ssp.dwCurrentState != SERVICE_RUNNING && outErr && *outErr == 0) {
        *outErr = ERROR_SERVICE_REQUEST_TIMEOUT;
    }
    return (ssp.dwCurrentState == SERVICE_RUNNING);
}

static int CmdVersion(bool asJson) {
    if (asJson) {
        printf("{\"ok\":true,\"version\":");
        PrintJsonStrA(APP_VERSION);
        printf(",\"arch\":\"x64\",\"allowRegistryOverrides\":%s}\n",
            ALLOW_REGISTRY_OVERRIDES ? "true" : "false");
    } else {
        printf("Win11 Clipboard Expand v%s (x64)\n", APP_VERSION);
    }
    return 0;
}

static int CmdStatus(const UnlockerConfig *cfg, bool asJson) {
    WCHAR regRaw[MAX_UNLOCKER_PATH] = {0};
    WCHAR regExp[MAX_UNLOCKER_PATH] = {0};
    bool hasReg = ReadServiceDllReg(regRaw, MAX_UNLOCKER_PATH, regExp, MAX_UNLOCKER_PATH);

    WCHAR svcName[128] = {0};
    DWORD svcPid = 0, svcState = 0;
    bool hasSvc = FindUserCbdhService(svcName, 128, &svcPid, &svcState);
    const char *stateTextA = !hasSvc ? "NotFound" :
                             (svcState == SERVICE_RUNNING) ? "Running" :
                             (svcState == SERVICE_STOPPED) ? "Stopped" : "Transitioning";

    bool hasProxy = false, hasReal = false, hasOle32 = false;
    bool targetsFound = false, liveInspected = false;
    bool openClipChecked = false, openClipHooked = false;
    DWORD openProcErr = 0;
    PatchTargetRvas targets = {0};
    LiveLimitsStatus live = {0};

    if (hasSvc && svcPid != 0) {
        uintptr_t modModBase = 0, realBase = 0, ole32Base = 0;
        uint32_t modModSize = 0;
        hasProxy = FindRemoteModuleInfo(svcPid, L"cbdhsvc_mod.dll", &modModBase, &modModSize);
        hasReal  = FindRemoteModuleInfo(svcPid, L"cbdhsvc.dll", &realBase, NULL);
        hasOle32 = FindRemoteModuleInfo(svcPid, L"ole32.dll", &ole32Base, NULL);

        WCHAR sysCbdh[MAX_UNLOCKER_PATH];
        if (hasReal && ResolveSystemCbdhsvcPath(sysCbdh, MAX_UNLOCKER_PATH)) {
            targetsFound = Patcher_FindTargetsFromFile(sysCbdh, &targets);
        }

        if (targetsFound || (hasOle32 && hasProxy)) {
            HANDLE hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, svcPid);
            if (hProc) {
                if (targetsFound) {
                    liveInspected = Patcher_InspectRemote(hProc, realBase, &targets, &live);
                }
                if (hasOle32 && hasProxy) {
                    openClipChecked = Patcher_VerifyRemoteIatHook(
                        hProc, ole32Base, "OpenClipboard", modModBase, modModSize, &openClipHooked, NULL
                    );
                }
                CloseHandle(hProc);
            } else {
                openProcErr = GetLastError();
            }
        }
    }

    VaultStats vs = {0};
    Vault_GetCounts(cfg, &vs);

    const char *hookStatusStr = "NOT_HOOKED";
    if (openClipChecked) {
        hookStatusStr = openClipHooked ? "HOOKED" : "NOT_HOOKED";
    } else if (hasProxy && !hasOle32) {
        hookStatusStr = "OLE32_NOT_LOADED";
    } else if (hasProxy && openProcErr != 0) {
        hookStatusStr = "UNINSPECTABLE";
    }

    if (asJson) {
        printf("{\"ok\":true,\"version\":");
        PrintJsonStrA(APP_VERSION);
        printf(",\"registryServiceDll\":");
        PrintJsonStrW(hasReg ? regExp : L"");
        printf(",\"service\":{\"found\":%s,\"name\":", hasSvc ? "true" : "false");
        PrintJsonStrW(svcName);
        printf(",\"state\":");
        PrintJsonStrA(stateTextA);
        printf(",\"running\":%s,\"pid\":%lu}",
            (hasSvc && svcState == SERVICE_RUNNING) ? "true" : "false",
            (unsigned long)svcPid);
        printf(",\"proxyLoaded\":%s", hasProxy ? "true" : "false");
        printf(",\"targetDiscovery\":");
        PrintJsonStrA(!targetsFound ? "none" : (targets.resolvedViaVtable ? "vtable" : "text"));
        if (targetsFound) {
            printf(",\"offsets\":{\"disk\":%u,\"item\":%u,\"total\":%u,\"history\":%u,\"pinned\":%u}",
                targets.offMaxDiskSize, targets.offMaxItemSize, targets.offMaxTotalSize,
                targets.offMaxItemsCount, targets.offMaxPinnedCount);
        }
        printf(",\"liveLimits\":{\"inspected\":%s", liveInspected ? "true" : "false");
        if (openProcErr != 0) {
            printf(",\"inspectErrorCode\":%lu,\"adminRequired\":%s",
                (unsigned long)openProcErr, (openProcErr == ERROR_ACCESS_DENIED) ? "true" : "false");
        }
        if (liveInspected) {
            printf(",\"constructor\":");
            PrintJsonStrA(StateStr(live.ctorState));
            printf(",\"maxPinned\":{\"value\":%u,\"state\":", live.maxPinnedValue);
            PrintJsonStrA(StateStr(live.maxPinnedState));
            printf("},\"maxHistory\":{\"value\":%u,\"state\":", live.maxHistoryValue);
            PrintJsonStrA(StateStr(live.maxHistoryState));
            printf("},\"maxItemSizeBytes\":{\"value\":%llu,\"state\":", (unsigned long long)live.maxItemSizeValue);
            PrintJsonStrA(StateStr(live.maxItemSizeState));
            printf("},\"maxDiskItemSizeBytes\":{\"value\":%llu,\"state\":", (unsigned long long)live.maxDiskSizeValue);
            PrintJsonStrA(StateStr(live.maxDiskSizeState));
            printf("},\"maxTotalSizeBytes\":{\"value\":%llu,\"state\":", (unsigned long long)live.maxTotalSizeValue);
            PrintJsonStrA(StateStr(live.maxTotalSizeState));
            printf("},\"forceDiskPersist\":{\"value\":%s,\"state\":", live.forceDiskValue ? "true" : "false");
            PrintJsonStrA(StateStr(live.forceDiskState));
            printf("}");
        }
        printf("},\"openClipboardHook\":{\"status\":");
        PrintJsonStrA(hookStatusStr);
        printf(",\"hooked\":%s,\"configRetryMs\":%u}",
            openClipHooked ? "true" : "false", cfg->openClipboardRetryMs);
        printf(",\"vault\":{\"systemPinnedDir\":");
        PrintJsonStrW(cfg->systemPinnedDir);
        printf(",\"systemPinnedCount\":%u,\"vaultPinnedDir\":", vs.systemPinnedCount);
        PrintJsonStrW(cfg->vaultPinnedDir);
        printf(",\"vaultPinnedCount\":%u,\"archiveDir\":", vs.vaultPinnedCount);
        PrintJsonStrW(cfg->vaultArchiveDir);
        printf(",\"archiveCount\":%u}}\n", vs.archiveCount);
        return 0;
    }

    wprintf(L"=== Win11 Clipboard Expand v%hs Status ===\n", APP_VERSION);
    wprintf(L"Registry ServiceDll : %ls\n", hasReg ? regExp : L"<unreadable>");

    if (!hasSvc) {
        wprintf(L"Clipboard Service   : <not found for current session>\n");
    } else {
        wprintf(L"Clipboard Service   : %ls (State=%hs, PID=%lu)\n", svcName, stateTextA, svcPid);
    }

    if (hasSvc && svcPid != 0) {
        wprintf(L"Proxy DLL Loaded    : %ls\n", hasProxy ? L"YES (cbdhsvc_mod.dll)" : L"NO");
        if (liveInspected) {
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
        } else if (openProcErr != 0) {
            wprintf(L"Live Inspection     : OpenProcess failed (err=%lu%ls).\n",
                openProcErr, (openProcErr == ERROR_ACCESS_DENIED) ? L", run as Administrator or same user" : L"");
        }

        if (openClipChecked) {
            printf("OpenClipboard Hook  : %s (config retry=%u ms)\n",
                openClipHooked ? "HOOKED (ole32.dll IAT)" : "NOT HOOKED",
                cfg->openClipboardRetryMs);
        } else {
            printf("OpenClipboard Hook  : %s (config retry=%u ms)\n",
                hasProxy ? (hasOle32 ? "UNKNOWN" : "ole32.dll not loaded") : "NOT HOOKED",
                cfg->openClipboardRetryMs);
        }
    }

    wprintf(L"System Pinned Dir   : %ls (items=%u)\n", cfg->systemPinnedDir, vs.systemPinnedCount);
    wprintf(L"Vault Pinned Dir    : %ls (items=%u)\n", cfg->vaultPinnedDir, vs.vaultPinnedCount);
    wprintf(L"Unpinned Archive    : %ls (items=%u)\n", cfg->vaultArchiveDir, vs.archiveCount);
    return 0;
}

static void PrintConfigJsonBody(const UnlockerConfig *cfg) {
    printf("{\"maxPinned\":%u,\"maxHistory\":%u,\"maxItemMB\":%llu,\"maxDiskMB\":%llu,\"maxTotalMB\":%llu,"
           "\"persistUnpinned\":%s,\"archiveUnpinned\":%s,\"maxArchive\":%u,\"openRetryMs\":%u,"
           "\"allowRegistryOverrides\":%s,\"vaultPinnedDir\":",
        cfg->maxPinnedItems,
        cfg->maxHistoryItems,
        (unsigned long long)(cfg->maxItemSizeBytes / (1024ULL * 1024ULL)),
        (unsigned long long)(cfg->maxDiskItemSizeBytes / (1024ULL * 1024ULL)),
        (unsigned long long)(cfg->maxTotalSizeBytes / (1024ULL * 1024ULL)),
        cfg->persistUnpinnedHistory ? "true" : "false",
        cfg->archiveUnpinned ? "true" : "false",
        cfg->maxArchiveItems,
        cfg->openClipboardRetryMs,
        ALLOW_REGISTRY_OVERRIDES ? "true" : "false");
    PrintJsonStrW(cfg->vaultPinnedDir);
    printf(",\"vaultArchiveDir\":");
    PrintJsonStrW(cfg->vaultArchiveDir);
    printf(",\"vaultLogPath\":");
    PrintJsonStrW(cfg->vaultLogPath);
    putchar('}');
}

static int CmdConfig(int posArgc, WCHAR **posArgv, bool asJson) {
    const WCHAR *action = (posArgc >= 2) ? posArgv[1] : L"get";

    if (_wcsicmp(action, L"get") == 0) {
        UnlockerConfig cfg;
        Config_LoadEffective(&cfg);
        if (asJson) {
            printf("{\"ok\":true,\"config\":");
            PrintConfigJsonBody(&cfg);
            printf("}\n");
        } else {
            printf("=== Effective Configuration (v%s) ===\n", APP_VERSION);
            printf("max-pinned       : %u\n", cfg.maxPinnedItems);
            printf("max-history      : %u\n", cfg.maxHistoryItems);
            printf("max-item-mb      : %llu MiB\n", (unsigned long long)(cfg.maxItemSizeBytes / (1024ULL * 1024ULL)));
            printf("max-disk-mb      : %llu MiB\n", (unsigned long long)(cfg.maxDiskItemSizeBytes / (1024ULL * 1024ULL)));
            printf("max-total-mb     : %llu MiB\n", (unsigned long long)(cfg.maxTotalSizeBytes / (1024ULL * 1024ULL)));
            printf("persist-unpinned : %s\n", cfg.persistUnpinnedHistory ? "true" : "false");
            printf("archive-unpinned : %s\n", cfg.archiveUnpinned ? "true" : "false");
            printf("max-archive      : %u\n", cfg.maxArchiveItems);
            printf("open-retry-ms    : %u ms\n", cfg.openClipboardRetryMs);
            printf("registry-override: %s\n", ALLOW_REGISTRY_OVERRIDES ? "enabled" : "disabled");
            wprintf(L"vault-pinned-dir : %ls\n", cfg.vaultPinnedDir);
        }
        return 0;
    }

    if (_wcsicmp(action, L"set") == 0) {
        if (posArgc < 4) {
            PrintErrorResult(asJson, "config set", 0, "Usage: cbdhsvc_ctl.exe config set <key> <value>");
            return 1;
        }
        char errMsg[384] = {0};
        if (!Config_SetOverrideByKey(posArgv[2], posArgv[3], errMsg, sizeof(errMsg))) {
            PrintErrorResult(asJson, "config set", 0, errMsg);
            return 1;
        }
        UnlockerConfig cfg;
        Config_LoadEffective(&cfg);
        if (asJson) {
            printf("{\"ok\":true,\"restartRequired\":true,\"config\":");
            PrintConfigJsonBody(&cfg);
            printf("}\n");
        } else {
            wprintf(L"Updated '%ls' -> '%ls'.\n", posArgv[2], posArgv[3]);
            wprintf(L"Run 'cbdhsvc_ctl.exe restart-service' (or 'live-patch' for limits) to apply.\n");
        }
        return 0;
    }

    if (_wcsicmp(action, L"reset") == 0) {
        const WCHAR *target = (posArgc >= 3) ? posArgv[2] : L"all";
        uint32_t deleted = 0;
        char errMsg[384] = {0};
        if (!Config_ResetOverrideByKey(target, &deleted, errMsg, sizeof(errMsg))) {
            PrintErrorResult(asJson, "config reset", 0, errMsg);
            return 1;
        }
        UnlockerConfig cfg;
        Config_LoadEffective(&cfg);
        if (asJson) {
            printf("{\"ok\":true,\"deletedCount\":%u,\"restartRequired\":true,\"config\":", deleted);
            PrintConfigJsonBody(&cfg);
            printf("}\n");
        } else {
            wprintf(L"Reset %u registry override(s) for '%ls' back to compiled defaults.\n", deleted, target);
            wprintf(L"Run 'cbdhsvc_ctl.exe restart-service' to apply.\n");
        }
        return 0;
    }

    PrintErrorResult(asJson, "config", 0, "Unknown config subcommand. Use: config get | config set <key> <value> | config reset [<key>|all]");
    return 1;
}

static int CmdVaultBackup(const UnlockerConfig *cfg, bool asJson) {
    VaultStats st = {0};
    Vault_BackupOnly(cfg, &st);
    if (asJson) {
        printf("{\"ok\":true,\"backedUpToVault\":%u,\"systemPinnedCount\":%u,\"vaultPinnedCount\":%u}\n",
            st.backedUpToVault, st.systemPinnedCount, st.vaultPinnedCount);
    } else {
        wprintf(L"Vault backup complete: newly_backed_up=%u (system=%u, vault=%u)\n",
            st.backedUpToVault, st.systemPinnedCount, st.vaultPinnedCount);
    }
    return 0;
}

static int CmdVaultRestore(const UnlockerConfig *cfg, bool asJson) {
    VaultStats st = {0};
    Vault_RestoreBeforeServiceStart(cfg, &st);
    if (asJson) {
        printf("{\"ok\":true,\"restoredToSystem\":%u,\"backedUpToVault\":%u,\"systemPinnedCount\":%u,\"vaultPinnedCount\":%u}\n",
            st.restoredToSystem, st.backedUpToVault, st.systemPinnedCount, st.vaultPinnedCount);
    } else {
        wprintf(L"Vault restore complete: restored_to_system=%u, backed_up=%u (system=%u, vault=%u)\n",
            st.restoredToSystem, st.backedUpToVault, st.systemPinnedCount, st.vaultPinnedCount);
    }
    return 0;
}

static void FormatArchiveTimeA(const FILETIME *ft, char *outBuf, size_t outChars) {
    SYSTEMTIME stUtc = {0}, stLoc = {0};
    FILETIME localFt = {0};
    if (FileTimeToLocalFileTime(ft, &localFt) && FileTimeToSystemTime(&localFt, &stLoc)) {
        snprintf(outBuf, outChars, "%04u-%02u-%02u %02u:%02u:%02u",
            stLoc.wYear, stLoc.wMonth, stLoc.wDay, stLoc.wHour, stLoc.wMinute, stLoc.wSecond);
    } else if (FileTimeToSystemTime(ft, &stUtc)) {
        snprintf(outBuf, outChars, "%04u-%02u-%02u %02u:%02u:%02u",
            stUtc.wYear, stUtc.wMonth, stUtc.wDay, stUtc.wHour, stUtc.wMinute, stUtc.wSecond);
    } else {
        snprintf(outBuf, outChars, "<unknown>");
    }
}

static int CmdArchiveList(const UnlockerConfig *cfg, bool asJson) {
    VaultArchiveItem *items = NULL;
    uint32_t count = 0;
    if (!Vault_ListArchive(cfg, &items, &count)) {
        PrintErrorResult(asJson, "archive-list", GetLastError(), "Failed to enumerate UnpinnedArchive.");
        return 1;
    }

    if (asJson) {
        printf("{\"ok\":true,\"count\":%u,\"items\":[", count);
        for (uint32_t i = 0; i < count; i++) {
            char archDate[32];
            FormatArchiveTimeA(&items[i].archivedTime, archDate, sizeof(archDate));
            if (i > 0) putchar(',');
            printf("{\"containerGuid\":");
            PrintJsonStrW(items[i].containerGuid);
            printf(",\"itemGuid\":");
            PrintJsonStrW(items[i].itemGuid);
            printf(",\"archivedAt\":");
            PrintJsonStrA(archDate);
            printf(",\"pinTimestamp\":");
            PrintJsonStrA(items[i].pinTimestamp[0] ? items[i].pinTimestamp : "");
            printf(",\"bytes\":%llu}", (unsigned long long)items[i].totalBytes);
        }
        printf("]}\n");
        free(items);
        return 0;
    }

    wprintf(L"=== UnpinnedArchive (%u items) ===\n", count);
    if (count == 0) {
        wprintf(L"(empty)\n");
        free(items);
        return 0;
    }
    for (uint32_t i = 0; i < count; i++) {
        char archDate[32];
        FormatArchiveTimeA(&items[i].archivedTime, archDate, sizeof(archDate));
        double kb = (double)items[i].totalBytes / 1024.0;
        const char *pinTs = items[i].pinTimestamp[0] ? items[i].pinTimestamp : "<legacy/none>";
        if (kb >= 1024.0) {
            wprintf(L"  %ls  archived=%hs  pin_ts=%hs  size=%.2f MiB\n",
                items[i].itemGuid, archDate, pinTs, kb / 1024.0);
        } else {
            wprintf(L"  %ls  archived=%hs  pin_ts=%hs  size=%.1f KiB\n",
                items[i].itemGuid, archDate, pinTs, kb);
        }
    }
    free(items);
    return 0;
}

static int CmdArchiveRestore(const UnlockerConfig *cfg, const WCHAR *target, bool asJson) {
    if (!target || !*target) {
        PrintErrorResult(asJson, "archive-restore", 0, "Usage: cbdhsvc_ctl.exe archive-restore <{ITEM_GUID}|all>");
        return 1;
    }
    uint32_t restored = 0;
    if (!Vault_RestoreFromArchive(cfg, target, &restored)) {
        PrintErrorResult(asJson, "archive-restore", GetLastError(), "Failed to restore from UnpinnedArchive.");
        return 1;
    }
    if (restored == 0) {
        PrintErrorResult(asJson, "archive-restore", ERROR_NOT_FOUND, "No matching item found in UnpinnedArchive.");
        return 1;
    }
    if (asJson) {
        printf("{\"ok\":true,\"restored\":%u,\"restartRequired\":true}\n", restored);
    } else {
        wprintf(L"Restored %u item(s) from UnpinnedArchive into Vault and System Pinned.\n", restored);
        wprintf(L"Run 'cbdhsvc_ctl.exe restart-service' so Win + V loads the restored item(s).\n");
    }
    return 0;
}

static int CmdLivePatch(const UnlockerConfig *cfg, bool asJson) {
    WCHAR svcName[128] = {0};
    DWORD pid = 0, state = 0;
    if (!FindUserCbdhService(svcName, 128, &pid, &state) || pid == 0) {
        PrintErrorResult(asJson, "live-patch", ERROR_SERVICE_NOT_ACTIVE, "Could not find a running cbdhsvc_<LUID> process.");
        return 1;
    }
    uintptr_t realBase = 0;
    if (!FindRemoteModuleInfo(pid, L"cbdhsvc.dll", &realBase, NULL)) {
        PrintErrorResult(asJson, "live-patch", ERROR_MOD_NOT_FOUND, "cbdhsvc.dll is not loaded in target process.");
        return 1;
    }

    WCHAR sysCbdh[MAX_UNLOCKER_PATH];
    PatchTargetRvas targets;
    if (!ResolveSystemCbdhsvcPath(sysCbdh, MAX_UNLOCKER_PATH) ||
        !Patcher_FindTargetsFromFile(sysCbdh, &targets)) {
        PrintErrorResult(asJson, "live-patch", ERROR_NOT_FOUND, "Failed to match signatures in System32\\cbdhsvc.dll.");
        return 1;
    }

    HANDLE hProc = OpenProcess(
        PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION,
        FALSE, pid
    );
    if (!hProc) {
        PrintErrorResult(asJson, "live-patch", GetLastError(), "OpenProcess failed for cbdhsvc host.");
        return 1;
    }

    PatchReport rep = {0};
    bool ok = Patcher_ApplyRemote(hProc, pid, realBase, &targets, cfg, &rep);
    CloseHandle(hProc);

    if (!ok) {
        PrintErrorResult(asJson, "live-patch", rep.lastError, "Live patch incomplete.");
        return 1;
    }

    Unlocker_Log(cfg, "CLI live-patch applied to PID %lu", pid);
    if (asJson) {
        printf("{\"ok\":true,\"service\":");
        PrintJsonStrW(svcName);
        printf(",\"pid\":%lu}\n", (unsigned long)pid);
    } else {
        wprintf(L"Live patch applied successfully to %ls (PID %lu).\n", svcName, pid);
    }
    return 0;
}

static int CmdRestartService(const UnlockerConfig *cfg, bool asJson) {
    WCHAR svcName[128] = {0};
    DWORD pid = 0, state = 0;
    if (!FindUserCbdhService(svcName, 128, &pid, &state)) {
        PrintErrorResult(asJson, "restart-service", ERROR_SERVICE_DOES_NOT_EXIST, "Could not find cbdhsvc_<LUID> service.");
        return 1;
    }
    DWORD err = 0;
    if (!StopAndRestartServiceWithVault(svcName, cfg, !IsProcessRunningAsSystem(), &err)) {
        PrintErrorResult(asJson, "restart-service", err, "Failed to restart cbdhsvc service.");
        return 1;
    }
    if (asJson) {
        printf("{\"ok\":true,\"service\":");
        PrintJsonStrW(svcName);
        printf("}\n");
    } else {
        wprintf(L"Restarted %ls cleanly with Vault pre-sync.\n", svcName);
    }
    return 0;
}

static int CmdSelfHeal(const UnlockerConfig *cfg, bool asJson) {
    bool isSystem = IsProcessRunningAsSystem();
    WCHAR expectedModDll[MAX_UNLOCKER_PATH];
    if (!ResolveSiblingModDllPath(expectedModDll, MAX_UNLOCKER_PATH) ||
        GetFileAttributesW(expectedModDll) == INVALID_FILE_ATTRIBUTES) {
        LogSelfHealMsg(cfg, isSystem, "SelfHeal ERROR: Missing cbdhsvc_mod.dll next to cbdhsvc_ctl.exe");
        if (asJson) PrintErrorResult(true, "self-heal", ERROR_FILE_NOT_FOUND, "Missing cbdhsvc_mod.dll next to cbdhsvc_ctl.exe.");
        return 1;
    }

    WCHAR regRaw[MAX_UNLOCKER_PATH] = {0};
    WCHAR regExp[MAX_UNLOCKER_PATH] = {0};
    bool hasReg = ReadServiceDllReg(regRaw, MAX_UNLOCKER_PATH, regExp, MAX_UNLOCKER_PATH);
    bool needsRegFix = !hasReg || (_wcsicmp(regExp, expectedModDll) != 0);

    CbdhServiceInfo *svcs = NULL;
    DWORD svcCount = 0;
    EnumerateCbdhServices(&svcs, &svcCount);

    uint32_t restartedCount = 0;
    bool regRepaired = false;

    if (needsRegFix) {
        DWORD err = 0;
        if (!WriteServiceDllReg(expectedModDll, &err)) {
            LogSelfHealMsg(cfg, isSystem, "SelfHeal ERROR: Failed to restore ServiceDll registry (err=%lu)", err);
            if (asJson) PrintErrorResult(true, "self-heal", err, "Failed to restore ServiceDll registry.");
            free(svcs);
            return 1;
        }
        regRepaired = true;
        LogSelfHealMsg(
            cfg, isSystem,
            "SelfHeal: ServiceDll was reset (likely Windows Update). Restored registry; restarting %lu service instance(s).",
            (unsigned long)svcCount
        );

        for (DWORD i = 0; i < svcCount; i++) {
            if (svcs[i].state == SERVICE_RUNNING || svcCount == 1) {
                DWORD rErr = 0;
                if (!StopAndRestartServiceWithVault(svcs[i].name, cfg, !isSystem, &rErr)) {
                    LogSelfHealMsg(cfg, isSystem, "SelfHeal WARNING: Failed to restart %ls (err=%lu)", svcs[i].name, rErr);
                } else {
                    restartedCount++;
                }
            }
        }
        if (restartedCount == 0 && !isSystem) {
            Vault_RestoreBeforeServiceStart(cfg, NULL);
        }
        free(svcs);
        if (asJson) {
            printf("{\"ok\":true,\"registryRepaired\":true,\"restartedServices\":%u}\n", restartedCount);
        }
        return 0;
    }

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
                } else {
                    restartedCount++;
                }
            }
        }
    }

    if (!anyRunning && !isSystem) {
        Vault_RestoreBeforeServiceStart(cfg, NULL);
    }

    free(svcs);
    if (asJson) {
        printf("{\"ok\":true,\"registryRepaired\":%s,\"restartedServices\":%u}\n",
            regRepaired ? "true" : "false", restartedCount);
    }
    return 0;
}

static void PrintUsage(void) {
    wprintf(L"Win11 Clipboard Expand CLI v%hs\n"
            L"Usage: cbdhsvc_ctl.exe <command> [args] [--json]\n\n"
            L"Commands:\n"
            L"  status                           Inspect ServiceDll, live RAM limits, ole32 IAT hook, and Vault\n"
            L"  config get                       Show effective settings (compiled defaults + HKCU overrides)\n"
            L"  config set <key> <value>         Write a validated HKCU runtime override\n"
            L"  config reset [<key>|all]         Remove HKCU override(s) to restore compiled defaults\n"
            L"  vault-backup                     Copy new/updated System Pinned items to Vault\n"
            L"  vault-restore                    Restore missing/incomplete items from Vault to System Pinned\n"
            L"  archive-list                     List items stored in UnpinnedArchive\n"
            L"  archive-restore <{GUID}|all>     Restore archived item(s) back into Vault and System Pinned\n"
            L"  live-patch                       Patch running cbdhsvc_<LUID> process in-memory\n"
            L"  restart-service                  Stop cbdhsvc_<LUID>, restore Vault, and restart service\n"
            L"  self-heal                        Verify/repair ServiceDll registration after Windows Updates\n"
            L"  --version, -v                    Print version information\n"
            L"  --help, -h                       Show this help message\n\n"
            L"Options:\n"
            L"  --json                           Emit machine-readable JSON output\n\n"
            L"Config keys (for 'config set' / 'config reset'):\n"
            L"  max-pinned (1..100000), max-history (1..100000), max-item-mb (4..2048),\n"
            L"  max-disk-mb (4..4096), max-total-mb (4..8192), persist-unpinned (0|1|true|false),\n"
            L"  archive-unpinned (0|1|true|false), max-archive (0..10000), open-retry-ms (0..10000),\n"
            L"  vault-subpath (<relative-or-absolute-path>)\n", APP_VERSION);
}

int main(void) {
    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return 1;

    bool asJson = false;
    WCHAR *posArgv[16] = {0};
    int posArgc = 0;

    for (int i = 1; i < argc; i++) {
        if (_wcsicmp(argv[i], L"--json") == 0) {
            asJson = true;
        } else if (posArgc < 16) {
            posArgv[posArgc++] = argv[i];
        }
    }

    int rc = 0;
    if (posArgc == 0) {
        UnlockerConfig cfg;
        Config_LoadEffective(&cfg);
        rc = CmdStatus(&cfg, asJson);
    } else if (_wcsicmp(posArgv[0], L"--help") == 0 ||
               _wcsicmp(posArgv[0], L"-h") == 0 ||
               _wcsicmp(posArgv[0], L"help") == 0 ||
               _wcsicmp(posArgv[0], L"/?") == 0) {
        PrintUsage();
        rc = 0;
    } else if (_wcsicmp(posArgv[0], L"--version") == 0 ||
               _wcsicmp(posArgv[0], L"-v") == 0 ||
               _wcsicmp(posArgv[0], L"version") == 0) {
        rc = CmdVersion(asJson);
    } else if (_wcsicmp(posArgv[0], L"config") == 0) {
        rc = CmdConfig(posArgc, posArgv, asJson);
    } else {
        UnlockerConfig cfg;
        Config_LoadEffective(&cfg);

        if (_wcsicmp(posArgv[0], L"status") == 0) {
            rc = CmdStatus(&cfg, asJson);
        } else if (_wcsicmp(posArgv[0], L"vault-backup") == 0) {
            rc = CmdVaultBackup(&cfg, asJson);
        } else if (_wcsicmp(posArgv[0], L"vault-restore") == 0) {
            rc = CmdVaultRestore(&cfg, asJson);
        } else if (_wcsicmp(posArgv[0], L"archive-list") == 0) {
            rc = CmdArchiveList(&cfg, asJson);
        } else if (_wcsicmp(posArgv[0], L"archive-restore") == 0) {
            rc = CmdArchiveRestore(&cfg, (posArgc >= 2) ? posArgv[1] : NULL, asJson);
        } else if (_wcsicmp(posArgv[0], L"live-patch") == 0) {
            rc = CmdLivePatch(&cfg, asJson);
        } else if (_wcsicmp(posArgv[0], L"restart-service") == 0) {
            rc = CmdRestartService(&cfg, asJson);
        } else if (_wcsicmp(posArgv[0], L"self-heal") == 0) {
            rc = CmdSelfHeal(&cfg, asJson);
        } else {
            if (asJson) {
                PrintErrorResult(true, "cli", 0, "Unknown command. Run 'cbdhsvc_ctl.exe --help' for usage.");
            } else {
                PrintUsage();
            }
            rc = 1;
        }
    }

    LocalFree(argv);
    return rc;
}
