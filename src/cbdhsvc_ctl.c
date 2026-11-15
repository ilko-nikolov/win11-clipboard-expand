#include "config.h"
#include "patcher.h"
#include "vault.h"
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <tlhelp32.h>
#include <wchar.h>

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
    DWORD byteSz = outChars * sizeof(WCHAR);
    LSTATUS st = RegQueryValueExW(hKey, L"ServiceDll", NULL, &type, (LPBYTE)outRaw, &byteSz);
    RegCloseKey(hKey);
    if (st != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) {
        return false;
    }
    outRaw[outChars - 1] = L'\0';
    ExpandEnvironmentStringsW(outRaw, outExpanded, expChars);
    outExpanded[expChars - 1] = L'\0';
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

static bool FindUserCbdhService(WCHAR *outName, size_t outNameChars, DWORD *outPid, DWORD *outState) {
    if (outName && outNameChars > 0) outName[0] = L'\0';
    if (outPid) *outPid = 0;
    if (outState) *outState = 0;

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

    bool found = false;
    resumeHandle = 0;
    if (EnumServicesStatusExW(
            hScm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
            buf, bytesNeeded, &bytesNeeded, &servicesReturned, &resumeHandle, NULL)) {
        const ENUM_SERVICE_STATUS_PROCESSW *svcs = (const ENUM_SERVICE_STATUS_PROCESSW *)buf;
        for (DWORD i = 0; i < servicesReturned; i++) {
            const WCHAR *name = svcs[i].lpServiceName;
            // Per-user instances are named "cbdhsvc_<LUID>"
            if (_wcsnicmp(name, L"cbdhsvc_", 8) == 0) {
                if (outName && outNameChars > 0) _snwprintf(outName, outNameChars, L"%ls", name);
                if (outPid) *outPid = svcs[i].ServiceStatusProcess.dwProcessId;
                if (outState) *outState = svcs[i].ServiceStatusProcess.dwCurrentState;
                found = true;
                if (svcs[i].ServiceStatusProcess.dwCurrentState == SERVICE_RUNNING) {
                    break;
                }
            }
        }
    }

    free(buf);
    CloseServiceHandle(hScm);
    return found;
}

static bool FindRemoteModuleBase(DWORD pid, const WCHAR *moduleName, uintptr_t *outBase) {
    if (!pid || !moduleName || !outBase) return false;
    *outBase = 0;

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (hSnap == INVALID_HANDLE_VALUE) return false;

    MODULEENTRY32W me;
    me.dwSize = sizeof(me);
    bool found = false;
    if (Module32FirstW(hSnap, &me)) {
        do {
            if (_wcsicmp(me.szModule, moduleName) == 0) {
                *outBase = (uintptr_t)me.modBaseAddr;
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

static bool IsProcessRunningAsSystem(void) {
    WCHAR user[128] = {0};
    DWORD n = 128;
    if (GetUserNameW(user, &n)) {
        return (_wcsicmp(user, L"SYSTEM") == 0);
    }
    return false;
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
        uintptr_t modModBase = 0, realBase = 0;
        bool hasProxy = FindRemoteModuleBase(svcPid, L"cbdhsvc_mod.dll", &modModBase);
        bool hasReal  = FindRemoteModuleBase(svcPid, L"cbdhsvc.dll", &realBase);
        wprintf(L"Proxy DLL Loaded    : %ls\n", hasProxy ? L"YES (cbdhsvc_mod.dll)" : L"NO");

        WCHAR sysCbdh[MAX_UNLOCKER_PATH];
        PatchTargetRvas targets;
        if (hasReal && ResolveSystemCbdhsvcPath(sysCbdh, MAX_UNLOCKER_PATH) &&
            Patcher_FindTargetsFromFile(sysCbdh, &targets)) {
            HANDLE hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, svcPid);
            if (hProc) {
                LiveLimitsStatus live;
                if (Patcher_InspectRemote(hProc, realBase, &targets, &live)) {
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
                    printf("OpenClipboard Retry : %u ms\n", cfg->openClipboardRetryMs);
                } else {
                    wprintf(L"Live Inspection     : Failed to inspect remote memory.\n");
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

static int CmdLivePatch(const UnlockerConfig *cfg) {
    WCHAR svcName[128] = {0};
    DWORD pid = 0, state = 0;
    if (!FindUserCbdhService(svcName, 128, &pid, &state) || pid == 0) {
        wprintf(L"ERROR: Could not find a running cbdhsvc_<LUID> process.\n");
        return 1;
    }
    uintptr_t realBase = 0;
    if (!FindRemoteModuleBase(pid, L"cbdhsvc.dll", &realBase)) {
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
    bool ok = Patcher_ApplyRemote(hProc, realBase, &targets, cfg, &rep);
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
        if (!isSystem) {
            Unlocker_Log(cfg, "SelfHeal ERROR: Missing cbdhsvc_mod.dll next to cbdhsvc_ctl.exe");
        }
        return 1;
    }

    WCHAR regRaw[MAX_UNLOCKER_PATH] = {0};
    WCHAR regExp[MAX_UNLOCKER_PATH] = {0};
    bool hasReg = ReadServiceDllReg(regRaw, MAX_UNLOCKER_PATH, regExp, MAX_UNLOCKER_PATH);
    bool needsRegFix = !hasReg || (_wcsicmp(regExp, expectedModDll) != 0);

    WCHAR svcName[128] = {0};
    DWORD pid = 0, state = 0;
    bool hasSvc = FindUserCbdhService(svcName, 128, &pid, &state);

    if (needsRegFix) {
        DWORD err = 0;
        if (!WriteServiceDllReg(expectedModDll, &err)) {
            if (!isSystem) {
                Unlocker_Log(cfg, "SelfHeal ERROR: Failed to restore ServiceDll registry (err=%lu)", err);
            }
            return 1;
        }
        if (!isSystem) {
            Unlocker_Log(cfg, "SelfHeal: ServiceDll was reset (likely Windows Update). Restored and restarting service.");
        }
        if (hasSvc) {
            StopAndRestartServiceWithVault(svcName, cfg, !isSystem, &err);
        } else if (!isSystem) {
            Vault_RestoreBeforeServiceStart(cfg, NULL);
        }
        return 0;
    }

    // ServiceDll already points to cbdhsvc_mod.dll; verify live service if running
    if (hasSvc && state == SERVICE_RUNNING && pid != 0) {
        uintptr_t proxyBase = 0;
        if (!FindRemoteModuleBase(pid, L"cbdhsvc_mod.dll", &proxyBase)) {
            DWORD err = 0;
            if (!isSystem) {
                Unlocker_Log(cfg, "SelfHeal: Running service lacks cbdhsvc_mod.dll; restarting.");
            }
            StopAndRestartServiceWithVault(svcName, cfg, !isSystem, &err);
        }
    } else if (!isSystem) {
        // Ensure any Vault items are synced even before the service first starts
        Vault_RestoreBeforeServiceStart(cfg, NULL);
    }

    return 0;
}

static void PrintUsage(void) {
    wprintf(L"Usage: cbdhsvc_ctl.exe <command>\n"
            L"Commands:\n"
            L"  status           Inspect active ServiceDll, live RAM limits, and Vault counts\n"
            L"  vault-backup     Copy new/updated System Pinned items to Vault\n"
            L"  vault-restore    Restore missing items from Vault to System Pinned\n"
            L"  live-patch       Patch running cbdhsvc_<LUID> process in-memory\n"
            L"  restart-service  Stop cbdhsvc_<LUID>, restore Vault, and restart service\n"
            L"  self-heal        Verify/repair ServiceDll registration after Windows Updates\n");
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
