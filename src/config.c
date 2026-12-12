#include "config.h"
#include <shlobj.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>

static SRWLOCK g_logLock = SRWLOCK_INIT;

static uint64_t ClampU64(uint64_t val, uint64_t minVal, uint64_t maxVal) {
    if (val < minVal) return minVal;
    if (val > maxVal) return maxVal;
    return val;
}

static uint32_t ClampU32(uint32_t val, uint32_t minVal, uint32_t maxVal) {
    if (val < minVal) return minVal;
    if (val > maxVal) return maxVal;
    return val;
}

bool Str_CopyW(WCHAR *dst, size_t dstChars, const WCHAR *src) {
    if (!dst || dstChars == 0) return false;
    if (!src) {
        dst[0] = L'\0';
        return false;
    }
    size_t len = wcslen(src);
    if (len >= dstChars) {
        wmemcpy(dst, src, dstChars - 1);
        dst[dstChars - 1] = L'\0';
        return false;
    }
    wmemcpy(dst, src, len + 1);
    return true;
}

bool Path_JoinW(WCHAR *dst, size_t dstChars, const WCHAR *base, const WCHAR *child) {
    if (!dst || dstChars == 0) return false;
    if (!base || !child) {
        dst[0] = L'\0';
        return false;
    }
    size_t baseLen = wcslen(base);
    bool baseHasSep = (baseLen > 0 && (base[baseLen - 1] == L'\\' || base[baseLen - 1] == L'/'));
    while (*child == L'\\' || *child == L'/') child++;
    size_t childLen = wcslen(child);
    size_t sepLen = (baseHasSep || baseLen == 0) ? 0 : 1;

    if (baseLen + sepLen + childLen >= dstChars) {
        dst[0] = L'\0';
        return false;
    }
    wmemcpy(dst, base, baseLen);
    if (sepLen) {
        dst[baseLen] = L'\\';
    }
    wmemcpy(dst + baseLen + sepLen, child, childLen + 1);
    return true;
}

bool Path_ParentDirW(WCHAR *dst, size_t dstChars, const WCHAR *path) {
    if (!dst || dstChars == 0 || !path) return false;
    size_t len = wcslen(path);
    while (len > 0 && (path[len - 1] == L'\\' || path[len - 1] == L'/')) {
        len--;
    }
    while (len > 0 && path[len - 1] != L'\\' && path[len - 1] != L'/') {
        len--;
    }
    if (len == 0) return false;
    while (len > 1 && (path[len - 1] == L'\\' || path[len - 1] == L'/')) {
        if (len == 3 && path[1] == L':') break; // Keep "C:\"
        len--;
    }
    if (len >= dstChars) return false;
    wmemcpy(dst, path, len);
    dst[len] = L'\0';
    return true;
}

bool Dir_CreateRecursiveW(const WCHAR *path) {
    if (!path || !*path) return false;
    DWORD attr = GetFileAttributesW(path);
    if (attr != INVALID_FILE_ATTRIBUTES) {
        return (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
    }

    WCHAR tmp[MAX_UNLOCKER_PATH];
    if (!Str_CopyW(tmp, MAX_UNLOCKER_PATH, path)) return false;
    size_t len = wcslen(tmp);

    for (size_t i = 0; i < len; i++) {
        if (tmp[i] == L'\\' || tmp[i] == L'/') {
            if (i == 0 || (i == 2 && tmp[1] == L':')) continue;
            if (i == 1 && tmp[0] == L'\\') continue;
            WCHAR saved = tmp[i];
            tmp[i] = L'\0';
            DWORD subAttr = GetFileAttributesW(tmp);
            if (subAttr == INVALID_FILE_ATTRIBUTES) {
                if (!CreateDirectoryW(tmp, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
                    return false;
                }
            }
            tmp[i] = saved;
        }
    }
    if (!CreateDirectoryW(tmp, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
        return false;
    }
    return true;
}

static bool ResolveLocalAppDataW(WCHAR *outDir, size_t outChars) {
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", outDir, (DWORD)outChars);
    if (n > 0 && n < outChars) {
        return true;
    }
    WCHAR shPath[MAX_PATH];
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_LOCAL_APPDATA | CSIDL_FLAG_CREATE, NULL, SHGFP_TYPE_CURRENT, shPath))) {
        return Str_CopyW(outDir, outChars, shPath);
    }
    return false;
}

bool Config_GetSystemLogPathW(WCHAR *outPath, size_t outChars) {
    if (!outPath || outChars == 0) return false;
    WCHAR progData[MAX_UNLOCKER_PATH];
    DWORD n = GetEnvironmentVariableW(L"ProgramData", progData, MAX_UNLOCKER_PATH);
    if (n == 0 || n >= MAX_UNLOCKER_PATH) {
        WCHAR shPath[MAX_PATH];
        if (!SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_COMMON_APPDATA | CSIDL_FLAG_CREATE, NULL, SHGFP_TYPE_CURRENT, shPath)) ||
            !Str_CopyW(progData, MAX_UNLOCKER_PATH, shPath)) {
            return false;
        }
    }
    WCHAR logDir[MAX_UNLOCKER_PATH];
    if (!Path_JoinW(logDir, MAX_UNLOCKER_PATH, progData, L"Win11ClipboardExpand")) {
        return false;
    }
    return Path_JoinW(outPath, outChars, logDir, L"selfheal.log");
}

#if ALLOW_REGISTRY_OVERRIDES
static bool ReadHkcuDword(HKEY hKey, const WCHAR *name, uint32_t *outVal) {
    DWORD val = 0;
    DWORD sz = sizeof(val);
    DWORD type = 0;
    if (RegQueryValueExW(hKey, name, NULL, &type, (LPBYTE)&val, &sz) == ERROR_SUCCESS &&
        type == REG_DWORD && sz == sizeof(DWORD)) {
        *outVal = (uint32_t)val;
        return true;
    }
    return false;
}

static bool ReadHkcuString(HKEY hKey, const WCHAR *name, WCHAR *outBuf, size_t outChars) {
    if (!outBuf || outChars < 2) return false;
    WCHAR raw[MAX_UNLOCKER_PATH];
    DWORD type = 0;
    DWORD byteSz = (DWORD)((MAX_UNLOCKER_PATH - 1) * sizeof(WCHAR));
    LSTATUS st = RegQueryValueExW(hKey, name, NULL, &type, (LPBYTE)raw, &byteSz);
    if (st != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ) || byteSz < sizeof(WCHAR)) {
        return false;
    }
    size_t rawChars = byteSz / sizeof(WCHAR);
    if (rawChars >= MAX_UNLOCKER_PATH) rawChars = MAX_UNLOCKER_PATH - 1;
    raw[rawChars] = L'\0';
    if (raw[0] == L'\0') return false;

    if (type == REG_EXPAND_SZ) {
        DWORD exp = ExpandEnvironmentStringsW(raw, outBuf, (DWORD)outChars);
        if (exp == 0 || exp > outChars) {
            outBuf[0] = L'\0';
            return false;
        }
        outBuf[outChars - 1] = L'\0';
        return outBuf[0] != L'\0';
    }
    return Str_CopyW(outBuf, outChars, raw) && outBuf[0] != L'\0';
}
#endif

static bool IsAbsoluteDrivePathW(const WCHAR *p) {
    return p && iswalpha(p[0]) && p[1] == L':';
}

void Config_LoadEffective(UnlockerConfig *cfg) {
    ZeroMemory(cfg, sizeof(*cfg));

    cfg->maxPinnedItems         = DEFAULT_MAX_PINNED_ITEMS;
    cfg->maxHistoryItems        = DEFAULT_MAX_HISTORY_ITEMS;
    cfg->maxItemSizeBytes       = (uint64_t)DEFAULT_MAX_ITEM_SIZE_MB * 1024ULL * 1024ULL;
    cfg->maxDiskItemSizeBytes   = (uint64_t)DEFAULT_MAX_DISK_ITEM_SIZE_MB * 1024ULL * 1024ULL;
    cfg->maxTotalSizeBytes      = (uint64_t)DEFAULT_MAX_TOTAL_SIZE_MB * 1024ULL * 1024ULL;
    cfg->persistUnpinnedHistory = (DEFAULT_PERSIST_UNPINNED_HISTORY != 0);
    cfg->archiveUnpinned        = (DEFAULT_ARCHIVE_UNPINNED != 0);
    cfg->maxArchiveItems        = DEFAULT_MAX_ARCHIVE_ITEMS;
    cfg->openClipboardRetryMs   = DEFAULT_OPEN_CLIPBOARD_RETRY_MS;

    WCHAR vaultSubpath[MAX_UNLOCKER_PATH];
    Str_CopyW(vaultSubpath, MAX_UNLOCKER_PATH, DEFAULT_VAULT_SUBPATH);

#if ALLOW_REGISTRY_OVERRIDES
    HKEY hKey = NULL;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, CLIPBOARD_REG_SUBKEY, 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        uint32_t tmp = 0;
        if (ReadHkcuDword(hKey, L"ModMaxPinnedItems", &tmp) && tmp > 0) {
            cfg->maxPinnedItems = tmp;
        }
        if (ReadHkcuDword(hKey, L"ModMaxHistoryItems", &tmp) && tmp > 0) {
            cfg->maxHistoryItems = tmp;
        }
        if (ReadHkcuDword(hKey, L"ModMaxItemSizeMB", &tmp) && tmp > 0) {
            cfg->maxItemSizeBytes = (uint64_t)tmp * 1024ULL * 1024ULL;
        }
        if (ReadHkcuDword(hKey, L"ModMaxDiskItemSizeMB", &tmp) && tmp > 0) {
            cfg->maxDiskItemSizeBytes = (uint64_t)tmp * 1024ULL * 1024ULL;
        }
        if (ReadHkcuDword(hKey, L"ModMaxTotalSizeMB", &tmp) && tmp > 0) {
            cfg->maxTotalSizeBytes = (uint64_t)tmp * 1024ULL * 1024ULL;
        }
        if (ReadHkcuDword(hKey, L"ModPersistUnpinnedHistory", &tmp)) {
            cfg->persistUnpinnedHistory = (tmp != 0);
        }
        if (ReadHkcuDword(hKey, L"ModArchiveUnpinned", &tmp)) {
            cfg->archiveUnpinned = (tmp != 0);
        }
        if (ReadHkcuDword(hKey, L"ModMaxArchiveItems", &tmp)) {
            cfg->maxArchiveItems = tmp;
        }
        if (ReadHkcuDword(hKey, L"ModOpenClipboardRetryMs", &tmp)) {
            cfg->openClipboardRetryMs = tmp;
        }
        WCHAR customVault[MAX_UNLOCKER_PATH];
        if (ReadHkcuString(hKey, L"ModVaultSubpath", customVault, MAX_UNLOCKER_PATH)) {
            if (wcsstr(customVault, L"..") == NULL) {
                Str_CopyW(vaultSubpath, MAX_UNLOCKER_PATH, customVault);
            }
        }
        RegCloseKey(hKey);
    }
#endif

    // Guard invariants so disk/total buffers never choke valid single items
    cfg->maxPinnedItems       = ClampU32(cfg->maxPinnedItems, 1U, 100000U);
    cfg->maxHistoryItems      = ClampU32(cfg->maxHistoryItems, 1U, 100000U);
    cfg->maxItemSizeBytes     = ClampU64(cfg->maxItemSizeBytes, 4ULL * 1024ULL * 1024ULL, 2048ULL * 1024ULL * 1024ULL);
    cfg->maxDiskItemSizeBytes = ClampU64(cfg->maxDiskItemSizeBytes, cfg->maxItemSizeBytes, 4096ULL * 1024ULL * 1024ULL);
    cfg->maxTotalSizeBytes    = ClampU64(cfg->maxTotalSizeBytes, cfg->maxItemSizeBytes, 8192ULL * 1024ULL * 1024ULL);
    cfg->openClipboardRetryMs = ClampU32(cfg->openClipboardRetryMs, 0U, 10000U);

    if (!ResolveLocalAppDataW(cfg->localAppDataDir, MAX_UNLOCKER_PATH)) {
        return;
    }

    Path_JoinW(cfg->systemPinnedDir, MAX_UNLOCKER_PATH, cfg->localAppDataDir, SYSTEM_PINNED_REL_PATH);

    if (IsAbsoluteDrivePathW(vaultSubpath)) {
        Str_CopyW(cfg->vaultPinnedDir, MAX_UNLOCKER_PATH, vaultSubpath);
    } else {
        Path_JoinW(cfg->vaultPinnedDir, MAX_UNLOCKER_PATH, cfg->localAppDataDir, vaultSubpath);
    }

    if (!Path_ParentDirW(cfg->vaultRootDir, MAX_UNLOCKER_PATH, cfg->vaultPinnedDir)) {
        Path_JoinW(cfg->vaultRootDir, MAX_UNLOCKER_PATH, cfg->localAppDataDir, L"ClipboardVault");
    }

    Path_JoinW(cfg->vaultArchiveDir, MAX_UNLOCKER_PATH, cfg->vaultRootDir, L"UnpinnedArchive");
    Path_JoinW(cfg->vaultLogPath, MAX_UNLOCKER_PATH, cfg->vaultRootDir, L"service.log");
}

typedef enum ConfigOverrideKind {
    OVR_UINT = 0,
    OVR_BOOL = 1,
    OVR_STR  = 2
} ConfigOverrideKind;

typedef struct ConfigOverrideSpec {
    const WCHAR       *cliKey;
    const WCHAR       *regName;
    ConfigOverrideKind kind;
    uint32_t           minVal;
    uint32_t           maxVal;
} ConfigOverrideSpec;

static const ConfigOverrideSpec kOverrideSpecs[] = {
    { L"max-pinned",       L"ModMaxPinnedItems",         OVR_UINT, 1U, 100000U },
    { L"max-history",      L"ModMaxHistoryItems",        OVR_UINT, 1U, 100000U },
    { L"max-item-mb",      L"ModMaxItemSizeMB",          OVR_UINT, 4U, 2048U   },
    { L"max-disk-mb",      L"ModMaxDiskItemSizeMB",      OVR_UINT, 4U, 4096U   },
    { L"max-total-mb",     L"ModMaxTotalSizeMB",         OVR_UINT, 4U, 8192U   },
    { L"persist-unpinned", L"ModPersistUnpinnedHistory", OVR_BOOL, 0U, 1U      },
    { L"archive-unpinned", L"ModArchiveUnpinned",        OVR_BOOL, 0U, 1U      },
    { L"max-archive",      L"ModMaxArchiveItems",        OVR_UINT, 0U, 10000U  },
    { L"open-retry-ms",    L"ModOpenClipboardRetryMs",   OVR_UINT, 0U, 10000U  },
    { L"vault-subpath",    L"ModVaultSubpath",           OVR_STR,  0U, 0U      }
};

static const ConfigOverrideSpec *FindOverrideSpec(const WCHAR *key) {
    if (!key || !*key) return NULL;
    for (size_t i = 0; i < sizeof(kOverrideSpecs) / sizeof(kOverrideSpecs[0]); i++) {
        if (_wcsicmp(kOverrideSpecs[i].cliKey, key) == 0 ||
            _wcsicmp(kOverrideSpecs[i].regName, key) == 0) {
            return &kOverrideSpecs[i];
        }
    }
    return NULL;
}

static bool ParseStrictU32W(const WCHAR *s, uint32_t *outVal) {
    if (!s || !*s || !outVal) return false;
    uint64_t acc = 0;
    for (const WCHAR *p = s; *p; p++) {
        if (*p < L'0' || *p > L'9') return false;
        acc = acc * 10ULL + (uint64_t)(*p - L'0');
        if (acc > 0xFFFFFFFFULL) return false;
    }
    *outVal = (uint32_t)acc;
    return true;
}

static bool ParseBoolW(const WCHAR *s, uint32_t *outVal) {
    if (!s || !*s || !outVal) return false;
    if (_wcsicmp(s, L"1") == 0 || _wcsicmp(s, L"true") == 0 || _wcsicmp(s, L"on") == 0 || _wcsicmp(s, L"yes") == 0) {
        *outVal = 1U;
        return true;
    }
    if (_wcsicmp(s, L"0") == 0 || _wcsicmp(s, L"false") == 0 || _wcsicmp(s, L"off") == 0 || _wcsicmp(s, L"no") == 0) {
        *outVal = 0U;
        return true;
    }
    return false;
}

bool Config_SetOverrideByKey(const WCHAR *key, const WCHAR *value, char *outErrMsg, size_t errChars) {
    if (outErrMsg && errChars > 0) outErrMsg[0] = '\0';
#if !ALLOW_REGISTRY_OVERRIDES
    (void)key; (void)value;
    if (outErrMsg && errChars > 0) {
        snprintf(outErrMsg, errChars, "Registry overrides are disabled in this build (ALLOW_REGISTRY_OVERRIDES=0).");
    }
    return false;
#else
    if (!key || !value) {
        if (outErrMsg && errChars > 0) snprintf(outErrMsg, errChars, "Missing config key or value.");
        return false;
    }
    const ConfigOverrideSpec *spec = FindOverrideSpec(key);
    if (!spec) {
        if (outErrMsg && errChars > 0) {
            snprintf(outErrMsg, errChars,
                "Unknown config key. Valid keys: max-pinned, max-history, max-item-mb, max-disk-mb, "
                "max-total-mb, persist-unpinned, archive-unpinned, max-archive, open-retry-ms, vault-subpath.");
        }
        return false;
    }

    DWORD dwordVal = 0;
    if (spec->kind == OVR_UINT) {
        uint32_t parsed = 0;
        if (!ParseStrictU32W(value, &parsed)) {
            if (outErrMsg && errChars > 0) snprintf(outErrMsg, errChars, "Expected a non-negative integer value.");
            return false;
        }
        if (parsed < spec->minVal || parsed > spec->maxVal) {
            if (outErrMsg && errChars > 0) {
                snprintf(outErrMsg, errChars, "Value out of allowed range (%u..%u).", spec->minVal, spec->maxVal);
            }
            return false;
        }
        dwordVal = (DWORD)parsed;
    } else if (spec->kind == OVR_BOOL) {
        uint32_t parsed = 0;
        if (!ParseBoolW(value, &parsed)) {
            if (outErrMsg && errChars > 0) snprintf(outErrMsg, errChars, "Expected boolean value (0/1/true/false/on/off).");
            return false;
        }
        dwordVal = (DWORD)parsed;
    } else if (spec->kind == OVR_STR) {
        if (!value[0] || wcslen(value) >= MAX_UNLOCKER_PATH - 1) {
            if (outErrMsg && errChars > 0) snprintf(outErrMsg, errChars, "Path value must be non-empty and shorter than %d chars.", MAX_UNLOCKER_PATH);
            return false;
        }
        if (wcsstr(value, L"..") != NULL) {
            if (outErrMsg && errChars > 0) snprintf(outErrMsg, errChars, "Path value cannot contain '..'.");
            return false;
        }
    }

    HKEY hKey = NULL;
    LSTATUS st = RegCreateKeyExW(
        HKEY_CURRENT_USER, CLIPBOARD_REG_SUBKEY, 0, NULL, 0, KEY_SET_VALUE, NULL, &hKey, NULL
    );
    if (st != ERROR_SUCCESS) {
        if (outErrMsg && errChars > 0) snprintf(outErrMsg, errChars, "Failed to open HKCU clipboard key (err=%ld).", (long)st);
        return false;
    }

    if (spec->kind == OVR_STR) {
        DWORD type = (wcschr(value, L'%') != NULL) ? REG_EXPAND_SZ : REG_SZ;
        DWORD byteSz = (DWORD)((wcslen(value) + 1) * sizeof(WCHAR));
        st = RegSetValueExW(hKey, spec->regName, 0, type, (const BYTE *)value, byteSz);
    } else {
        st = RegSetValueExW(hKey, spec->regName, 0, REG_DWORD, (const BYTE *)&dwordVal, sizeof(dwordVal));
    }
    RegCloseKey(hKey);

    if (st != ERROR_SUCCESS) {
        if (outErrMsg && errChars > 0) snprintf(outErrMsg, errChars, "Failed to write registry override (err=%ld).", (long)st);
        return false;
    }
    return true;
#endif
}

bool Config_ResetOverrideByKey(const WCHAR *keyOrAll, uint32_t *outDeletedCount, char *outErrMsg, size_t errChars) {
    if (outDeletedCount) *outDeletedCount = 0;
    if (outErrMsg && errChars > 0) outErrMsg[0] = '\0';

    bool resetAll = (!keyOrAll || !*keyOrAll || _wcsicmp(keyOrAll, L"all") == 0);
    const ConfigOverrideSpec *singleSpec = NULL;
    if (!resetAll) {
        singleSpec = FindOverrideSpec(keyOrAll);
        if (!singleSpec) {
            if (outErrMsg && errChars > 0) {
                snprintf(outErrMsg, errChars, "Unknown config key. Pass a valid key or 'all'.");
            }
            return false;
        }
    }

    HKEY hKey = NULL;
    LSTATUS st = RegOpenKeyExW(HKEY_CURRENT_USER, CLIPBOARD_REG_SUBKEY, 0, KEY_SET_VALUE, &hKey);
    if (st == ERROR_FILE_NOT_FOUND) {
        return true; // Nothing to delete
    }
    if (st != ERROR_SUCCESS) {
        if (outErrMsg && errChars > 0) snprintf(outErrMsg, errChars, "Failed to open HKCU clipboard key (err=%ld).", (long)st);
        return false;
    }

    uint32_t deleted = 0;
    if (resetAll) {
        for (size_t i = 0; i < sizeof(kOverrideSpecs) / sizeof(kOverrideSpecs[0]); i++) {
            LSTATUS delSt = RegDeleteValueW(hKey, kOverrideSpecs[i].regName);
            if (delSt == ERROR_SUCCESS) {
                deleted++;
            }
        }
    } else {
        LSTATUS delSt = RegDeleteValueW(hKey, singleSpec->regName);
        if (delSt == ERROR_SUCCESS) {
            deleted++;
        } else if (delSt != ERROR_FILE_NOT_FOUND) {
            RegCloseKey(hKey);
            if (outErrMsg && errChars > 0) snprintf(outErrMsg, errChars, "Failed to delete registry value (err=%ld).", (long)delSt);
            return false;
        }
    }

    RegCloseKey(hKey);
    if (outDeletedCount) *outDeletedCount = deleted;
    return true;
}

static HANDLE OpenLogFileWithDirRetry(const WCHAR *logPath) {
    const DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    HANDLE hFile = CreateFileW(
        logPath,
        FILE_APPEND_DATA | FILE_READ_ATTRIBUTES,
        share,
        NULL,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (hFile != INVALID_HANDLE_VALUE) {
        return hFile;
    }
    DWORD err = GetLastError();
    if (err == ERROR_PATH_NOT_FOUND || err == ERROR_FILE_NOT_FOUND) {
        WCHAR parent[MAX_UNLOCKER_PATH];
        if (Path_ParentDirW(parent, MAX_UNLOCKER_PATH, logPath) && Dir_CreateRecursiveW(parent)) {
            hFile = CreateFileW(
                logPath,
                FILE_APPEND_DATA | FILE_READ_ATTRIBUTES,
                share,
                NULL,
                OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                NULL
            );
        }
    }
    return hFile;
}

static void LogVToFile(const WCHAR *logPath, const char *fmt, va_list ap) {
    if (!logPath || !logPath[0] || !fmt) return;

    SYSTEMTIME st;
    GetLocalTime(&st);

    char line[1024];
    int prefixLen = snprintf(
        line, sizeof(line),
        "[%04u-%02u-%02u %02u:%02u:%02u.%03u pid=%lu] ",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
        GetCurrentProcessId()
    );
    if (prefixLen <= 0 || (size_t)prefixLen >= sizeof(line) - 4) {
        return;
    }

    size_t avail = sizeof(line) - (size_t)prefixLen - 2; // Reserve \r\n
    int msgLen = vsnprintf(line + prefixLen, avail, fmt, ap);
    size_t addLen = 0;
    if (msgLen < 0) {
        line[prefixLen + avail - 1] = '\0';
        addLen = strlen(line + prefixLen);
    } else if ((size_t)msgLen >= avail) {
        addLen = avail - 1;
    } else {
        addLen = (size_t)msgLen;
    }

    size_t total = (size_t)prefixLen + addLen;
    line[total++] = '\r';
    line[total++] = '\n';

    AcquireSRWLockExclusive(&g_logLock);

    HANDLE hFile = OpenLogFileWithDirRetry(logPath);
    if (hFile != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER size;
        if (GetFileSizeEx(hFile, &size) && size.QuadPart > 65536) {
            CloseHandle(hFile);
            hFile = INVALID_HANDLE_VALUE;

            WCHAR oldLog[MAX_UNLOCKER_PATH];
            size_t pathLen = wcslen(logPath);
            if (pathLen + 4 < MAX_UNLOCKER_PATH) {
                wmemcpy(oldLog, logPath, pathLen);
                wmemcpy(oldLog + pathLen, L".old", 5);
                MoveFileExW(logPath, oldLog, MOVEFILE_REPLACE_EXISTING);
            }
            hFile = OpenLogFileWithDirRetry(logPath);
        }

        if (hFile != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            WriteFile(hFile, line, (DWORD)total, &written, NULL);
            CloseHandle(hFile);
        }
    }

    ReleaseSRWLockExclusive(&g_logLock);
}

void Unlocker_LogToFile(const WCHAR *logPath, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    LogVToFile(logPath, fmt, ap);
    va_end(ap);
}

void Unlocker_Log(const UnlockerConfig *cfg, const char *fmt, ...) {
    if (!cfg || !cfg->vaultLogPath[0]) return;
    va_list ap;
    va_start(ap, fmt);
    LogVToFile(cfg->vaultLogPath, fmt, ap);
    va_end(ap);
}
