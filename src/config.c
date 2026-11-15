#include "config.h"
#include <shlobj.h>
#include <stdarg.h>
#include <stdio.h>
#include <wchar.h>
#include <wctype.h>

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

bool Path_JoinW(WCHAR *dst, size_t dstChars, const WCHAR *base, const WCHAR *child) {
    if (!dst || dstChars == 0 || !base || !child) return false;
    size_t baseLen = wcslen(base);
    bool baseHasSep = (baseLen > 0 && (base[baseLen - 1] == L'\\' || base[baseLen - 1] == L'/'));
    while (*child == L'\\' || *child == L'/') child++;

    int written;
    if (baseHasSep || baseLen == 0) {
        written = _snwprintf(dst, dstChars, L"%ls%ls", base, child);
    } else {
        written = _snwprintf(dst, dstChars, L"%ls\\%ls", base, child);
    }
    return written >= 0 && (size_t)written < dstChars;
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
    size_t len = wcslen(path);
    if (len >= MAX_UNLOCKER_PATH) return false;
    wmemcpy(tmp, path, len + 1);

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
        int written = _snwprintf(outDir, outChars, L"%ls", shPath);
        return written >= 0 && (size_t)written < outChars;
    }
    return false;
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
    DWORD type = 0;
    DWORD byteSz = (DWORD)(outChars * sizeof(WCHAR));
    LSTATUS st = RegQueryValueExW(hKey, name, NULL, &type, (LPBYTE)outBuf, &byteSz);
    if (st == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ) && byteSz >= sizeof(WCHAR)) {
        outBuf[outChars - 1] = L'\0';
        return outBuf[0] != L'\0';
    }
    return false;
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
    _snwprintf(vaultSubpath, MAX_UNLOCKER_PATH, L"%ls", DEFAULT_VAULT_SUBPATH);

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
                _snwprintf(vaultSubpath, MAX_UNLOCKER_PATH, L"%ls", customVault);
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
        _snwprintf(cfg->vaultPinnedDir, MAX_UNLOCKER_PATH, L"%ls", vaultSubpath);
    } else {
        Path_JoinW(cfg->vaultPinnedDir, MAX_UNLOCKER_PATH, cfg->localAppDataDir, vaultSubpath);
    }

    if (!Path_ParentDirW(cfg->vaultRootDir, MAX_UNLOCKER_PATH, cfg->vaultPinnedDir)) {
        Path_JoinW(cfg->vaultRootDir, MAX_UNLOCKER_PATH, cfg->localAppDataDir, L"ClipboardVault");
    }

    Path_JoinW(cfg->vaultArchiveDir, MAX_UNLOCKER_PATH, cfg->vaultRootDir, L"UnpinnedArchive");
    Path_JoinW(cfg->vaultLogPath, MAX_UNLOCKER_PATH, cfg->vaultRootDir, L"service.log");
}

void Unlocker_Log(const UnlockerConfig *cfg, const char *fmt, ...) {
    if (!cfg || !cfg->vaultLogPath[0]) return;
    Dir_CreateRecursiveW(cfg->vaultRootDir);

    HANDLE hFile = CreateFileW(
        cfg->vaultLogPath,
        FILE_APPEND_DATA | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (hFile == INVALID_HANDLE_VALUE) return;

    LARGE_INTEGER size;
    if (GetFileSizeEx(hFile, &size) && size.QuadPart > 65536) {
        CloseHandle(hFile);
        WCHAR oldLog[MAX_UNLOCKER_PATH];
        _snwprintf(oldLog, MAX_UNLOCKER_PATH, L"%ls.old", cfg->vaultLogPath);
        MoveFileExW(cfg->vaultLogPath, oldLog, MOVEFILE_REPLACE_EXISTING);
        hFile = CreateFileW(
            cfg->vaultLogPath,
            FILE_APPEND_DATA,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            NULL,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            NULL
        );
        if (hFile == INVALID_HANDLE_VALUE) return;
    }

    SYSTEMTIME st;
    GetLocalTime(&st);

    char line[1024];
    int prefixLen = _snprintf(
        line, sizeof(line),
        "[%04u-%02u-%02u %02u:%02u:%02u.%03u pid=%lu] ",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
        GetCurrentProcessId()
    );
    if (prefixLen > 0 && (size_t)prefixLen < sizeof(line) - 4) {
        va_list ap;
        va_start(ap, fmt);
        int msgLen = _vsnprintf(line + prefixLen, sizeof(line) - (size_t)prefixLen - 3, fmt, ap);
        va_end(ap);
        size_t total = (msgLen > 0) ? (size_t)prefixLen + (size_t)msgLen : (size_t)prefixLen;
        if (total > sizeof(line) - 3) total = sizeof(line) - 3;
        line[total++] = '\r';
        line[total++] = '\n';
        DWORD written = 0;
        WriteFile(hFile, line, (DWORD)total, &written, NULL);
    }
    CloseHandle(hFile);
}
