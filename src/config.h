#ifndef WIN11_CLIPBOARD_UNLOCKER_CONFIG_H
#define WIN11_CLIPBOARD_UNLOCKER_CONFIG_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdint.h>
#include <stdbool.h>

#define APP_STR_HELPER(x) #x
#define APP_STR(x) APP_STR_HELPER(x)
#ifdef APP_VERSION_RAW
#define APP_VERSION APP_STR(APP_VERSION_RAW)
#elif !defined(APP_VERSION)
#define APP_VERSION "1.1.1"
#endif

// ============================================================================
// Compile-time configuration flags
// Edit these constants before compiling, or pass overrides to build.ps1.
// ============================================================================

// Maximum number of pinned items in Win + V (Windows 11 default: 25)
#ifndef DEFAULT_MAX_PINNED_ITEMS
#define DEFAULT_MAX_PINNED_ITEMS 500U
#endif

// Maximum number of unpinned history items in Win + V (Windows 11 default: 25)
#ifndef DEFAULT_MAX_HISTORY_ITEMS
#define DEFAULT_MAX_HISTORY_ITEMS 500U
#endif

// Maximum size of a single clipboard item in MiB (Windows 11 default: 4 MiB).
// Uncompressed 2560x1440 BGRA screenshot = ~14.1 MiB; 4K (3840x2160) = ~31.6 MiB.
#ifndef DEFAULT_MAX_ITEM_SIZE_MB
#define DEFAULT_MAX_ITEM_SIZE_MB 128U
#endif

// Maximum size of a persisted item on disk in MiB (Windows 11 default: 10 MiB)
#ifndef DEFAULT_MAX_DISK_ITEM_SIZE_MB
#define DEFAULT_MAX_DISK_ITEM_SIZE_MB 256U
#endif

// Maximum total in-memory history buffer size in MiB (Windows 11 default: 5 MiB)
#ifndef DEFAULT_MAX_TOTAL_SIZE_MB
#define DEFAULT_MAX_TOTAL_SIZE_MB 512U
#endif

// Keep unpinned history across reboots (0 = Windows default clear on reboot, 1 = persist)
#ifndef DEFAULT_PERSIST_UNPINNED_HISTORY
#define DEFAULT_PERSIST_UNPINNED_HISTORY 0
#endif

// Move intentionally unpinned items into UnpinnedArchive instead of deleting from Vault (1 = yes)
#ifndef DEFAULT_ARCHIVE_UNPINNED
#define DEFAULT_ARCHIVE_UNPINNED 1
#endif

// Maximum number of folders retained in UnpinnedArchive (oldest pruned first)
#ifndef DEFAULT_MAX_ARCHIVE_ITEMS
#define DEFAULT_MAX_ARCHIVE_ITEMS 50U
#endif

// Relative subpath under %LOCALAPPDATA% (or an absolute path) for protected pinned backups
#ifndef DEFAULT_VAULT_SUBPATH
#define DEFAULT_VAULT_SUBPATH L"ClipboardVault\\Pinned"
#endif

// Max total wait (ms) retrying OpenClipboard inside ole32 when another listener holds the clipboard (0 = disabled)
#ifndef DEFAULT_OPEN_CLIPBOARD_RETRY_MS
#define DEFAULT_OPEN_CLIPBOARD_RETRY_MS 1000U
#endif

// Allow runtime overrides under HKCU\Software\Microsoft\Clipboard\Mod* (1 = yes, 0 = compile-time only)
#ifndef ALLOW_REGISTRY_OVERRIDES
#define ALLOW_REGISTRY_OVERRIDES 1
#endif

// Relative path from %LOCALAPPDATA% to Windows Clipboard pinned folder
#define SYSTEM_PINNED_REL_PATH L"Microsoft\\Windows\\Clipboard\\Pinned"
#define CLIPBOARD_REG_SUBKEY   L"Software\\Microsoft\\Clipboard"
#define SERVICE_PARAMS_REG_KEY L"SYSTEM\\CurrentControlSet\\Services\\cbdhsvc\\Parameters"
#define MAX_UNLOCKER_PATH      1024

typedef struct UnlockerConfig {
    uint32_t maxPinnedItems;
    uint32_t maxHistoryItems;
    uint64_t maxItemSizeBytes;
    uint64_t maxDiskItemSizeBytes;
    uint64_t maxTotalSizeBytes;
    bool     persistUnpinnedHistory;
    bool     archiveUnpinned;
    uint32_t maxArchiveItems;
    uint32_t openClipboardRetryMs;
    WCHAR    localAppDataDir[MAX_UNLOCKER_PATH];
    WCHAR    systemPinnedDir[MAX_UNLOCKER_PATH];
    WCHAR    vaultRootDir[MAX_UNLOCKER_PATH];
    WCHAR    vaultPinnedDir[MAX_UNLOCKER_PATH];
    WCHAR    vaultArchiveDir[MAX_UNLOCKER_PATH];
    WCHAR    vaultLogPath[MAX_UNLOCKER_PATH];
} UnlockerConfig;

// Loads compile-time defaults, resolves universal %LOCALAPPDATA% paths,
// and applies optional HKCU registry overrides if ALLOW_REGISTRY_OVERRIDES is 1.
void Config_LoadEffective(UnlockerConfig *cfg);

// Writes a validated runtime override to HKCU\Software\Microsoft\Clipboard\Mod*.
// Supported keys: max-pinned, max-history, max-item-mb, max-disk-mb, max-total-mb,
// persist-unpinned, archive-unpinned, max-archive, open-retry-ms, vault-subpath.
bool Config_SetOverrideByKey(const WCHAR *key, const WCHAR *value, char *outErrMsg, size_t errChars);

// Deletes a single HKCU override key (or "all") to revert back to compile-time defaults.
bool Config_ResetOverrideByKey(const WCHAR *keyOrAll, uint32_t *outDeletedCount, char *outErrMsg, size_t errChars);

// Resolves %ProgramData%\Win11ClipboardExpand\selfheal.log for SYSTEM-context logging.
bool Config_GetSystemLogPathW(WCHAR *outPath, size_t outChars);

// Copies src into dst (count in WCHARs), always null-terminating dst.
// Returns false if truncated or invalid arguments.
bool Str_CopyW(WCHAR *dst, size_t dstChars, const WCHAR *src);

// Safely joins two wide path segments into dst (count in WCHARs).
bool Path_JoinW(WCHAR *dst, size_t dstChars, const WCHAR *base, const WCHAR *child);

// Extracts parent directory of path into dst. Returns false if no separator is found.
bool Path_ParentDirW(WCHAR *dst, size_t dstChars, const WCHAR *path);

// Creates path and any missing parent directories.
bool Dir_CreateRecursiveW(const WCHAR *path);

// Appends a timestamped UTF-8 line to vaultLogPath (thread-safe, auto-rotates at 64 KiB).
void Unlocker_Log(const UnlockerConfig *cfg, const char *fmt, ...);

// Appends a timestamped UTF-8 line to an explicit log path (thread-safe, auto-rotates at 64 KiB).
void Unlocker_LogToFile(const WCHAR *logPath, const char *fmt, ...);

#endif
