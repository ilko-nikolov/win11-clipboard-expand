#include "vault.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static bool IsDotDir(const WCHAR *name) {
    return (wcscmp(name, L".") == 0 || wcscmp(name, L"..") == 0);
}

static bool IsValidGuidFolderName(const WCHAR *name) {
    // Windows Clipboard container and item folder names are braced GUIDs: {XXXXXXXX-...}
    if (!name || name[0] != L'{') return false;
    size_t len = wcslen(name);
    return (len >= 38 && len < 64 && name[len - 1] == L'}');
}

static bool DirExistsW(const WCHAR *path) {
    DWORD a = GetFileAttributesW(path);
    return (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) != 0);
}

static bool FileExistsW(const WCHAR *path) {
    DWORD a = GetFileAttributesW(path);
    return (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) == 0);
}

static bool GetPathTimestampsW(const WCHAR *path, bool isDir, FILETIME *c, FILETIME *a, FILETIME *w) {
    DWORD flags = isDir ? FILE_FLAG_BACKUP_SEMANTICS : FILE_ATTRIBUTE_NORMAL;
    HANDLE h = CreateFileW(
        path,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        flags,
        NULL
    );
    if (h == INVALID_HANDLE_VALUE) return false;
    BOOL ok = GetFileTime(h, c, a, w);
    CloseHandle(h);
    return ok != FALSE;
}

static bool SetPathTimestampsW(const WCHAR *path, bool isDir, const FILETIME *c, const FILETIME *a, const FILETIME *w) {
    DWORD flags = isDir ? FILE_FLAG_BACKUP_SEMANTICS : FILE_ATTRIBUTE_NORMAL;
    HANDLE h = CreateFileW(
        path,
        FILE_WRITE_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        flags,
        NULL
    );
    if (h == INVALID_HANDLE_VALUE) return false;
    BOOL ok = SetFileTime(h, c, a, w);
    CloseHandle(h);
    return ok != FALSE;
}

static void ClearReadOnlyIfPresentW(const WCHAR *path) {
    DWORD attr = GetFileAttributesW(path);
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_READONLY)) {
        SetFileAttributesW(path, attr & ~FILE_ATTRIBUTE_READONLY);
    }
}

static bool DeleteDirectoryRecursiveW(const WCHAR *dirPath) {
    WCHAR pattern[MAX_UNLOCKER_PATH];
    if (!Path_JoinW(pattern, MAX_UNLOCKER_PATH, dirPath, L"*")) return false;

    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(pattern, &fd);
    if (hFind == INVALID_HANDLE_VALUE) {
        ClearReadOnlyIfPresentW(dirPath);
        return RemoveDirectoryW(dirPath) != FALSE;
    }

    do {
        if (IsDotDir(fd.cFileName)) continue;
        WCHAR child[MAX_UNLOCKER_PATH];
        if (!Path_JoinW(child, MAX_UNLOCKER_PATH, dirPath, fd.cFileName)) continue;

        if (fd.dwFileAttributes & FILE_ATTRIBUTE_READONLY) {
            SetFileAttributesW(child, fd.dwFileAttributes & ~FILE_ATTRIBUTE_READONLY);
        }
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            DeleteDirectoryRecursiveW(child);
        } else {
            DeleteFileW(child);
        }
    } while (FindNextFileW(hFind, &fd));

    FindClose(hFind);
    ClearReadOnlyIfPresentW(dirPath);
    return RemoveDirectoryW(dirPath) != FALSE;
}

static bool CopyDirectoryPreserveTimesW(const WCHAR *srcDir, const WCHAR *dstDir, bool *outSharingRetry) {
    FILETIME dirC, dirA, dirW;
    bool hasDirTimes = GetPathTimestampsW(srcDir, true, &dirC, &dirA, &dirW);

    if (!Dir_CreateRecursiveW(dstDir)) {
        return false;
    }

    WCHAR pattern[MAX_UNLOCKER_PATH];
    if (!Path_JoinW(pattern, MAX_UNLOCKER_PATH, srcDir, L"*")) return false;

    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(pattern, &fd);
    if (hFind == INVALID_HANDLE_VALUE) {
        return false;
    }

    bool allOk = true;
    do {
        if (IsDotDir(fd.cFileName)) continue;

        WCHAR srcChild[MAX_UNLOCKER_PATH];
        WCHAR dstChild[MAX_UNLOCKER_PATH];
        if (!Path_JoinW(srcChild, MAX_UNLOCKER_PATH, srcDir, fd.cFileName) ||
            !Path_JoinW(dstChild, MAX_UNLOCKER_PATH, dstDir, fd.cFileName)) {
            allOk = false;
            continue;
        }

        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (!CopyDirectoryPreserveTimesW(srcChild, dstChild, outSharingRetry)) {
                allOk = false;
            }
        } else {
            ClearReadOnlyIfPresentW(dstChild);
            if (!CopyFileW(srcChild, dstChild, FALSE)) {
                DWORD err = GetLastError();
                if ((err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION) && outSharingRetry) {
                    *outSharingRetry = true;
                }
                allOk = false;
            } else {
                SetPathTimestampsW(
                    dstChild, false,
                    &fd.ftCreationTime, &fd.ftLastAccessTime, &fd.ftLastWriteTime
                );
            }
        }
    } while (FindNextFileW(hFind, &fd));

    FindClose(hFind);

    // Must restore folder timestamps AFTER copying files inside so NTFS Creation/WriteTime matches original
    if (hasDirTimes) {
        SetPathTimestampsW(dstDir, true, &dirC, &dirA, &dirW);
    }
    return allOk;
}

static bool GetStagingDirW(const UnlockerConfig *cfg, WCHAR *outDir, size_t outChars) {
    if (!cfg || !cfg->vaultRootDir[0]) return false;
    return Path_JoinW(outDir, outChars, cfg->vaultRootDir, L".staging");
}

static void CleanupStagingDir(const UnlockerConfig *cfg) {
    WCHAR stagingDir[MAX_UNLOCKER_PATH];
    if (GetStagingDirW(cfg, stagingDir, MAX_UNLOCKER_PATH) && DirExistsW(stagingDir)) {
        DeleteDirectoryRecursiveW(stagingDir);
    }
}

// Copies srcItemDir into dstItemDir using a staging directory under vaultRoot\.staging so
// interrupted/sharing-violated copies never overwrite a good Vault backup with partial files.
static bool CopyItemStagedToVaultW(
    const UnlockerConfig *cfg,
    const WCHAR *srcItemDir,
    const WCHAR *dstContainerDir,
    const WCHAR *itemName,
    const WCHAR *dstItemDir,
    bool *outSharingRetry
) {
    WCHAR stagingRoot[MAX_UNLOCKER_PATH];
    WCHAR stagedItem[MAX_UNLOCKER_PATH];
    if (!GetStagingDirW(cfg, stagingRoot, MAX_UNLOCKER_PATH) ||
        !Path_JoinW(stagedItem, MAX_UNLOCKER_PATH, stagingRoot, itemName)) {
        return CopyDirectoryPreserveTimesW(srcItemDir, dstItemDir, outSharingRetry);
    }

    if (DirExistsW(stagedItem)) {
        DeleteDirectoryRecursiveW(stagedItem);
    }
    if (!Dir_CreateRecursiveW(stagingRoot)) {
        return CopyDirectoryPreserveTimesW(srcItemDir, dstItemDir, outSharingRetry);
    }

    if (!CopyDirectoryPreserveTimesW(srcItemDir, stagedItem, outSharingRetry)) {
        DeleteDirectoryRecursiveW(stagedItem);
        return false;
    }

    FILETIME dirC, dirA, dirW;
    bool hasDirTimes = GetPathTimestampsW(srcItemDir, true, &dirC, &dirA, &dirW);

    if (!Dir_CreateRecursiveW(dstContainerDir)) {
        DeleteDirectoryRecursiveW(stagedItem);
        return false;
    }

    WCHAR backupOld[MAX_UNLOCKER_PATH];
    bool hadOld = DirExistsW(dstItemDir);
    bool movedOld = false;
    if (hadOld) {
        WCHAR oldName[96];
        _snwprintf(oldName, 96, L"%ls.prev", itemName);
        oldName[95] = L'\0';
        if (Path_JoinW(backupOld, MAX_UNLOCKER_PATH, stagingRoot, oldName)) {
            if (DirExistsW(backupOld)) DeleteDirectoryRecursiveW(backupOld);
            movedOld = (MoveFileExW(dstItemDir, backupOld, MOVEFILE_REPLACE_EXISTING) != FALSE);
        }
        if (!movedOld) {
            DeleteDirectoryRecursiveW(dstItemDir);
        }
    }

    bool swapped = (MoveFileExW(stagedItem, dstItemDir, MOVEFILE_COPY_ALLOWED | MOVEFILE_REPLACE_EXISTING) != FALSE);
    if (!swapped) {
        // Fallback: restore previous backup if we moved it aside
        if (movedOld) {
            MoveFileExW(backupOld, dstItemDir, MOVEFILE_REPLACE_EXISTING);
        }
        DeleteDirectoryRecursiveW(stagedItem);
        return false;
    }

    if (movedOld) {
        DeleteDirectoryRecursiveW(backupOld);
    }
    if (hasDirTimes) {
        SetPathTimestampsW(dstItemDir, true, &dirC, &dirA, &dirW);
    }
    return true;
}

static uint32_t CountFilesInDirW(const WCHAR *dirPath) {
    WCHAR pattern[MAX_UNLOCKER_PATH];
    if (!Path_JoinW(pattern, MAX_UNLOCKER_PATH, dirPath, L"*")) return 0;

    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(pattern, &fd);
    if (hFind == INVALID_HANDLE_VALUE) return 0;

    uint32_t count = 0;
    do {
        if (!IsDotDir(fd.cFileName) && !(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
            count++;
        }
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);
    return count;
}

static uint64_t SumDirectoryFileBytesW(const WCHAR *dirPath) {
    WCHAR pattern[MAX_UNLOCKER_PATH];
    if (!Path_JoinW(pattern, MAX_UNLOCKER_PATH, dirPath, L"*")) return 0;

    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(pattern, &fd);
    if (hFind == INVALID_HANDLE_VALUE) return 0;

    uint64_t total = 0;
    do {
        if (IsDotDir(fd.cFileName)) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            WCHAR sub[MAX_UNLOCKER_PATH];
            if (Path_JoinW(sub, MAX_UNLOCKER_PATH, dirPath, fd.cFileName)) {
                total += SumDirectoryFileBytesW(sub);
            }
        } else {
            total += ((uint64_t)fd.nFileSizeHigh << 32) | (uint64_t)fd.nFileSizeLow;
        }
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);
    return total;
}

static bool ItemLooksComplete(const WCHAR *itemDir) {
    WCHAR metaPath[MAX_UNLOCKER_PATH];
    if (!Path_JoinW(metaPath, MAX_UNLOCKER_PATH, itemDir, L"metadata.json")) return false;
    WIN32_FILE_ATTRIBUTE_DATA attr;
    if (!GetFileAttributesExW(metaPath, GetFileExInfoStandard, &attr)) return false;
    if (attr.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) return false;
    return (attr.nFileSizeHigh > 0 || attr.nFileSizeLow > 0);
}

// Checks whether dstItemDir already contains every file present in srcItemDir
// (used during restore so an interrupted restore with missing payload files self-heals,
// while an already-complete System item is not overwritten).
static bool DstHasAllSrcFiles(const WCHAR *srcItemDir, const WCHAR *dstItemDir) {
    if (!DirExistsW(dstItemDir) || !ItemLooksComplete(dstItemDir)) return false;

    WCHAR pattern[MAX_UNLOCKER_PATH];
    if (!Path_JoinW(pattern, MAX_UNLOCKER_PATH, srcItemDir, L"*")) return false;

    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(pattern, &fd);
    if (hFind == INVALID_HANDLE_VALUE) return false;

    bool complete = true;
    do {
        if (IsDotDir(fd.cFileName) || (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        WCHAR dstFile[MAX_UNLOCKER_PATH];
        WIN32_FILE_ATTRIBUTE_DATA dAttr;
        if (!Path_JoinW(dstFile, MAX_UNLOCKER_PATH, dstItemDir, fd.cFileName) ||
            !GetFileAttributesExW(dstFile, GetFileExInfoStandard, &dAttr) ||
            (dAttr.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
            complete = false;
            break;
        }
        // If the source file is non-empty, reject a 0-byte truncated copy at dst
        if ((fd.nFileSizeHigh > 0 || fd.nFileSizeLow > 0) &&
            dAttr.nFileSizeHigh == 0 && dAttr.nFileSizeLow == 0) {
            complete = false;
            break;
        }
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);
    return complete;
}

// Compares every file's 64-bit size and LastWriteTime plus total file count so
// partially written or updated payload files (e.g. large bitmaps) are always re-synced.
static bool ItemNeedsBackupUpdate(const WCHAR *srcItemDir, const WCHAR *dstItemDir) {
    if (!DirExistsW(dstItemDir) || !ItemLooksComplete(dstItemDir)) return true;

    WCHAR pattern[MAX_UNLOCKER_PATH];
    if (!Path_JoinW(pattern, MAX_UNLOCKER_PATH, srcItemDir, L"*")) return true;

    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(pattern, &fd);
    if (hFind == INVALID_HANDLE_VALUE) return true;

    uint32_t srcFileCount = 0;
    bool needsUpdate = false;
    do {
        if (IsDotDir(fd.cFileName) || (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        srcFileCount++;

        WCHAR dstFile[MAX_UNLOCKER_PATH];
        WIN32_FILE_ATTRIBUTE_DATA dAttr;
        if (!Path_JoinW(dstFile, MAX_UNLOCKER_PATH, dstItemDir, fd.cFileName) ||
            !GetFileAttributesExW(dstFile, GetFileExInfoStandard, &dAttr) ||
            (dAttr.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
            needsUpdate = true;
            break;
        }
        if (fd.nFileSizeLow != dAttr.nFileSizeLow ||
            fd.nFileSizeHigh != dAttr.nFileSizeHigh ||
            CompareFileTime(&fd.ftLastWriteTime, &dAttr.ftLastWriteTime) != 0) {
            needsUpdate = true;
            break;
        }
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);

    if (needsUpdate) return true;
    return srcFileCount != CountFilesInDirW(dstItemDir);
}

// Callback signature for walking {CONTAINER_GUID}\{ITEM_GUID} trees
typedef void (*ItemVisitFn)(
    const WCHAR *rootPath,
    const WCHAR *containerName,
    const WCHAR *itemName,
    const WCHAR *itemFullPath,
    void *ctx
);

static void EnumeratePinnedTree(const WCHAR *rootPath, ItemVisitFn fn, void *ctx) {
    if (!rootPath || !DirExistsW(rootPath)) return;

    WCHAR containerPattern[MAX_UNLOCKER_PATH];
    if (!Path_JoinW(containerPattern, MAX_UNLOCKER_PATH, rootPath, L"*")) return;

    WIN32_FIND_DATAW cfd;
    HANDLE hC = FindFirstFileW(containerPattern, &cfd);
    if (hC == INVALID_HANDLE_VALUE) return;

    do {
        if (IsDotDir(cfd.cFileName) || !(cfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (!IsValidGuidFolderName(cfd.cFileName)) continue;

        WCHAR containerDir[MAX_UNLOCKER_PATH];
        if (!Path_JoinW(containerDir, MAX_UNLOCKER_PATH, rootPath, cfd.cFileName)) continue;

        WCHAR itemPattern[MAX_UNLOCKER_PATH];
        if (!Path_JoinW(itemPattern, MAX_UNLOCKER_PATH, containerDir, L"*")) continue;

        WIN32_FIND_DATAW ifd;
        HANDLE hI = FindFirstFileW(itemPattern, &ifd);
        if (hI == INVALID_HANDLE_VALUE) continue;

        do {
            if (IsDotDir(ifd.cFileName) || !(ifd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            if (!IsValidGuidFolderName(ifd.cFileName)) continue;

            WCHAR itemDir[MAX_UNLOCKER_PATH];
            if (!Path_JoinW(itemDir, MAX_UNLOCKER_PATH, containerDir, ifd.cFileName)) continue;
            fn(rootPath, cfd.cFileName, ifd.cFileName, itemDir, ctx);
        } while (FindNextFileW(hI, &ifd));

        FindClose(hI);
    } while (FindNextFileW(hC, &cfd));

    FindClose(hC);
}

static void CountVisitor(const WCHAR *r, const WCHAR *c, const WCHAR *i, const WCHAR *full, void *ctx) {
    (void)r; (void)c; (void)i; (void)full;
    uint32_t *counter = (uint32_t *)ctx;
    (*counter)++;
}

// ============================================================================
// Container-level metadata.json parsing, atomic writing, and merging
// ============================================================================

static bool WriteBytesAtomicW(
    const UnlockerConfig *cfg,
    const WCHAR *dstPath,
    const void *data,
    size_t dataLen,
    const WCHAR *tmpTag
) {
    WCHAR stagingDir[MAX_UNLOCKER_PATH];
    WCHAR tmpPath[MAX_UNLOCKER_PATH];
    bool useStaging = false;

    if (GetStagingDirW(cfg, stagingDir, MAX_UNLOCKER_PATH) && Dir_CreateRecursiveW(stagingDir)) {
        WCHAR tmpName[96];
        _snwprintf(tmpName, 96, L"%ls_%lu.tmp", tmpTag ? tmpTag : L"meta", GetCurrentProcessId());
        tmpName[95] = L'\0';
        if (Path_JoinW(tmpPath, MAX_UNLOCKER_PATH, stagingDir, tmpName)) {
            useStaging = true;
        }
    }
    if (!useStaging) {
        size_t len = wcslen(dstPath);
        if (len + 4 >= MAX_UNLOCKER_PATH) return false;
        wmemcpy(tmpPath, dstPath, len);
        wmemcpy(tmpPath + len, L".tmp", 5);
    }

    HANDLE hOut = CreateFileW(tmpPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hOut == INVALID_HANDLE_VALUE) return false;

    const uint8_t *p = (const uint8_t *)data;
    size_t remaining = dataLen;
    bool ok = true;
    while (remaining > 0) {
        DWORD chunk = (remaining > 0x100000U) ? 0x100000U : (DWORD)remaining;
        DWORD wr = 0;
        if (!WriteFile(hOut, p, chunk, &wr, NULL) || wr != chunk) {
            ok = false;
            break;
        }
        p += wr;
        remaining -= wr;
    }
    if (ok) {
        FlushFileBuffers(hOut);
    }
    CloseHandle(hOut);

    if (!ok) {
        DeleteFileW(tmpPath);
        return false;
    }

    ClearReadOnlyIfPresentW(dstPath);
    if (!MoveFileExW(tmpPath, dstPath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) {
        DeleteFileW(tmpPath);
        return false;
    }
    return true;
}

static char *ReadMetadataAsUtf8(const WCHAR *path, size_t *outLen, BOOL *outWasUtf16Le) {
    if (outWasUtf16Le) *outWasUtf16Le = FALSE;
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    LARGE_INTEGER li;
    if (!GetFileSizeEx(h, &li) || li.QuadPart <= 0 || li.QuadPart > 16LL * 1024LL * 1024LL) {
        CloseHandle(h);
        return NULL;
    }
    size_t sz = (size_t)li.QuadPart;
    char *buf = (char *)malloc(sz + 2);
    if (!buf) {
        CloseHandle(h);
        return NULL;
    }
    DWORD rd = 0;
    BOOL ok = ReadFile(h, buf, (DWORD)sz, &rd, NULL);
    CloseHandle(h);
    if (!ok || rd != sz) {
        free(buf);
        return NULL;
    }
    buf[sz] = '\0';
    buf[sz + 1] = '\0';

    if (sz >= 2 && (unsigned char)buf[0] == 0xFF && (unsigned char)buf[1] == 0xFE) {
        if (outWasUtf16Le) *outWasUtf16Le = TRUE;
        int wcharCount = (int)((sz - 2) / sizeof(WCHAR));
        if (wcharCount <= 0) {
            free(buf);
            char *empty = (char *)calloc(1, 1);
            if (outLen) *outLen = 0;
            return empty;
        }
        int utf8Len = WideCharToMultiByte(CP_UTF8, 0, (const WCHAR *)(buf + 2), wcharCount, NULL, 0, NULL, NULL);
        if (utf8Len <= 0) {
            free(buf);
            return NULL;
        }
        char *u8 = (char *)malloc((size_t)utf8Len + 1);
        if (!u8) {
            free(buf);
            return NULL;
        }
        WideCharToMultiByte(CP_UTF8, 0, (const WCHAR *)(buf + 2), wcharCount, u8, utf8Len, NULL, NULL);
        u8[utf8Len] = '\0';
        free(buf);
        if (outLen) *outLen = (size_t)utf8Len;
        return u8;
    }

    if (sz >= 3 && (unsigned char)buf[0] == 0xEF && (unsigned char)buf[1] == 0xBB && (unsigned char)buf[2] == 0xBF) {
        memmove(buf, buf + 3, sz - 3);
        sz -= 3;
        buf[sz] = '\0';
    }

    if (outLen) *outLen = sz;
    return buf;
}

typedef struct MetaJsonEntry {
    char  guidKey[64];
    char *rawMember; // Holds `"\"GUID\":{...}"` verbatim
} MetaJsonEntry;

typedef struct MetaJsonList {
    MetaJsonEntry *items;
    size_t         count;
    size_t         cap;
} MetaJsonList;

static void FreeMetaJsonList(MetaJsonList *list) {
    if (!list) return;
    for (size_t i = 0; i < list->count; i++) {
        free(list->items[i].rawMember);
    }
    free(list->items);
    list->items = NULL;
    list->count = 0;
    list->cap   = 0;
}

static bool AppendMetaEntry(MetaJsonList *list, const char *guidKey, const char *rawStart, size_t rawLen, bool replaceExisting) {
    for (size_t i = 0; i < list->count; i++) {
        if (_stricmp(list->items[i].guidKey, guidKey) == 0) {
            if (!replaceExisting) {
                return true; // Duplicate ignored (first/primary wins)
            }
            char *copy = (char *)malloc(rawLen + 1);
            if (!copy) return false;
            memcpy(copy, rawStart, rawLen);
            copy[rawLen] = '\0';
            free(list->items[i].rawMember);
            list->items[i].rawMember = copy;
            return true;
        }
    }
    if (list->count == list->cap) {
        size_t newCap = (list->cap == 0) ? 64 : list->cap * 2;
        MetaJsonEntry *next = (MetaJsonEntry *)realloc(list->items, newCap * sizeof(MetaJsonEntry));
        if (!next) return false;
        list->items = next;
        list->cap   = newCap;
    }
    char *copy = (char *)malloc(rawLen + 1);
    if (!copy) return false;
    memcpy(copy, rawStart, rawLen);
    copy[rawLen] = '\0';

    MetaJsonEntry *e = &list->items[list->count++];
    snprintf(e->guidKey, sizeof(e->guidKey), "%s", guidKey);
    e->rawMember = copy;
    return true;
}

static const MetaJsonEntry *FindMetaEntry(const MetaJsonList *list, const char *guidKey) {
    if (!list || !guidKey) return NULL;
    for (size_t i = 0; i < list->count; i++) {
        if (_stricmp(list->items[i].guidKey, guidKey) == 0) {
            return &list->items[i];
        }
    }
    return NULL;
}

static bool RemoveMetaEntry(MetaJsonList *list, const char *guidKey) {
    if (!list || !guidKey) return false;
    for (size_t i = 0; i < list->count; i++) {
        if (_stricmp(list->items[i].guidKey, guidKey) == 0) {
            free(list->items[i].rawMember);
            if (i + 1 < list->count) {
                memmove(&list->items[i], &list->items[i + 1], (list->count - i - 1) * sizeof(MetaJsonEntry));
            }
            list->count--;
            return true;
        }
    }
    return false;
}

static const char *SkipJsonWs(const char *p, const char *end) {
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    return p;
}

static const char *ScanJsonStringEnd(const char *p, const char *end) {
    if (p >= end || *p != '"') return NULL;
    p++;
    while (p < end) {
        if (*p == '\\' && (p + 1) < end) {
            p += 2;
            continue;
        }
        if (*p == '"') return p + 1;
        p++;
    }
    return NULL;
}

static const char *ScanJsonObjectEnd(const char *p, const char *end) {
    if (p >= end || *p != '{') return NULL;
    int depth = 0;
    while (p < end) {
        if (*p == '"') {
            const char *sEnd = ScanJsonStringEnd(p, end);
            if (!sEnd) return NULL;
            p = sEnd;
            continue;
        }
        if (*p == '{') depth++;
        else if (*p == '}') {
            depth--;
            if (depth == 0) return p + 1;
        }
        p++;
    }
    return NULL;
}

static void ParseContainerMetadataJson(const char *json, size_t len, MetaJsonList *outList) {
    if (!json || len == 0 || !outList) return;
    const char *end = json + len;
    const char *itemsPos = strstr(json, "\"items\"");
    if (!itemsPos) return;
    const char *p = SkipJsonWs(itemsPos + 7, end);
    if (p >= end || *p != ':') return;
    p = SkipJsonWs(p + 1, end);
    if (p >= end || *p != '{') return;
    p++;

    while (p < end) {
        p = SkipJsonWs(p, end);
        if (p < end && *p == ',') {
            p++;
            p = SkipJsonWs(p, end);
        }
        if (p >= end || *p == '}') break;
        if (*p != '"') break;

        const char *keyStart = p;
        const char *keyEnd = ScanJsonStringEnd(p, end);
        if (!keyEnd) break;
        size_t keyInnerLen = (size_t)(keyEnd - keyStart - 2);
        char guidKey[64] = {0};
        if (keyInnerLen > 0 && keyInnerLen < sizeof(guidKey)) {
            memcpy(guidKey, keyStart + 1, keyInnerLen);
            guidKey[keyInnerLen] = '\0';
        }

        p = SkipJsonWs(keyEnd, end);
        if (p >= end || *p != ':') break;
        p = SkipJsonWs(p + 1, end);
        if (p >= end || *p != '{') break;
        const char *valEnd = ScanJsonObjectEnd(p, end);
        if (!valEnd) break;

        if (guidKey[0] == '{') {
            AppendMetaEntry(outList, guidKey, keyStart, (size_t)(valEnd - keyStart), false);
        }
        p = valEnd;
    }
}

static void ExtractJsonStringField(const char *rawMember, const char *fieldName, char *outVal, size_t outChars) {
    if (!outVal || outChars == 0) return;
    outVal[0] = '\0';
    if (!rawMember || !fieldName) return;

    char needle[64];
    snprintf(needle, sizeof(needle), "\"%s\"", fieldName);
    const char *pos = strstr(rawMember, needle);
    if (!pos) return;
    const char *end = rawMember + strlen(rawMember);
    const char *p = SkipJsonWs(pos + strlen(needle), end);
    if (p >= end || *p != ':') return;
    p = SkipJsonWs(p + 1, end);
    if (p >= end || *p != '"') return;
    const char *sEnd = ScanJsonStringEnd(p, end);
    if (!sEnd || sEnd <= p + 2) return;
    size_t copyLen = (size_t)(sEnd - p - 2);
    if (copyLen >= outChars) copyLen = outChars - 1;
    memcpy(outVal, p + 1, copyLen);
    outVal[copyLen] = '\0';
}

static bool WriteContainerMetadataListAtomic(
    const UnlockerConfig *cfg,
    const WCHAR *metaPath,
    const MetaJsonList *list,
    BOOL asUtf16Le
) {
    size_t totalBytes = 32;
    for (size_t i = 0; i < list->count; i++) {
        totalBytes += strlen(list->items[i].rawMember) + 2;
    }
    char *outBuf = (char *)malloc(totalBytes);
    if (!outBuf) return false;

    size_t pos = 0;
    const char *hdr = "{\"items\":{";
    size_t hdrLen = strlen(hdr);
    memcpy(outBuf + pos, hdr, hdrLen);
    pos += hdrLen;
    for (size_t i = 0; i < list->count; i++) {
        if (i > 0) outBuf[pos++] = ',';
        size_t mLen = strlen(list->items[i].rawMember);
        memcpy(outBuf + pos, list->items[i].rawMember, mLen);
        pos += mLen;
    }
    outBuf[pos++] = '}';
    outBuf[pos++] = '}';
    outBuf[pos]   = '\0';

    bool ok = false;
    if (asUtf16Le) {
        int wLen = MultiByteToWideChar(CP_UTF8, 0, outBuf, (int)pos, NULL, 0);
        if (wLen > 0) {
            size_t outSize = 2 + (size_t)wLen * sizeof(WCHAR);
            uint8_t *wBytes = (uint8_t *)malloc(outSize);
            if (wBytes) {
                wBytes[0] = 0xFF;
                wBytes[1] = 0xFE;
                MultiByteToWideChar(CP_UTF8, 0, outBuf, (int)pos, (WCHAR *)(wBytes + 2), wLen);
                ok = WriteBytesAtomicW(cfg, metaPath, wBytes, outSize, L"meta16");
                free(wBytes);
            }
        }
    } else {
        ok = WriteBytesAtomicW(cfg, metaPath, outBuf, pos, L"meta8");
    }

    free(outBuf);
    return ok;
}

static void SaveItemMetaEntryToArchive(
    const UnlockerConfig *cfg,
    const WCHAR *containerName,
    const WCHAR *itemName
) {
    WCHAR vltCont[MAX_UNLOCKER_PATH], vltMeta[MAX_UNLOCKER_PATH];
    WCHAR archCont[MAX_UNLOCKER_PATH], archMeta[MAX_UNLOCKER_PATH];
    if (!Path_JoinW(vltCont, MAX_UNLOCKER_PATH, cfg->vaultPinnedDir, containerName) ||
        !Path_JoinW(vltMeta, MAX_UNLOCKER_PATH, vltCont, L"metadata.json") ||
        !Path_JoinW(archCont, MAX_UNLOCKER_PATH, cfg->vaultArchiveDir, containerName) ||
        !Path_JoinW(archMeta, MAX_UNLOCKER_PATH, archCont, L"metadata.json")) {
        return;
    }

    char itemUtf8[64] = {0};
    if (WideCharToMultiByte(CP_UTF8, 0, itemName, -1, itemUtf8, (int)sizeof(itemUtf8), NULL, NULL) <= 0) {
        return;
    }

    size_t vltLen = 0;
    BOOL vltUtf16 = TRUE;
    char *vltJson = ReadMetadataAsUtf8(vltMeta, &vltLen, &vltUtf16);
    if (!vltJson) return;

    MetaJsonList vltList = {0};
    ParseContainerMetadataJson(vltJson, vltLen, &vltList);
    const MetaJsonEntry *entry = FindMetaEntry(&vltList, itemUtf8);
    if (entry) {
        MetaJsonList archList = {0};
        BOOL archUtf16 = vltUtf16;
        size_t archLen = 0;
        char *archJson = ReadMetadataAsUtf8(archMeta, &archLen, &archUtf16);
        if (archJson) {
            ParseContainerMetadataJson(archJson, archLen, &archList);
            free(archJson);
        }
        AppendMetaEntry(&archList, entry->guidKey, entry->rawMember, strlen(entry->rawMember), true);
        Dir_CreateRecursiveW(archCont);
        WriteContainerMetadataListAtomic(cfg, archMeta, &archList, archUtf16 ? TRUE : vltUtf16);
        FreeMetaJsonList(&archList);
    }

    FreeMetaJsonList(&vltList);
    free(vltJson);
}

static void RemoveItemMetaEntryFromFile(
    const UnlockerConfig *cfg,
    const WCHAR *metaPath,
    const WCHAR *itemName
) {
    if (!FileExistsW(metaPath)) return;
    char itemUtf8[64] = {0};
    if (WideCharToMultiByte(CP_UTF8, 0, itemName, -1, itemUtf8, (int)sizeof(itemUtf8), NULL, NULL) <= 0) {
        return;
    }

    size_t len = 0;
    BOOL wasUtf16 = TRUE;
    char *json = ReadMetadataAsUtf8(metaPath, &len, &wasUtf16);
    if (!json) return;

    MetaJsonList list = {0};
    ParseContainerMetadataJson(json, len, &list);
    if (RemoveMetaEntry(&list, itemUtf8)) {
        WriteContainerMetadataListAtomic(cfg, metaPath, &list, wasUtf16);
    }
    FreeMetaJsonList(&list);
    free(json);
}

static void EnsureContainerMetaEntry(
    const UnlockerConfig *cfg,
    const WCHAR *containerDir,
    const char *guidKey,
    const char *rawMember,
    BOOL preferUtf16
) {
    WCHAR metaPath[MAX_UNLOCKER_PATH];
    if (!Path_JoinW(metaPath, MAX_UNLOCKER_PATH, containerDir, L"metadata.json")) return;
    Dir_CreateRecursiveW(containerDir);

    MetaJsonList list = {0};
    BOOL isUtf16 = preferUtf16;
    size_t len = 0;
    char *json = ReadMetadataAsUtf8(metaPath, &len, &isUtf16);
    if (json) {
        ParseContainerMetadataJson(json, len, &list);
        free(json);
    }

    size_t before = list.count;
    bool hadEntry = (FindMetaEntry(&list, guidKey) != NULL);
    AppendMetaEntry(&list, guidKey, rawMember, strlen(rawMember), false);
    if (!hadEntry || list.count != before) {
        WriteContainerMetadataListAtomic(cfg, metaPath, &list, isUtf16);
    }
    FreeMetaJsonList(&list);
}

// ============================================================================
// Mirror / Archive / Pruning visitors
// ============================================================================

typedef struct MirrorCopyCtx {
    const UnlockerConfig *cfg;
    const WCHAR          *dstRoot;
    uint32_t              copiedCount;
    bool                  onlyIfMissingAtDst;
    bool                  useStagedToVault;
    bool                  checkCompleteness;
    bool                 *outRetry;
} MirrorCopyCtx;

static void MirrorCopyVisitor(
    const WCHAR *srcRoot,
    const WCHAR *containerName,
    const WCHAR *itemName,
    const WCHAR *srcItemDir,
    void *rawCtx
) {
    (void)srcRoot;
    MirrorCopyCtx *ctx = (MirrorCopyCtx *)rawCtx;
    if (ctx->checkCompleteness && !ItemLooksComplete(srcItemDir)) {
        if (ctx->outRetry) *ctx->outRetry = true;
        return;
    }

    WCHAR dstContainer[MAX_UNLOCKER_PATH];
    WCHAR dstItemDir[MAX_UNLOCKER_PATH];
    if (!Path_JoinW(dstContainer, MAX_UNLOCKER_PATH, ctx->dstRoot, containerName) ||
        !Path_JoinW(dstItemDir, MAX_UNLOCKER_PATH, dstContainer, itemName)) {
        return;
    }

    if (ctx->onlyIfMissingAtDst) {
        if (DstHasAllSrcFiles(srcItemDir, dstItemDir)) {
            return;
        }
    } else {
        if (!ItemNeedsBackupUpdate(srcItemDir, dstItemDir)) {
            return;
        }
    }

    bool retry = false;
    bool ok = false;
    if (ctx->useStagedToVault && ctx->cfg) {
        ok = CopyItemStagedToVaultW(ctx->cfg, srcItemDir, dstContainer, itemName, dstItemDir, &retry);
    } else {
        ok = CopyDirectoryPreserveTimesW(srcItemDir, dstItemDir, &retry);
    }
    if (ok) {
        ctx->copiedCount++;
    } else if (retry && ctx->outRetry) {
        *ctx->outRetry = true;
    }
}

typedef struct ArchiveEntry {
    FILETIME ft;
    WCHAR    containerGuid[64];
    WCHAR    itemGuid[64];
    WCHAR    path[MAX_UNLOCKER_PATH];
} ArchiveEntry;

typedef struct ArchiveListCtx {
    ArchiveEntry *items;
    uint32_t      count;
    uint32_t      cap;
} ArchiveListCtx;

static void CollectArchiveVisitor(
    const WCHAR *rootPath,
    const WCHAR *containerName,
    const WCHAR *itemName,
    const WCHAR *itemDir,
    void *rawCtx
) {
    (void)rootPath;
    ArchiveListCtx *ctx = (ArchiveListCtx *)rawCtx;
    if (ctx->count == ctx->cap) {
        uint32_t newCap = (ctx->cap == 0) ? 64U : ctx->cap * 2U;
        ArchiveEntry *next = (ArchiveEntry *)realloc(ctx->items, (size_t)newCap * sizeof(ArchiveEntry));
        if (!next) return;
        ctx->items = next;
        ctx->cap = newCap;
    }
    ArchiveEntry *e = &ctx->items[ctx->count++];
    ZeroMemory(e, sizeof(*e));
    Str_CopyW(e->containerGuid, 64, containerName);
    Str_CopyW(e->itemGuid, 64, itemName);
    Str_CopyW(e->path, MAX_UNLOCKER_PATH, itemDir);
    FILETIME c, a, w;
    if (GetPathTimestampsW(itemDir, true, &c, &a, &w)) {
        e->ft = w;
    }
}

static int __cdecl CompareArchiveOldestFirst(const void *pa, const void *pb) {
    const ArchiveEntry *a = (const ArchiveEntry *)pa;
    const ArchiveEntry *b = (const ArchiveEntry *)pb;
    return CompareFileTime(&a->ft, &b->ft);
}

static int __cdecl CompareArchiveNewestFirst(const void *pa, const void *pb) {
    const VaultArchiveItem *a = (const VaultArchiveItem *)pa;
    const VaultArchiveItem *b = (const VaultArchiveItem *)pb;
    return CompareFileTime(&b->archivedTime, &a->archivedTime);
}

static void PruneArchiveIfNeeded(const UnlockerConfig *cfg) {
    if (!DirExistsW(cfg->vaultArchiveDir)) return;

    ArchiveListCtx list = {0};
    EnumeratePinnedTree(cfg->vaultArchiveDir, CollectArchiveVisitor, &list);
    if (list.count > cfg->maxArchiveItems && list.items) {
        qsort(list.items, list.count, sizeof(ArchiveEntry), CompareArchiveOldestFirst);
        uint32_t toDelete = list.count - cfg->maxArchiveItems;
        for (uint32_t i = 0; i < toDelete; i++) {
            DeleteDirectoryRecursiveW(list.items[i].path);
            WCHAR archCont[MAX_UNLOCKER_PATH], archMeta[MAX_UNLOCKER_PATH];
            if (Path_JoinW(archCont, MAX_UNLOCKER_PATH, cfg->vaultArchiveDir, list.items[i].containerGuid) &&
                Path_JoinW(archMeta, MAX_UNLOCKER_PATH, archCont, L"metadata.json")) {
                RemoveItemMetaEntryFromFile(cfg, archMeta, list.items[i].itemGuid);
            }
        }
    }
    free(list.items);
}

typedef struct MissingCountCtx {
    const UnlockerConfig *cfg;
    uint32_t              vaultCount;
    uint32_t              missingCount;
} MissingCountCtx;

static void CountVaultMissingOnSystemVisitor(
    const WCHAR *vaultRoot,
    const WCHAR *containerName,
    const WCHAR *itemName,
    const WCHAR *vaultItemDir,
    void *rawCtx
) {
    (void)vaultRoot; (void)vaultItemDir;
    MissingCountCtx *ctx = (MissingCountCtx *)rawCtx;
    ctx->vaultCount++;

    WCHAR sysContainer[MAX_UNLOCKER_PATH];
    WCHAR sysItemDir[MAX_UNLOCKER_PATH];
    if (!Path_JoinW(sysContainer, MAX_UNLOCKER_PATH, ctx->cfg->systemPinnedDir, containerName) ||
        !Path_JoinW(sysItemDir, MAX_UNLOCKER_PATH, sysContainer, itemName)) {
        return;
    }
    if (!DirExistsW(sysItemDir)) {
        ctx->missingCount++;
    }
}

typedef struct PruneMissingCtx {
    const UnlockerConfig *cfg;
    uint32_t              removedCount;
} PruneMissingCtx;

static void HandleVaultMissingOnSystemVisitor(
    const WCHAR *vaultRoot,
    const WCHAR *containerName,
    const WCHAR *itemName,
    const WCHAR *vaultItemDir,
    void *rawCtx
) {
    (void)vaultRoot;
    PruneMissingCtx *ctx = (PruneMissingCtx *)rawCtx;

    WCHAR sysContainer[MAX_UNLOCKER_PATH];
    WCHAR sysItemDir[MAX_UNLOCKER_PATH];
    if (!Path_JoinW(sysContainer, MAX_UNLOCKER_PATH, ctx->cfg->systemPinnedDir, containerName) ||
        !Path_JoinW(sysItemDir, MAX_UNLOCKER_PATH, sysContainer, itemName)) {
        return;
    }

    if (DirExistsW(sysItemDir)) {
        return;
    }

    if (ctx->cfg->archiveUnpinned && ctx->cfg->maxArchiveItems > 0) {
        WCHAR archContainer[MAX_UNLOCKER_PATH];
        WCHAR archItemDir[MAX_UNLOCKER_PATH];
        if (Path_JoinW(archContainer, MAX_UNLOCKER_PATH, ctx->cfg->vaultArchiveDir, containerName) &&
            Path_JoinW(archItemDir, MAX_UNLOCKER_PATH, archContainer, itemName)) {
            // Preserve the item's container-level metadata.json entry before moving it out of Vault Pinned
            SaveItemMetaEntryToArchive(ctx->cfg, containerName, itemName);

            Dir_CreateRecursiveW(archContainer);
            if (DirExistsW(archItemDir)) {
                DeleteDirectoryRecursiveW(archItemDir);
            }
            if (!MoveFileExW(vaultItemDir, archItemDir, MOVEFILE_COPY_ALLOWED | MOVEFILE_REPLACE_EXISTING)) {
                bool dummy = false;
                if (CopyDirectoryPreserveTimesW(vaultItemDir, archItemDir, &dummy)) {
                    DeleteDirectoryRecursiveW(vaultItemDir);
                }
            }
            // Stamp archive entry write time to now so retention keeps most recently unpinned
            SYSTEMTIME st;
            FILETIME nowFt;
            GetSystemTime(&st);
            if (SystemTimeToFileTime(&st, &nowFt)) {
                SetPathTimestampsW(archItemDir, true, NULL, NULL, &nowFt);
            }
            ctx->removedCount++;
            return;
        }
    }

    if (DeleteDirectoryRecursiveW(vaultItemDir)) {
        ctx->removedCount++;
    }
}

static bool CopyFileIfChangedW(const UnlockerConfig *cfg, const WCHAR *srcFile, const WCHAR *dstFile, bool *outSharingRetry) {
    if (!FileExistsW(srcFile)) return false;

    WIN32_FILE_ATTRIBUTE_DATA sAttr, dAttr;
    if (!GetFileAttributesExW(srcFile, GetFileExInfoStandard, &sAttr)) return false;
    if (GetFileAttributesExW(dstFile, GetFileExInfoStandard, &dAttr)) {
        if (sAttr.nFileSizeLow == dAttr.nFileSizeLow &&
            sAttr.nFileSizeHigh == dAttr.nFileSizeHigh &&
            CompareFileTime(&sAttr.ftLastWriteTime, &dAttr.ftLastWriteTime) == 0) {
            return false; // Already identical
        }
    }

    // Stage through vaultRoot\.staging for atomic replacement when copying metadata files
    WCHAR stagingDir[MAX_UNLOCKER_PATH];
    WCHAR tmpFile[MAX_UNLOCKER_PATH];
    if (cfg && GetStagingDirW(cfg, stagingDir, MAX_UNLOCKER_PATH) && Dir_CreateRecursiveW(stagingDir)) {
        WCHAR tmpName[64];
        _snwprintf(tmpName, 64, L"meta_copy_%lu.tmp", GetCurrentProcessId());
        tmpName[63] = L'\0';
        if (Path_JoinW(tmpFile, MAX_UNLOCKER_PATH, stagingDir, tmpName)) {
            if (!CopyFileW(srcFile, tmpFile, FALSE)) {
                DWORD err = GetLastError();
                if ((err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION) && outSharingRetry) {
                    *outSharingRetry = true;
                }
                return false;
            }
            SetPathTimestampsW(tmpFile, false, &sAttr.ftCreationTime, &sAttr.ftLastAccessTime, &sAttr.ftLastWriteTime);
            ClearReadOnlyIfPresentW(dstFile);
            if (MoveFileExW(tmpFile, dstFile, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) {
                SetPathTimestampsW(dstFile, false, &sAttr.ftCreationTime, &sAttr.ftLastAccessTime, &sAttr.ftLastWriteTime);
                return true;
            }
            DeleteFileW(tmpFile);
            return false;
        }
    }

    ClearReadOnlyIfPresentW(dstFile);
    if (!CopyFileW(srcFile, dstFile, FALSE)) {
        DWORD err = GetLastError();
        if ((err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION) && outSharingRetry) {
            *outSharingRetry = true;
        }
        return false;
    }
    SetPathTimestampsW(dstFile, false, &sAttr.ftCreationTime, &sAttr.ftLastAccessTime, &sAttr.ftLastWriteTime);
    return true;
}

static void SyncContainerMetadataToVault(const UnlockerConfig *cfg, bool *outRetry) {
    if (!DirExistsW(cfg->systemPinnedDir)) return;
    WCHAR pattern[MAX_UNLOCKER_PATH];
    if (!Path_JoinW(pattern, MAX_UNLOCKER_PATH, cfg->systemPinnedDir, L"*")) return;

    WIN32_FIND_DATAW cfd;
    HANDLE hC = FindFirstFileW(pattern, &cfd);
    if (hC == INVALID_HANDLE_VALUE) return;

    do {
        if (IsDotDir(cfd.cFileName) || !(cfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (!IsValidGuidFolderName(cfd.cFileName)) continue;

        WCHAR sysCont[MAX_UNLOCKER_PATH], vltCont[MAX_UNLOCKER_PATH];
        WCHAR sysMeta[MAX_UNLOCKER_PATH], vltMeta[MAX_UNLOCKER_PATH];
        if (Path_JoinW(sysCont, MAX_UNLOCKER_PATH, cfg->systemPinnedDir, cfd.cFileName) &&
            Path_JoinW(vltCont, MAX_UNLOCKER_PATH, cfg->vaultPinnedDir, cfd.cFileName) &&
            Path_JoinW(sysMeta, MAX_UNLOCKER_PATH, sysCont, L"metadata.json") &&
            Path_JoinW(vltMeta, MAX_UNLOCKER_PATH, vltCont, L"metadata.json")) {
            if (FileExistsW(sysMeta)) {
                Dir_CreateRecursiveW(vltCont);
                CopyFileIfChangedW(cfg, sysMeta, vltMeta, outRetry);
            }
        }
    } while (FindNextFileW(hC, &cfd));
    FindClose(hC);
}

static void RestoreAndMergeContainerMetadata(const UnlockerConfig *cfg) {
    if (!DirExistsW(cfg->vaultPinnedDir)) return;
    WCHAR pattern[MAX_UNLOCKER_PATH];
    if (!Path_JoinW(pattern, MAX_UNLOCKER_PATH, cfg->vaultPinnedDir, L"*")) return;

    WIN32_FIND_DATAW cfd;
    HANDLE hC = FindFirstFileW(pattern, &cfd);
    if (hC == INVALID_HANDLE_VALUE) return;

    do {
        if (IsDotDir(cfd.cFileName) || !(cfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (!IsValidGuidFolderName(cfd.cFileName)) continue;

        WCHAR sysCont[MAX_UNLOCKER_PATH], vltCont[MAX_UNLOCKER_PATH];
        WCHAR sysMeta[MAX_UNLOCKER_PATH], vltMeta[MAX_UNLOCKER_PATH];
        if (!Path_JoinW(sysCont, MAX_UNLOCKER_PATH, cfg->systemPinnedDir, cfd.cFileName) ||
            !Path_JoinW(vltCont, MAX_UNLOCKER_PATH, cfg->vaultPinnedDir, cfd.cFileName) ||
            !Path_JoinW(sysMeta, MAX_UNLOCKER_PATH, sysCont, L"metadata.json") ||
            !Path_JoinW(vltMeta, MAX_UNLOCKER_PATH, vltCont, L"metadata.json")) {
            continue;
        }
        if (!FileExistsW(vltMeta)) continue;

        if (!FileExistsW(sysMeta)) {
            Dir_CreateRecursiveW(sysCont);
            CopyFileIfChangedW(cfg, vltMeta, sysMeta, NULL);
            continue;
        }

        size_t sysLen = 0, vltLen = 0;
        BOOL sysWasUtf16 = FALSE, vltWasUtf16 = FALSE;
        char *sysJson = ReadMetadataAsUtf8(sysMeta, &sysLen, &sysWasUtf16);
        char *vltJson = ReadMetadataAsUtf8(vltMeta, &vltLen, &vltWasUtf16);
        if (!vltJson) {
            free(sysJson);
            continue;
        }
        if (!sysJson) {
            // System metadata.json was 0-byte or unreadable; restore Vault's copy cleanly
            CopyFileIfChangedW(cfg, vltMeta, sysMeta, NULL);
            free(vltJson);
            continue;
        }

        MetaJsonList merged = {0};
        MetaJsonList vltList = {0};
        ParseContainerMetadataJson(sysJson, sysLen, &merged);
        size_t origCount = merged.count;
        ParseContainerMetadataJson(vltJson, vltLen, &vltList);

        for (size_t i = 0; i < vltList.count; i++) {
            WCHAR itemWide[64] = {0};
            MultiByteToWideChar(CP_UTF8, 0, vltList.items[i].guidKey, -1, itemWide, 64);
            WCHAR itemDir[MAX_UNLOCKER_PATH];
            if (Path_JoinW(itemDir, MAX_UNLOCKER_PATH, sysCont, itemWide) && DirExistsW(itemDir)) {
                size_t rawLen = strlen(vltList.items[i].rawMember);
                AppendMetaEntry(&merged, vltList.items[i].guidKey, vltList.items[i].rawMember, rawLen, false);
            }
        }

        if (merged.count > origCount) {
            WriteContainerMetadataListAtomic(cfg, sysMeta, &merged, (sysWasUtf16 || vltWasUtf16) ? TRUE : FALSE);
        }

        FreeMetaJsonList(&vltList);
        FreeMetaJsonList(&merged);
        free(vltJson);
        free(sysJson);
    } while (FindNextFileW(hC, &cfd));
    FindClose(hC);
}

// ============================================================================
// Public Vault API
// ============================================================================

bool Vault_GetCounts(const UnlockerConfig *cfg, VaultStats *outStats) {
    if (!cfg || !outStats) return false;
    ZeroMemory(outStats, sizeof(*outStats));
    EnumeratePinnedTree(cfg->systemPinnedDir, CountVisitor, &outStats->systemPinnedCount);
    EnumeratePinnedTree(cfg->vaultPinnedDir,  CountVisitor, &outStats->vaultPinnedCount);
    EnumeratePinnedTree(cfg->vaultArchiveDir, CountVisitor, &outStats->archiveCount);
    return true;
}

bool Vault_RestoreBeforeServiceStart(const UnlockerConfig *cfg, VaultStats *outStats) {
    if (!cfg) return false;
    Dir_CreateRecursiveW(cfg->systemPinnedDir);
    Dir_CreateRecursiveW(cfg->vaultPinnedDir);
    CleanupStagingDir(cfg);

    VaultStats st = {0};

    // 1. Restore any Vault item missing/incomplete in System Pinned (e.g. wiped by unpatched cbdhsvc after update)
    MirrorCopyCtx restoreCtx = {
        .cfg                = cfg,
        .dstRoot            = cfg->systemPinnedDir,
        .copiedCount        = 0,
        .onlyIfMissingAtDst = true,
        .useStagedToVault   = false,
        .checkCompleteness  = true,
        .outRetry           = NULL
    };
    EnumeratePinnedTree(cfg->vaultPinnedDir, MirrorCopyVisitor, &restoreCtx);

    // 2. Restore / merge container-level metadata.json index entries atomically
    RestoreAndMergeContainerMetadata(cfg);

    // 3. Back up any existing System Pinned items & container metadata not yet in Vault
    MirrorCopyCtx backupCtx = {
        .cfg                = cfg,
        .dstRoot            = cfg->vaultPinnedDir,
        .copiedCount        = 0,
        .onlyIfMissingAtDst = false,
        .useStagedToVault   = true,
        .checkCompleteness  = true,
        .outRetry           = NULL
    };
    EnumeratePinnedTree(cfg->systemPinnedDir, MirrorCopyVisitor, &backupCtx);
    SyncContainerMetadataToVault(cfg, NULL);
    CleanupStagingDir(cfg);

    Vault_GetCounts(cfg, &st);
    st.restoredToSystem = restoreCtx.copiedCount;
    st.backedUpToVault  = backupCtx.copiedCount;
    if (outStats) *outStats = st;
    return true;
}

bool Vault_BackupOnly(const UnlockerConfig *cfg, VaultStats *outStats) {
    if (!cfg) return false;
    Dir_CreateRecursiveW(cfg->vaultPinnedDir);
    CleanupStagingDir(cfg);

    MirrorCopyCtx backupCtx = {
        .cfg                = cfg,
        .dstRoot            = cfg->vaultPinnedDir,
        .copiedCount        = 0,
        .onlyIfMissingAtDst = false,
        .useStagedToVault   = true,
        .checkCompleteness  = true,
        .outRetry           = NULL
    };
    EnumeratePinnedTree(cfg->systemPinnedDir, MirrorCopyVisitor, &backupCtx);
    SyncContainerMetadataToVault(cfg, NULL);
    CleanupStagingDir(cfg);

    VaultStats st = {0};
    Vault_GetCounts(cfg, &st);
    st.backedUpToVault = backupCtx.copiedCount;
    if (outStats) *outStats = st;
    return true;
}

bool Vault_SyncActiveSession(const UnlockerConfig *cfg, VaultStats *outStats, bool *outShouldRetry) {
    if (!cfg) return false;
    if (outShouldRetry) *outShouldRetry = false;

    Dir_CreateRecursiveW(cfg->vaultPinnedDir);

    bool retry = false;
    MirrorCopyCtx backupCtx = {
        .cfg                = cfg,
        .dstRoot            = cfg->vaultPinnedDir,
        .copiedCount        = 0,
        .onlyIfMissingAtDst = false,
        .useStagedToVault   = true,
        .checkCompleteness  = true,
        .outRetry           = &retry
    };
    EnumeratePinnedTree(cfg->systemPinnedDir, MirrorCopyVisitor, &backupCtx);

    // Check mass-deletion circuit breaker BEFORE archiving/removing anything from Vault:
    // If all items vanish when Vault has >= 5 items, OR >= 10 items and >= 50% of Vault vanish
    // in a single sync pass, refuse destructive mirroring so a system glitch cannot wipe Vault.
    MissingCountCtx missCtx = { .cfg = cfg, .vaultCount = 0, .missingCount = 0 };
    EnumeratePinnedTree(cfg->vaultPinnedDir, CountVaultMissingOnSystemVisitor, &missCtx);

    bool massDeleteTripped = false;
    if (missCtx.missingCount > 0) {
        if ((missCtx.vaultCount >= 5U && missCtx.missingCount == missCtx.vaultCount) ||
            (missCtx.missingCount >= 10U && missCtx.missingCount * 2U >= missCtx.vaultCount)) {
            massDeleteTripped = true;
        }
    }

    PruneMissingCtx pruneCtx = {
        .cfg          = cfg,
        .removedCount = 0
    };
    if (!massDeleteTripped && missCtx.missingCount > 0) {
        EnumeratePinnedTree(cfg->vaultPinnedDir, HandleVaultMissingOnSystemVisitor, &pruneCtx);
        if (pruneCtx.removedCount > 0 && cfg->archiveUnpinned) {
            PruneArchiveIfNeeded(cfg);
        }
    }

    // Only overwrite Vault's container metadata.json when mass-delete guard did NOT trip
    if (!massDeleteTripped) {
        SyncContainerMetadataToVault(cfg, &retry);
    }

    if (outShouldRetry) *outShouldRetry = retry;

    if (outStats) {
        Vault_GetCounts(cfg, outStats);
        outStats->backedUpToVault      = backupCtx.copiedCount;
        outStats->archivedFromVault    = pruneCtx.removedCount;
        outStats->missingOnSystemCount = missCtx.missingCount;
        outStats->massDeleteBlocked    = massDeleteTripped;
    }
    return true;
}

bool Vault_ListArchive(const UnlockerConfig *cfg, VaultArchiveItem **outItems, uint32_t *outCount) {
    if (!cfg || !outItems || !outCount) return false;
    *outItems = NULL;
    *outCount = 0;

    if (!DirExistsW(cfg->vaultArchiveDir)) return true;

    ArchiveListCtx raw = {0};
    EnumeratePinnedTree(cfg->vaultArchiveDir, CollectArchiveVisitor, &raw);
    if (raw.count == 0 || !raw.items) {
        free(raw.items);
        return true;
    }

    VaultArchiveItem *res = (VaultArchiveItem *)calloc(raw.count, sizeof(VaultArchiveItem));
    if (!res) {
        free(raw.items);
        return false;
    }

    for (uint32_t i = 0; i < raw.count; i++) {
        Str_CopyW(res[i].containerGuid, 64, raw.items[i].containerGuid);
        Str_CopyW(res[i].itemGuid, 64, raw.items[i].itemGuid);
        res[i].archivedTime = raw.items[i].ft;
        res[i].totalBytes   = SumDirectoryFileBytesW(raw.items[i].path);

        WCHAR archCont[MAX_UNLOCKER_PATH], archMeta[MAX_UNLOCKER_PATH];
        if (Path_JoinW(archCont, MAX_UNLOCKER_PATH, cfg->vaultArchiveDir, raw.items[i].containerGuid) &&
            Path_JoinW(archMeta, MAX_UNLOCKER_PATH, archCont, L"metadata.json")) {
            size_t len = 0;
            BOOL was16 = TRUE;
            char *json = ReadMetadataAsUtf8(archMeta, &len, &was16);
            if (json) {
                MetaJsonList mlist = {0};
                ParseContainerMetadataJson(json, len, &mlist);
                char itemUtf8[64] = {0};
                if (WideCharToMultiByte(CP_UTF8, 0, raw.items[i].itemGuid, -1, itemUtf8, (int)sizeof(itemUtf8), NULL, NULL) > 0) {
                    const MetaJsonEntry *e = FindMetaEntry(&mlist, itemUtf8);
                    if (e) {
                        ExtractJsonStringField(e->rawMember, "timestamp", res[i].pinTimestamp, sizeof(res[i].pinTimestamp));
                    }
                }
                FreeMetaJsonList(&mlist);
                free(json);
            }
        }
    }

    free(raw.items);
    qsort(res, raw.count, sizeof(VaultArchiveItem), CompareArchiveNewestFirst);
    *outItems = res;
    *outCount = raw.count;
    return true;
}

bool Vault_RestoreFromArchive(const UnlockerConfig *cfg, const WCHAR *itemGuidOrAll, uint32_t *outRestored) {
    if (outRestored) *outRestored = 0;
    if (!cfg || !itemGuidOrAll || !*itemGuidOrAll) return false;
    if (!DirExistsW(cfg->vaultArchiveDir)) return true;

    bool restoreAll = (_wcsicmp(itemGuidOrAll, L"all") == 0);
    ArchiveListCtx raw = {0};
    EnumeratePinnedTree(cfg->vaultArchiveDir, CollectArchiveVisitor, &raw);

    uint32_t restored = 0;
    for (uint32_t i = 0; i < raw.count; i++) {
        if (!restoreAll && _wcsicmp(raw.items[i].itemGuid, itemGuidOrAll) != 0) {
            continue;
        }

        WCHAR vltCont[MAX_UNLOCKER_PATH], vltItem[MAX_UNLOCKER_PATH];
        WCHAR sysCont[MAX_UNLOCKER_PATH], sysItem[MAX_UNLOCKER_PATH];
        WCHAR archCont[MAX_UNLOCKER_PATH], archMeta[MAX_UNLOCKER_PATH];
        if (!Path_JoinW(vltCont, MAX_UNLOCKER_PATH, cfg->vaultPinnedDir, raw.items[i].containerGuid) ||
            !Path_JoinW(vltItem, MAX_UNLOCKER_PATH, vltCont, raw.items[i].itemGuid) ||
            !Path_JoinW(sysCont, MAX_UNLOCKER_PATH, cfg->systemPinnedDir, raw.items[i].containerGuid) ||
            !Path_JoinW(sysItem, MAX_UNLOCKER_PATH, sysCont, raw.items[i].itemGuid) ||
            !Path_JoinW(archCont, MAX_UNLOCKER_PATH, cfg->vaultArchiveDir, raw.items[i].containerGuid) ||
            !Path_JoinW(archMeta, MAX_UNLOCKER_PATH, archCont, L"metadata.json")) {
            continue;
        }

        if (!CopyItemStagedToVaultW(cfg, raw.items[i].path, vltCont, raw.items[i].itemGuid, vltItem, NULL)) {
            continue;
        }
        if (!CopyDirectoryPreserveTimesW(vltItem, sysItem, NULL)) {
            continue;
        }

        // Recover metadata.json entry from archive metadata, or synthesize one from item CreationTime
        char itemUtf8[64] = {0};
        WideCharToMultiByte(CP_UTF8, 0, raw.items[i].itemGuid, -1, itemUtf8, (int)sizeof(itemUtf8), NULL, NULL);

        char synthMember[256] = {0};
        const char *memberToUse = NULL;
        char *ownedMember = NULL;
        BOOL preferUtf16 = TRUE;

        size_t archLen = 0;
        char *archJson = ReadMetadataAsUtf8(archMeta, &archLen, &preferUtf16);
        if (archJson) {
            MetaJsonList archList = {0};
            ParseContainerMetadataJson(archJson, archLen, &archList);
            const MetaJsonEntry *e = FindMetaEntry(&archList, itemUtf8);
            if (e) {
                ownedMember = _strdup(e->rawMember);
                memberToUse = ownedMember;
            }
            FreeMetaJsonList(&archList);
            free(archJson);
        }

        if (!memberToUse) {
            FILETIME c, a, w;
            SYSTEMTIME st;
            if (GetPathTimestampsW(vltItem, true, &c, &a, &w) && FileTimeToSystemTime(&c, &st)) {
                snprintf(
                    synthMember, sizeof(synthMember),
                    "\"%s\":{\"timestamp\":\"%04u-%02u-%02uT%02u:%02u:%02uZ\",\"source\":\"Local\"}",
                    itemUtf8, st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
                );
            } else {
                GetSystemTime(&st);
                snprintf(
                    synthMember, sizeof(synthMember),
                    "\"%s\":{\"timestamp\":\"%04u-%02u-%02uT%02u:%02u:%02uZ\",\"source\":\"Local\"}",
                    itemUtf8, st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
                );
            }
            memberToUse = synthMember;
        }

        EnsureContainerMetaEntry(cfg, vltCont, itemUtf8, memberToUse, preferUtf16);
        EnsureContainerMetaEntry(cfg, sysCont, itemUtf8, memberToUse, preferUtf16);
        free(ownedMember);

        // Remove restored item from archive now that it's safely back in Vault and System Pinned
        DeleteDirectoryRecursiveW(raw.items[i].path);
        RemoveItemMetaEntryFromFile(cfg, archMeta, raw.items[i].itemGuid);
        restored++;
    }

    free(raw.items);
    CleanupStagingDir(cfg);
    if (outRestored) *outRestored = restored;
    return true;
}
