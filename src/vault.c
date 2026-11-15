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
    return (len >= 38 && name[len - 1] == L'}');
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

static bool DeleteDirectoryRecursiveW(const WCHAR *dirPath) {
    WCHAR pattern[MAX_UNLOCKER_PATH];
    if (!Path_JoinW(pattern, MAX_UNLOCKER_PATH, dirPath, L"*")) return false;

    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(pattern, &fd);
    if (hFind == INVALID_HANDLE_VALUE) {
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
    DWORD attr = GetFileAttributesW(dirPath);
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_READONLY)) {
        SetFileAttributesW(dirPath, attr & ~FILE_ATTRIBUTE_READONLY);
    }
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

static bool ItemLooksComplete(const WCHAR *itemDir) {
    WCHAR metaPath[MAX_UNLOCKER_PATH];
    if (!Path_JoinW(metaPath, MAX_UNLOCKER_PATH, itemDir, L"metadata.json")) return false;
    return FileExistsW(metaPath);
}

static bool ItemNeedsBackupUpdate(const WCHAR *srcItemDir, const WCHAR *dstItemDir) {
    if (!DirExistsW(dstItemDir) || !ItemLooksComplete(dstItemDir)) return true;

    WCHAR srcMeta[MAX_UNLOCKER_PATH], dstMeta[MAX_UNLOCKER_PATH];
    Path_JoinW(srcMeta, MAX_UNLOCKER_PATH, srcItemDir, L"metadata.json");
    Path_JoinW(dstMeta, MAX_UNLOCKER_PATH, dstItemDir, L"metadata.json");

    WIN32_FILE_ATTRIBUTE_DATA sAttr, dAttr;
    if (!GetFileAttributesExW(srcMeta, GetFileExInfoStandard, &sAttr) ||
        !GetFileAttributesExW(dstMeta, GetFileExInfoStandard, &dAttr)) {
        return true;
    }
    if (sAttr.nFileSizeLow != dAttr.nFileSizeLow ||
        CompareFileTime(&sAttr.ftLastWriteTime, &dAttr.ftLastWriteTime) != 0) {
        return true;
    }

    return CountFilesInDirW(srcItemDir) != CountFilesInDirW(dstItemDir);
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

typedef struct MirrorCopyCtx {
    const WCHAR *dstRoot;
    uint32_t     copiedCount;
    bool         onlyIfMissingAtDst;
    bool         checkCompleteness;
    bool        *outRetry;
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
        if (DirExistsW(dstItemDir) && ItemLooksComplete(dstItemDir)) {
            return;
        }
    } else {
        if (!ItemNeedsBackupUpdate(srcItemDir, dstItemDir)) {
            return;
        }
    }

    bool retry = false;
    if (CopyDirectoryPreserveTimesW(srcItemDir, dstItemDir, &retry)) {
        ctx->copiedCount++;
    } else if (retry && ctx->outRetry) {
        *ctx->outRetry = true;
    }
}

typedef struct ArchiveEntry {
    FILETIME ft;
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
    (void)rootPath; (void)containerName; (void)itemName;
    ArchiveListCtx *ctx = (ArchiveListCtx *)rawCtx;
    if (ctx->count == ctx->cap) {
        uint32_t newCap = (ctx->cap == 0) ? 64U : ctx->cap * 2U;
        ArchiveEntry *next = (ArchiveEntry *)realloc(ctx->items, (size_t)newCap * sizeof(ArchiveEntry));
        if (!next) return;
        ctx->items = next;
        ctx->cap = newCap;
    }
    ArchiveEntry *e = &ctx->items[ctx->count++];
    _snwprintf(e->path, MAX_UNLOCKER_PATH, L"%ls", itemDir);
    FILETIME c, a, w;
    if (GetPathTimestampsW(itemDir, true, &c, &a, &w)) {
        e->ft = w;
    } else {
        e->ft.dwLowDateTime = 0;
        e->ft.dwHighDateTime = 0;
    }
}

static int __cdecl CompareArchiveOldestFirst(const void *pa, const void *pb) {
    const ArchiveEntry *a = (const ArchiveEntry *)pa;
    const ArchiveEntry *b = (const ArchiveEntry *)pb;
    return CompareFileTime(&a->ft, &b->ft);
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
        }
    }
    free(list.items);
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

static bool CopyFileIfChangedW(const WCHAR *srcFile, const WCHAR *dstFile, bool *outSharingRetry) {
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
    char  guidKey[48];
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

static bool AppendMetaEntry(MetaJsonList *list, const char *guidKey, const char *rawStart, size_t rawLen) {
    for (size_t i = 0; i < list->count; i++) {
        if (_stricmp(list->items[i].guidKey, guidKey) == 0) {
            return true; // Duplicate ignored (first/primary wins)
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
    _snprintf(e->guidKey, sizeof(e->guidKey), "%s", guidKey);
    e->rawMember = copy;
    return true;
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
        char guidKey[48] = {0};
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
            AppendMetaEntry(outList, guidKey, keyStart, (size_t)(valEnd - keyStart));
        }
        p = valEnd;
    }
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
                CopyFileIfChangedW(sysMeta, vltMeta, outRetry);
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
            CopyFileIfChangedW(vltMeta, sysMeta, NULL);
            continue;
        }

        size_t sysLen = 0, vltLen = 0;
        BOOL sysWasUtf16 = FALSE, vltWasUtf16 = FALSE;
        char *sysJson = ReadMetadataAsUtf8(sysMeta, &sysLen, &sysWasUtf16);
        char *vltJson = ReadMetadataAsUtf8(vltMeta, &vltLen, &vltWasUtf16);
        if (!sysJson || !vltJson) {
            free(sysJson);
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
                AppendMetaEntry(&merged, vltList.items[i].guidKey, vltList.items[i].rawMember, rawLen);
            }
        }

        if (merged.count > origCount) {
            size_t totalBytes = 32;
            for (size_t i = 0; i < merged.count; i++) {
                totalBytes += strlen(merged.items[i].rawMember) + 2;
            }
            char *outBuf = (char *)malloc(totalBytes);
            if (outBuf) {
                size_t pos = 0;
                pos += (size_t)_snprintf(outBuf + pos, totalBytes - pos, "{\"items\":{");
                for (size_t i = 0; i < merged.count; i++) {
                    if (i > 0) outBuf[pos++] = ',';
                    size_t mLen = strlen(merged.items[i].rawMember);
                    memcpy(outBuf + pos, merged.items[i].rawMember, mLen);
                    pos += mLen;
                }
                pos += (size_t)_snprintf(outBuf + pos, totalBytes - pos, "}}");

                if (sysWasUtf16 || vltWasUtf16) {
                    int wLen = MultiByteToWideChar(CP_UTF8, 0, outBuf, (int)pos, NULL, 0);
                    if (wLen > 0) {
                        WCHAR *wBuf = (WCHAR *)malloc((size_t)wLen * sizeof(WCHAR));
                        if (wBuf) {
                            MultiByteToWideChar(CP_UTF8, 0, outBuf, (int)pos, wBuf, wLen);
                            HANDLE hOut = CreateFileW(sysMeta, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                            if (hOut != INVALID_HANDLE_VALUE) {
                                static const unsigned char utf16LeBom[2] = { 0xFF, 0xFE };
                                DWORD wr = 0;
                                WriteFile(hOut, utf16LeBom, 2, &wr, NULL);
                                WriteFile(hOut, wBuf, (DWORD)((size_t)wLen * sizeof(WCHAR)), &wr, NULL);
                                CloseHandle(hOut);
                            }
                            free(wBuf);
                        }
                    }
                } else {
                    HANDLE hOut = CreateFileW(sysMeta, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                    if (hOut != INVALID_HANDLE_VALUE) {
                        DWORD wr = 0;
                        WriteFile(hOut, outBuf, (DWORD)pos, &wr, NULL);
                        CloseHandle(hOut);
                    }
                }
                free(outBuf);
            }
        }

        FreeMetaJsonList(&vltList);
        FreeMetaJsonList(&merged);
        free(vltJson);
        free(sysJson);
    } while (FindNextFileW(hC, &cfd));
    FindClose(hC);
}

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

    VaultStats st = {0};

    // 1. Restore any Vault item missing from System Pinned (e.g. wiped by unpatched cbdhsvc after update)
    MirrorCopyCtx restoreCtx = {
        .dstRoot            = cfg->systemPinnedDir,
        .copiedCount        = 0,
        .onlyIfMissingAtDst = true,
        .checkCompleteness  = true,
        .outRetry           = NULL
    };
    EnumeratePinnedTree(cfg->vaultPinnedDir, MirrorCopyVisitor, &restoreCtx);
    st.restoredToSystem = restoreCtx.copiedCount;

    // 2. Restore / merge container-level metadata.json index entries for all restored folders
    RestoreAndMergeContainerMetadata(cfg);

    // 3. Back up any existing System Pinned items & container metadata not yet in Vault
    MirrorCopyCtx backupCtx = {
        .dstRoot            = cfg->vaultPinnedDir,
        .copiedCount        = 0,
        .onlyIfMissingAtDst = false,
        .checkCompleteness  = true,
        .outRetry           = NULL
    };
    EnumeratePinnedTree(cfg->systemPinnedDir, MirrorCopyVisitor, &backupCtx);
    SyncContainerMetadataToVault(cfg, NULL);
    st.backedUpToVault = backupCtx.copiedCount;

    Vault_GetCounts(cfg, &st);
    st.restoredToSystem = restoreCtx.copiedCount;
    st.backedUpToVault  = backupCtx.copiedCount;
    if (outStats) *outStats = st;
    return true;
}

bool Vault_BackupOnly(const UnlockerConfig *cfg, VaultStats *outStats) {
    if (!cfg) return false;
    Dir_CreateRecursiveW(cfg->vaultPinnedDir);

    MirrorCopyCtx backupCtx = {
        .dstRoot            = cfg->vaultPinnedDir,
        .copiedCount        = 0,
        .onlyIfMissingAtDst = false,
        .checkCompleteness  = true,
        .outRetry           = NULL
    };
    EnumeratePinnedTree(cfg->systemPinnedDir, MirrorCopyVisitor, &backupCtx);
    SyncContainerMetadataToVault(cfg, NULL);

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
        .dstRoot            = cfg->vaultPinnedDir,
        .copiedCount        = 0,
        .onlyIfMissingAtDst = false,
        .checkCompleteness  = true,
        .outRetry           = &retry
    };
    EnumeratePinnedTree(cfg->systemPinnedDir, MirrorCopyVisitor, &backupCtx);

    // Sync intentional deletions/unpins from System -> Vault/UnpinnedArchive
    PruneMissingCtx pruneCtx = {
        .cfg          = cfg,
        .removedCount = 0
    };
    EnumeratePinnedTree(cfg->vaultPinnedDir, HandleVaultMissingOnSystemVisitor, &pruneCtx);
    if (pruneCtx.removedCount > 0 && cfg->archiveUnpinned) {
        PruneArchiveIfNeeded(cfg);
    }

    // Always keep container-level metadata.json synced after item mirror/prune
    SyncContainerMetadataToVault(cfg, &retry);

    if (outShouldRetry) *outShouldRetry = retry;

    if (outStats) {
        Vault_GetCounts(cfg, outStats);
        outStats->backedUpToVault   = backupCtx.copiedCount;
        outStats->archivedFromVault = pruneCtx.removedCount;
    }
    return true;
}
