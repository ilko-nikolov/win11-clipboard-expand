#include "config.h"
#include "patcher.h"
#include "vault.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        g_failures++; \
    } \
} while (0)

static bool WriteFileRawW(const WCHAR *path, const void *data, size_t len) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD wr = 0;
    BOOL ok = (len == 0) ? TRUE : (WriteFile(h, data, (DWORD)len, &wr, NULL) && wr == len);
    CloseHandle(h);
    return ok != FALSE;
}

static bool WriteUtf16MetaW(const WCHAR *path, const char *utf8) {
    int wLen = MultiByteToWideChar(CP_UTF8, 0, utf8, -1, NULL, 0);
    if (wLen <= 1) return false;
    size_t byteLen = 2 + (size_t)(wLen - 1) * sizeof(WCHAR);
    uint8_t *buf = (uint8_t *)malloc(byteLen);
    if (!buf) return false;
    buf[0] = 0xFF;
    buf[1] = 0xFE;
    MultiByteToWideChar(CP_UTF8, 0, utf8, -1, (WCHAR *)(buf + 2), wLen - 1);
    bool ok = WriteFileRawW(path, buf, byteLen);
    free(buf);
    return ok;
}

static size_t GetFileSizeBytesW(const WCHAR *path) {
    WIN32_FILE_ATTRIBUTE_DATA a;
    if (!GetFileAttributesExW(path, GetFileExInfoStandard, &a)) return (size_t)-1;
    return (size_t)(((uint64_t)a.nFileSizeHigh << 32) | a.nFileSizeLow);
}

static void DeleteTreeW(const WCHAR *dir) {
    WCHAR pat[MAX_UNLOCKER_PATH];
    if (!Path_JoinW(pat, MAX_UNLOCKER_PATH, dir, L"*")) return;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            WCHAR child[MAX_UNLOCKER_PATH];
            if (!Path_JoinW(child, MAX_UNLOCKER_PATH, dir, fd.cFileName)) continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                DeleteTreeW(child);
            } else {
                DeleteFileW(child);
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir);
}

static void TestStringsAndLogging(const WCHAR *tmpRoot) {
    WCHAR smallBuf[6];
    CHECK(!Str_CopyW(smallBuf, 6, L"123456789"), "Str_CopyW should report truncation");
    CHECK(wcscmp(smallBuf, L"12345") == 0, "Str_CopyW must null-terminate on truncation");
    CHECK(Str_CopyW(smallBuf, 6, L"abc"), "Str_CopyW should succeed when fitting");
    CHECK(wcscmp(smallBuf, L"abc") == 0, "Str_CopyW exact match");

    WCHAR joined[10];
    CHECK(!Path_JoinW(joined, 10, L"C:\\alpha", L"beta_long"), "Path_JoinW must reject overflow");
    CHECK(joined[0] == L'\0', "Path_JoinW must clear dst on overflow");
    CHECK(Path_JoinW(joined, 10, L"C:\\a\\", L"\\b"), "Path_JoinW normalizes slashes");
    CHECK(wcscmp(joined, L"C:\\a\\b") == 0, "Path_JoinW exact join");

    // Verify Unlocker_LogToFile preserves truncated long messages and rotates cleanly past 64 KiB
    WCHAR logPath[MAX_UNLOCKER_PATH];
    WCHAR oldLogPath[MAX_UNLOCKER_PATH];
    CHECK(Path_JoinW(logPath, MAX_UNLOCKER_PATH, tmpRoot, L"logs\\test.log"), "join logPath");
    CHECK(Path_JoinW(oldLogPath, MAX_UNLOCKER_PATH, tmpRoot, L"logs\\test.log.old"), "join oldLogPath");

    char hugeMsg[1600];
    memset(hugeMsg, 'X', sizeof(hugeMsg) - 1);
    hugeMsg[sizeof(hugeMsg) - 1] = '\0';
    memcpy(hugeMsg, "LONG_PREFIX_", 12);

    Unlocker_LogToFile(logPath, "%s", hugeMsg);
    size_t sz1 = GetFileSizeBytesW(logPath);
    CHECK(sz1 != (size_t)-1 && sz1 > 500, "Truncated log line must NOT be silently dropped");

    // Trigger rotation > 64 KiB
    for (int i = 0; i < 90; i++) {
        Unlocker_LogToFile(logPath, "%s_%d", hugeMsg, i);
    }
    CHECK(GetFileSizeBytesW(oldLogPath) != (size_t)-1, "Log rotation should produce .old file");
    CHECK(GetFileSizeBytesW(logPath) != (size_t)-1 && GetFileSizeBytesW(logPath) < 65536, "Active log should be rotated under 64 KiB");
}

static bool IsClientWindowsHost(void) {
    OSVERSIONINFOEXW ovi;
    ZeroMemory(&ovi, sizeof(ovi));
    ovi.dwOSVersionInfoSize = sizeof(ovi);
    ovi.wProductType = VER_NT_WORKSTATION;
    DWORDLONG mask = VerSetConditionMask(0, VER_PRODUCT_TYPE, VER_EQUAL);
    return VerifyVersionInfoW(&ovi, VER_PRODUCT_TYPE, mask) != FALSE;
}

static void TestRealSystemCbdhsvcScan(void) {
    WCHAR sysDir[MAX_PATH], sysDll[MAX_UNLOCKER_PATH];
    UINT n = GetSystemDirectoryW(sysDir, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetSystemDirectoryW");
    CHECK(Path_JoinW(sysDll, MAX_UNLOCKER_PATH, sysDir, L"cbdhsvc.dll"), "join System32\\cbdhsvc.dll");

    if (GetFileAttributesW(sysDll) == INVALID_FILE_ATTRIBUTES) {
        printf("SKIP: System32\\cbdhsvc.dll is not present on this host.\n");
        return;
    }

    PatchTargetRvas t;
    bool matched = Patcher_FindTargetsFromFile(sysDll, &t);
    if (!IsClientWindowsHost() && !matched) {
        printf("SKIP: Windows Server host cbdhsvc.dll differs from Windows 11 client signature.\n");
        return;
    }

    CHECK(matched, "Patcher_FindTargetsFromFile on live System32\\cbdhsvc.dll");
    CHECK(t.foundAllCore, "foundAllCore on live cbdhsvc.dll");
    CHECK(t.resolvedViaVtable, "resolvedViaVtable on live cbdhsvc.dll");
    CHECK(t.offMaxDiskSize == 0x58, "live offMaxDiskSize == 0x58");
    CHECK(t.offMaxItemSize == 0x60, "live offMaxItemSize == 0x60");
    CHECK(t.offMaxTotalSize == 0x68, "live offMaxTotalSize == 0x68");
    CHECK(t.offMaxItemsCount == 0x70, "live offMaxItemsCount == 0x70");
    CHECK(t.offMaxPinnedCount == 0x74, "live offMaxPinnedCount == 0x74");
    CHECK(t.getterForceDiskRva != 0, "live ForceDataDiskSerialization getter found");
}

// Builds a minimal synthetic mapped PE64 image in RWX memory with SHIFTED struct offsets
// (0x60, 0x68, 0x70, 0x78, 0x7C) plus a decoy duplicate getter in .text, and tests:
// - dynamic ctor offset extraction + vtable resolution (using REX.R r8 LEA)
// - 10-byte, 11-byte (2..4 GiB), and 16-byte (>4 GiB) U64 getter patching & inspection
// - ForceDiskPersist toggle ON and back OFF via live-patch
static void TestSyntheticShiftedPeAndPatchRoundTrip(void) {
    const size_t imgSize = 0x4000;
    uint8_t *img = (uint8_t *)VirtualAlloc(NULL, imgSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(img != NULL, "VirtualAlloc synthetic PE");
    if (!img) return;
    memset(img, 0, imgSize);

    // DOS + NT64 headers
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)img;
    dos->e_magic  = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;

    IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(img + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.NumberOfSections = 2;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.ImageBase = (ULONGLONG)(uintptr_t)img;
    nt->OptionalHeader.SizeOfImage = (DWORD)imgSize;

    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    memcpy(sec[0].Name, ".text\0\0\0", 8);
    sec[0].VirtualAddress = 0x1000;
    sec[0].Misc.VirtualSize = 0x1000;
    sec[0].PointerToRawData = 0x1000;
    sec[0].SizeOfRawData = 0x1000;

    memcpy(sec[1].Name, ".rdata\0\0", 8);
    sec[1].VirtualAddress = 0x2000;
    sec[1].Misc.VirtualSize = 0x1000;
    sec[1].PointerToRawData = 0x2000;
    sec[1].SizeOfRawData = 0x1000;

    // Fill .text with 0xCC padding
    memset(img + 0x1000, 0xCC, 0x1000);

    // Place shifted constructor at RVA 0x1100:
    // 0x1100: lea r8, [rip + disp] -> vtable at RVA 0x2100 (4C 8D 05 disp32)
    // 0x1107: mov [rbx], r8                                (4C 89 03)
    // 0x110A: shifted ctor stores (+0x60, +0x68, +0x70, +0x78, +0x7C)
    uint32_t leaRva = 0x1100;
    int32_t leaDisp = (int32_t)(0x2100 - (leaRva + 7));
    img[0x1100] = 0x4C; img[0x1101] = 0x8D; img[0x1102] = 0x05;
    memcpy(img + 0x1103, &leaDisp, 4);
    img[0x1107] = 0x4C; img[0x1108] = 0x89; img[0x1109] = 0x03;

    const uint8_t shiftedCtor[35] = {
        0x48, 0xC7, 0x43, 0x60, 0x00, 0x00, 0xA0, 0x00,
        0x48, 0xC7, 0x43, 0x68, 0x00, 0x00, 0x40, 0x00,
        0x48, 0xC7, 0x43, 0x70, 0x00, 0x00, 0x50, 0x00,
        0xB8, 0x19, 0x00, 0x00, 0x00,
        0x89, 0x43, 0x78,
        0x89, 0x43, 0x7C
    };
    memcpy(img + 0x110A, shiftedCtor, 35);

    // Place real getters in .text
    const uint8_t gForce[22] = {
        0x48, 0x83, 0xEC, 0x28, 0x48, 0x83, 0xC1, 0x4D,
        0xE8, 0x11, 0x22, 0x33, 0x44, 0x88, 0x02, 0x33,
        0xC0, 0x48, 0x83, 0xC4, 0x28, 0xC3
    };
    const uint8_t gDisk[11]   = {0x48, 0x8B, 0x41, 0x60, 0x90, 0x48, 0x89, 0x02, 0x33, 0xC0, 0xC3};
    const uint8_t gItem[11]   = {0x48, 0x8B, 0x41, 0x68, 0x90, 0x48, 0x89, 0x02, 0x33, 0xC0, 0xC3};
    const uint8_t gTotal[11]  = {0x48, 0x8B, 0x41, 0x70, 0x90, 0x48, 0x89, 0x02, 0x33, 0xC0, 0xC3};
    const uint8_t gCount[9]   = {0x8B, 0x41, 0x78, 0x90, 0x89, 0x02, 0x33, 0xC0, 0xC3};
    const uint8_t gPinned[9]  = {0x8B, 0x41, 0x7C, 0x90, 0x89, 0x02, 0x33, 0xC0, 0xC3};
    const uint8_t gNoop[3]    = {0x33, 0xC0, 0xC3};

    memcpy(img + 0x1200, gForce, sizeof(gForce));
    memcpy(img + 0x1220, gDisk, sizeof(gDisk));
    memcpy(img + 0x1240, gItem, sizeof(gItem));
    memcpy(img + 0x1260, gTotal, sizeof(gTotal));
    memcpy(img + 0x1280, gCount, sizeof(gCount));
    memcpy(img + 0x1290, gPinned, sizeof(gPinned));
    memcpy(img + 0x12A0, gNoop, sizeof(gNoop));

    // Place a DECOY duplicate of gItem at 0x1300 to prove vtable resolution beats non-unique .text!
    memcpy(img + 0x1300, gItem, sizeof(gItem));

    // Build vtable at RVA 0x2100:
    // slot 0: ForceDisk (0x1200), slot 1: noop, slot 2: Disk (0x1220), slot 3: Item (0x1240),
    // slot 4: Total (0x1260), slot 5: Count (0x1280), slot 6: Pinned (0x1290)
    uint64_t base = (uint64_t)(uintptr_t)img;
    uint64_t vt[7] = {
        base + 0x1200, base + 0x12A0, base + 0x1220,
        base + 0x1240, base + 0x1260, base + 0x1280, base + 0x1290
    };
    memcpy(img + 0x2100, vt, sizeof(vt));

    PatchTargetRvas targets;
    CHECK(Patcher_FindTargetsFromBuffer(img, imgSize, true, &targets), "FindTargetsFromBuffer on shifted synthetic PE");
    CHECK(targets.resolvedViaVtable, "Shifted synthetic PE resolved via vtable");
    CHECK(targets.offMaxDiskSize == 0x60 && targets.offMaxItemSize == 0x68 &&
          targets.offMaxTotalSize == 0x70 && targets.offMaxItemsCount == 0x78 &&
          targets.offMaxPinnedCount == 0x7C && targets.offForceDisk == 0x4D,
          "All dynamic offsets extracted correctly");
    CHECK(targets.getterMaxItemSizeRva == 0x1240, "Vtable picked real getter (0x1240) instead of failing on decoy (0x1300)");

    // Round-trip A: 10-byte (<2GiB), 11-byte (2..4GiB), 16-byte (>4GiB) all in one config!
    UnlockerConfig cfg;
    ZeroMemory(&cfg, sizeof(cfg));
    cfg.maxPinnedItems         = 777;
    cfg.maxHistoryItems        = 888;
    cfg.maxItemSizeBytes       = 128ULL * 1024ULL * 1024ULL;       // 10-byte encoding (<= 0x7FFFFFFF)
    cfg.maxDiskItemSizeBytes   = 3072ULL * 1024ULL * 1024ULL;      // 11-byte encoding (0xC0000000)
    cfg.maxTotalSizeBytes      = 6144ULL * 1024ULL * 1024ULL;      // 16-byte encoding (0x180000000)
    cfg.persistUnpinnedHistory = true;

    PatchReport rep = {0};
    CHECK(Patcher_ApplyInProcess((HMODULE)img, &cfg, &rep), "Patcher_ApplyInProcess on synthetic PE");
    CHECK(rep.allCoreSucceeded && rep.forceDiskPatched, "All patches including ForceDisk succeeded");

    // Verify 11-byte encoding opcode 0xB8 on MaxDisk (3 GiB) and 16-byte opcode 0x48 0xB8 on MaxTotal (6 GiB)
    CHECK(img[0x1220] == 0xB8, "3 GiB getter uses compact 11-byte mov eax, imm32 encoding");
    CHECK(img[0x1260] == 0x48 && img[0x1261] == 0xB8, "6 GiB getter uses 16-byte mov rax, imm64 encoding");
    CHECK(img[0x1300] == 0x48 && img[0x1301] == 0x8B, "Decoy getter must remain untouched");

    // Inspect back via Patcher_InspectRemote on GetCurrentProcess()
    LiveLimitsStatus live = {0};
    CHECK(Patcher_InspectRemote(GetCurrentProcess(), (uintptr_t)img, &targets, &live), "Patcher_InspectRemote");
    CHECK(live.ctorState == PATCH_STATE_PATCHED, "ctor state PATCHED");
    CHECK(live.maxPinnedState == PATCH_STATE_PATCHED && live.maxPinnedValue == 777, "maxPinned decoded == 777");
    CHECK(live.maxHistoryState == PATCH_STATE_PATCHED && live.maxHistoryValue == 888, "maxHistory decoded == 888");
    CHECK(live.maxItemSizeState == PATCH_STATE_PATCHED && live.maxItemSizeValue == cfg.maxItemSizeBytes, "maxItem decoded == 128 MiB");
    CHECK(live.maxDiskSizeState == PATCH_STATE_PATCHED && live.maxDiskSizeValue == cfg.maxDiskItemSizeBytes, "maxDisk decoded == 3 GiB");
    CHECK(live.maxTotalSizeState == PATCH_STATE_PATCHED && live.maxTotalSizeValue == cfg.maxTotalSizeBytes, "maxTotal decoded == 6 GiB");
    CHECK(live.forceDiskState == PATCH_STATE_PATCHED && live.forceDiskValue == true, "forceDisk decoded == ON");

    // Test toggling ForceDiskPersist back OFF via Patcher_ApplyRemote
    cfg.persistUnpinnedHistory = false;
    ZeroMemory(&rep, sizeof(rep));
    CHECK(Patcher_ApplyRemote(GetCurrentProcess(), 0, (uintptr_t)img, &targets, &cfg, &rep), "Patcher_ApplyRemote toggle off");
    CHECK(rep.forceDiskPatched, "ForceDiskPersist reverted cleanly");
    ZeroMemory(&live, sizeof(live));
    CHECK(Patcher_InspectRemote(GetCurrentProcess(), (uintptr_t)img, &targets, &live), "Inspect after toggle off");
    CHECK(live.forceDiskState == PATCH_STATE_PATCHED && live.forceDiskValue == false, "forceDisk decoded == OFF");

    VirtualFree(img, 0, MEM_RELEASE);
}

static void CreateMockPinnedItem(const WCHAR *containerDir, const WCHAR *itemGuid, const char *payload, size_t payloadLen) {
    WCHAR itemDir[MAX_UNLOCKER_PATH], metaPath[MAX_UNLOCKER_PATH], dataPath[MAX_UNLOCKER_PATH];
    Path_JoinW(itemDir, MAX_UNLOCKER_PATH, containerDir, itemGuid);
    Dir_CreateRecursiveW(itemDir);
    Path_JoinW(metaPath, MAX_UNLOCKER_PATH, itemDir, L"metadata.json");
    Path_JoinW(dataPath, MAX_UNLOCKER_PATH, itemDir, L"Qml0bWFw");
    WriteUtf16MetaW(metaPath, "{\"formatMetadata\":{\"Bitmap\":{\"dataType\":\"Stream\"}}}");
    WriteFileRawW(dataPath, payload, payloadLen);
}

static void TestVaultIntegrityArchiveAndCircuitBreaker(const WCHAR *tmpRoot) {
    UnlockerConfig cfg;
    ZeroMemory(&cfg, sizeof(cfg));
    cfg.archiveUnpinned = true;
    cfg.maxArchiveItems = 50;
    Path_JoinW(cfg.systemPinnedDir, MAX_UNLOCKER_PATH, tmpRoot, L"SysPinned");
    Path_JoinW(cfg.vaultRootDir,    MAX_UNLOCKER_PATH, tmpRoot, L"Vault");
    Path_JoinW(cfg.vaultPinnedDir,  MAX_UNLOCKER_PATH, tmpRoot, L"Vault\\Pinned");
    Path_JoinW(cfg.vaultArchiveDir, MAX_UNLOCKER_PATH, tmpRoot, L"Vault\\UnpinnedArchive");
    Path_JoinW(cfg.vaultLogPath,    MAX_UNLOCKER_PATH, tmpRoot, L"Vault\\service.log");

    const WCHAR *kCont  = L"{11111111-1111-1111-1111-111111111111}";
    const WCHAR *kItems[6] = {
        L"{AAAAAAAA-0001-0001-0001-000000000001}",
        L"{AAAAAAAA-0002-0002-0002-000000000002}",
        L"{AAAAAAAA-0003-0003-0003-000000000003}",
        L"{AAAAAAAA-0004-0004-0004-000000000004}",
        L"{AAAAAAAA-0005-0005-0005-000000000005}",
        L"{AAAAAAAA-0006-0006-0006-000000000006}",
    };

    WCHAR sysCont[MAX_UNLOCKER_PATH], sysMeta[MAX_UNLOCKER_PATH];
    Path_JoinW(sysCont, MAX_UNLOCKER_PATH, cfg.systemPinnedDir, kCont);
    Dir_CreateRecursiveW(sysCont);
    Path_JoinW(sysMeta, MAX_UNLOCKER_PATH, sysCont, L"metadata.json");

    for (int i = 0; i < 6; i++) {
        CreateMockPinnedItem(sysCont, kItems[i], "SHORT", 5);
    }
    WriteUtf16MetaW(sysMeta,
        "{\"items\":{"
        "\"{AAAAAAAA-0001-0001-0001-000000000001}\":{\"timestamp\":\"2026-01-01T10:00:01Z\",\"source\":\"Local\"},"
        "\"{AAAAAAAA-0002-0002-0002-000000000002}\":{\"timestamp\":\"2026-01-01T10:00:02Z\",\"source\":\"Local\"},"
        "\"{AAAAAAAA-0003-0003-0003-000000000003}\":{\"timestamp\":\"2026-01-01T10:00:03Z\",\"source\":\"Local\"},"
        "\"{AAAAAAAA-0004-0004-0004-000000000004}\":{\"timestamp\":\"2026-01-01T10:00:04Z\",\"source\":\"Local\"},"
        "\"{AAAAAAAA-0005-0005-0005-000000000005}\":{\"timestamp\":\"2026-01-01T10:00:05Z\",\"source\":\"Local\"},"
        "\"{AAAAAAAA-0006-0006-0006-000000000006}\":{\"timestamp\":\"2026-01-01T10:00:06Z\",\"source\":\"Local\"}"
        "}}"
    );

    // 1. Initial backup via Vault_RestoreBeforeServiceStart
    VaultStats st = {0};
    CHECK(Vault_RestoreBeforeServiceStart(&cfg, &st), "Initial Vault_RestoreBeforeServiceStart");
    CHECK(st.backedUpToVault == 6 && st.vaultPinnedCount == 6, "All 6 items backed up to Vault");

    // 2. Payload size change WITHOUT changing metadata.json must still trigger re-sync!
    WCHAR sysItem1Data[MAX_UNLOCKER_PATH], vltItem1Data[MAX_UNLOCKER_PATH];
    Path_JoinW(sysItem1Data, MAX_UNLOCKER_PATH, sysCont, L"{AAAAAAAA-0001-0001-0001-000000000001}\\Qml0bWFw");
    Path_JoinW(vltItem1Data, MAX_UNLOCKER_PATH, cfg.vaultPinnedDir, L"{11111111-1111-1111-1111-111111111111}\\{AAAAAAAA-0001-0001-0001-000000000001}\\Qml0bWFw");
    char bigPayload[4096];
    memset(bigPayload, 'B', sizeof(bigPayload));
    WriteFileRawW(sysItem1Data, bigPayload, sizeof(bigPayload));

    bool retry = false;
    CHECK(Vault_SyncActiveSession(&cfg, &st, &retry), "Sync after payload resize");
    CHECK(st.backedUpToVault == 1, "Resized payload detected even with identical metadata.json");
    CHECK(GetFileSizeBytesW(vltItem1Data) == sizeof(bigPayload), "Vault payload updated to 4096 bytes");

    // 3. Interrupted restore recovery: delete payload in SysPinned while keeping metadata.json
    DeleteFileW(sysItem1Data);
    CHECK(Vault_RestoreBeforeServiceStart(&cfg, &st), "Restore heals missing payload file");
    CHECK(st.restoredToSystem == 1, "Item with missing payload restored");
    CHECK(GetFileSizeBytesW(sysItem1Data) == sizeof(bigPayload), "Restored payload size == 4096");

    // 4. Single unpin -> archived WITH metadata.json timestamp -> list -> restore back!
    WCHAR sysItem6Dir[MAX_UNLOCKER_PATH];
    Path_JoinW(sysItem6Dir, MAX_UNLOCKER_PATH, sysCont, kItems[5]);
    DeleteTreeW(sysItem6Dir);
    WriteUtf16MetaW(sysMeta,
        "{\"items\":{"
        "\"{AAAAAAAA-0001-0001-0001-000000000001}\":{\"timestamp\":\"2026-01-01T10:00:01Z\",\"source\":\"Local\"},"
        "\"{AAAAAAAA-0002-0002-0002-000000000002}\":{\"timestamp\":\"2026-01-01T10:00:02Z\",\"source\":\"Local\"},"
        "\"{AAAAAAAA-0003-0003-0003-000000000003}\":{\"timestamp\":\"2026-01-01T10:00:03Z\",\"source\":\"Local\"},"
        "\"{AAAAAAAA-0004-0004-0004-000000000004}\":{\"timestamp\":\"2026-01-01T10:00:04Z\",\"source\":\"Local\"},"
        "\"{AAAAAAAA-0005-0005-0005-000000000005}\":{\"timestamp\":\"2026-01-01T10:00:05Z\",\"source\":\"Local\"}"
        "}}"
    );

    CHECK(Vault_SyncActiveSession(&cfg, &st, &retry), "Sync single unpin");
    CHECK(!st.massDeleteBlocked && st.archivedFromVault == 1 && st.archiveCount == 1 && st.vaultPinnedCount == 5,
          "Single unpin archived cleanly");

    VaultArchiveItem *archItems = NULL;
    uint32_t archCount = 0;
    CHECK(Vault_ListArchive(&cfg, &archItems, &archCount), "Vault_ListArchive");
    CHECK(archCount == 1, "1 archived item listed");
    if (archCount == 1) {
        CHECK(_wcsicmp(archItems[0].itemGuid, kItems[5]) == 0, "Archived GUID matches item 6");
        CHECK(strcmp(archItems[0].pinTimestamp, "2026-01-01T10:00:06Z") == 0, "Archived pinTimestamp preserved in metadata.json");
    }
    free(archItems);

    uint32_t restoredFromArch = 0;
    CHECK(Vault_RestoreFromArchive(&cfg, kItems[5], &restoredFromArch) && restoredFromArch == 1, "Vault_RestoreFromArchive");
    Vault_GetCounts(&cfg, &st);
    CHECK(st.systemPinnedCount == 6 && st.vaultPinnedCount == 6 && st.archiveCount == 0, "Item 6 restored to System & Vault");

    // Verify container metadata.json in System Pinned now contains item 6's timestamp again
    HANDLE hMeta = CreateFileW(sysMeta, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hMeta != INVALID_HANDLE_VALUE, "Open restored sysMeta");
    if (hMeta != INVALID_HANDLE_VALUE) {
        BYTE raw[8192] = {0};
        DWORD rd = 0;
        ReadFile(hMeta, raw, sizeof(raw) - 2, &rd, NULL);
        CloseHandle(hMeta);
        CHECK(rd > 2 && raw[0] == 0xFF && raw[1] == 0xFE, "Restored metadata.json preserved UTF-16LE BOM");
        WCHAR *wText = (WCHAR *)(raw + 2);
        wText[(rd - 2) / 2] = L'\0';
        CHECK(wcsstr(wText, L"2026-01-01T10:00:06Z") != NULL, "Restored metadata.json contains item 6 timestamp");
    }

    // 5. Mass-deletion circuit breaker: wipe ALL 6 items in System Pinned -> Vault MUST stay untouched!
    for (int i = 0; i < 6; i++) {
        WCHAR d[MAX_UNLOCKER_PATH];
        Path_JoinW(d, MAX_UNLOCKER_PATH, sysCont, kItems[i]);
        DeleteTreeW(d);
    }
    CHECK(Vault_SyncActiveSession(&cfg, &st, &retry), "Sync under mass wipe");
    CHECK(st.massDeleteBlocked, "Mass-deletion circuit breaker tripped");
    CHECK(st.vaultPinnedCount == 6 && st.archivedFromVault == 0, "All 6 items preserved intact in Vault Pinned");

    // Pre-start restore must now recover all 6 wiped items back to System Pinned!
    CHECK(Vault_RestoreBeforeServiceStart(&cfg, &st), "Restore after simulated wipe");
    CHECK(st.restoredToSystem == 6 && st.systemPinnedCount == 6, "All 6 wiped items restored to System Pinned");
}

int main(void) {
    WCHAR tempBase[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tempBase);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");

    WCHAR tmpRoot[MAX_UNLOCKER_PATH];
    WCHAR sub[64];
    _snwprintf(sub, 64, L"win11_clip_expand_test_%lu", (unsigned long)GetCurrentProcessId());
    sub[63] = L'\0';
    CHECK(Path_JoinW(tmpRoot, MAX_UNLOCKER_PATH, tempBase, sub), "join tmpRoot");
    DeleteTreeW(tmpRoot);
    CHECK(Dir_CreateRecursiveW(tmpRoot), "create tmpRoot");

    TestStringsAndLogging(tmpRoot);
    TestRealSystemCbdhsvcScan();
    TestSyntheticShiftedPeAndPatchRoundTrip();
    TestVaultIntegrityArchiveAndCircuitBreaker(tmpRoot);

    DeleteTreeW(tmpRoot);

    if (g_failures == 0) {
        printf("ALL UNIT TESTS PASSED!\n");
        return 0;
    }
    fprintf(stderr, "%d test assertion(s) FAILED.\n", g_failures);
    return 1;
}
