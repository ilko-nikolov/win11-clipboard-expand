#include "patcher.h"
#include <stdlib.h>
#include <string.h>

typedef struct MemoryWriterCtx {
    bool      isRemote;
    HANDLE    hProcess;
    uintptr_t modBase;
} MemoryWriterCtx;

static bool WriteCodeBytes(const MemoryWriterCtx *ctx, uint32_t rva, const uint8_t *bytes, size_t len, DWORD *outErr) {
    LPVOID addr = (LPVOID)(ctx->modBase + (uintptr_t)rva);
    DWORD oldProt = 0;

    if (!ctx->isRemote) {
        if (!VirtualProtect(addr, len, PAGE_EXECUTE_READWRITE, &oldProt)) {
            if (outErr) *outErr = GetLastError();
            return false;
        }
        memcpy(addr, bytes, len);
        DWORD unused = 0;
        VirtualProtect(addr, len, oldProt, &unused);
        FlushInstructionCache(GetCurrentProcess(), addr, len);
        return true;
    } else {
        if (!VirtualProtectEx(ctx->hProcess, addr, len, PAGE_EXECUTE_READWRITE, &oldProt)) {
            if (outErr) *outErr = GetLastError();
            return false;
        }
        SIZE_T written = 0;
        BOOL ok = WriteProcessMemory(ctx->hProcess, addr, bytes, len, &written);
        DWORD wrErr = ok ? 0 : GetLastError();
        DWORD unused = 0;
        VirtualProtectEx(ctx->hProcess, addr, len, oldProt, &unused);
        FlushInstructionCache(ctx->hProcess, addr, len);
        if (!ok || written != len) {
            if (outErr) *outErr = wrErr ? wrErr : ERROR_PARTIAL_COPY;
            return false;
        }
        return true;
    }
}

static bool ReadCodeBytes(HANDLE hProcess, uintptr_t modBase, uint32_t rva, uint8_t *outBuf, size_t len) {
    SIZE_T read = 0;
    LPVOID addr = (LPVOID)(modBase + (uintptr_t)rva);
    return ReadProcessMemory(hProcess, addr, outBuf, len, &read) && read == len;
}

static const uint8_t *FindPatternUniqueMasked(
    const uint8_t *buf,
    size_t len,
    const uint8_t *pat,
    const uint8_t *mask,
    size_t patLen,
    size_t *outOffset
) {
    if (!buf || !pat || patLen == 0 || len < patLen) return NULL;
    size_t hits = 0;
    size_t firstHit = 0;

    for (size_t i = 0; i <= len - patLen; i++) {
        bool match = true;
        for (size_t j = 0; j < patLen; j++) {
            if ((!mask || mask[j] != 0) && buf[i + j] != pat[j]) {
                match = false;
                break;
            }
        }
        if (match) {
            if (hits == 0) firstHit = i;
            hits++;
            if (hits > 1) return NULL; // Require unambiguous unique signature
        }
    }
    if (hits != 1) return NULL;
    if (outOffset) *outOffset = firstHit;
    return buf + firstHit;
}

static uint32_t MeasureGetterSlotCap(const uint8_t *buf, size_t bufLen, size_t offset, uint32_t origLen) {
    uint32_t cap = origLen;
    size_t limit = offset + 32;
    if (limit > bufLen) limit = bufLen;
    for (size_t p = offset + origLen; p < limit; p++) {
        if (buf[p] == 0xCC || buf[p] == 0x90) {
            cap++;
        } else {
            break;
        }
    }
    return cap;
}

static bool FindGetterWithOptionalNop(
    const uint8_t *buf,
    size_t bufLen,
    uint32_t textRva,
    const uint8_t *patWithNop,
    size_t lenWithNop,
    const uint8_t *patNoNop,
    size_t lenNoNop,
    uint32_t *outRva,
    uint32_t *outOrigLen,
    uint32_t *outSlotCap
) {
    size_t off = 0;
    if (FindPatternUniqueMasked(buf, bufLen, patWithNop, NULL, lenWithNop, &off)) {
        *outRva     = textRva + (uint32_t)off;
        *outOrigLen = (uint32_t)lenWithNop;
        *outSlotCap = MeasureGetterSlotCap(buf, bufLen, off, (uint32_t)lenWithNop);
        return true;
    }
    if (FindPatternUniqueMasked(buf, bufLen, patNoNop, NULL, lenNoNop, &off)) {
        *outRva     = textRva + (uint32_t)off;
        *outOrigLen = (uint32_t)lenNoNop;
        *outSlotCap = MeasureGetterSlotCap(buf, bufLen, off, (uint32_t)lenNoNop);
        return true;
    }
    return false;
}

static bool ScanTextBufferForTargets(const uint8_t *buf, size_t bufLen, uint32_t textRva, PatchTargetRvas *out) {
    ZeroMemory(out, sizeof(*out));
    out->textRva  = textRva;
    out->textSize = (uint32_t)bufLen;

    // 1. Constructor block in ClipboardSettingsImpl (35 bytes)
    // mov qword ptr [r?+0x58], 0xA00000; [r?+0x60], 0x400000; [r?+0x68], 0x500000;
    // mov eax, 0x19; mov [r?+0x70], eax; mov [r?+0x74], eax
    static const uint8_t kCtorPat[35] = {
        0x48, 0xC7, 0x43, 0x58, 0x00, 0x00, 0xA0, 0x00,
        0x48, 0xC7, 0x43, 0x60, 0x00, 0x00, 0x40, 0x00,
        0x48, 0xC7, 0x43, 0x68, 0x00, 0x00, 0x50, 0x00,
        0xB8, 0x19, 0x00, 0x00, 0x00,
        0x89, 0x43, 0x70,
        0x89, 0x43, 0x74
    };
    static const uint8_t kCtorMask[35] = {
        1, 1, 0, 1, 1, 1, 1, 1,
        1, 1, 0, 1, 1, 1, 1, 1,
        1, 1, 0, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1,
        1, 0, 1,
        1, 0, 1
    };

    size_t ctorOff = 0;
    if (FindPatternUniqueMasked(buf, bufLen, kCtorPat, kCtorMask, sizeof(kCtorPat), &ctorOff)) {
        uint8_t m = buf[ctorOff + 2];
        // Verify same base register ModRM [r?+disp8] across all 5 stores
        if (m >= 0x40 && m <= 0x47 && m != 0x44 &&
            buf[ctorOff + 10] == m && buf[ctorOff + 18] == m &&
            buf[ctorOff + 30] == m && buf[ctorOff + 33] == m) {
            out->ctorBlockRva = textRva + (uint32_t)ctorOff;
            out->hasCtorBlock = true;
        }
    }

    // 2. U64 Getters: +0x58 (MaxDiskItemSizeInBytes), +0x60 (MaxItemSizeInBytes), +0x68 (MaxSizeInBytes)
    static const uint8_t kGetDiskNop[11] = {0x48, 0x8B, 0x41, 0x58, 0x90, 0x48, 0x89, 0x02, 0x33, 0xC0, 0xC3};
    static const uint8_t kGetDisk[10]    = {0x48, 0x8B, 0x41, 0x58,       0x48, 0x89, 0x02, 0x33, 0xC0, 0xC3};
    bool okDisk = FindGetterWithOptionalNop(
        buf, bufLen, textRva, kGetDiskNop, 11, kGetDisk, 10,
        &out->getterMaxDiskSizeRva, &out->getterMaxDiskSizeOrigLen, &out->getterMaxDiskSizeSlotCap
    );

    static const uint8_t kGetItemNop[11] = {0x48, 0x8B, 0x41, 0x60, 0x90, 0x48, 0x89, 0x02, 0x33, 0xC0, 0xC3};
    static const uint8_t kGetItem[10]    = {0x48, 0x8B, 0x41, 0x60,       0x48, 0x89, 0x02, 0x33, 0xC0, 0xC3};
    bool okItem = FindGetterWithOptionalNop(
        buf, bufLen, textRva, kGetItemNop, 11, kGetItem, 10,
        &out->getterMaxItemSizeRva, &out->getterMaxItemSizeOrigLen, &out->getterMaxItemSizeSlotCap
    );

    static const uint8_t kGetTotalNop[11] = {0x48, 0x8B, 0x41, 0x68, 0x90, 0x48, 0x89, 0x02, 0x33, 0xC0, 0xC3};
    static const uint8_t kGetTotal[10]    = {0x48, 0x8B, 0x41, 0x68,       0x48, 0x89, 0x02, 0x33, 0xC0, 0xC3};
    bool okTotal = FindGetterWithOptionalNop(
        buf, bufLen, textRva, kGetTotalNop, 11, kGetTotal, 10,
        &out->getterMaxTotalSizeRva, &out->getterMaxTotalSizeOrigLen, &out->getterMaxTotalSizeSlotCap
    );

    // 3. U32 Getters: +0x70 (MaxItemsCount), +0x74 (MaxPinnedItemsCount)
    static const uint8_t kGetCountNop[9] = {0x8B, 0x41, 0x70, 0x90, 0x89, 0x02, 0x33, 0xC0, 0xC3};
    static const uint8_t kGetCount[8]    = {0x8B, 0x41, 0x70,       0x89, 0x02, 0x33, 0xC0, 0xC3};
    bool okCount = FindGetterWithOptionalNop(
        buf, bufLen, textRva, kGetCountNop, 9, kGetCount, 8,
        &out->getterMaxItemsCountRva, &out->getterMaxItemsCountOrigLen, &out->getterMaxItemsCountSlotCap
    );

    static const uint8_t kGetPinnedNop[9] = {0x8B, 0x41, 0x74, 0x90, 0x89, 0x02, 0x33, 0xC0, 0xC3};
    static const uint8_t kGetPinned[8]    = {0x8B, 0x41, 0x74,       0x89, 0x02, 0x33, 0xC0, 0xC3};
    bool okPinned = FindGetterWithOptionalNop(
        buf, bufLen, textRva, kGetPinnedNop, 9, kGetPinned, 8,
        &out->getterMaxPinnedCountRva, &out->getterMaxPinnedCountOrigLen, &out->getterMaxPinnedCountSlotCap
    );

    // 4. Optional getter: ForceDataDiskSerialization (+0x45)
    static const uint8_t kForceDiskPat[22] = {
        0x48, 0x83, 0xEC, 0x28,
        0x48, 0x83, 0xC1, 0x45,
        0xE8, 0x00, 0x00, 0x00, 0x00,
        0x88, 0x02, 0x33, 0xC0,
        0x48, 0x83, 0xC4, 0x28, 0xC3
    };
    static const uint8_t kForceDiskMask[22] = {
        1, 1, 1, 1,
        1, 1, 1, 1,
        1, 0, 0, 0, 0,
        1, 1, 1, 1,
        1, 1, 1, 1, 1
    };
    size_t fdOff = 0;
    if (FindPatternUniqueMasked(buf, bufLen, kForceDiskPat, kForceDiskMask, sizeof(kForceDiskPat), &fdOff)) {
        out->getterForceDiskRva     = textRva + (uint32_t)fdOff;
        out->getterForceDiskOrigLen = 22;
        out->getterForceDiskSlotCap = MeasureGetterSlotCap(buf, bufLen, fdOff, 22);
    }

    out->foundAllCore = out->hasCtorBlock && okDisk && okItem && okTotal && okCount && okPinned;
    return out->foundAllCore;
}

static bool ExtractTextSectionHeaders(
    const uint8_t *peBase,
    size_t maxLen,
    bool mappedInMemory,
    uint32_t *outTextOffsetOrRva,
    uint32_t *outTextRva,
    uint32_t *outTextSize
) {
    if (!peBase || maxLen < sizeof(IMAGE_DOS_HEADER)) return false;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)peBase;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0) return false;

    size_t ntOff = (size_t)dos->e_lfanew;
    if (ntOff + sizeof(IMAGE_NT_HEADERS64) > maxLen) return false;

    const IMAGE_NT_HEADERS64 *nt = (const IMAGE_NT_HEADERS64 *)(peBase + ntOff);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }

    const IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        if (memcmp(sec[i].Name, ".text\0\0\0", 8) == 0) {
            uint32_t rva = sec[i].VirtualAddress;
            uint32_t sz  = mappedInMemory ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
            uint32_t off = mappedInMemory ? sec[i].VirtualAddress : sec[i].PointerToRawData;
            if ((uint64_t)off + sz > maxLen) return false;
            *outTextOffsetOrRva = off;
            *outTextRva         = rva;
            *outTextSize        = sz;
            return true;
        }
    }
    return false;
}

bool Patcher_FindTargetsFromFile(const WCHAR *dllPath, PatchTargetRvas *outTargets) {
    ZeroMemory(outTargets, sizeof(*outTargets));
    HANDLE hFile = CreateFileW(dllPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER li;
    if (!GetFileSizeEx(hFile, &li) || li.QuadPart <= 0 || li.QuadPart > 64LL * 1024LL * 1024LL) {
        CloseHandle(hFile);
        return false;
    }

    size_t fileSize = (size_t)li.QuadPart;
    uint8_t *buf = (uint8_t *)malloc(fileSize);
    if (!buf) {
        CloseHandle(hFile);
        return false;
    }

    DWORD read = 0;
    BOOL okRead = ReadFile(hFile, buf, (DWORD)fileSize, &read, NULL);
    CloseHandle(hFile);
    if (!okRead || read != fileSize) {
        free(buf);
        return false;
    }

    uint32_t textRaw = 0, textRva = 0, textSize = 0;
    bool ok = ExtractTextSectionHeaders(buf, fileSize, false, &textRaw, &textRva, &textSize);
    if (ok) {
        ok = ScanTextBufferForTargets(buf + textRaw, textSize, textRva, outTargets);
    }
    free(buf);
    return ok;
}

bool Patcher_FindTargetsFromModule(HMODULE hMod, PatchTargetRvas *outTargets) {
    ZeroMemory(outTargets, sizeof(*outTargets));
    if (!hMod) return false;

    const uint8_t *modBytes = (const uint8_t *)hMod;
    // Probe header size safely first
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)modBytes;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0) return false;
    const IMAGE_NT_HEADERS64 *nt = (const IMAGE_NT_HEADERS64 *)(modBytes + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    size_t imageSize = nt->OptionalHeader.SizeOfImage;
    uint32_t textOff = 0, textRva = 0, textSize = 0;
    if (!ExtractTextSectionHeaders(modBytes, imageSize, true, &textOff, &textRva, &textSize)) {
        return false;
    }
    return ScanTextBufferForTargets(modBytes + textOff, textSize, textRva, outTargets);
}

static bool PatchU32Getter(
    const MemoryWriterCtx *ctx,
    uint32_t rva,
    uint32_t origLen,
    uint32_t slotCap,
    uint32_t value,
    DWORD *outErr
) {
    // mov eax, imm32; mov [rdx], eax; xor eax, eax; ret (10 bytes)
    if (!rva || slotCap < 10) {
        if (outErr) *outErr = ERROR_INSUFFICIENT_BUFFER;
        return false;
    }
    uint8_t patch[16];
    memset(patch, 0xCC, sizeof(patch));
    patch[0] = 0xB8;
    memcpy(patch + 1, &value, 4);
    patch[5] = 0x89;
    patch[6] = 0x02;
    patch[7] = 0x33;
    patch[8] = 0xC0;
    patch[9] = 0xC3;
    size_t writeLen = (origLen > 10) ? origLen : 10;
    return WriteCodeBytes(ctx, rva, patch, writeLen, outErr);
}

static bool PatchU64Getter(
    const MemoryWriterCtx *ctx,
    uint32_t rva,
    uint32_t origLen,
    uint32_t slotCap,
    uint64_t value,
    DWORD *outErr
) {
    if (!rva) {
        if (outErr) *outErr = ERROR_INVALID_ADDRESS;
        return false;
    }
    uint8_t patch[16];
    memset(patch, 0xCC, sizeof(patch));
    size_t writeLen = 0;

    if (value <= 0x7FFFFFFFULL && slotCap >= 10) {
        // mov qword ptr [rdx], imm32 (sign-extended positive); xor eax, eax; ret (10 bytes)
        uint32_t imm32 = (uint32_t)value;
        patch[0] = 0x48;
        patch[1] = 0xC7;
        patch[2] = 0x02;
        memcpy(patch + 3, &imm32, 4);
        patch[7] = 0x33;
        patch[8] = 0xC0;
        patch[9] = 0xC3;
        writeLen = (origLen > 10) ? origLen : 10;
    } else if (slotCap >= 16) {
        // mov rax, imm64; mov [rdx], rax; xor eax, eax; ret (16 bytes)
        patch[0] = 0x48;
        patch[1] = 0xB8;
        memcpy(patch + 2, &value, 8);
        patch[10] = 0x48;
        patch[11] = 0x89;
        patch[12] = 0x02;
        patch[13] = 0x33;
        patch[14] = 0xC0;
        patch[15] = 0xC3;
        writeLen = (origLen > 16) ? origLen : 16;
    } else {
        if (outErr) *outErr = ERROR_INSUFFICIENT_BUFFER;
        return false;
    }

    return WriteCodeBytes(ctx, rva, patch, writeLen, outErr);
}

static bool PatchForceDiskGetter(
    const MemoryWriterCtx *ctx,
    uint32_t rva,
    uint32_t origLen,
    uint32_t slotCap,
    bool enable,
    DWORD *outErr
) {
    if (!rva || slotCap < 6) {
        if (outErr) *outErr = ERROR_INSUFFICIENT_BUFFER;
        return false;
    }
    uint8_t patch[24];
    memset(patch, 0xCC, sizeof(patch));
    // mov byte ptr [rdx], imm8; xor eax, eax; ret (6 bytes)
    patch[0] = 0xC6;
    patch[1] = 0x02;
    patch[2] = enable ? 0x01 : 0x00;
    patch[3] = 0x33;
    patch[4] = 0xC0;
    patch[5] = 0xC3;
    size_t writeLen = (origLen > 6 && origLen <= sizeof(patch)) ? origLen : 6;
    return WriteCodeBytes(ctx, rva, patch, writeLen, outErr);
}

static bool ApplyWithCtx(
    const MemoryWriterCtx *ctx,
    const PatchTargetRvas *t,
    const UnlockerConfig *cfg,
    PatchReport *rep
) {
    ZeroMemory(rep, sizeof(*rep));
    if (!t || !t->foundAllCore || !cfg) {
        rep->lastError = ERROR_NOT_FOUND;
        return false;
    }

    // Read existing ctor bytes so we preserve exact ModRM register encoding
    uint8_t ctorBytes[35];
    if (!ctx->isRemote) {
        memcpy(ctorBytes, (const void *)(ctx->modBase + t->ctorBlockRva), 35);
    } else {
        if (!ReadCodeBytes(ctx->hProcess, ctx->modBase, t->ctorBlockRva, ctorBytes, 35)) {
            rep->lastError = GetLastError();
            return false;
        }
    }

    // Clamp constructor imm32 values to signed 32-bit positive max (0x7FFFFFFF)
    // because x86-64 "mov qword ptr [r?+disp8], imm32" sign-extends bit 31.
    uint32_t ctorDisk  = (cfg->maxDiskItemSizeBytes > 0x7FFFFFFFULL) ? 0x7FFFFFFFU : (uint32_t)cfg->maxDiskItemSizeBytes;
    uint32_t ctorItem  = (cfg->maxItemSizeBytes     > 0x7FFFFFFFULL) ? 0x7FFFFFFFU : (uint32_t)cfg->maxItemSizeBytes;
    uint32_t ctorTotal = (cfg->maxTotalSizeBytes    > 0x7FFFFFFFULL) ? 0x7FFFFFFFU : (uint32_t)cfg->maxTotalSizeBytes;
    uint32_t ctorCount = (cfg->maxPinnedItems > cfg->maxHistoryItems) ? cfg->maxPinnedItems : cfg->maxHistoryItems;

    memcpy(ctorBytes + 4,  &ctorDisk,  4);
    memcpy(ctorBytes + 12, &ctorItem,  4);
    memcpy(ctorBytes + 20, &ctorTotal, 4);
    memcpy(ctorBytes + 25, &ctorCount, 4);

    DWORD err = 0;
    rep->ctorPatched = WriteCodeBytes(ctx, t->ctorBlockRva, ctorBytes, 35, &err);
    if (!rep->ctorPatched && !rep->lastError) rep->lastError = err;

    rep->maxDiskPatched = PatchU64Getter(
        ctx, t->getterMaxDiskSizeRva, t->getterMaxDiskSizeOrigLen, t->getterMaxDiskSizeSlotCap,
        cfg->maxDiskItemSizeBytes, &err
    );
    if (!rep->maxDiskPatched && !rep->lastError) rep->lastError = err;

    rep->maxItemPatched = PatchU64Getter(
        ctx, t->getterMaxItemSizeRva, t->getterMaxItemSizeOrigLen, t->getterMaxItemSizeSlotCap,
        cfg->maxItemSizeBytes, &err
    );
    if (!rep->maxItemPatched && !rep->lastError) rep->lastError = err;

    rep->maxTotalSizePatched = PatchU64Getter(
        ctx, t->getterMaxTotalSizeRva, t->getterMaxTotalSizeOrigLen, t->getterMaxTotalSizeSlotCap,
        cfg->maxTotalSizeBytes, &err
    );
    if (!rep->maxTotalSizePatched && !rep->lastError) rep->lastError = err;

    rep->maxItemsCountPatched = PatchU32Getter(
        ctx, t->getterMaxItemsCountRva, t->getterMaxItemsCountOrigLen, t->getterMaxItemsCountSlotCap,
        cfg->maxHistoryItems, &err
    );
    if (!rep->maxItemsCountPatched && !rep->lastError) rep->lastError = err;

    rep->maxPinnedCountPatched = PatchU32Getter(
        ctx, t->getterMaxPinnedCountRva, t->getterMaxPinnedCountOrigLen, t->getterMaxPinnedCountSlotCap,
        cfg->maxPinnedItems, &err
    );
    if (!rep->maxPinnedCountPatched && !rep->lastError) rep->lastError = err;

    if (cfg->persistUnpinnedHistory && t->getterForceDiskRva != 0) {
        rep->forceDiskPatched = PatchForceDiskGetter(
            ctx, t->getterForceDiskRva, t->getterForceDiskOrigLen, t->getterForceDiskSlotCap,
            true, &err
        );
    }

    rep->allCoreSucceeded = rep->ctorPatched &&
                            rep->maxDiskPatched &&
                            rep->maxItemPatched &&
                            rep->maxItemsCountPatched &&
                            rep->maxPinnedCountPatched &&
                            rep->maxTotalSizePatched;
    return rep->allCoreSucceeded;
}

bool Patcher_ApplyInProcess(HMODULE hMod, const UnlockerConfig *cfg, PatchReport *outReport) {
    PatchTargetRvas targets;
    if (!Patcher_FindTargetsFromModule(hMod, &targets)) {
        if (outReport) {
            ZeroMemory(outReport, sizeof(*outReport));
            outReport->lastError = ERROR_NOT_FOUND;
        }
        return false;
    }

    MemoryWriterCtx ctx = {
        .isRemote = false,
        .hProcess = GetCurrentProcess(),
        .modBase  = (uintptr_t)hMod
    };
    return ApplyWithCtx(&ctx, &targets, cfg, outReport);
}

bool Patcher_ApplyRemote(
    HANDLE hProcess,
    uintptr_t remoteModBase,
    const PatchTargetRvas *targets,
    const UnlockerConfig *cfg,
    PatchReport *outReport
) {
    MemoryWriterCtx ctx = {
        .isRemote = true,
        .hProcess = hProcess,
        .modBase  = remoteModBase
    };
    return ApplyWithCtx(&ctx, targets, cfg, outReport);
}

static void InspectU32GetterBytes(const uint8_t *b, uint8_t expectedOffset, uint32_t stockDefault, PatchSlotState *st, uint32_t *val) {
    if (b[0] == 0x8B && b[1] == 0x41 && b[2] == expectedOffset) {
        *st  = PATCH_STATE_STOCK;
        *val = stockDefault;
    } else if (b[0] == 0xB8 && b[5] == 0x89 && b[6] == 0x02 && b[7] == 0x33 && b[8] == 0xC0 && b[9] == 0xC3) {
        *st  = PATCH_STATE_PATCHED;
        memcpy(val, b + 1, 4);
    } else {
        *st  = PATCH_STATE_UNKNOWN;
        *val = 0;
    }
}

static void InspectU64GetterBytes(const uint8_t *b, uint8_t expectedOffset, uint64_t stockDefault, PatchSlotState *st, uint64_t *val) {
    if (b[0] == 0x48 && b[1] == 0x8B && b[2] == 0x41 && b[3] == expectedOffset) {
        *st  = PATCH_STATE_STOCK;
        *val = stockDefault;
    } else if (b[0] == 0x48 && b[1] == 0xC7 && b[2] == 0x02 && b[7] == 0x33 && b[8] == 0xC0 && b[9] == 0xC3) {
        int32_t imm = 0;
        memcpy(&imm, b + 3, 4);
        *st  = PATCH_STATE_PATCHED;
        *val = (uint64_t)(int64_t)imm;
    } else if (b[0] == 0x48 && b[1] == 0xB8 && b[10] == 0x48 && b[11] == 0x89 && b[12] == 0x02) {
        *st  = PATCH_STATE_PATCHED;
        memcpy(val, b + 2, 8);
    } else {
        *st  = PATCH_STATE_UNKNOWN;
        *val = 0;
    }
}

bool Patcher_InspectRemote(
    HANDLE hProcess,
    uintptr_t remoteModBase,
    const PatchTargetRvas *targets,
    LiveLimitsStatus *outStatus
) {
    if (!hProcess || !remoteModBase || !targets || !targets->foundAllCore || !outStatus) {
        return false;
    }
    ZeroMemory(outStatus, sizeof(*outStatus));

    uint8_t buf[35];

    if (ReadCodeBytes(hProcess, remoteModBase, targets->ctorBlockRva, buf, 35)) {
        outStatus->ctorFound = true;
        uint32_t d = 0, i = 0, t = 0, c = 0;
        memcpy(&d, buf + 4, 4);
        memcpy(&i, buf + 12, 4);
        memcpy(&t, buf + 20, 4);
        memcpy(&c, buf + 25, 4);
        if (d == 0xA00000U && i == 0x400000U && t == 0x500000U && c == 25U) {
            outStatus->ctorState = PATCH_STATE_STOCK;
        } else {
            outStatus->ctorState = PATCH_STATE_PATCHED;
        }
    }

    if (ReadCodeBytes(hProcess, remoteModBase, targets->getterMaxPinnedCountRva, buf, 16)) {
        InspectU32GetterBytes(buf, 0x74, 25U, &outStatus->maxPinnedState, &outStatus->maxPinnedValue);
    }
    if (ReadCodeBytes(hProcess, remoteModBase, targets->getterMaxItemsCountRva, buf, 16)) {
        InspectU32GetterBytes(buf, 0x70, 25U, &outStatus->maxHistoryState, &outStatus->maxHistoryValue);
    }
    if (ReadCodeBytes(hProcess, remoteModBase, targets->getterMaxItemSizeRva, buf, 16)) {
        InspectU64GetterBytes(buf, 0x60, 4ULL * 1024ULL * 1024ULL, &outStatus->maxItemSizeState, &outStatus->maxItemSizeValue);
    }
    if (ReadCodeBytes(hProcess, remoteModBase, targets->getterMaxDiskSizeRva, buf, 16)) {
        InspectU64GetterBytes(buf, 0x58, 10ULL * 1024ULL * 1024ULL, &outStatus->maxDiskSizeState, &outStatus->maxDiskSizeValue);
    }
    if (ReadCodeBytes(hProcess, remoteModBase, targets->getterMaxTotalSizeRva, buf, 16)) {
        InspectU64GetterBytes(buf, 0x68, 5ULL * 1024ULL * 1024ULL, &outStatus->maxTotalSizeState, &outStatus->maxTotalSizeValue);
    }

    if (targets->getterForceDiskRva && ReadCodeBytes(hProcess, remoteModBase, targets->getterForceDiskRva, buf, 22)) {
        if (buf[0] == 0x48 && buf[1] == 0x83 && buf[2] == 0xEC && buf[3] == 0x28) {
            outStatus->forceDiskState = PATCH_STATE_STOCK;
            outStatus->forceDiskValue = false;
        } else if (buf[0] == 0xC6 && buf[1] == 0x02 && buf[3] == 0x33 && buf[4] == 0xC0 && buf[5] == 0xC3) {
            outStatus->forceDiskState = PATCH_STATE_PATCHED;
            outStatus->forceDiskValue = (buf[2] != 0);
        }
    }

    return true;
}
