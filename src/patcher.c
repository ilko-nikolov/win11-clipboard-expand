#include "patcher.h"
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <tlhelp32.h>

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

static bool MatchesExactAt(const uint8_t *buf, size_t bufLen, size_t off, const uint8_t *pat, size_t patLen) {
    return off + patLen <= bufLen && memcmp(buf + off, pat, patLen) == 0;
}

static bool MatchGetterAtOffset(
    const uint8_t *textBuf,
    size_t textLen,
    size_t off,
    const uint8_t *patWithNop,
    size_t lenWithNop,
    const uint8_t *patNoNop,
    size_t lenNoNop,
    uint32_t textRva,
    uint32_t *outRva,
    uint32_t *outOrigLen,
    uint32_t *outSlotCap
) {
    if (MatchesExactAt(textBuf, textLen, off, patWithNop, lenWithNop)) {
        *outRva     = textRva + (uint32_t)off;
        *outOrigLen = (uint32_t)lenWithNop;
        *outSlotCap = MeasureGetterSlotCap(textBuf, textLen, off, (uint32_t)lenWithNop);
        return true;
    }
    if (MatchesExactAt(textBuf, textLen, off, patNoNop, lenNoNop)) {
        *outRva     = textRva + (uint32_t)off;
        *outOrigLen = (uint32_t)lenNoNop;
        *outSlotCap = MeasureGetterSlotCap(textBuf, textLen, off, (uint32_t)lenNoNop);
        return true;
    }
    return false;
}

static bool MatchForceDiskAtOffset(
    const uint8_t *textBuf,
    size_t textLen,
    size_t off,
    uint32_t textRva,
    uint8_t *outFieldOffset,
    uint32_t *outRva,
    uint32_t *outOrigLen,
    uint32_t *outSlotCap
) {
    // sub rsp, 28h; add rcx, disp8; call rel32; mov [rdx], al; xor eax, eax; add rsp, 28h; ret (22 bytes)
    if (off + 22 > textLen) return false;
    const uint8_t *p = textBuf + off;
    if (p[0] == 0x48 && p[1] == 0x83 && p[2] == 0xEC && p[3] == 0x28 &&
        p[4] == 0x48 && p[5] == 0x83 && p[6] == 0xC1 &&
        p[8] == 0xE8 &&
        p[13] == 0x88 && p[14] == 0x02 && p[15] == 0x33 && p[16] == 0xC0 &&
        p[17] == 0x48 && p[18] == 0x83 && p[19] == 0xC4 && p[20] == 0x28 && p[21] == 0xC3) {
        if (outFieldOffset) *outFieldOffset = p[7];
        *outRva     = textRva + (uint32_t)off;
        *outOrigLen = 22;
        *outSlotCap = MeasureGetterSlotCap(textBuf, textLen, off, 22);
        return true;
    }
    return false;
}

typedef struct PeParsedInfo {
    const IMAGE_NT_HEADERS64   *nt;
    const IMAGE_SECTION_HEADER *sections;
    WORD                        numSections;
    uint64_t                    imageBase;
    uint32_t                    textOff;
    uint32_t                    textRva;
    uint32_t                    textSize;
} PeParsedInfo;

static bool ParsePeHeaders(const uint8_t *peBase, size_t maxLen, bool mappedInMemory, PeParsedInfo *out) {
    ZeroMemory(out, sizeof(*out));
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

    size_t secHeaderOff = ntOff + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + nt->FileHeader.SizeOfOptionalHeader;
    size_t secTableBytes = (size_t)nt->FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);
    if (secHeaderOff + secTableBytes > maxLen) return false;

    const IMAGE_SECTION_HEADER *sec = (const IMAGE_SECTION_HEADER *)(peBase + secHeaderOff);
    bool foundText = false;
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        if (memcmp(sec[i].Name, ".text\0\0\0", 8) == 0) {
            uint32_t rva = sec[i].VirtualAddress;
            uint32_t sz  = mappedInMemory ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
            uint32_t off = mappedInMemory ? sec[i].VirtualAddress : sec[i].PointerToRawData;
            if ((uint64_t)off + sz > maxLen) return false;
            out->textOff  = off;
            out->textRva  = rva;
            out->textSize = sz;
            foundText     = true;
            break;
        }
    }
    if (!foundText) return false;

    out->nt          = nt;
    out->sections    = sec;
    out->numSections = nt->FileHeader.NumberOfSections;
    out->imageBase   = mappedInMemory ? (uint64_t)(uintptr_t)peBase : nt->OptionalHeader.ImageBase;
    return true;
}

static bool RvaToBufferOffset(
    const PeParsedInfo *pe,
    size_t maxLen,
    bool mappedInMemory,
    uint32_t rva,
    size_t needBytes,
    size_t *outOff
) {
    if (mappedInMemory) {
        if ((uint64_t)rva + needBytes > maxLen) return false;
        *outOff = (size_t)rva;
        return true;
    }
    for (WORD i = 0; i < pe->numSections; i++) {
        uint32_t va = pe->sections[i].VirtualAddress;
        uint32_t rawSz = pe->sections[i].SizeOfRawData;
        uint32_t rawPtr = pe->sections[i].PointerToRawData;
        if (rva >= va && (uint64_t)(rva - va) + needBytes <= rawSz) {
            size_t off = (size_t)rawPtr + (size_t)(rva - va);
            if (off + needBytes <= maxLen) {
                *outOff = off;
                return true;
            }
        }
    }
    return false;
}

// Finds the last `lea r?, [rip+disp32]; mov [r_base], r?` inside [ctorOff - 128, ctorOff)
// which initializes the ClipboardSettingsImpl primary vtable pointer.
static bool FindCtorPrimaryVtableRva(
    const uint8_t *textBuf,
    size_t textLen,
    uint32_t textRva,
    size_t ctorOff,
    uint8_t baseReg,
    uint32_t *outVtableRva
) {
    if (baseReg == 4 || baseReg == 5 || ctorOff < 10 || ctorOff > textLen) return false;
    size_t start = (ctorOff > 128) ? (ctorOff - 128) : 0;
    bool found = false;
    uint32_t lastTarget = 0;

    for (size_t i = start; i + 10 <= ctorOff; i++) {
        // lea r64, [rip + disp32] => 48/4C 8D <modrm: mod=00 rm=101> <disp32>
        if ((textBuf[i] == 0x48 || textBuf[i] == 0x4C) && textBuf[i + 1] == 0x8D && (textBuf[i + 2] & 0xC7) == 0x05) {
            uint8_t rex = textBuf[i];
            uint8_t leaReg = (textBuf[i + 2] >> 3) & 7;
            // Followed immediately by mov [r_base], r64 => 48/4C 89 <(leaReg<<3)|baseReg>
            if (textBuf[i + 7] == rex && textBuf[i + 8] == 0x89 &&
                textBuf[i + 9] == (uint8_t)((leaReg << 3) | baseReg)) {
                int32_t disp = 0;
                memcpy(&disp, textBuf + i + 3, 4);
                int64_t target = (int64_t)textRva + (int64_t)i + 7 + (int64_t)disp;
                if (target > 0 && target < 0x10000000LL) {
                    lastTarget = (uint32_t)target;
                    found = true;
                }
            }
        }
    }

    if (found && outVtableRva) {
        *outVtableRva = lastTarget;
    }
    return found;
}

bool Patcher_FindTargetsFromBuffer(
    const uint8_t *peBase,
    size_t peLen,
    bool mappedInMemory,
    PatchTargetRvas *out
) {
    ZeroMemory(out, sizeof(*out));
    PeParsedInfo pe;
    if (!ParsePeHeaders(peBase, peLen, mappedInMemory, &pe)) {
        return false;
    }

    const uint8_t *buf = peBase + pe.textOff;
    size_t bufLen = pe.textSize;
    uint32_t textRva = pe.textRva;

    out->textRva  = textRva;
    out->textSize = (uint32_t)bufLen;

    // 1. Constructor block in ClipboardSettingsImpl (35 bytes) with dynamic disp8 offsets:
    // mov qword ptr [r?+offDisk], 0xA00000;
    // mov qword ptr [r?+offItem], 0x400000;
    // mov qword ptr [r?+offTotal], 0x500000;
    // mov eax, 0x19; mov [r?+offCount], eax; mov [r?+offPinned], eax
    static const uint8_t kCtorPat[35] = {
        0x48, 0xC7, 0x43, 0x58, 0x00, 0x00, 0xA0, 0x00,
        0x48, 0xC7, 0x43, 0x60, 0x00, 0x00, 0x40, 0x00,
        0x48, 0xC7, 0x43, 0x68, 0x00, 0x00, 0x50, 0x00,
        0xB8, 0x19, 0x00, 0x00, 0x00,
        0x89, 0x43, 0x70,
        0x89, 0x43, 0x74
    };
    static const uint8_t kCtorMask[35] = {
        1, 1, 0, 0, 1, 1, 1, 1,
        1, 1, 0, 0, 1, 1, 1, 1,
        1, 1, 0, 0, 1, 1, 1, 1,
        1, 1, 1, 1, 1,
        1, 0, 0,
        1, 0, 0
    };

    size_t ctorOff = 0;
    uint8_t ctorBaseReg = 3; // Default rbx
    if (FindPatternUniqueMasked(buf, bufLen, kCtorPat, kCtorMask, sizeof(kCtorPat), &ctorOff)) {
        uint8_t m = buf[ctorOff + 2];
        uint8_t oDisk   = buf[ctorOff + 3];
        uint8_t oItem   = buf[ctorOff + 11];
        uint8_t oTotal  = buf[ctorOff + 19];
        uint8_t oCount  = buf[ctorOff + 31];
        uint8_t oPinned = buf[ctorOff + 34];

        // Verify same base register ModRM [r?+disp8] across all 5 stores and sane ascending disp8 layout
        if (m >= 0x40 && m <= 0x47 && m != 0x44 &&
            buf[ctorOff + 10] == m && buf[ctorOff + 18] == m &&
            buf[ctorOff + 30] == m && buf[ctorOff + 33] == m &&
            oDisk < 0x80 && oItem < 0x80 && oTotal < 0x80 && oCount < 0x80 && oPinned < 0x80 &&
            oDisk < oItem && oItem < oTotal && oTotal < oCount && oCount < oPinned) {
            out->ctorBlockRva      = textRva + (uint32_t)ctorOff;
            out->hasCtorBlock      = true;
            out->offMaxDiskSize    = oDisk;
            out->offMaxItemSize    = oItem;
            out->offMaxTotalSize   = oTotal;
            out->offMaxItemsCount  = oCount;
            out->offMaxPinnedCount = oPinned;
            ctorBaseReg            = m & 7;
        }
    }

    if (!out->hasCtorBlock) {
        return false;
    }

    // Build dynamic getter byte patterns using the discovered struct member offsets
    uint8_t pDiskNop[11]   = {0x48, 0x8B, 0x41, out->offMaxDiskSize,   0x90, 0x48, 0x89, 0x02, 0x33, 0xC0, 0xC3};
    uint8_t pDisk[10]      = {0x48, 0x8B, 0x41, out->offMaxDiskSize,         0x48, 0x89, 0x02, 0x33, 0xC0, 0xC3};
    uint8_t pItemNop[11]   = {0x48, 0x8B, 0x41, out->offMaxItemSize,   0x90, 0x48, 0x89, 0x02, 0x33, 0xC0, 0xC3};
    uint8_t pItem[10]      = {0x48, 0x8B, 0x41, out->offMaxItemSize,         0x48, 0x89, 0x02, 0x33, 0xC0, 0xC3};
    uint8_t pTotalNop[11]  = {0x48, 0x8B, 0x41, out->offMaxTotalSize,  0x90, 0x48, 0x89, 0x02, 0x33, 0xC0, 0xC3};
    uint8_t pTotal[10]     = {0x48, 0x8B, 0x41, out->offMaxTotalSize,        0x48, 0x89, 0x02, 0x33, 0xC0, 0xC3};
    uint8_t pCountNop[9]   = {0x8B, 0x41, out->offMaxItemsCount,       0x90, 0x89, 0x02, 0x33, 0xC0, 0xC3};
    uint8_t pCount[8]      = {0x8B, 0x41, out->offMaxItemsCount,             0x89, 0x02, 0x33, 0xC0, 0xC3};
    uint8_t pPinnedNop[9]  = {0x8B, 0x41, out->offMaxPinnedCount,      0x90, 0x89, 0x02, 0x33, 0xC0, 0xC3};
    uint8_t pPinned[8]     = {0x8B, 0x41, out->offMaxPinnedCount,            0x89, 0x02, 0x33, 0xC0, 0xC3};

    bool okDisk = false, okItem = false, okTotal = false, okCount = false, okPinned = false;

    // 2. Primary resolution: walk ClipboardSettingsImpl's own vtable discovered from the constructor.
    // This eliminates cross-class false positives if another class has getters at the same offsets.
    uint32_t vtableRva = 0;
    if (FindCtorPrimaryVtableRva(buf, bufLen, textRva, ctorOff, ctorBaseReg, &vtableRva)) {
        out->vtableRva = vtableRva;
        size_t vtOff = 0;
        const size_t maxSlots = 64;
        int diskSlot = -1;

        for (size_t slot = 0; slot < maxSlots; slot++) {
            if (!RvaToBufferOffset(&pe, peLen, mappedInMemory, vtableRva + (uint32_t)(slot * 8), 8, &vtOff)) {
                break;
            }
            uint64_t ptr = 0;
            memcpy(&ptr, peBase + vtOff, 8);
            if (ptr < pe.imageBase) break;
            uint64_t fnRva64 = ptr - pe.imageBase;
            if (fnRva64 < textRva || fnRva64 >= (uint64_t)textRva + bufLen) {
                break; // Reached end of vtable entries pointing into .text
            }
            size_t fnOff = (size_t)(fnRva64 - textRva);

            if (!okDisk && MatchGetterAtOffset(buf, bufLen, fnOff, pDiskNop, 11, pDisk, 10, textRva,
                    &out->getterMaxDiskSizeRva, &out->getterMaxDiskSizeOrigLen, &out->getterMaxDiskSizeSlotCap)) {
                okDisk = true;
                diskSlot = (int)slot;
            } else if (!okItem && MatchGetterAtOffset(buf, bufLen, fnOff, pItemNop, 11, pItem, 10, textRva,
                    &out->getterMaxItemSizeRva, &out->getterMaxItemSizeOrigLen, &out->getterMaxItemSizeSlotCap)) {
                okItem = true;
            } else if (!okTotal && MatchGetterAtOffset(buf, bufLen, fnOff, pTotalNop, 11, pTotal, 10, textRva,
                    &out->getterMaxTotalSizeRva, &out->getterMaxTotalSizeOrigLen, &out->getterMaxTotalSizeSlotCap)) {
                okTotal = true;
            } else if (!okCount && MatchGetterAtOffset(buf, bufLen, fnOff, pCountNop, 9, pCount, 8, textRva,
                    &out->getterMaxItemsCountRva, &out->getterMaxItemsCountOrigLen, &out->getterMaxItemsCountSlotCap)) {
                okCount = true;
            } else if (!okPinned && MatchGetterAtOffset(buf, bufLen, fnOff, pPinnedNop, 9, pPinned, 8, textRva,
                    &out->getterMaxPinnedCountRva, &out->getterMaxPinnedCountOrigLen, &out->getterMaxPinnedCountSlotCap)) {
                okPinned = true;
            }
        }

        // ForceDataDiskSerialization sits two vtable slots before MaxDiskItemSizeInBytes (+0x0C0 vs +0x0D0)
        if (diskSlot >= 2) {
            size_t fdVtOff = 0;
            if (RvaToBufferOffset(&pe, peLen, mappedInMemory, vtableRva + (uint32_t)((diskSlot - 2) * 8), 8, &fdVtOff)) {
                uint64_t ptr = 0;
                memcpy(&ptr, peBase + fdVtOff, 8);
                if (ptr >= pe.imageBase) {
                    uint64_t fnRva64 = ptr - pe.imageBase;
                    if (fnRva64 >= textRva && fnRva64 < (uint64_t)textRva + bufLen) {
                        MatchForceDiskAtOffset(
                            buf, bufLen, (size_t)(fnRva64 - textRva), textRva,
                            &out->offForceDisk,
                            &out->getterForceDiskRva,
                            &out->getterForceDiskOrigLen,
                            &out->getterForceDiskSlotCap
                        );
                    }
                }
            }
        }

        if (okDisk && okItem && okTotal && okCount && okPinned) {
            out->resolvedViaVtable = true;
        }
    }

    // 3. Fallback: unique .text scan using dynamically extracted struct offsets
    if (!okDisk) {
        okDisk = FindGetterWithOptionalNop(
            buf, bufLen, textRva, pDiskNop, 11, pDisk, 10,
            &out->getterMaxDiskSizeRva, &out->getterMaxDiskSizeOrigLen, &out->getterMaxDiskSizeSlotCap
        );
    }
    if (!okItem) {
        okItem = FindGetterWithOptionalNop(
            buf, bufLen, textRva, pItemNop, 11, pItem, 10,
            &out->getterMaxItemSizeRva, &out->getterMaxItemSizeOrigLen, &out->getterMaxItemSizeSlotCap
        );
    }
    if (!okTotal) {
        okTotal = FindGetterWithOptionalNop(
            buf, bufLen, textRva, pTotalNop, 11, pTotal, 10,
            &out->getterMaxTotalSizeRva, &out->getterMaxTotalSizeOrigLen, &out->getterMaxTotalSizeSlotCap
        );
    }
    if (!okCount) {
        okCount = FindGetterWithOptionalNop(
            buf, bufLen, textRva, pCountNop, 9, pCount, 8,
            &out->getterMaxItemsCountRva, &out->getterMaxItemsCountOrigLen, &out->getterMaxItemsCountSlotCap
        );
    }
    if (!okPinned) {
        okPinned = FindGetterWithOptionalNop(
            buf, bufLen, textRva, pPinnedNop, 9, pPinned, 8,
            &out->getterMaxPinnedCountRva, &out->getterMaxPinnedCountOrigLen, &out->getterMaxPinnedCountSlotCap
        );
    }

    // 4. Optional fallback for ForceDataDiskSerialization (+0x45)
    if (out->getterForceDiskRva == 0) {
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
            out->offForceDisk           = 0x45;
            out->getterForceDiskRva     = textRva + (uint32_t)fdOff;
            out->getterForceDiskOrigLen = 22;
            out->getterForceDiskSlotCap = MeasureGetterSlotCap(buf, bufLen, fdOff, 22);
        }
    }

    out->foundAllCore = out->hasCtorBlock && okDisk && okItem && okTotal && okCount && okPinned;
    return out->foundAllCore;
}

bool Patcher_FindTargetsFromFile(const WCHAR *dllPath, PatchTargetRvas *outTargets) {
    ZeroMemory(outTargets, sizeof(*outTargets));
    HANDLE hFile = CreateFileW(dllPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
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

    bool ok = Patcher_FindTargetsFromBuffer(buf, fileSize, false, outTargets);
    free(buf);
    return ok;
}

bool Patcher_FindTargetsFromModule(HMODULE hMod, PatchTargetRvas *outTargets) {
    ZeroMemory(outTargets, sizeof(*outTargets));
    if (!hMod) return false;

    const uint8_t *modBytes = (const uint8_t *)hMod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)modBytes;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0) return false;
    const IMAGE_NT_HEADERS64 *nt = (const IMAGE_NT_HEADERS64 *)(modBytes + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }

    size_t imageSize = nt->OptionalHeader.SizeOfImage;
    return Patcher_FindTargetsFromBuffer(modBytes, imageSize, true, outTargets);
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
    size_t writeLen = (origLen > 10 && origLen <= sizeof(patch)) ? origLen : 10;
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
        writeLen = (origLen > 10 && origLen <= sizeof(patch)) ? origLen : 10;
    } else if (value <= 0xFFFFFFFFULL && slotCap >= 11) {
        // mov eax, imm32 (zero-extends to rax); mov [rdx], rax; xor eax, eax; ret (11 bytes)
        uint32_t imm32 = (uint32_t)value;
        patch[0] = 0xB8;
        memcpy(patch + 1, &imm32, 4);
        patch[5] = 0x48;
        patch[6] = 0x89;
        patch[7] = 0x02;
        patch[8] = 0x33;
        patch[9] = 0xC0;
        patch[10] = 0xC3;
        writeLen = (origLen > 11 && origLen <= sizeof(patch)) ? origLen : 11;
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
        writeLen = (origLen > 16 && origLen <= sizeof(patch)) ? origLen : 16;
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

    // Read existing ctor bytes so we preserve exact ModRM register and disp8 encoding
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

    if (t->getterForceDiskRva != 0) {
        if (cfg->persistUnpinnedHistory) {
            rep->forceDiskPatched = PatchForceDiskGetter(
                ctx, t->getterForceDiskRva, t->getterForceDiskOrigLen, t->getterForceDiskSlotCap,
                true, &err
            );
        } else if (ctx->isRemote) {
            // Allow live-patch to turn ForceDiskPersist back OFF if previously patched ON
            uint8_t cur[6] = {0};
            if (ReadCodeBytes(ctx->hProcess, ctx->modBase, t->getterForceDiskRva, cur, 6) &&
                cur[0] == 0xC6 && cur[1] == 0x02 && cur[3] == 0x33 && cur[4] == 0xC0 && cur[5] == 0xC3 &&
                cur[2] != 0) {
                rep->forceDiskPatched = PatchForceDiskGetter(
                    ctx, t->getterForceDiskRva, t->getterForceDiskOrigLen, t->getterForceDiskSlotCap,
                    false, &err
                );
            }
        }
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

typedef struct SuspendedThreadList {
    HANDLE *handles;
    size_t  count;
    size_t  cap;
} SuspendedThreadList;

static void SuspendRemoteProcessThreads(DWORD targetPid, SuspendedThreadList *list) {
    ZeroMemory(list, sizeof(*list));
    if (!targetPid || targetPid == GetCurrentProcessId()) return;

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return;

    THREADENTRY32 te;
    te.dwSize = sizeof(te);
    if (Thread32First(hSnap, &te)) {
        do {
            if (te.dwSize >= offsetof(THREADENTRY32, th32OwnerProcessID) + sizeof(DWORD) &&
                te.th32OwnerProcessID == targetPid) {
                HANDLE hTh = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
                if (hTh) {
                    if (SuspendThread(hTh) != (DWORD)-1) {
                        if (list->count == list->cap) {
                            size_t newCap = (list->cap == 0) ? 32 : list->cap * 2;
                            HANDLE *next = (HANDLE *)realloc(list->handles, newCap * sizeof(HANDLE));
                            if (!next) {
                                ResumeThread(hTh);
                                CloseHandle(hTh);
                                continue;
                            }
                            list->handles = next;
                            list->cap = newCap;
                        }
                        list->handles[list->count++] = hTh;
                    } else {
                        CloseHandle(hTh);
                    }
                }
            }
            te.dwSize = sizeof(te);
        } while (Thread32Next(hSnap, &te));
    }
    CloseHandle(hSnap);
}

static void ResumeRemoteProcessThreads(SuspendedThreadList *list) {
    if (!list) return;
    for (size_t i = 0; i < list->count; i++) {
        ResumeThread(list->handles[i]);
        CloseHandle(list->handles[i]);
    }
    free(list->handles);
    list->handles = NULL;
    list->count   = 0;
    list->cap     = 0;
}

bool Patcher_ApplyRemote(
    HANDLE hProcess,
    DWORD remotePid,
    uintptr_t remoteModBase,
    const PatchTargetRvas *targets,
    const UnlockerConfig *cfg,
    PatchReport *outReport
) {
    SuspendedThreadList suspended;
    SuspendRemoteProcessThreads(remotePid, &suspended);

    MemoryWriterCtx ctx = {
        .isRemote = true,
        .hProcess = hProcess,
        .modBase  = remoteModBase
    };
    bool ok = ApplyWithCtx(&ctx, targets, cfg, outReport);

    ResumeRemoteProcessThreads(&suspended);
    return ok;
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
    } else if (b[0] == 0xB8 && b[5] == 0x48 && b[6] == 0x89 && b[7] == 0x02 && b[8] == 0x33 && b[9] == 0xC0 && b[10] == 0xC3) {
        uint32_t imm = 0;
        memcpy(&imm, b + 1, 4);
        *st  = PATCH_STATE_PATCHED;
        *val = (uint64_t)imm;
    } else if (b[0] == 0x48 && b[1] == 0xB8 && b[10] == 0x48 && b[11] == 0x89 && b[12] == 0x02 && b[13] == 0x33 && b[14] == 0xC0 && b[15] == 0xC3) {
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
        InspectU32GetterBytes(buf, targets->offMaxPinnedCount, 25U, &outStatus->maxPinnedState, &outStatus->maxPinnedValue);
    }
    if (ReadCodeBytes(hProcess, remoteModBase, targets->getterMaxItemsCountRva, buf, 16)) {
        InspectU32GetterBytes(buf, targets->offMaxItemsCount, 25U, &outStatus->maxHistoryState, &outStatus->maxHistoryValue);
    }
    if (ReadCodeBytes(hProcess, remoteModBase, targets->getterMaxItemSizeRva, buf, 16)) {
        InspectU64GetterBytes(buf, targets->offMaxItemSize, 4ULL * 1024ULL * 1024ULL, &outStatus->maxItemSizeState, &outStatus->maxItemSizeValue);
    }
    if (ReadCodeBytes(hProcess, remoteModBase, targets->getterMaxDiskSizeRva, buf, 16)) {
        InspectU64GetterBytes(buf, targets->offMaxDiskSize, 10ULL * 1024ULL * 1024ULL, &outStatus->maxDiskSizeState, &outStatus->maxDiskSizeValue);
    }
    if (ReadCodeBytes(hProcess, remoteModBase, targets->getterMaxTotalSizeRva, buf, 16)) {
        InspectU64GetterBytes(buf, targets->offMaxTotalSize, 5ULL * 1024ULL * 1024ULL, &outStatus->maxTotalSizeState, &outStatus->maxTotalSizeValue);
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

bool Patcher_VerifyRemoteIatHook(
    HANDLE hProcess,
    uintptr_t targetModBase,
    const char *funcName,
    uintptr_t hookModBase,
    uint32_t hookModSize,
    bool *outIsHooked,
    uintptr_t *outCurrentTarget
) {
    if (outIsHooked) *outIsHooked = false;
    if (outCurrentTarget) *outCurrentTarget = 0;
    if (!hProcess || !targetModBase || !funcName || !*funcName) return false;

    IMAGE_DOS_HEADER dos = {0};
    if (!ReadCodeBytes(hProcess, targetModBase, 0, (uint8_t *)&dos, sizeof(dos))) return false;
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0) return false;

    IMAGE_NT_HEADERS64 nt = {0};
    if (!ReadCodeBytes(hProcess, targetModBase, (uint32_t)dos.e_lfanew, (uint8_t *)&nt, sizeof(nt))) return false;
    if (nt.Signature != IMAGE_NT_SIGNATURE || nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;

    const IMAGE_DATA_DIRECTORY *dir = &nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir->VirtualAddress || !dir->Size) return false;

    size_t funcNameLen = strlen(funcName);
    if (funcNameLen >= 120) return false;

    for (uint32_t descOff = 0; descOff + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= dir->Size; descOff += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        IMAGE_IMPORT_DESCRIPTOR imp = {0};
        if (!ReadCodeBytes(hProcess, targetModBase, dir->VirtualAddress + descOff, (uint8_t *)&imp, sizeof(imp))) {
            break;
        }
        if (imp.Name == 0) break;
        if (!imp.OriginalFirstThunk || !imp.FirstThunk) continue;

        for (uint32_t idx = 0; idx < 4096; idx++) {
            uint64_t origVal = 0;
            if (!ReadCodeBytes(hProcess, targetModBase, imp.OriginalFirstThunk + idx * 8U, (uint8_t *)&origVal, 8)) {
                break;
            }
            if (origVal == 0) break;
            if (origVal & IMAGE_ORDINAL_FLAG64) continue;

            char nameBuf[128] = {0};
            if (!ReadCodeBytes(hProcess, targetModBase, (uint32_t)origVal + 2U, (uint8_t *)nameBuf, funcNameLen + 1)) {
                continue;
            }
            nameBuf[sizeof(nameBuf) - 1] = '\0';
            if (strcmp(nameBuf, funcName) == 0) {
                uint64_t curFn = 0;
                if (!ReadCodeBytes(hProcess, targetModBase, imp.FirstThunk + idx * 8U, (uint8_t *)&curFn, 8)) {
                    return false;
                }
                if (outCurrentTarget) *outCurrentTarget = (uintptr_t)curFn;
                if (outIsHooked && hookModBase != 0 && hookModSize != 0) {
                    *outIsHooked = ((uintptr_t)curFn >= hookModBase &&
                                    (uintptr_t)curFn < hookModBase + (uintptr_t)hookModSize);
                }
                return true;
            }
        }
    }
    return false;
}
