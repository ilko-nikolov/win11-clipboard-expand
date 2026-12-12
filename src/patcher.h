#ifndef WIN11_CLIPBOARD_UNLOCKER_PATCHER_H
#define WIN11_CLIPBOARD_UNLOCKER_PATCHER_H

#include "config.h"

typedef enum PatchSlotState {
    PATCH_STATE_UNKNOWN = 0,
    PATCH_STATE_STOCK   = 1,
    PATCH_STATE_PATCHED = 2
} PatchSlotState;

typedef struct PatchTargetRvas {
    uint32_t textRva;
    uint32_t textSize;

    uint32_t ctorBlockRva;
    bool     hasCtorBlock;
    uint32_t vtableRva;
    bool     resolvedViaVtable;

    // Dynamically extracted ClipboardSettingsImpl member offsets
    uint8_t  offMaxDiskSize;
    uint8_t  offMaxItemSize;
    uint8_t  offMaxTotalSize;
    uint8_t  offMaxItemsCount;
    uint8_t  offMaxPinnedCount;
    uint8_t  offForceDisk;

    uint32_t getterMaxDiskSizeRva;
    uint32_t getterMaxDiskSizeOrigLen;
    uint32_t getterMaxDiskSizeSlotCap;

    uint32_t getterMaxItemSizeRva;
    uint32_t getterMaxItemSizeOrigLen;
    uint32_t getterMaxItemSizeSlotCap;

    uint32_t getterMaxItemsCountRva;
    uint32_t getterMaxItemsCountOrigLen;
    uint32_t getterMaxItemsCountSlotCap;

    uint32_t getterMaxPinnedCountRva;
    uint32_t getterMaxPinnedCountOrigLen;
    uint32_t getterMaxPinnedCountSlotCap;

    uint32_t getterMaxTotalSizeRva;
    uint32_t getterMaxTotalSizeOrigLen;
    uint32_t getterMaxTotalSizeSlotCap;

    uint32_t getterForceDiskRva;
    uint32_t getterForceDiskOrigLen;
    uint32_t getterForceDiskSlotCap;

    bool     foundAllCore;
} PatchTargetRvas;

typedef struct PatchReport {
    bool     ctorPatched;
    bool     maxDiskPatched;
    bool     maxItemPatched;
    bool     maxItemsCountPatched;
    bool     maxPinnedCountPatched;
    bool     maxTotalSizePatched;
    bool     forceDiskPatched;
    bool     allCoreSucceeded;
    DWORD    lastError;
} PatchReport;

typedef struct LiveLimitsStatus {
    PatchSlotState maxPinnedState;
    uint32_t       maxPinnedValue;

    PatchSlotState maxHistoryState;
    uint32_t       maxHistoryValue;

    PatchSlotState maxItemSizeState;
    uint64_t       maxItemSizeValue;

    PatchSlotState maxDiskSizeState;
    uint64_t       maxDiskSizeValue;

    PatchSlotState maxTotalSizeState;
    uint64_t       maxTotalSizeValue;

    PatchSlotState forceDiskState;
    bool           forceDiskValue;

    bool           ctorFound;
    PatchSlotState ctorState;
} LiveLimitsStatus;

// Scans an in-memory PE image or raw file buffer for target RVAs and struct offsets.
bool Patcher_FindTargetsFromBuffer(
    const uint8_t *peBase,
    size_t peLen,
    bool mappedInMemory,
    PatchTargetRvas *outTargets
);

// Scans clean System32\cbdhsvc.dll (or a specified path) on disk for target RVAs.
bool Patcher_FindTargetsFromFile(const WCHAR *dllPath, PatchTargetRvas *outTargets);

// Scans an already-loaded cbdhsvc.dll HMODULE in the current process for target RVAs.
bool Patcher_FindTargetsFromModule(HMODULE hMod, PatchTargetRvas *outTargets);

// Applies memory patches directly to hMod in the current process.
bool Patcher_ApplyInProcess(HMODULE hMod, const UnlockerConfig *cfg, PatchReport *outReport);

// Applies memory patches to a running remote svchost.exe process hosting cbdhsvc.dll
// (temporarily suspends remote process threads to prevent torn instruction execution).
bool Patcher_ApplyRemote(
    HANDLE hProcess,
    DWORD remotePid,
    uintptr_t remoteModBase,
    const PatchTargetRvas *targets,
    const UnlockerConfig *cfg,
    PatchReport *outReport
);

// Inspects live getter/ctor bytes inside a running cbdhsvc process and decodes current limits.
bool Patcher_InspectRemote(
    HANDLE hProcess,
    uintptr_t remoteModBase,
    const PatchTargetRvas *targets,
    LiveLimitsStatus *outStatus
);

// Inspects a remote module's IAT (e.g. ole32.dll) for funcName and checks whether the slot
// currently points within [hookModBase, hookModBase + hookModSize).
bool Patcher_VerifyRemoteIatHook(
    HANDLE hProcess,
    uintptr_t targetModBase,
    const char *funcName,
    uintptr_t hookModBase,
    uint32_t hookModSize,
    bool *outIsHooked,
    uintptr_t *outCurrentTarget
);

#endif
