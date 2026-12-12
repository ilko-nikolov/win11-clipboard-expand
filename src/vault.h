#ifndef WIN11_CLIPBOARD_UNLOCKER_VAULT_H
#define WIN11_CLIPBOARD_UNLOCKER_VAULT_H

#include "config.h"

typedef struct VaultStats {
    uint32_t systemPinnedCount;
    uint32_t vaultPinnedCount;
    uint32_t archiveCount;
    uint32_t restoredToSystem;
    uint32_t backedUpToVault;
    uint32_t archivedFromVault;
    uint32_t missingOnSystemCount;
    bool     massDeleteBlocked;
} VaultStats;

typedef struct VaultArchiveItem {
    WCHAR    containerGuid[64];
    WCHAR    itemGuid[64];
    char     pinTimestamp[64];
    uint64_t totalBytes;
    FILETIME archivedTime;
} VaultArchiveItem;

// Counts pinned items in System Pinned, Vault Pinned, and UnpinnedArchive.
bool Vault_GetCounts(const UnlockerConfig *cfg, VaultStats *outStats);

// Non-destructive startup phase (runs BEFORE cbdhsvc ServiceMain):
// 1. Copies missing/incomplete items from Vault Pinned -> System Pinned (preserving timestamps/order).
// 2. Merges container-level metadata.json atomically.
// 3. Backs up any new/updated items from System Pinned -> Vault Pinned via staging.
bool Vault_RestoreBeforeServiceStart(const UnlockerConfig *cfg, VaultStats *outStats);

// Backs up System Pinned -> Vault Pinned without modifying or archiving Vault deletions.
bool Vault_BackupOnly(const UnlockerConfig *cfg, VaultStats *outStats);

// Active runtime sync (call ONLY when patcher succeeded and patched cbdhsvc is running):
// - New/updated items in System Pinned are backed up to Vault Pinned via staging.
// - Items intentionally unpinned/deleted by user in Win + V are moved to UnpinnedArchive
//   (preserving their container metadata.json entry), unless the mass-deletion guard trips.
bool Vault_SyncActiveSession(const UnlockerConfig *cfg, VaultStats *outStats, bool *outShouldRetry);

// Enumerates items in UnpinnedArchive (sorted newest archived first). Caller frees *outItems via free().
bool Vault_ListArchive(const UnlockerConfig *cfg, VaultArchiveItem **outItems, uint32_t *outCount);

// Restores a matching item GUID (or "all") from UnpinnedArchive back into Vault Pinned and System Pinned,
// including container-level metadata.json entries.
bool Vault_RestoreFromArchive(const UnlockerConfig *cfg, const WCHAR *itemGuidOrAll, uint32_t *outRestored);

#endif
