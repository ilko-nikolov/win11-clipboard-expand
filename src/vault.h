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
} VaultStats;

// Counts pinned items in System Pinned, Vault Pinned, and UnpinnedArchive.
bool Vault_GetCounts(const UnlockerConfig *cfg, VaultStats *outStats);

// Non-destructive startup phase (runs BEFORE cbdhsvc ServiceMain):
// 1. Copies missing items from Vault Pinned -> System Pinned (preserving timestamps/order).
// 2. Backs up any new items from System Pinned -> Vault Pinned.
bool Vault_RestoreBeforeServiceStart(const UnlockerConfig *cfg, VaultStats *outStats);

// Backs up System Pinned -> Vault Pinned without modifying or archiving Vault deletions.
bool Vault_BackupOnly(const UnlockerConfig *cfg, VaultStats *outStats);

// Active runtime sync (call ONLY when patcher succeeded and patched cbdhsvc is running):
// - New/updated items in System Pinned are backed up to Vault Pinned.
// - Items intentionally unpinned/deleted by user in Win + V are moved to UnpinnedArchive (or removed).
bool Vault_SyncActiveSession(const UnlockerConfig *cfg, VaultStats *outStats, bool *outShouldRetry);

#endif
