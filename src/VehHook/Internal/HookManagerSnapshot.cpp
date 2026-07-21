#include "pch.h"
#include "Internal/HookManager.h"

#include "Internal/ErrorState.h"

namespace vehhook
{
    VEHHOOK_STATUS HookManager::CreateSnapshotHook(void* targetAddress, const VEHHOOK_OPTIONS* options, const VEHHOOK_SNAPSHOT_OPTIONS* snapshotOptions, VEHHOOK_HANDLE* outHandle)
    {
        if (targetAddress == nullptr || outHandle == nullptr || snapshotOptions == nullptr)
        {
            return SetLastError(VEHHOOK_STATUS_INVALID_ARGUMENT, L"Snapshot target, options and output handle are required.");
        }
        *outHandle = nullptr;
        if (snapshotOptions->Size < sizeof(VEHHOOK_SNAPSHOT_OPTIONS) || snapshotOptions->Flags != 0 || snapshotOptions->Reserved != 0 || snapshotOptions->MemoryRangeCount > VEHHOOK_SNAPSHOT_MAX_MEMORY_RANGES)
        {
            return SetLastError(VEHHOOK_STATUS_INVALID_ARGUMENT, L"The snapshot options structure is invalid.");
        }

        uint32_t totalBytes = 0;
        for (uint32_t index = 0; index < snapshotOptions->MemoryRangeCount; ++index)
        {
            const VEHHOOK_MEMORY_RANGE& range = snapshotOptions->MemoryRanges[index];
            if ((range.AddressMode != VEHHOOK_MEMORY_ADDRESS_MODE_ABSOLUTE && range.AddressMode != VEHHOOK_MEMORY_ADDRESS_MODE_REGISTER_RELATIVE) ||
                (range.AddressMode == VEHHOOK_MEMORY_ADDRESS_MODE_ABSOLUTE && range.Register != VEHHOOK_REGISTER_NONE) ||
                (range.AddressMode == VEHHOOK_MEMORY_ADDRESS_MODE_REGISTER_RELATIVE && (range.Register < VEHHOOK_REGISTER_RAX || range.Register > VEHHOOK_REGISTER_RIP)) ||
                range.Reserved != 0 || range.Size == 0)
            {
                return SetLastError(VEHHOOK_STATUS_INVALID_ARGUMENT, L"A snapshot memory range uses an invalid address mode or register.");
            }
            if (range.Size > VEHHOOK_SNAPSHOT_MAX_MEMORY_BYTES || totalBytes > VEHHOOK_SNAPSHOT_MAX_TOTAL_MEMORY_BYTES - range.Size)
            {
                return SetLastError(VEHHOOK_STATUS_INVALID_ARGUMENT, L"Snapshot memory ranges exceed the supported bounds.");
            }
            totalBytes += range.Size;
        }

        VEHHOOK_OPTIONS normalizedOptions = {};
        VEHHOOK_STATUS status = VEHHOOK_STATUS_SUCCESS;
        if (options == nullptr)
        {
            normalizedOptions.Size = sizeof(normalizedOptions);
            normalizedOptions.TriggerMode = VEHHOOK_TRIGGER_MODE_DEBUG_REGISTER;
            normalizedOptions.TargetThreadId = GetCurrentThreadId();
        }
        else
        {
            status = NormalizeOptions(options, normalizedOptions);
        }
        if (status != VEHHOOK_STATUS_SUCCESS)
        {
            return status;
        }
        if (normalizedOptions.TriggerMode != VEHHOOK_TRIGGER_MODE_DEBUG_REGISTER || (normalizedOptions.Flags & VEHHOOK_OPTION_FLAG_APPLY_TO_ALL_THREADS) != 0)
        {
            return SetLastError(VEHHOOK_STATUS_INVALID_ARGUMENT, L"Snapshot hooks require one explicit debug-register target thread.");
        }
        normalizedOptions.Flags &= ~VEHHOOK_OPTION_FLAG_AUTO_ENABLE;

        std::unique_ptr<HookRecord> hook = std::make_unique<HookRecord>(CreateHookRecord(targetAddress, targetAddress, normalizedOptions));
        hook->IsSnapshot = true;
        hook->SnapshotOptions = *snapshotOptions;
        hook->SnapshotOptions.Size = sizeof(VEHHOOK_SNAPSHOT_OPTIONS);
        VEHHOOK_HANDLE handle = hook.get();
        {
            std::unique_lock lock(mutex_);
            if (!initialized_)
            {
                return SetLastError(VEHHOOK_STATUS_NOT_INITIALIZED, L"VehHook must be initialized before creating snapshot hooks.");
            }
            if (HasConflictingHookLocked(*hook, nullptr))
            {
                return SetLastError(VEHHOOK_STATUS_CONFLICT, L"A conflicting hook already exists for the requested snapshot target and thread scope.");
            }
            hooks_.emplace(handle, std::move(hook));
        }

        status = EnableHook(handle);
        if (status != VEHHOOK_STATUS_SUCCESS)
        {
            RemoveHook(handle);
            return status;
        }
        *outHandle = handle;
        return VEHHOOK_STATUS_SUCCESS;
    }

    VEHHOOK_STATUS HookManager::GetSnapshot(VEHHOOK_HANDLE hookHandle, VEHHOOK_SNAPSHOT& snapshot) const
    {
        if (snapshot.Size < sizeof(VEHHOOK_SNAPSHOT))
        {
            return SetLastError(VEHHOOK_STATUS_INVALID_ARGUMENT, L"The snapshot structure size is invalid.");
        }
        std::shared_lock lock(mutex_);
        const HookRecord* hook = FindHookUnlocked(hookHandle);
        if (hook == nullptr || !hook->IsSnapshot)
        {
            return SetLastError(VEHHOOK_STATUS_NOT_FOUND, L"The requested snapshot hook does not exist.");
        }
        return debugRegisterBackend_.GetSnapshot(*hook, snapshot);
    }
}
