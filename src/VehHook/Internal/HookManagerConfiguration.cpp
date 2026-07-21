#include "pch.h"
#include "Internal/HookManager.h"

#include "Internal/ErrorState.h"

namespace
{
    bool ThreadScopesOverlap(const vehhook::HookRecord& left, const vehhook::HookRecord& right)
    {
        if (left.TriggerMode == VEHHOOK_TRIGGER_MODE_PAGE_GUARD || right.TriggerMode == VEHHOOK_TRIGGER_MODE_PAGE_GUARD)
        {
            return true;
        }

        if (left.AppliesToAllThreads() || right.AppliesToAllThreads())
        {
            return true;
        }

        return left.TargetThreadId == right.TargetThreadId;
    }
}

namespace vehhook
{
    bool HookManager::HasConflictingHookLocked(const HookRecord& candidate, VEHHOOK_HANDLE ignoredHandle) const
    {
        for (const auto& [handle, hook] : hooks_)
        {
            if (handle == ignoredHandle || hook == nullptr)
            {
                continue;
            }

            if (HooksConflict(*hook, candidate))
            {
                return true;
            }
        }

        return false;
    }

    bool HookManager::HooksConflict(const HookRecord& left, const HookRecord& right)
    {
        if (left.TargetAddress != right.TargetAddress)
        {
            return false;
        }

        return ThreadScopesOverlap(left, right);
    }

    VEHHOOK_STATUS HookManager::NormalizeOptions(const VEHHOOK_OPTIONS* options, VEHHOOK_OPTIONS& normalizedOptions)
    {
        normalizedOptions = {};
        normalizedOptions.Size = sizeof(VEHHOOK_OPTIONS);
        normalizedOptions.TriggerMode = VEHHOOK_TRIGGER_MODE_PAGE_GUARD;
        normalizedOptions.Flags = VEHHOOK_OPTION_FLAG_NONE;
        normalizedOptions.TargetThreadId = 0;
        normalizedOptions.UserData = nullptr;

        if (options == nullptr)
        {
            return VEHHOOK_STATUS_SUCCESS;
        }

        if (options->Size < sizeof(VEHHOOK_OPTIONS))
        {
            return SetLastError(VEHHOOK_STATUS_INVALID_ARGUMENT, L"The VEHHOOK_OPTIONS structure size is invalid.");
        }

        normalizedOptions = *options;
        normalizedOptions.Size = sizeof(VEHHOOK_OPTIONS);

        constexpr uint32_t kKnownFlags = VEHHOOK_OPTION_FLAG_AUTO_ENABLE | VEHHOOK_OPTION_FLAG_APPLY_TO_ALL_THREADS;
        if ((normalizedOptions.Flags & ~kKnownFlags) != 0)
        {
            return SetLastError(VEHHOOK_STATUS_INVALID_ARGUMENT, L"The VEHHOOK_OPTIONS flags contain unsupported bits.");
        }

        switch (normalizedOptions.TriggerMode)
        {
        case VEHHOOK_TRIGGER_MODE_PAGE_GUARD:
            if (normalizedOptions.TargetThreadId != 0)
            {
                return SetLastError(VEHHOOK_STATUS_INVALID_ARGUMENT, L"PageGuard hooks cannot target a single thread.");
            }
            break;
        case VEHHOOK_TRIGGER_MODE_DEBUG_REGISTER:
            if ((normalizedOptions.Flags & VEHHOOK_OPTION_FLAG_APPLY_TO_ALL_THREADS) != 0 && normalizedOptions.TargetThreadId != 0)
            {
                return SetLastError(VEHHOOK_STATUS_INVALID_ARGUMENT, L"Debug-register hooks cannot specify both a target thread and APPLY_TO_ALL_THREADS.");
            }
            break;
        default:
            return SetLastError(VEHHOOK_STATUS_INVALID_ARGUMENT, L"Unsupported trigger mode.");
        }

        return VEHHOOK_STATUS_SUCCESS;
    }

    HookRecord HookManager::CreateHookRecord(void* targetAddress, void* detourAddress, const VEHHOOK_OPTIONS& options)
    {
        HookRecord hook = {};
        hook.TargetAddress = targetAddress;
        hook.DetourAddress = detourAddress;
        hook.TriggerMode = options.TriggerMode;
        hook.Flags = options.Flags;
        hook.TargetThreadId = options.TargetThreadId;
        hook.UserData = options.UserData;
        hook.IsEnabled = false;
        hook.IsSnapshot = false;
        hook.SnapshotOptions = {};

        if (hook.TriggerMode == VEHHOOK_TRIGGER_MODE_DEBUG_REGISTER && !hook.AppliesToAllThreads() && hook.TargetThreadId == 0)
        {
            hook.TargetThreadId = GetCurrentThreadId();
        }

        if (hook.TriggerMode == VEHHOOK_TRIGGER_MODE_PAGE_GUARD)
        {
            hook.TargetThreadId = 0;
            hook.Flags &= ~VEHHOOK_OPTION_FLAG_APPLY_TO_ALL_THREADS;
        }

        return hook;
    }
}
