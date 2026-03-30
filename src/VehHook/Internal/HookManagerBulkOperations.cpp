#include "pch.h"
#include "Internal/HookManager.h"

#include "Internal/ErrorState.h"

namespace
{
    bool IsSupportedBulkTriggerMode(VEHHOOK_TRIGGER_MODE triggerMode)
    {
        return triggerMode == VEHHOOK_TRIGGER_MODE_PAGE_GUARD || triggerMode == VEHHOOK_TRIGGER_MODE_DEBUG_REGISTER;
    }
}

namespace vehhook
{
    VEHHOOK_STATUS HookManager::GetHookCounts(VEHHOOK_HOOK_COUNTS& hookCounts) const
    {
        if (hookCounts.Size < sizeof(VEHHOOK_HOOK_COUNTS))
        {
            return SetLastError(VEHHOOK_STATUS_INVALID_ARGUMENT, L"The VEHHOOK_HOOK_COUNTS structure size is invalid.");
        }

        VEHHOOK_HOOK_COUNTS computedCounts = {};
        computedCounts.Size = sizeof(VEHHOOK_HOOK_COUNTS);

        std::shared_lock lock(mutex_);
        for (const auto& [handle, hook] : hooks_)
        {
            if (hook == nullptr)
            {
                continue;
            }

            ++computedCounts.TotalHookCount;
            if (hook->IsEnabled)
            {
                ++computedCounts.EnabledHookCount;
            }

            switch (hook->TriggerMode)
            {
            case VEHHOOK_TRIGGER_MODE_PAGE_GUARD:
                ++computedCounts.PageGuardHookCount;
                if (hook->IsEnabled)
                {
                    ++computedCounts.EnabledPageGuardHookCount;
                }
                break;
            case VEHHOOK_TRIGGER_MODE_DEBUG_REGISTER:
                ++computedCounts.DebugRegisterHookCount;
                if (hook->IsEnabled)
                {
                    ++computedCounts.EnabledDebugRegisterHookCount;
                }
                break;
            default:
                break;
            }
        }

        hookCounts = computedCounts;
        return VEHHOOK_STATUS_SUCCESS;
    }

    VEHHOOK_STATUS HookManager::ClearAllHooks()
    {
        std::unique_lock lock(mutex_);
        if (!initialized_)
        {
            return SetLastError(VEHHOOK_STATUS_NOT_INITIALIZED, L"VehHook is not initialized.");
        }

        for (auto& [handle, hook] : hooks_)
        {
            if (hook == nullptr || !hook->IsEnabled)
            {
                continue;
            }

            const VEHHOOK_STATUS status = DisableHookRecord(*hook);
            if (status != VEHHOOK_STATUS_SUCCESS)
            {
                return status;
            }

            hook->IsEnabled = false;
        }

        hooks_.clear();
        return VEHHOOK_STATUS_SUCCESS;
    }

    VEHHOOK_STATUS HookManager::ClearHooksByMode(VEHHOOK_TRIGGER_MODE triggerMode)
    {
        if (!IsSupportedBulkTriggerMode(triggerMode))
        {
            return SetLastError(VEHHOOK_STATUS_INVALID_ARGUMENT, L"The requested trigger mode is not supported for bulk hook clearing.");
        }

        std::unique_lock lock(mutex_);
        if (!initialized_)
        {
            return SetLastError(VEHHOOK_STATUS_NOT_INITIALIZED, L"VehHook is not initialized.");
        }

        std::vector<VEHHOOK_HANDLE> handlesToErase;
        handlesToErase.reserve(hooks_.size());

        for (auto& [handle, hook] : hooks_)
        {
            if (hook == nullptr || hook->TriggerMode != triggerMode)
            {
                continue;
            }

            if (hook->IsEnabled)
            {
                const VEHHOOK_STATUS status = DisableHookRecord(*hook);
                if (status != VEHHOOK_STATUS_SUCCESS)
                {
                    return status;
                }

                hook->IsEnabled = false;
            }

            handlesToErase.push_back(handle);
        }

        for (const VEHHOOK_HANDLE handle : handlesToErase)
        {
            hooks_.erase(handle);
        }

        return VEHHOOK_STATUS_SUCCESS;
    }
}
