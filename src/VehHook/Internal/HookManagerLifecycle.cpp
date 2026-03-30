#include "pch.h"
#include "Internal/HookManager.h"

#include "Internal/ErrorState.h"

namespace vehhook
{
    VEHHOOK_STATUS HookManager::Initialize()
    {
        std::unique_lock lock(mutex_);
        if (initialized_)
        {
            return SetLastError(VEHHOOK_STATUS_ALREADY_INITIALIZED, L"VehHook is already initialized.");
        }

        handlerHandle_ = AddVectoredExceptionHandler(1, &HookManager::VectoredExceptionThunk);
        if (handlerHandle_ == nullptr)
        {
            return SetLastError(VEHHOOK_STATUS_PLATFORM_ERROR, L"AddVectoredExceptionHandler failed.");
        }

        initialized_ = true;
        return VEHHOOK_STATUS_SUCCESS;
    }

    void HookManager::Shutdown()
    {
        void* handlerHandle = nullptr;

        {
            std::unique_lock lock(mutex_);
            if (!initialized_)
            {
                hooks_.clear();
                return;
            }

            handlerHandle = handlerHandle_;
            handlerHandle_ = nullptr;
            initialized_ = false;
        }

        debugRegisterBackend_.Shutdown();
        pageGuardBackend_.Shutdown();

        {
            std::unique_lock lock(mutex_);
            hooks_.clear();
        }

        if (handlerHandle != nullptr)
        {
            RemoveVectoredExceptionHandler(handlerHandle);
        }
    }

    void HookManager::GetDefaultOptions(VEHHOOK_OPTIONS& options) const
    {
        options = {};
        options.Size = sizeof(VEHHOOK_OPTIONS);
        options.TriggerMode = VEHHOOK_TRIGGER_MODE_PAGE_GUARD;
        options.Flags = VEHHOOK_OPTION_FLAG_NONE;
        options.TargetThreadId = 0;
        options.UserData = nullptr;
    }

    VEHHOOK_STATUS HookManager::CreateHook(void* targetAddress, void* detourAddress, const VEHHOOK_OPTIONS* options, VEHHOOK_HANDLE* outHandle)
    {
        if (targetAddress == nullptr || detourAddress == nullptr || outHandle == nullptr)
        {
            return SetLastError(VEHHOOK_STATUS_INVALID_ARGUMENT, L"Target address, detour address and output handle are required.");
        }

        *outHandle = nullptr;

        VEHHOOK_OPTIONS normalizedOptions = {};
        VEHHOOK_STATUS status = NormalizeOptions(options, normalizedOptions);
        if (status != VEHHOOK_STATUS_SUCCESS)
        {
            return status;
        }

        std::unique_ptr<HookRecord> hook = std::make_unique<HookRecord>(CreateHookRecord(targetAddress, detourAddress, normalizedOptions));
        VEHHOOK_HANDLE handle = hook.get();
        const bool autoEnable = (hook->Flags & VEHHOOK_OPTION_FLAG_AUTO_ENABLE) != 0;

        {
            std::unique_lock lock(mutex_);
            if (!initialized_)
            {
                return SetLastError(VEHHOOK_STATUS_NOT_INITIALIZED, L"VehHook must be initialized before creating hooks.");
            }

            if (HasConflictingHookLocked(*hook, nullptr))
            {
                return SetLastError(VEHHOOK_STATUS_CONFLICT, L"A conflicting hook already exists for the requested target and thread scope.");
            }

            hooks_.emplace(handle, std::move(hook));
        }

        if (autoEnable)
        {
            status = EnableHook(handle);
            if (status != VEHHOOK_STATUS_SUCCESS)
            {
                RemoveHook(handle);
                return status;
            }
        }

        *outHandle = handle;
        return VEHHOOK_STATUS_SUCCESS;
    }

    VEHHOOK_STATUS HookManager::EnableHook(VEHHOOK_HANDLE hookHandle)
    {
        std::unique_lock lock(mutex_);
        if (!initialized_)
        {
            return SetLastError(VEHHOOK_STATUS_NOT_INITIALIZED, L"VehHook is not initialized.");
        }

        HookRecord* hook = FindHookUnlocked(hookHandle);
        if (hook == nullptr)
        {
            return SetLastError(VEHHOOK_STATUS_NOT_FOUND, L"The requested hook handle does not exist.");
        }

        if (hook->IsEnabled)
        {
            return VEHHOOK_STATUS_SUCCESS;
        }

        const VEHHOOK_STATUS status = EnableHookRecord(*hook);
        if (status != VEHHOOK_STATUS_SUCCESS)
        {
            return status;
        }

        hook->IsEnabled = true;
        return VEHHOOK_STATUS_SUCCESS;
    }

    VEHHOOK_STATUS HookManager::DisableHook(VEHHOOK_HANDLE hookHandle)
    {
        std::unique_lock lock(mutex_);
        if (!initialized_)
        {
            return SetLastError(VEHHOOK_STATUS_NOT_INITIALIZED, L"VehHook is not initialized.");
        }

        HookRecord* hook = FindHookUnlocked(hookHandle);
        if (hook == nullptr)
        {
            return SetLastError(VEHHOOK_STATUS_NOT_FOUND, L"The requested hook handle does not exist.");
        }

        if (!hook->IsEnabled)
        {
            return VEHHOOK_STATUS_SUCCESS;
        }

        const VEHHOOK_STATUS status = DisableHookRecord(*hook);
        if (status != VEHHOOK_STATUS_SUCCESS)
        {
            return status;
        }

        hook->IsEnabled = false;
        return VEHHOOK_STATUS_SUCCESS;
    }

    VEHHOOK_STATUS HookManager::RemoveHook(VEHHOOK_HANDLE hookHandle)
    {
        std::unique_lock lock(mutex_);
        if (!initialized_)
        {
            return SetLastError(VEHHOOK_STATUS_NOT_INITIALIZED, L"VehHook is not initialized.");
        }

        HookRecord* hook = FindHookUnlocked(hookHandle);
        if (hook == nullptr)
        {
            return SetLastError(VEHHOOK_STATUS_NOT_FOUND, L"The requested hook handle does not exist.");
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

        hooks_.erase(hookHandle);
        return VEHHOOK_STATUS_SUCCESS;
    }

    VEHHOOK_STATUS HookManager::GetHookInfo(VEHHOOK_HANDLE hookHandle, VEHHOOK_HOOK_INFO& hookInfo) const
    {
        if (hookInfo.Size < sizeof(VEHHOOK_HOOK_INFO))
        {
            return SetLastError(VEHHOOK_STATUS_INVALID_ARGUMENT, L"The VEHHOOK_HOOK_INFO structure size is invalid.");
        }

        std::shared_lock lock(mutex_);
        const HookRecord* hook = FindHookUnlocked(hookHandle);
        if (hook == nullptr)
        {
            return SetLastError(VEHHOOK_STATUS_NOT_FOUND, L"The requested hook handle does not exist.");
        }

        hookInfo.TargetAddress = hook->TargetAddress;
        hookInfo.DetourAddress = hook->DetourAddress;
        hookInfo.TriggerMode = hook->TriggerMode;
        hookInfo.Flags = hook->Flags;
        hookInfo.TargetThreadId = hook->TargetThreadId;
        hookInfo.UserData = hook->UserData;
        hookInfo.IsEnabled = hook->IsEnabled ? 1 : 0;
        return VEHHOOK_STATUS_SUCCESS;
    }

    VEHHOOK_STATUS HookManager::RefreshDebugRegisterHooks()
    {
        std::shared_lock lock(mutex_);
        if (!initialized_)
        {
            return SetLastError(VEHHOOK_STATUS_NOT_INITIALIZED, L"VehHook is not initialized.");
        }

        lock.unlock();
        return debugRegisterBackend_.RefreshAll();
    }

    VEHHOOK_STATUS HookManager::EnableHookRecord(HookRecord& hook)
    {
        switch (hook.TriggerMode)
        {
        case VEHHOOK_TRIGGER_MODE_PAGE_GUARD:
            return pageGuardBackend_.Enable(hook);
        case VEHHOOK_TRIGGER_MODE_DEBUG_REGISTER:
            return debugRegisterBackend_.Enable(hook);
        default:
            return SetLastError(VEHHOOK_STATUS_INVALID_ARGUMENT, L"Unsupported trigger mode.");
        }
    }

    VEHHOOK_STATUS HookManager::DisableHookRecord(HookRecord& hook)
    {
        switch (hook.TriggerMode)
        {
        case VEHHOOK_TRIGGER_MODE_PAGE_GUARD:
            return pageGuardBackend_.Disable(hook);
        case VEHHOOK_TRIGGER_MODE_DEBUG_REGISTER:
            return debugRegisterBackend_.Disable(hook);
        default:
            return SetLastError(VEHHOOK_STATUS_INVALID_ARGUMENT, L"Unsupported trigger mode.");
        }
    }
}
