#include "pch.h"
#include "Internal/ErrorState.h"
#include "Internal/HookManager.h"

namespace
{
    VEHHOOK_STATUS NormalizeStatus(VEHHOOK_STATUS status)
    {
        if (status == VEHHOOK_STATUS_SUCCESS)
        {
            vehhook::ClearLastErrorMessage();
        }

        return status;
    }
}

VEHHOOK_STATUS WINAPI VehHook_Initialize(void)
{
    return NormalizeStatus(vehhook::HookManager::Instance().Initialize());
}

void WINAPI VehHook_Shutdown(void)
{
    vehhook::HookManager::Instance().Shutdown();
    vehhook::ClearLastErrorMessage();
}

void WINAPI VehHook_GetDefaultOptions(VEHHOOK_OPTIONS* outOptions)
{
    if (outOptions == nullptr)
    {
        vehhook::SetLastError(VEHHOOK_STATUS_INVALID_ARGUMENT, L"The VEHHOOK_OPTIONS output pointer is null.");
        return;
    }

    vehhook::HookManager::Instance().GetDefaultOptions(*outOptions);
    vehhook::ClearLastErrorMessage();
}

VEHHOOK_STATUS WINAPI VehHook_CreateHook(void* targetAddress, void* detourAddress, const VEHHOOK_OPTIONS* options, VEHHOOK_HANDLE* outHandle)
{
    return NormalizeStatus(vehhook::HookManager::Instance().CreateHook(targetAddress, detourAddress, options, outHandle));
}

VEHHOOK_STATUS WINAPI VehHook_EnableHook(VEHHOOK_HANDLE hookHandle)
{
    return NormalizeStatus(vehhook::HookManager::Instance().EnableHook(hookHandle));
}

VEHHOOK_STATUS WINAPI VehHook_DisableHook(VEHHOOK_HANDLE hookHandle)
{
    return NormalizeStatus(vehhook::HookManager::Instance().DisableHook(hookHandle));
}

VEHHOOK_STATUS WINAPI VehHook_RemoveHook(VEHHOOK_HANDLE hookHandle)
{
    return NormalizeStatus(vehhook::HookManager::Instance().RemoveHook(hookHandle));
}

VEHHOOK_STATUS WINAPI VehHook_GetHookInfo(VEHHOOK_HANDLE hookHandle, VEHHOOK_HOOK_INFO* outInfo)
{
    if (outInfo == nullptr)
    {
        return vehhook::SetLastError(VEHHOOK_STATUS_INVALID_ARGUMENT, L"The VEHHOOK_HOOK_INFO output pointer is null.");
    }

    return NormalizeStatus(vehhook::HookManager::Instance().GetHookInfo(hookHandle, *outInfo));
}

VEHHOOK_STATUS WINAPI VehHook_GetHookCounts(VEHHOOK_HOOK_COUNTS* outCounts)
{
    if (outCounts == nullptr)
    {
        return vehhook::SetLastError(VEHHOOK_STATUS_INVALID_ARGUMENT, L"The VEHHOOK_HOOK_COUNTS output pointer is null.");
    }

    return NormalizeStatus(vehhook::HookManager::Instance().GetHookCounts(*outCounts));
}

VEHHOOK_STATUS WINAPI VehHook_ClearAllHooks(void)
{
    return NormalizeStatus(vehhook::HookManager::Instance().ClearAllHooks());
}

VEHHOOK_STATUS WINAPI VehHook_ClearHooksByMode(VEHHOOK_TRIGGER_MODE triggerMode)
{
    return NormalizeStatus(vehhook::HookManager::Instance().ClearHooksByMode(triggerMode));
}

VEHHOOK_STATUS WINAPI VehHook_RefreshDebugRegisterHooks(void)
{
    return NormalizeStatus(vehhook::HookManager::Instance().RefreshDebugRegisterHooks());
}

VEHHOOK_STATUS WINAPI VehHook_CreateSnapshotHook(void* targetAddress, const VEHHOOK_OPTIONS* options, const VEHHOOK_SNAPSHOT_OPTIONS* snapshotOptions, VEHHOOK_HANDLE* outHandle)
{
    return NormalizeStatus(vehhook::HookManager::Instance().CreateSnapshotHook(targetAddress, options, snapshotOptions, outHandle));
}

VEHHOOK_STATUS WINAPI VehHook_GetSnapshot(VEHHOOK_HANDLE hookHandle, VEHHOOK_SNAPSHOT* outSnapshot)
{
    if (outSnapshot == nullptr)
    {
        return vehhook::SetLastError(VEHHOOK_STATUS_INVALID_ARGUMENT, L"The snapshot output pointer is null.");
    }
    return NormalizeStatus(vehhook::HookManager::Instance().GetSnapshot(hookHandle, *outSnapshot));
}

uint32_t WINAPI VehHook_GetVersion(void)
{
    return VEHHOOK_VERSION;
}

const wchar_t* WINAPI VehHook_GetLastErrorMessage(void)
{
    return vehhook::GetLastErrorMessage();
}
