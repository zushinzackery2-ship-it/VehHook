#include "TestScenarios.h"

#include <Windows.h>

#include "TestStubs.h"
#include "VehHook/VehHook.h"

namespace
{
    void CleanupHook(VEHHOOK_HANDLE& hookHandle)
    {
        if (hookHandle != nullptr)
        {
            VehHook_RemoveHook(hookHandle);
            hookHandle = nullptr;
        }
    }
}

int RunValidationScenario()
{
    TestHookFunction targetFunction = nullptr;
    TestHookFunction detourFunction = nullptr;
    TestHookFunction alternateDetourFunction = nullptr;
    if (!CreateAddStub(3, &targetFunction) || !CreateAddStub(300, &detourFunction) || !CreateAddStub(400, &alternateDetourFunction))
    {
        DestroyScenarioStubs(targetFunction, detourFunction);
        DestroyStub(alternateDetourFunction);
        return 20;
    }

    VEHHOOK_OPTIONS options = {};
    VehHook_GetDefaultOptions(&options);
    options.TriggerMode = VEHHOOK_TRIGGER_MODE_PAGE_GUARD;
    options.TargetThreadId = GetCurrentThreadId();

    VEHHOOK_HANDLE hookHandle = reinterpret_cast<VEHHOOK_HANDLE>(static_cast<uintptr_t>(1));
    VEHHOOK_STATUS status = VehHook_CreateHook(reinterpret_cast<void*>(targetFunction), reinterpret_cast<void*>(detourFunction), &options, &hookHandle);
    if (status != VEHHOOK_STATUS_INVALID_ARGUMENT || hookHandle != nullptr)
    {
        DestroyScenarioStubs(targetFunction, detourFunction);
        DestroyStub(alternateDetourFunction);
        return 21;
    }

    VehHook_GetDefaultOptions(&options);
    options.TriggerMode = VEHHOOK_TRIGGER_MODE_DEBUG_REGISTER;
    options.Flags = VEHHOOK_OPTION_FLAG_APPLY_TO_ALL_THREADS;
    options.TargetThreadId = GetCurrentThreadId();

    hookHandle = reinterpret_cast<VEHHOOK_HANDLE>(static_cast<uintptr_t>(1));
    status = VehHook_CreateHook(reinterpret_cast<void*>(targetFunction), reinterpret_cast<void*>(detourFunction), &options, &hookHandle);
    if (status != VEHHOOK_STATUS_INVALID_ARGUMENT || hookHandle != nullptr)
    {
        DestroyScenarioStubs(targetFunction, detourFunction);
        DestroyStub(alternateDetourFunction);
        return 22;
    }

    VehHook_GetDefaultOptions(&options);
    options.Flags = 0x80000000u;

    hookHandle = reinterpret_cast<VEHHOOK_HANDLE>(static_cast<uintptr_t>(1));
    status = VehHook_CreateHook(reinterpret_cast<void*>(targetFunction), reinterpret_cast<void*>(detourFunction), &options, &hookHandle);
    if (status != VEHHOOK_STATUS_INVALID_ARGUMENT || hookHandle != nullptr)
    {
        DestroyScenarioStubs(targetFunction, detourFunction);
        DestroyStub(alternateDetourFunction);
        return 23;
    }

    VehHook_GetDefaultOptions(&options);
    options.TriggerMode = VEHHOOK_TRIGGER_MODE_PAGE_GUARD;

    VEHHOOK_HANDLE firstHook = nullptr;
    status = VehHook_CreateHook(reinterpret_cast<void*>(targetFunction), reinterpret_cast<void*>(detourFunction), &options, &firstHook);
    if (status != VEHHOOK_STATUS_SUCCESS || firstHook == nullptr)
    {
        DestroyScenarioStubs(targetFunction, detourFunction);
        DestroyStub(alternateDetourFunction);
        return 24;
    }

    VEHHOOK_HANDLE secondHook = reinterpret_cast<VEHHOOK_HANDLE>(static_cast<uintptr_t>(1));
    status = VehHook_CreateHook(reinterpret_cast<void*>(targetFunction), reinterpret_cast<void*>(alternateDetourFunction), &options, &secondHook);
    if (status != VEHHOOK_STATUS_CONFLICT || secondHook != nullptr)
    {
        if (VehHook_RemoveHook(firstHook) == VEHHOOK_STATUS_SUCCESS)
        {
            DestroyScenarioStubs(targetFunction, detourFunction);
            DestroyStub(alternateDetourFunction);
        }
        return 25;
    }

    status = VehHook_RemoveHook(firstHook);
    if (status != VEHHOOK_STATUS_SUCCESS)
    {
        return 26;
    }

    DestroyScenarioStubs(targetFunction, detourFunction);
    DestroyStub(alternateDetourFunction);
    return 0;
}

int RunManagementScenario()
{
    TestHookFunction pageGuardTarget = nullptr;
    TestHookFunction pageGuardDetour = nullptr;
    TestHookFunction debugRegisterTarget = nullptr;
    TestHookFunction debugRegisterDetour = nullptr;
    if (!CreateAddStub(5, &pageGuardTarget) || !CreateAddStub(500, &pageGuardDetour) || !CreateAddStub(6, &debugRegisterTarget) || !CreateAddStub(600, &debugRegisterDetour))
    {
        DestroyScenarioStubs(pageGuardTarget, pageGuardDetour);
        DestroyScenarioStubs(debugRegisterTarget, debugRegisterDetour);
        return 30;
    }

    VEHHOOK_HANDLE pageGuardHook = nullptr;
    VEHHOOK_HANDLE debugRegisterHook = nullptr;
    VEHHOOK_STATUS status = VEHHOOK_STATUS_SUCCESS;

    VEHHOOK_OPTIONS options = {};
    VehHook_GetDefaultOptions(&options);
    options.TriggerMode = VEHHOOK_TRIGGER_MODE_PAGE_GUARD;
    status = VehHook_CreateHook(reinterpret_cast<void*>(pageGuardTarget), reinterpret_cast<void*>(pageGuardDetour), &options, &pageGuardHook);
    if (status != VEHHOOK_STATUS_SUCCESS || pageGuardHook == nullptr)
    {
        DestroyScenarioStubs(pageGuardTarget, pageGuardDetour);
        DestroyScenarioStubs(debugRegisterTarget, debugRegisterDetour);
        return 31;
    }

    VehHook_GetDefaultOptions(&options);
    options.TriggerMode = VEHHOOK_TRIGGER_MODE_DEBUG_REGISTER;
    status = VehHook_CreateHook(reinterpret_cast<void*>(debugRegisterTarget), reinterpret_cast<void*>(debugRegisterDetour), &options, &debugRegisterHook);
    if (status != VEHHOOK_STATUS_SUCCESS || debugRegisterHook == nullptr)
    {
        CleanupHook(pageGuardHook);
        DestroyScenarioStubs(pageGuardTarget, pageGuardDetour);
        DestroyScenarioStubs(debugRegisterTarget, debugRegisterDetour);
        return 32;
    }

    VEHHOOK_HOOK_COUNTS counts = {};
    counts.Size = sizeof(VEHHOOK_HOOK_COUNTS);
    status = VehHook_GetHookCounts(&counts);
    if (status != VEHHOOK_STATUS_SUCCESS)
    {
        CleanupHook(debugRegisterHook);
        CleanupHook(pageGuardHook);
        DestroyScenarioStubs(pageGuardTarget, pageGuardDetour);
        DestroyScenarioStubs(debugRegisterTarget, debugRegisterDetour);
        return 33;
    }

    if (counts.TotalHookCount != 2 || counts.EnabledHookCount != 0 || counts.PageGuardHookCount != 1 || counts.EnabledPageGuardHookCount != 0 || counts.DebugRegisterHookCount != 1 || counts.EnabledDebugRegisterHookCount != 0)
    {
        CleanupHook(debugRegisterHook);
        CleanupHook(pageGuardHook);
        DestroyScenarioStubs(pageGuardTarget, pageGuardDetour);
        DestroyScenarioStubs(debugRegisterTarget, debugRegisterDetour);
        return 34;
    }

    status = VehHook_EnableHook(pageGuardHook);
    if (status != VEHHOOK_STATUS_SUCCESS)
    {
        CleanupHook(debugRegisterHook);
        CleanupHook(pageGuardHook);
        DestroyScenarioStubs(pageGuardTarget, pageGuardDetour);
        DestroyScenarioStubs(debugRegisterTarget, debugRegisterDetour);
        return 35;
    }

    status = VehHook_EnableHook(debugRegisterHook);
    if (status != VEHHOOK_STATUS_SUCCESS)
    {
        CleanupHook(debugRegisterHook);
        CleanupHook(pageGuardHook);
        DestroyScenarioStubs(pageGuardTarget, pageGuardDetour);
        DestroyScenarioStubs(debugRegisterTarget, debugRegisterDetour);
        return 36;
    }

    counts.Size = sizeof(VEHHOOK_HOOK_COUNTS);
    status = VehHook_GetHookCounts(&counts);
    if (status != VEHHOOK_STATUS_SUCCESS)
    {
        CleanupHook(debugRegisterHook);
        CleanupHook(pageGuardHook);
        DestroyScenarioStubs(pageGuardTarget, pageGuardDetour);
        DestroyScenarioStubs(debugRegisterTarget, debugRegisterDetour);
        return 37;
    }

    if (counts.TotalHookCount != 2 || counts.EnabledHookCount != 2 || counts.PageGuardHookCount != 1 || counts.EnabledPageGuardHookCount != 1 || counts.DebugRegisterHookCount != 1 || counts.EnabledDebugRegisterHookCount != 1)
    {
        CleanupHook(debugRegisterHook);
        CleanupHook(pageGuardHook);
        DestroyScenarioStubs(pageGuardTarget, pageGuardDetour);
        DestroyScenarioStubs(debugRegisterTarget, debugRegisterDetour);
        return 38;
    }

    status = VehHook_ClearHooksByMode(VEHHOOK_TRIGGER_MODE_PAGE_GUARD);
    if (status != VEHHOOK_STATUS_SUCCESS)
    {
        CleanupHook(debugRegisterHook);
        CleanupHook(pageGuardHook);
        DestroyScenarioStubs(pageGuardTarget, pageGuardDetour);
        DestroyScenarioStubs(debugRegisterTarget, debugRegisterDetour);
        return 39;
    }
    pageGuardHook = nullptr;

    counts.Size = sizeof(VEHHOOK_HOOK_COUNTS);
    status = VehHook_GetHookCounts(&counts);
    if (status != VEHHOOK_STATUS_SUCCESS)
    {
        CleanupHook(debugRegisterHook);
        DestroyScenarioStubs(pageGuardTarget, pageGuardDetour);
        DestroyScenarioStubs(debugRegisterTarget, debugRegisterDetour);
        return 40;
    }

    if (counts.TotalHookCount != 1 || counts.EnabledHookCount != 1 || counts.PageGuardHookCount != 0 || counts.EnabledPageGuardHookCount != 0 || counts.DebugRegisterHookCount != 1 || counts.EnabledDebugRegisterHookCount != 1)
    {
        CleanupHook(debugRegisterHook);
        DestroyScenarioStubs(pageGuardTarget, pageGuardDetour);
        DestroyScenarioStubs(debugRegisterTarget, debugRegisterDetour);
        return 41;
    }

    VEHHOOK_HOOK_INFO hookInfo = {};
    hookInfo.Size = sizeof(VEHHOOK_HOOK_INFO);
    status = VehHook_GetHookInfo(debugRegisterHook, &hookInfo);
    if (status != VEHHOOK_STATUS_SUCCESS || hookInfo.TriggerMode != VEHHOOK_TRIGGER_MODE_DEBUG_REGISTER || hookInfo.IsEnabled == 0)
    {
        CleanupHook(debugRegisterHook);
        DestroyScenarioStubs(pageGuardTarget, pageGuardDetour);
        DestroyScenarioStubs(debugRegisterTarget, debugRegisterDetour);
        return 42;
    }

    hookInfo.Size = sizeof(VEHHOOK_HOOK_INFO);
    status = VehHook_GetHookInfo(pageGuardHook, &hookInfo);
    if (status != VEHHOOK_STATUS_NOT_FOUND)
    {
        CleanupHook(debugRegisterHook);
        DestroyScenarioStubs(pageGuardTarget, pageGuardDetour);
        DestroyScenarioStubs(debugRegisterTarget, debugRegisterDetour);
        return 43;
    }

    status = VehHook_ClearAllHooks();
    if (status != VEHHOOK_STATUS_SUCCESS)
    {
        CleanupHook(debugRegisterHook);
        DestroyScenarioStubs(pageGuardTarget, pageGuardDetour);
        DestroyScenarioStubs(debugRegisterTarget, debugRegisterDetour);
        return 44;
    }
    debugRegisterHook = nullptr;

    counts.Size = sizeof(VEHHOOK_HOOK_COUNTS);
    status = VehHook_GetHookCounts(&counts);
    if (status != VEHHOOK_STATUS_SUCCESS)
    {
        DestroyScenarioStubs(pageGuardTarget, pageGuardDetour);
        DestroyScenarioStubs(debugRegisterTarget, debugRegisterDetour);
        return 45;
    }

    if (counts.TotalHookCount != 0 || counts.EnabledHookCount != 0 || counts.PageGuardHookCount != 0 || counts.EnabledPageGuardHookCount != 0 || counts.DebugRegisterHookCount != 0 || counts.EnabledDebugRegisterHookCount != 0)
    {
        DestroyScenarioStubs(pageGuardTarget, pageGuardDetour);
        DestroyScenarioStubs(debugRegisterTarget, debugRegisterDetour);
        return 46;
    }

    status = VehHook_ClearHooksByMode(VEHHOOK_TRIGGER_MODE_NONE);
    if (status != VEHHOOK_STATUS_INVALID_ARGUMENT)
    {
        DestroyScenarioStubs(pageGuardTarget, pageGuardDetour);
        DestroyScenarioStubs(debugRegisterTarget, debugRegisterDetour);
        return 47;
    }

    DestroyScenarioStubs(pageGuardTarget, pageGuardDetour);
    DestroyScenarioStubs(debugRegisterTarget, debugRegisterDetour);
    return 0;
}
