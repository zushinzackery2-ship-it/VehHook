#include "TestScenarios.h"

#include "TestStubs.h"
#include "VehHook/VehHook.h"

int RunPageGuardScenario()
{
    TestHookFunction targetFunction = nullptr;
    TestHookFunction detourFunction = nullptr;
    if (!CreateAddStub(1, &targetFunction) || !CreateAddStub(100, &detourFunction))
    {
        DestroyScenarioStubs(targetFunction, detourFunction);
        return 1;
    }

    VEHHOOK_OPTIONS options = {};
    VehHook_GetDefaultOptions(&options);
    options.TriggerMode = VEHHOOK_TRIGGER_MODE_PAGE_GUARD;

    VEHHOOK_HANDLE hookHandle = nullptr;
    VEHHOOK_STATUS status = VehHook_CreateHook(
        reinterpret_cast<void*>(targetFunction),
        reinterpret_cast<void*>(detourFunction),
        &options,
        &hookHandle);

    if (status != VEHHOOK_STATUS_SUCCESS)
    {
        DestroyScenarioStubs(targetFunction, detourFunction);
        return 1;
    }

    status = VehHook_EnableHook(hookHandle);
    if (status != VEHHOOK_STATUS_SUCCESS)
    {
        if (VehHook_RemoveHook(hookHandle) == VEHHOOK_STATUS_SUCCESS)
        {
            DestroyScenarioStubs(targetFunction, detourFunction);
        }
        return 2;
    }

    const int result = targetFunction(1);
    status = VehHook_RemoveHook(hookHandle);
    if (status != VEHHOOK_STATUS_SUCCESS)
    {
        return 3;
    }

    DestroyScenarioStubs(targetFunction, detourFunction);
    return result == 101 ? 0 : 4;
}

int RunDebugRegisterScenario()
{
    TestHookFunction targetFunction = nullptr;
    TestHookFunction detourFunction = nullptr;
    if (!CreateAddStub(2, &targetFunction) || !CreateAddStub(200, &detourFunction))
    {
        DestroyScenarioStubs(targetFunction, detourFunction);
        return 10;
    }

    VEHHOOK_OPTIONS options = {};
    VehHook_GetDefaultOptions(&options);
    options.TriggerMode = VEHHOOK_TRIGGER_MODE_DEBUG_REGISTER;

    VEHHOOK_HANDLE hookHandle = nullptr;
    VEHHOOK_STATUS status = VehHook_CreateHook(
        reinterpret_cast<void*>(targetFunction),
        reinterpret_cast<void*>(detourFunction),
        &options,
        &hookHandle);

    if (status != VEHHOOK_STATUS_SUCCESS)
    {
        DestroyScenarioStubs(targetFunction, detourFunction);
        return 10;
    }

    status = VehHook_EnableHook(hookHandle);
    if (status != VEHHOOK_STATUS_SUCCESS)
    {
        if (VehHook_RemoveHook(hookHandle) == VEHHOOK_STATUS_SUCCESS)
        {
            DestroyScenarioStubs(targetFunction, detourFunction);
        }
        return 11;
    }

    status = VehHook_RefreshDebugRegisterHooks();
    if (status != VEHHOOK_STATUS_SUCCESS)
    {
        if (VehHook_RemoveHook(hookHandle) == VEHHOOK_STATUS_SUCCESS)
        {
            DestroyScenarioStubs(targetFunction, detourFunction);
        }
        return 12;
    }

    const int result = targetFunction(1);
    status = VehHook_RemoveHook(hookHandle);
    if (status != VEHHOOK_STATUS_SUCCESS)
    {
        return 13;
    }

    DestroyScenarioStubs(targetFunction, detourFunction);
    return result == 201 ? 0 : 14;
}
