#include <Windows.h>

#include <cstdio>

#include "TestScenarios.h"
#include "VehHook/VehHook.h"

int main()
{
    const VEHHOOK_STATUS initializeStatus = VehHook_Initialize();
    if (initializeStatus != VEHHOOK_STATUS_SUCCESS)
    {
        ::fwprintf(stderr, L"VehHook_Initialize failed: %ls\n", VehHook_GetLastErrorMessage());
        return 100;
    }

    const int pageGuardResult = RunPageGuardScenario();
    if (pageGuardResult != 0)
    {
        ::fwprintf(stderr, L"PageGuard scenario failed: %d, detail: %ls\n", pageGuardResult, VehHook_GetLastErrorMessage());
        VehHook_Shutdown();
        return pageGuardResult;
    }

    const int validationResult = RunValidationScenario();
    if (validationResult != 0)
    {
        ::fwprintf(stderr, L"Validation scenario failed: %d, detail: %ls\n", validationResult, VehHook_GetLastErrorMessage());
        VehHook_Shutdown();
        return validationResult;
    }

    const int managementResult = RunManagementScenario();
    if (managementResult != 0)
    {
        ::fwprintf(stderr, L"Management scenario failed: %d, detail: %ls\n", managementResult, VehHook_GetLastErrorMessage());
        VehHook_Shutdown();
        return managementResult;
    }

    const int debugRegisterResult = RunDebugRegisterScenario();
    if (debugRegisterResult != 0)
    {
        ::fwprintf(stderr, L"Debug-register scenario failed: %d, detail: %ls\n", debugRegisterResult, VehHook_GetLastErrorMessage());
        VehHook_Shutdown();
        return debugRegisterResult;
    }

    VehHook_Shutdown();
    std::puts("VehHook tests passed.");
    return 0;
}
