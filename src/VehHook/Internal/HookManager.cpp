#include "pch.h"
#include "Internal/HookManager.h"

#include "Internal/ErrorState.h"

namespace vehhook
{
    HookManager& HookManager::Instance()
    {
        static HookManager instance;
        return instance;
    }

    HookManager::HookManager()
        : handlerHandle_(nullptr)
        , initialized_(false)
    {
    }

    LONG HookManager::DispatchException(PEXCEPTION_POINTERS exceptionPointers)
    {
        if (exceptionPointers == nullptr || exceptionPointers->ExceptionRecord == nullptr)
        {
            return EXCEPTION_CONTINUE_SEARCH;
        }

        switch (exceptionPointers->ExceptionRecord->ExceptionCode)
        {
        case STATUS_GUARD_PAGE_VIOLATION:
            if (pageGuardBackend_.HandleGuardPageViolation(exceptionPointers))
            {
                return EXCEPTION_CONTINUE_EXECUTION;
            }
            break;
        case STATUS_SINGLE_STEP:
        {
            const bool handledDebugRegister = debugRegisterBackend_.HandleSingleStep(exceptionPointers);
            const bool handledPageGuard = pageGuardBackend_.HandleSingleStep(exceptionPointers);
            if (handledDebugRegister || handledPageGuard)
            {
                return EXCEPTION_CONTINUE_EXECUTION;
            }
            break;
        }
        default:
            break;
        }

        return EXCEPTION_CONTINUE_SEARCH;
    }

    LONG WINAPI HookManager::VectoredExceptionThunk(PEXCEPTION_POINTERS exceptionPointers)
    {
        return Instance().DispatchException(exceptionPointers);
    }

    HookRecord* HookManager::FindHookUnlocked(VEHHOOK_HANDLE hookHandle) const
    {
        const auto hookIt = hooks_.find(hookHandle);
        if (hookIt == hooks_.end())
        {
            return nullptr;
        }

        return hookIt->second.get();
    }
}
