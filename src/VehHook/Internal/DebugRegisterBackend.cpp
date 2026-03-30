#include "pch.h"
#include "Internal/DebugRegisterBackend.h"

#include "Internal/ErrorState.h"
#include "Internal/ThreadUtilities.h"
#include "Internal/Win32Helpers.h"

namespace
{
    constexpr DWORD64 kDr6TriggerMask = 0x0Fu;
}

namespace vehhook
{
    VEHHOOK_STATUS DebugRegisterBackend::Enable(HookRecord& hook)
    {
        const std::vector<DWORD> affectedThreadIds = BuildAffectedThreadIds(hook);

        {
            std::unique_lock lock(mutex_);
            if (std::find(enabledHooks_.begin(), enabledHooks_.end(), &hook) != enabledHooks_.end())
            {
                return SetLastError(VEHHOOK_STATUS_ALREADY_EXISTS, L"The debug-register hook is already enabled.");
            }

            enabledHooks_.push_back(&hook);
        }

        VEHHOOK_STATUS status = RefreshThreads(affectedThreadIds);
        if (status == VEHHOOK_STATUS_SUCCESS)
        {
            return VEHHOOK_STATUS_SUCCESS;
        }

        {
            std::unique_lock lock(mutex_);
            enabledHooks_.erase(std::remove(enabledHooks_.begin(), enabledHooks_.end(), &hook), enabledHooks_.end());
        }

        RefreshThreads(affectedThreadIds);
        return status;
    }

    VEHHOOK_STATUS DebugRegisterBackend::Disable(HookRecord& hook)
    {
        const std::vector<DWORD> affectedThreadIds = BuildAffectedThreadIds(hook);

        {
            std::unique_lock lock(mutex_);
            const auto hookIt = std::find(enabledHooks_.begin(), enabledHooks_.end(), &hook);
            if (hookIt == enabledHooks_.end())
            {
                return SetLastError(VEHHOOK_STATUS_NOT_FOUND, L"The debug-register hook is not enabled.");
            }

            enabledHooks_.erase(hookIt);
        }

        VEHHOOK_STATUS status = RefreshThreads(affectedThreadIds);
        if (status == VEHHOOK_STATUS_SUCCESS)
        {
            return VEHHOOK_STATUS_SUCCESS;
        }

        {
            std::unique_lock lock(mutex_);
            enabledHooks_.push_back(&hook);
        }

        RefreshThreads(affectedThreadIds);
        return status;
    }

    VEHHOOK_STATUS DebugRegisterBackend::RefreshAll()
    {
        return RefreshThreads(EnumerateProcessThreadIds());
    }

    void DebugRegisterBackend::Shutdown()
    {
        const std::vector<DWORD> threadIds = EnumerateProcessThreadIds();

        {
            std::unique_lock lock(mutex_);
            enabledHooks_.clear();
        }

        RefreshThreads(threadIds);

        std::unique_lock lock(mutex_);
        threadStates_.clear();
    }

    bool DebugRegisterBackend::HandleSingleStep(PEXCEPTION_POINTERS exceptionPointers)
    {
        if (exceptionPointers == nullptr || exceptionPointers->ExceptionRecord == nullptr || exceptionPointers->ContextRecord == nullptr)
        {
            return false;
        }

        CONTEXT& context = *exceptionPointers->ContextRecord;
        const uintptr_t exceptionAddress = reinterpret_cast<uintptr_t>(exceptionPointers->ExceptionRecord->ExceptionAddress);
        const uintptr_t instructionPointer = GetInstructionPointer(context);
        HookRecord* matchedHook = nullptr;
        const DWORD threadId = GetCurrentThreadId();

        {
            std::shared_lock lock(mutex_);
            const auto stateIt = threadStates_.find(threadId);
            if (stateIt == threadStates_.end())
            {
                return false;
            }

            if ((context.Dr6 & kDr6TriggerMask) != 0)
            {
                for (size_t slot = 0; slot < stateIt->second.SlotOwners.size(); ++slot)
                {
                    if ((context.Dr6 & (static_cast<DWORD64>(1) << slot)) != 0 && stateIt->second.SlotOwners[slot] != nullptr)
                    {
                        matchedHook = stateIt->second.SlotOwners[slot];
                        break;
                    }
                }
            }

            if (matchedHook == nullptr)
            {
                for (HookRecord* hook : stateIt->second.SlotOwners)
                {
                    if (hook == nullptr)
                    {
                        continue;
                    }

                    const uintptr_t targetAddress = reinterpret_cast<uintptr_t>(hook->TargetAddress);
                    if (targetAddress == exceptionAddress || targetAddress == instructionPointer)
                    {
                        matchedHook = hook;
                        break;
                    }
                }
            }
        }

        if (matchedHook == nullptr)
        {
            return false;
        }

        context.ContextFlags |= CONTEXT_DEBUG_REGISTERS;
        SetInstructionPointer(context, reinterpret_cast<uintptr_t>(matchedHook->DetourAddress));
        context.Dr6 = 0;
        return true;
    }
}
