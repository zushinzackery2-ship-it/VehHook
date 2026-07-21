#include "pch.h"
#include "Internal/DebugRegisterBackend.h"

#include "Internal/ErrorState.h"
#include "Internal/ThreadUtilities.h"

namespace vehhook
{
    VEHHOOK_STATUS DebugRegisterBackend::ApplyThreadContext(DWORD threadId, CONTEXT& context)
    {
        std::unique_lock lock(mutex_);
        std::vector<HookRecord*> hooks = CollectHooksForThreadLocked(threadId);
        std::sort(
            hooks.begin(),
            hooks.end(),
            [](const HookRecord* left, const HookRecord* right)
            {
                return reinterpret_cast<uintptr_t>(left->TargetAddress) < reinterpret_cast<uintptr_t>(right->TargetAddress);
            });

        ThreadDebugState previousState = {};
        if (const auto stateIt = threadStates_.find(threadId); stateIt != threadStates_.end())
        {
            previousState = stateIt->second;
        }

        ThreadDebugState newState = {};
        DWORD64 dr7 = context.Dr7;

        for (size_t slot = 0; slot < previousState.SlotOwners.size(); ++slot)
        {
            if (previousState.SlotOwners[slot] != nullptr)
            {
                SetSlotEnabled(dr7, slot, false);
                ClearBreakpointConfiguration(dr7, slot);
                SetSlotValue(context, slot, 0);
            }
        }

        std::array<bool, 4> externalSlots = {};
        std::array<bool, 4> occupiedSlots = {};
        for (size_t slot = 0; slot < externalSlots.size(); ++slot)
        {
            externalSlots[slot] = IsSlotEnabled(dr7, slot);
        }

        std::vector<HookRecord*> pendingHooks;
        for (HookRecord* hook : hooks)
        {
            bool assigned = false;
            for (size_t slot = 0; slot < previousState.SlotOwners.size(); ++slot)
            {
                if (previousState.SlotOwners[slot] == hook && !externalSlots[slot] && !occupiedSlots[slot])
                {
                    newState.SlotOwners[slot] = hook;
                    occupiedSlots[slot] = true;
                    SetSlotValue(context, slot, reinterpret_cast<DWORD64>(hook->TargetAddress));
                    SetSlotEnabled(dr7, slot, true);
                    ConfigureExecuteBreakpoint(dr7, slot);
                    assigned = true;
                    break;
                }
            }

            if (!assigned)
            {
                pendingHooks.push_back(hook);
            }
        }

        for (HookRecord* hook : pendingHooks)
        {
            bool assigned = false;
            for (size_t slot = 0; slot < externalSlots.size(); ++slot)
            {
                if (!externalSlots[slot] && !occupiedSlots[slot])
                {
                    newState.SlotOwners[slot] = hook;
                    occupiedSlots[slot] = true;
                    SetSlotValue(context, slot, reinterpret_cast<DWORD64>(hook->TargetAddress));
                    SetSlotEnabled(dr7, slot, true);
                    ConfigureExecuteBreakpoint(dr7, slot);
                    assigned = true;
                    break;
                }
            }

            if (!assigned)
            {
                return SetLastError(VEHHOOK_STATUS_CONFLICT, L"No free hardware breakpoint slot is available for the requested debug-register hook set.");
            }
        }

        context.Dr7 = dr7;
        context.Dr6 = 0;

        bool hasAnySlot = false;
        for (HookRecord* hook : newState.SlotOwners)
        {
            if (hook != nullptr)
            {
                hasAnySlot = true;
                break;
            }
        }

        if (hasAnySlot)
        {
            threadStates_[threadId] = newState;
        }
        else
        {
            threadStates_.erase(threadId);
        }

        return VEHHOOK_STATUS_SUCCESS;
    }

    std::vector<HookRecord*> DebugRegisterBackend::CollectHooksForThreadLocked(DWORD threadId) const
    {
        std::vector<HookRecord*> hooks;
        hooks.reserve(enabledHooks_.size());

        for (HookRecord* hook : enabledHooks_)
        {
            if (hook->IsSnapshot)
            {
                const auto snapshotIt = snapshots_.find(hook);
                if (snapshotIt != snapshots_.end() && snapshotIt->second->Ready.load(std::memory_order_acquire) != 0)
                {
                    continue;
                }
            }
            if (hook->AppliesToAllThreads() || hook->TargetThreadId == threadId)
            {
                hooks.push_back(hook);
            }
        }

        return hooks;
    }

    std::vector<DWORD> DebugRegisterBackend::BuildAffectedThreadIds(const HookRecord& hook)
    {
        if (hook.AppliesToAllThreads())
        {
            return EnumerateProcessThreadIds();
        }

        if (hook.TargetThreadId != 0)
        {
            return { hook.TargetThreadId };
        }

        return { GetCurrentThreadId() };
    }

    DWORD64 DebugRegisterBackend::GetSlotValue(const CONTEXT& context, size_t slot)
    {
        switch (slot)
        {
        case 0:
            return context.Dr0;
        case 1:
            return context.Dr1;
        case 2:
            return context.Dr2;
        case 3:
            return context.Dr3;
        default:
            return 0;
        }
    }

    void DebugRegisterBackend::SetSlotValue(CONTEXT& context, size_t slot, DWORD64 value)
    {
        switch (slot)
        {
        case 0:
            context.Dr0 = value;
            break;
        case 1:
            context.Dr1 = value;
            break;
        case 2:
            context.Dr2 = value;
            break;
        case 3:
            context.Dr3 = value;
            break;
        default:
            break;
        }
    }

    bool DebugRegisterBackend::IsSlotEnabled(DWORD64 dr7, size_t slot)
    {
        const DWORD64 enableMask = static_cast<DWORD64>(0x3) << (slot * 2);
        return (dr7 & enableMask) != 0;
    }

    void DebugRegisterBackend::SetSlotEnabled(DWORD64& dr7, size_t slot, bool enabled)
    {
        const DWORD64 localBit = static_cast<DWORD64>(1) << (slot * 2);
        const DWORD64 globalBit = static_cast<DWORD64>(1) << (slot * 2 + 1);
        dr7 &= ~localBit;
        dr7 &= ~globalBit;
        if (enabled)
        {
            dr7 |= localBit;
        }
    }

    void DebugRegisterBackend::ConfigureExecuteBreakpoint(DWORD64& dr7, size_t slot)
    {
        const DWORD64 fieldMask = static_cast<DWORD64>(0xF) << (16 + slot * 4);
        dr7 &= ~fieldMask;
    }

    void DebugRegisterBackend::ClearBreakpointConfiguration(DWORD64& dr7, size_t slot)
    {
        const DWORD64 fieldMask = static_cast<DWORD64>(0xF) << (16 + slot * 4);
        dr7 &= ~fieldMask;
    }
}
