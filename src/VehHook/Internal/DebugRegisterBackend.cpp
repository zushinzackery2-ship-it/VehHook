#include "pch.h"
#include "Internal/DebugRegisterBackend.h"

#include "Internal/ErrorState.h"
#include "Internal/ThreadUtilities.h"
#include "Internal/Win32Helpers.h"
#include "Internal/SnapshotCapture.h"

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
            if (hook.IsSnapshot)
            {
                auto state = std::make_unique<SnapshotState>();
                state->Ready.store(0, std::memory_order_relaxed);
                state->Sequence = 0;
                state->Snapshot = {};
                snapshots_[&hook] = std::move(state);
            }
        }

        VEHHOOK_STATUS status = RefreshThreads(affectedThreadIds);
        if (status == VEHHOOK_STATUS_SUCCESS)
        {
            return VEHHOOK_STATUS_SUCCESS;
        }

        {
            std::unique_lock lock(mutex_);
            enabledHooks_.erase(std::remove(enabledHooks_.begin(), enabledHooks_.end(), &hook), enabledHooks_.end());
            snapshots_.erase(&hook);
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

            const auto snapshotIt = snapshots_.find(&hook);
            const bool completedSnapshot = snapshotIt != snapshots_.end() && snapshotIt->second->Ready.load(std::memory_order_acquire) == 2;
            if (completedSnapshot)
            {
                enabledHooks_.erase(hookIt);
                for (auto stateIt = threadStates_.begin(); stateIt != threadStates_.end();)
                {
                    for (HookRecord*& owner : stateIt->second.SlotOwners)
                    {
                        if (owner == &hook)
                        {
                            owner = nullptr;
                        }
                    }

                    const bool empty = std::all_of(
                        stateIt->second.SlotOwners.begin(),
                        stateIt->second.SlotOwners.end(),
                        [](const HookRecord* owner)
                        {
                            return owner == nullptr;
                        });
                    if (empty)
                    {
                        stateIt = threadStates_.erase(stateIt);
                    }
                    else
                    {
                        ++stateIt;
                    }
                }
                snapshots_.erase(snapshotIt);
                return VEHHOOK_STATUS_SUCCESS;
            }

            enabledHooks_.erase(hookIt);
        }

        VEHHOOK_STATUS status = RefreshThreads(affectedThreadIds);
        if (status == VEHHOOK_STATUS_SUCCESS)
        {
            std::unique_lock lock(mutex_);
            snapshots_.erase(&hook);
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
        snapshots_.clear();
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
        std::array<HookRecord*, 4> slotOwners = {};

        std::shared_lock lock(mutex_);
        const auto stateIt = threadStates_.find(threadId);
        if (stateIt == threadStates_.end())
        {
            return false;
        }

        slotOwners = stateIt->second.SlotOwners;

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

        if (matchedHook == nullptr)
        {
            return false;
        }

        if (matchedHook->IsSnapshot)
        {
            const auto snapshotIt = snapshots_.find(matchedHook);
            if (snapshotIt == snapshots_.end())
            {
                return false;
            }

            SnapshotState& state = *snapshotIt->second;
            uint32_t expected = 0;
            if (!state.Ready.compare_exchange_strong(expected, 1, std::memory_order_acq_rel))
            {
                for (size_t slot = 0; slot < slotOwners.size(); ++slot)
                {
                    if (slotOwners[slot] == matchedHook)
                    {
                        const DWORD64 localBit = static_cast<DWORD64>(1) << (slot * 2);
                        const DWORD64 globalBit = static_cast<DWORD64>(1) << (slot * 2 + 1);
                        context.Dr7 &= ~(localBit | globalBit);
                        break;
                    }
                }
                context.Dr6 = 0;
                return true;
            }

            VEHHOOK_SNAPSHOT& snapshot = state.Snapshot;
            snapshot = {};
            snapshot.Size = sizeof(snapshot);
            snapshot.Sequence = ++state.Sequence;
            snapshot.ProcessId = GetCurrentProcessId();
            snapshot.ThreadId = threadId;
            snapshot.ExceptionCode = exceptionPointers->ExceptionRecord->ExceptionCode;
            snapshot.ExceptionAddress = reinterpret_cast<uint64_t>(exceptionPointers->ExceptionRecord->ExceptionAddress);
            snapshot.InstructionPointer = instructionPointer;
            LARGE_INTEGER qpc = {};
            QueryPerformanceCounter(&qpc);
            snapshot.TimestampQpc = static_cast<uint64_t>(qpc.QuadPart);
            snapshot.Context = context;
            snapshot.MemoryRangeCount = (std::min)(matchedHook->SnapshotOptions.MemoryRangeCount, static_cast<uint32_t>(VEHHOOK_SNAPSHOT_MAX_MEMORY_RANGES));
            for (uint32_t index = 0; index < snapshot.MemoryRangeCount; ++index)
            {
                const VEHHOOK_MEMORY_RANGE& range = matchedHook->SnapshotOptions.MemoryRanges[index];
                void* captureAddress = nullptr;
                if (ResolveSnapshotCaptureAddress(context, range, captureAddress))
                {
                    CaptureSnapshotMemory(captureAddress, range.Size, snapshot.Memory[index]);
                }
                else
                {
                    snapshot.Memory[index].RequestedAddress = nullptr;
                    snapshot.Memory[index].RequestedSize = range.Size;
                    snapshot.Memory[index].Status = VEHHOOK_MEMORY_CAPTURE_STATUS_INVALID_RANGE;
                }
            }

            for (size_t slot = 0; slot < slotOwners.size(); ++slot)
            {
                if (slotOwners[slot] == matchedHook)
                {
                    const DWORD64 localBit = static_cast<DWORD64>(1) << (slot * 2);
                    const DWORD64 globalBit = static_cast<DWORD64>(1) << (slot * 2 + 1);
                    context.Dr7 &= ~(localBit | globalBit);
                    break;
                }
            }
            context.Dr6 = 0;
            state.Ready.store(2, std::memory_order_release);
            return true;
        }

        context.ContextFlags |= CONTEXT_DEBUG_REGISTERS;
        SetInstructionPointer(context, reinterpret_cast<uintptr_t>(matchedHook->DetourAddress));
        context.Dr6 = 0;
        return true;
    }

    VEHHOOK_STATUS DebugRegisterBackend::GetSnapshot(const HookRecord& hook, VEHHOOK_SNAPSHOT& snapshot) const
    {
        std::shared_lock lock(mutex_);
        const auto snapshotIt = snapshots_.find(&hook);
        if (snapshotIt == snapshots_.end())
        {
            return VEHHOOK_STATUS_NOT_FOUND;
        }
        if (snapshot.Size < sizeof(VEHHOOK_SNAPSHOT))
        {
            return VEHHOOK_STATUS_INVALID_ARGUMENT;
        }
        if (snapshotIt->second->Ready.load(std::memory_order_acquire) != 2)
        {
            return VEHHOOK_STATUS_NOT_READY;
        }
        snapshot = snapshotIt->second->Snapshot;
        snapshot.Size = sizeof(VEHHOOK_SNAPSHOT);
        return VEHHOOK_STATUS_SUCCESS;
    }
}
