#pragma once

#include "Internal/HookRecord.h"

namespace vehhook
{
    class DebugRegisterBackend
    {
    public:
        DebugRegisterBackend() = default;

        VEHHOOK_STATUS Enable(HookRecord& hook);
        VEHHOOK_STATUS Disable(HookRecord& hook);
        VEHHOOK_STATUS RefreshAll();
        void Shutdown();

        bool HandleSingleStep(PEXCEPTION_POINTERS exceptionPointers);
        VEHHOOK_STATUS GetSnapshot(const HookRecord& hook, VEHHOOK_SNAPSHOT& snapshot) const;

    private:
        struct ThreadDebugState
        {
            std::array<HookRecord*, 4> SlotOwners;
        };

        struct SnapshotState
        {
            std::atomic<uint32_t> Ready;
            uint32_t Sequence;
            VEHHOOK_SNAPSHOT Snapshot;
        };

        static DWORD WINAPI CurrentThreadRefreshWorker(LPVOID parameter);
        VEHHOOK_STATUS RefreshCurrentThread();
        VEHHOOK_STATUS RefreshThread(DWORD threadId);
        VEHHOOK_STATUS RefreshThreadHandle(DWORD threadId, HANDLE threadHandle, bool suspendThread);
        VEHHOOK_STATUS RefreshThreads(const std::vector<DWORD>& threadIds);
        VEHHOOK_STATUS ApplyThreadContext(DWORD threadId, CONTEXT& context);
        std::vector<HookRecord*> CollectHooksForThreadLocked(DWORD threadId) const;
        static std::vector<DWORD> BuildAffectedThreadIds(const HookRecord& hook);
        static DWORD64 GetSlotValue(const CONTEXT& context, size_t slot);
        static void SetSlotValue(CONTEXT& context, size_t slot, DWORD64 value);
        static bool IsSlotEnabled(DWORD64 dr7, size_t slot);
        static void SetSlotEnabled(DWORD64& dr7, size_t slot, bool enabled);
        static void ConfigureExecuteBreakpoint(DWORD64& dr7, size_t slot);
        static void ClearBreakpointConfiguration(DWORD64& dr7, size_t slot);

        std::vector<HookRecord*> enabledHooks_;
        std::unordered_map<DWORD, ThreadDebugState> threadStates_;
        std::unordered_map<const HookRecord*, std::unique_ptr<SnapshotState>> snapshots_;
        mutable std::shared_mutex mutex_;
    };
}
