#pragma once

#include "Internal/DebugRegisterBackend.h"
#include "Internal/PageGuardBackend.h"

namespace vehhook
{
    class HookManager
    {
    public:
        static HookManager& Instance();

        VEHHOOK_STATUS Initialize();
        void Shutdown();
        void GetDefaultOptions(VEHHOOK_OPTIONS& options) const;
        VEHHOOK_STATUS CreateHook(void* targetAddress, void* detourAddress, const VEHHOOK_OPTIONS* options, VEHHOOK_HANDLE* outHandle);
        VEHHOOK_STATUS EnableHook(VEHHOOK_HANDLE hookHandle);
        VEHHOOK_STATUS DisableHook(VEHHOOK_HANDLE hookHandle);
        VEHHOOK_STATUS RemoveHook(VEHHOOK_HANDLE hookHandle);
        VEHHOOK_STATUS GetHookInfo(VEHHOOK_HANDLE hookHandle, VEHHOOK_HOOK_INFO& hookInfo) const;
        VEHHOOK_STATUS GetHookCounts(VEHHOOK_HOOK_COUNTS& hookCounts) const;
        VEHHOOK_STATUS ClearAllHooks();
        VEHHOOK_STATUS ClearHooksByMode(VEHHOOK_TRIGGER_MODE triggerMode);
        VEHHOOK_STATUS RefreshDebugRegisterHooks();
        VEHHOOK_STATUS CreateSnapshotHook(void* targetAddress, const VEHHOOK_OPTIONS* options, const VEHHOOK_SNAPSHOT_OPTIONS* snapshotOptions, VEHHOOK_HANDLE* outHandle);
        VEHHOOK_STATUS GetSnapshot(VEHHOOK_HANDLE hookHandle, VEHHOOK_SNAPSHOT& snapshot) const;
        LONG DispatchException(PEXCEPTION_POINTERS exceptionPointers);

    private:
        HookManager();
        static LONG WINAPI VectoredExceptionThunk(PEXCEPTION_POINTERS exceptionPointers);
        HookRecord* FindHookUnlocked(VEHHOOK_HANDLE hookHandle) const;
        VEHHOOK_STATUS EnableHookRecord(HookRecord& hook);
        VEHHOOK_STATUS DisableHookRecord(HookRecord& hook);
        bool HasConflictingHookLocked(const HookRecord& candidate, VEHHOOK_HANDLE ignoredHandle) const;
        static bool HooksConflict(const HookRecord& left, const HookRecord& right);
        static VEHHOOK_STATUS NormalizeOptions(const VEHHOOK_OPTIONS* options, VEHHOOK_OPTIONS& normalizedOptions);
        static HookRecord CreateHookRecord(void* targetAddress, void* detourAddress, const VEHHOOK_OPTIONS& options);

        void* handlerHandle_;
        bool initialized_;
        std::unordered_map<VEHHOOK_HANDLE, std::unique_ptr<HookRecord>> hooks_;
        mutable std::shared_mutex mutex_;
        PageGuardBackend pageGuardBackend_;
        DebugRegisterBackend debugRegisterBackend_;
    };
}
