#pragma once

#include "Internal/HookRecord.h"

namespace vehhook
{
    class PageGuardBackend
    {
    public:
        PageGuardBackend();

        VEHHOOK_STATUS Enable(HookRecord& hook);
        VEHHOOK_STATUS Disable(HookRecord& hook);
        void Shutdown();

        bool HandleGuardPageViolation(PEXCEPTION_POINTERS exceptionPointers);
        bool HandleSingleStep(PEXCEPTION_POINTERS exceptionPointers);

    private:
        struct GuardedPage
        {
            uintptr_t PageBase;
            DWORD BaseProtection;
            std::vector<HookRecord*> Hooks;
        };

        struct ThreadState
        {
            std::vector<uintptr_t> PendingPages;
            bool TrapFlagOwned;
            bool TrapFlagOriginallySet;
        };

        static thread_local ThreadState threadState_;

        size_t pageSize_;
        std::unordered_map<uintptr_t, GuardedPage> guardedPages_;
        mutable std::shared_mutex mutex_;
    };
}
