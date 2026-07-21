#pragma once

#include "VehHook/VehHook.h"

namespace vehhook
{
    struct HookRecord
    {
        void* TargetAddress;
        void* DetourAddress;
        VEHHOOK_TRIGGER_MODE TriggerMode;
        uint32_t Flags;
        uint32_t TargetThreadId;
        void* UserData;
        bool IsEnabled;
        bool IsSnapshot;
        VEHHOOK_SNAPSHOT_OPTIONS SnapshotOptions;

        bool AppliesToAllThreads() const
        {
            return (Flags & VEHHOOK_OPTION_FLAG_APPLY_TO_ALL_THREADS) != 0;
        }
    };
}
