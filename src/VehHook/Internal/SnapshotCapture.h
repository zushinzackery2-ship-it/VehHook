#pragma once

#include "VehHook/VehHook.h"

namespace vehhook
{
    bool ResolveSnapshotCaptureAddress(const CONTEXT& context, const VEHHOOK_MEMORY_RANGE& range, void*& address);
    void CaptureSnapshotMemory(void* address, uint32_t requestedSize, VEHHOOK_MEMORY_CAPTURE& capture);
}
