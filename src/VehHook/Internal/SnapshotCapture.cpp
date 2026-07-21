#include "pch.h"
#include "Internal/SnapshotCapture.h"

namespace
{
    bool IsReadableRange(uintptr_t address, size_t size)
    {
        if (address == 0 || size == 0 || address > UINTPTR_MAX - (size - 1))
        {
            return false;
        }

        uintptr_t cursor = address;
        const uintptr_t end = address + size;
        while (cursor < end)
        {
            MEMORY_BASIC_INFORMATION info = {};
            if (VirtualQuery(reinterpret_cast<const void*>(cursor), &info, sizeof(info)) != sizeof(info) || info.State != MEM_COMMIT)
            {
                return false;
            }

            const DWORD protection = info.Protect & 0xFFu;
            const bool readable = protection == PAGE_READONLY || protection == PAGE_READWRITE || protection == PAGE_WRITECOPY ||
                protection == PAGE_EXECUTE_READ || protection == PAGE_EXECUTE_READWRITE || protection == PAGE_EXECUTE_WRITECOPY;
            if (!readable || (info.Protect & PAGE_GUARD) != 0)
            {
                return false;
            }

            const uintptr_t regionEnd = reinterpret_cast<uintptr_t>(info.BaseAddress) + info.RegionSize;
            if (regionEnd <= cursor)
            {
                return false;
            }
            cursor = regionEnd < end ? regionEnd : end;
        }
        return true;
    }

    uintptr_t GetRegisterValue(const CONTEXT& context, VEHHOOK_REGISTER_ID registerId)
    {
        switch (registerId)
        {
        case VEHHOOK_REGISTER_RAX: return context.Rax;
        case VEHHOOK_REGISTER_RCX: return context.Rcx;
        case VEHHOOK_REGISTER_RDX: return context.Rdx;
        case VEHHOOK_REGISTER_RBX: return context.Rbx;
        case VEHHOOK_REGISTER_RSP: return context.Rsp;
        case VEHHOOK_REGISTER_RBP: return context.Rbp;
        case VEHHOOK_REGISTER_RSI: return context.Rsi;
        case VEHHOOK_REGISTER_RDI: return context.Rdi;
        case VEHHOOK_REGISTER_R8: return context.R8;
        case VEHHOOK_REGISTER_R9: return context.R9;
        case VEHHOOK_REGISTER_R10: return context.R10;
        case VEHHOOK_REGISTER_R11: return context.R11;
        case VEHHOOK_REGISTER_R12: return context.R12;
        case VEHHOOK_REGISTER_R13: return context.R13;
        case VEHHOOK_REGISTER_R14: return context.R14;
        case VEHHOOK_REGISTER_R15: return context.R15;
        case VEHHOOK_REGISTER_RIP: return context.Rip;
        default: return 0;
        }
    }
}

namespace vehhook
{
    bool ResolveSnapshotCaptureAddress(const CONTEXT& context, const VEHHOOK_MEMORY_RANGE& range, void*& address)
    {
        if (range.AddressMode == VEHHOOK_MEMORY_ADDRESS_MODE_ABSOLUTE)
        {
            address = range.Address;
            return true;
        }
        if (range.AddressMode != VEHHOOK_MEMORY_ADDRESS_MODE_REGISTER_RELATIVE || range.Register == VEHHOOK_REGISTER_NONE)
        {
            address = nullptr;
            return false;
        }

        const uintptr_t base = GetRegisterValue(context, range.Register);
        if ((range.Offset > 0 && base > UINTPTR_MAX - static_cast<uint64_t>(range.Offset)) ||
            (range.Offset < 0 && base < static_cast<uint64_t>(-(range.Offset + 1)) + 1))
        {
            address = nullptr;
            return false;
        }
        address = reinterpret_cast<void*>(base + range.Offset);
        return true;
    }

    void CaptureSnapshotMemory(void* address, uint32_t requestedSize, VEHHOOK_MEMORY_CAPTURE& capture)
    {
        capture.RequestedAddress = address;
        capture.RequestedSize = requestedSize;
        capture.CapturedSize = 0;
        capture.Status = VEHHOOK_MEMORY_CAPTURE_STATUS_NONE;
        if (address == nullptr || requestedSize == 0)
        {
            capture.Status = VEHHOOK_MEMORY_CAPTURE_STATUS_INVALID_RANGE;
            return;
        }

        const uint32_t size = (std::min)(requestedSize, static_cast<uint32_t>(VEHHOOK_SNAPSHOT_MAX_MEMORY_BYTES));
        if (size != requestedSize)
        {
            capture.Status = VEHHOOK_MEMORY_CAPTURE_STATUS_TRUNCATED;
        }
        if (!IsReadableRange(reinterpret_cast<uintptr_t>(address), size))
        {
            capture.Status = VEHHOOK_MEMORY_CAPTURE_STATUS_UNREADABLE;
            return;
        }

        __try
        {
            CopyMemory(capture.Data, address, size);
            capture.CapturedSize = size;
            if (capture.Status == VEHHOOK_MEMORY_CAPTURE_STATUS_NONE)
            {
                capture.Status = VEHHOOK_MEMORY_CAPTURE_STATUS_SUCCESS;
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            capture.Status = VEHHOOK_MEMORY_CAPTURE_STATUS_FAULT;
        }
    }
}
