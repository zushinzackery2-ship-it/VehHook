#include "pch.h"
#include "Internal/ThreadUtilities.h"

namespace vehhook
{
    UniqueHandle::UniqueHandle() noexcept
        : handle_(nullptr)
    {
    }

    UniqueHandle::UniqueHandle(HANDLE handle) noexcept
        : handle_(handle)
    {
    }

    UniqueHandle::UniqueHandle(UniqueHandle&& other) noexcept
        : handle_(other.handle_)
    {
        other.handle_ = nullptr;
    }

    UniqueHandle& UniqueHandle::operator=(UniqueHandle&& other) noexcept
    {
        if (this != &other)
        {
            Reset(other.handle_);
            other.handle_ = nullptr;
        }

        return *this;
    }

    UniqueHandle::~UniqueHandle()
    {
        Reset();
    }

    HANDLE UniqueHandle::Get() const noexcept
    {
        return handle_;
    }

    HANDLE UniqueHandle::Release() noexcept
    {
        HANDLE handle = handle_;
        handle_ = nullptr;
        return handle;
    }

    void UniqueHandle::Reset(HANDLE handle) noexcept
    {
        if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE)
        {
            CloseHandle(handle_);
        }

        handle_ = handle;
    }

    UniqueHandle::operator bool() const noexcept
    {
        return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE;
    }

    std::vector<DWORD> EnumerateProcessThreadIds()
    {
        std::vector<DWORD> threadIds;
        UniqueHandle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0));

        if (!snapshot)
        {
            return threadIds;
        }

        THREADENTRY32 entry = {};
        entry.dwSize = sizeof(entry);
        const DWORD processId = GetCurrentProcessId();

        if (!Thread32First(snapshot.Get(), &entry))
        {
            return threadIds;
        }

        do
        {
            if (entry.th32OwnerProcessID == processId)
            {
                threadIds.push_back(entry.th32ThreadID);
            }
        } while (Thread32Next(snapshot.Get(), &entry));

        return threadIds;
    }

    UniqueHandle DuplicateCurrentThreadHandle()
    {
        HANDLE duplicatedHandle = nullptr;
        if (!DuplicateHandle(
                GetCurrentProcess(),
                GetCurrentThread(),
                GetCurrentProcess(),
                &duplicatedHandle,
                THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION,
                FALSE,
                0))
        {
            return UniqueHandle();
        }

        return UniqueHandle(duplicatedHandle);
    }

    UniqueHandle OpenThreadForContext(DWORD threadId)
    {
        return UniqueHandle(OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION, FALSE, threadId));
    }
}
