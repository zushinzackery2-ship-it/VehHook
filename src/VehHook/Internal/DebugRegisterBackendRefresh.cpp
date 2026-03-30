#include "pch.h"
#include "Internal/DebugRegisterBackend.h"

#include "Internal/ErrorState.h"
#include "Internal/ThreadUtilities.h"
#include "Internal/Win32Helpers.h"

namespace
{
    struct CurrentThreadRefreshRequest
    {
        vehhook::DebugRegisterBackend* Backend;
        DWORD ThreadId;
        HANDLE ThreadHandle;
        HANDLE CompletionEvent;
        VEHHOOK_STATUS Status;
    };
}

namespace vehhook
{
    DWORD WINAPI DebugRegisterBackend::CurrentThreadRefreshWorker(LPVOID parameter)
    {
        CurrentThreadRefreshRequest* request = static_cast<CurrentThreadRefreshRequest*>(parameter);
        request->Status = request->Backend->RefreshThreadHandle(request->ThreadId, request->ThreadHandle, true);
        SetEvent(request->CompletionEvent);
        return 0;
    }

    VEHHOOK_STATUS DebugRegisterBackend::RefreshCurrentThread()
    {
        CONTEXT directContext = {};
        directContext.ContextFlags = CONTEXT_DEBUG_REGISTERS;

        if (GetThreadContext(GetCurrentThread(), &directContext))
        {
            const VEHHOOK_STATUS directStatus = ApplyThreadContext(GetCurrentThreadId(), directContext);
            if (directStatus != VEHHOOK_STATUS_SUCCESS)
            {
                return directStatus;
            }

            if (SetThreadContext(GetCurrentThread(), &directContext))
            {
                return VEHHOOK_STATUS_SUCCESS;
            }
        }

        UniqueHandle threadHandle = DuplicateCurrentThreadHandle();
        if (!threadHandle)
        {
            return SetLastError(VEHHOOK_STATUS_PLATFORM_ERROR, BuildLastErrorMessage(L"DuplicateHandle failed while preparing current-thread debug-register refresh"));
        }

        UniqueHandle completionEvent(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        if (!completionEvent)
        {
            return SetLastError(VEHHOOK_STATUS_PLATFORM_ERROR, BuildLastErrorMessage(L"CreateEventW failed while preparing current-thread debug-register refresh"));
        }

        CurrentThreadRefreshRequest request = {};
        request.Backend = this;
        request.ThreadId = GetCurrentThreadId();
        request.ThreadHandle = threadHandle.Get();
        request.CompletionEvent = completionEvent.Get();
        request.Status = VEHHOOK_STATUS_PLATFORM_ERROR;

        UniqueHandle workerThread(CreateThread(nullptr, 0, &DebugRegisterBackend::CurrentThreadRefreshWorker, &request, 0, nullptr));
        if (!workerThread)
        {
            return SetLastError(VEHHOOK_STATUS_PLATFORM_ERROR, BuildLastErrorMessage(L"CreateThread failed while refreshing current-thread debug registers"));
        }

        const DWORD completionWaitStatus = WaitForSingleObject(completionEvent.Get(), INFINITE);
        const DWORD workerWaitStatus = WaitForSingleObject(workerThread.Get(), INFINITE);

        if (completionWaitStatus != WAIT_OBJECT_0)
        {
            if (completionWaitStatus == WAIT_FAILED)
            {
                return SetLastError(VEHHOOK_STATUS_PLATFORM_ERROR, BuildLastErrorMessage(L"WaitForSingleObject failed while awaiting current-thread refresh completion"));
            }

            return SetLastError(VEHHOOK_STATUS_PLATFORM_ERROR, L"The current-thread debug-register refresh did not complete successfully.");
        }

        if (workerWaitStatus != WAIT_OBJECT_0)
        {
            if (workerWaitStatus == WAIT_FAILED)
            {
                return SetLastError(VEHHOOK_STATUS_PLATFORM_ERROR, BuildLastErrorMessage(L"WaitForSingleObject failed while joining the current-thread refresh worker"));
            }

            return SetLastError(VEHHOOK_STATUS_PLATFORM_ERROR, L"The current-thread refresh worker terminated unexpectedly.");
        }

        return request.Status;
    }

    VEHHOOK_STATUS DebugRegisterBackend::RefreshThread(DWORD threadId)
    {
        if (threadId == GetCurrentThreadId())
        {
            return RefreshCurrentThread();
        }

        UniqueHandle threadHandle = OpenThreadForContext(threadId);
        if (!threadHandle)
        {
            return SetLastError(VEHHOOK_STATUS_PLATFORM_ERROR, BuildLastErrorMessage(L"OpenThread failed while refreshing debug registers"));
        }

        return RefreshThreadHandle(threadId, threadHandle.Get(), true);
    }

    VEHHOOK_STATUS DebugRegisterBackend::RefreshThreadHandle(DWORD threadId, HANDLE threadHandle, bool suspendThread)
    {
        bool threadSuspended = false;
        VEHHOOK_STATUS status = VEHHOOK_STATUS_SUCCESS;

        if (suspendThread)
        {
            if (SuspendThread(threadHandle) == static_cast<DWORD>(-1))
            {
                return SetLastError(VEHHOOK_STATUS_PLATFORM_ERROR, BuildLastErrorMessage(L"SuspendThread failed while refreshing debug registers"));
            }

            threadSuspended = true;
        }

        CONTEXT context = {};
        context.ContextFlags = CONTEXT_DEBUG_REGISTERS;

        if (!GetThreadContext(threadHandle, &context))
        {
            status = SetLastError(VEHHOOK_STATUS_PLATFORM_ERROR, BuildLastErrorMessage(L"GetThreadContext failed while refreshing debug registers"));
        }
        else
        {
            status = ApplyThreadContext(threadId, context);
            if (status == VEHHOOK_STATUS_SUCCESS && !SetThreadContext(threadHandle, &context))
            {
                status = SetLastError(VEHHOOK_STATUS_PLATFORM_ERROR, BuildLastErrorMessage(L"SetThreadContext failed while refreshing debug registers"));
            }
        }

        if (threadSuspended)
        {
            if (ResumeThread(threadHandle) == static_cast<DWORD>(-1) && status == VEHHOOK_STATUS_SUCCESS)
            {
                status = SetLastError(VEHHOOK_STATUS_PLATFORM_ERROR, BuildLastErrorMessage(L"ResumeThread failed while finalizing debug-register refresh"));
            }
        }

        return status;
    }

    VEHHOOK_STATUS DebugRegisterBackend::RefreshThreads(const std::vector<DWORD>& threadIds)
    {
        std::vector<DWORD> deduplicatedThreadIds = threadIds;
        std::sort(deduplicatedThreadIds.begin(), deduplicatedThreadIds.end());
        deduplicatedThreadIds.erase(std::unique(deduplicatedThreadIds.begin(), deduplicatedThreadIds.end()), deduplicatedThreadIds.end());

        for (const DWORD threadId : deduplicatedThreadIds)
        {
            const VEHHOOK_STATUS status = RefreshThread(threadId);
            if (status != VEHHOOK_STATUS_SUCCESS)
            {
                return status;
            }
        }

        return VEHHOOK_STATUS_SUCCESS;
    }
}
