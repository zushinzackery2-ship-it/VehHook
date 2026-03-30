#include "pch.h"
#include "Internal/PageGuardBackend.h"

#include "Internal/ErrorState.h"
#include "Internal/Win32Helpers.h"

namespace
{
    constexpr DWORD kTrapFlagMask = 0x100u;
}

namespace vehhook
{
    thread_local PageGuardBackend::ThreadState PageGuardBackend::threadState_ = {};

    PageGuardBackend::PageGuardBackend()
        : pageSize_(0)
    {
        SYSTEM_INFO systemInfo = {};
        GetSystemInfo(&systemInfo);
        pageSize_ = static_cast<size_t>(systemInfo.dwPageSize);
    }

    VEHHOOK_STATUS PageGuardBackend::Enable(HookRecord& hook)
    {
        const uintptr_t targetAddress = reinterpret_cast<uintptr_t>(hook.TargetAddress);
        const uintptr_t pageBase = AlignDown(targetAddress, pageSize_);

        MEMORY_BASIC_INFORMATION memoryInfo = {};
        if (VirtualQuery(reinterpret_cast<void*>(targetAddress), &memoryInfo, sizeof(memoryInfo)) == 0)
        {
            return SetLastError(VEHHOOK_STATUS_PLATFORM_ERROR, BuildLastErrorMessage(L"VirtualQuery failed while enabling a PageGuard hook"));
        }

        const DWORD baseProtection = memoryInfo.Protect & ~PAGE_GUARD;
        std::unique_lock lock(mutex_);
        auto& page = guardedPages_[pageBase];

        if (std::find(page.Hooks.begin(), page.Hooks.end(), &hook) != page.Hooks.end())
        {
            return SetLastError(VEHHOOK_STATUS_ALREADY_EXISTS, L"The PageGuard hook is already enabled.");
        }

        const bool firstHookOnPage = page.Hooks.empty();
        if (firstHookOnPage)
        {
            page.PageBase = pageBase;
            page.BaseProtection = baseProtection;
        }

        page.Hooks.push_back(&hook);

        if (firstHookOnPage)
        {
            DWORD oldProtection = 0;
            if (!VirtualProtect(reinterpret_cast<void*>(pageBase), pageSize_, page.BaseProtection | PAGE_GUARD, &oldProtection))
            {
                page.Hooks.pop_back();
                guardedPages_.erase(pageBase);
                return SetLastError(VEHHOOK_STATUS_PLATFORM_ERROR, BuildLastErrorMessage(L"VirtualProtect failed while arming PAGE_GUARD"));
            }
        }

        return VEHHOOK_STATUS_SUCCESS;
    }

    VEHHOOK_STATUS PageGuardBackend::Disable(HookRecord& hook)
    {
        const uintptr_t targetAddress = reinterpret_cast<uintptr_t>(hook.TargetAddress);
        const uintptr_t pageBase = AlignDown(targetAddress, pageSize_);

        std::unique_lock lock(mutex_);
        const auto pageIt = guardedPages_.find(pageBase);
        if (pageIt == guardedPages_.end())
        {
            return SetLastError(VEHHOOK_STATUS_NOT_FOUND, L"The PageGuard hook page was not found.");
        }

        auto& hooks = pageIt->second.Hooks;
        const auto hookIt = std::find(hooks.begin(), hooks.end(), &hook);
        if (hookIt == hooks.end())
        {
            return SetLastError(VEHHOOK_STATUS_NOT_FOUND, L"The PageGuard hook was not found on its guarded page.");
        }

        hooks.erase(hookIt);
        if (!hooks.empty())
        {
            return VEHHOOK_STATUS_SUCCESS;
        }

        DWORD oldProtection = 0;
        if (!VirtualProtect(reinterpret_cast<void*>(pageBase), pageSize_, pageIt->second.BaseProtection, &oldProtection))
        {
            hooks.push_back(&hook);
            return SetLastError(VEHHOOK_STATUS_PLATFORM_ERROR, BuildLastErrorMessage(L"VirtualProtect failed while restoring page protection"));
        }

        guardedPages_.erase(pageIt);
        return VEHHOOK_STATUS_SUCCESS;
    }

    void PageGuardBackend::Shutdown()
    {
        std::unique_lock lock(mutex_);
        for (auto& [pageBase, page] : guardedPages_)
        {
            DWORD oldProtection = 0;
            VirtualProtect(reinterpret_cast<void*>(pageBase), pageSize_, page.BaseProtection, &oldProtection);
        }

        guardedPages_.clear();
        threadState_.PendingPages.clear();
        threadState_.TrapFlagOwned = false;
        threadState_.TrapFlagOriginallySet = false;
    }

    bool PageGuardBackend::HandleGuardPageViolation(PEXCEPTION_POINTERS exceptionPointers)
    {
        if (exceptionPointers == nullptr || exceptionPointers->ExceptionRecord == nullptr || exceptionPointers->ContextRecord == nullptr)
        {
            return false;
        }

        CONTEXT& context = *exceptionPointers->ContextRecord;
        const uintptr_t instructionPointer = GetInstructionPointer(context);
        uintptr_t accessAddress = 0;
        if (exceptionPointers->ExceptionRecord->NumberParameters >= 2)
        {
            accessAddress = static_cast<uintptr_t>(exceptionPointers->ExceptionRecord->ExceptionInformation[1]);
        }

        const uintptr_t lookupAddress = accessAddress != 0 ? accessAddress : instructionPointer;
        const uintptr_t pageBase = AlignDown(lookupAddress, pageSize_);
        uintptr_t detourAddress = 0;

        {
            std::shared_lock lock(mutex_);
            const auto pageIt = guardedPages_.find(pageBase);
            if (pageIt == guardedPages_.end())
            {
                return false;
            }

            for (HookRecord* hook : pageIt->second.Hooks)
            {
                const uintptr_t targetAddress = reinterpret_cast<uintptr_t>(hook->TargetAddress);
                if (targetAddress == instructionPointer || (accessAddress != 0 && targetAddress == accessAddress))
                {
                    detourAddress = reinterpret_cast<uintptr_t>(hook->DetourAddress);
                    break;
                }
            }
        }

        const bool firstPendingPage = threadState_.PendingPages.empty();
        if (std::find(threadState_.PendingPages.begin(), threadState_.PendingPages.end(), pageBase) == threadState_.PendingPages.end())
        {
            threadState_.PendingPages.push_back(pageBase);
        }

        if (firstPendingPage)
        {
            threadState_.TrapFlagOriginallySet = (context.EFlags & kTrapFlagMask) != 0;
            threadState_.TrapFlagOwned = !threadState_.TrapFlagOriginallySet;
        }

        context.EFlags |= kTrapFlagMask;

        if (detourAddress != 0)
        {
            SetInstructionPointer(context, detourAddress);
        }

        return true;
    }

    bool PageGuardBackend::HandleSingleStep(PEXCEPTION_POINTERS exceptionPointers)
    {
        if (exceptionPointers == nullptr || exceptionPointers->ContextRecord == nullptr)
        {
            return false;
        }

        if (threadState_.PendingPages.empty())
        {
            return false;
        }

        std::vector<uintptr_t> pendingPages;
        pendingPages.swap(threadState_.PendingPages);
        const bool trapFlagOwned = threadState_.TrapFlagOwned;
        const bool trapFlagOriginallySet = threadState_.TrapFlagOriginallySet;
        threadState_.TrapFlagOwned = false;
        threadState_.TrapFlagOriginallySet = false;

        struct RearmPage
        {
            uintptr_t PageBase;
            DWORD Protection;
        };

        std::vector<RearmPage> pagesToRearm;
        {
            std::shared_lock lock(mutex_);
            pagesToRearm.reserve(pendingPages.size());

            for (const uintptr_t pageBase : pendingPages)
            {
                const auto pageIt = guardedPages_.find(pageBase);
                if (pageIt == guardedPages_.end())
                {
                    continue;
                }

                pagesToRearm.push_back({ pageBase, pageIt->second.BaseProtection });
            }
        }

        for (const RearmPage& page : pagesToRearm)
        {
            DWORD oldProtection = 0;
            VirtualProtect(reinterpret_cast<void*>(page.PageBase), pageSize_, page.Protection | PAGE_GUARD, &oldProtection);
        }

        CONTEXT& context = *exceptionPointers->ContextRecord;
        if (trapFlagOwned)
        {
            context.EFlags &= ~kTrapFlagMask;
        }
        else if (trapFlagOriginallySet)
        {
            context.EFlags |= kTrapFlagMask;
        }

        return true;
    }
}
