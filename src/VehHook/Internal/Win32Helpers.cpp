#include "pch.h"
#include "Internal/Win32Helpers.h"

namespace vehhook
{
    uintptr_t AlignDown(uintptr_t value, size_t alignment)
    {
        return value & ~(static_cast<uintptr_t>(alignment) - 1u);
    }

    std::wstring FormatSystemMessage(DWORD errorCode)
    {
        LPWSTR buffer = nullptr;
        const DWORD length = FormatMessageW(
            FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            nullptr,
            errorCode,
            0,
            reinterpret_cast<LPWSTR>(&buffer),
            0,
            nullptr);

        if (length == 0 || buffer == nullptr)
        {
            return L"Win32 error " + std::to_wstring(errorCode);
        }

        std::wstring message(buffer, length);
        LocalFree(buffer);

        while (!message.empty() && (message.back() == L'\r' || message.back() == L'\n' || message.back() == L' ' || message.back() == L'\t'))
        {
            message.pop_back();
        }

        return message;
    }

    std::wstring BuildLastErrorMessage(const wchar_t* prefix)
    {
        const DWORD errorCode = GetLastError();
        return std::wstring(prefix) + L": " + FormatSystemMessage(errorCode);
    }

    uintptr_t GetInstructionPointer(const CONTEXT& context)
    {
    #if defined(_M_X64)
        return static_cast<uintptr_t>(context.Rip);
    #elif defined(_M_IX86)
        return static_cast<uintptr_t>(context.Eip);
    #else
    #error Unsupported architecture.
    #endif
    }

    void SetInstructionPointer(CONTEXT& context, uintptr_t instructionPointer)
    {
    #if defined(_M_X64)
        context.Rip = static_cast<DWORD64>(instructionPointer);
    #elif defined(_M_IX86)
        context.Eip = static_cast<DWORD>(instructionPointer);
    #else
    #error Unsupported architecture.
    #endif
    }
}
