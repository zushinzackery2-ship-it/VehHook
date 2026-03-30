#pragma once

#include <string>

namespace vehhook
{
    uintptr_t AlignDown(uintptr_t value, size_t alignment);
    std::wstring BuildLastErrorMessage(const wchar_t* prefix);
    std::wstring FormatSystemMessage(DWORD errorCode);
    uintptr_t GetInstructionPointer(const CONTEXT& context);
    void SetInstructionPointer(CONTEXT& context, uintptr_t instructionPointer);
}
