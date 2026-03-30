#pragma once

#include <string>

#include "VehHook/VehHook.h"

namespace vehhook
{
    void ClearLastErrorMessage();
    const wchar_t* GetLastErrorMessage();
    VEHHOOK_STATUS SetLastError(VEHHOOK_STATUS status, const std::wstring& message);
}
