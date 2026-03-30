#include "pch.h"
#include "Internal/ErrorState.h"

namespace
{
    thread_local std::wstring g_lastErrorMessage;
}

namespace vehhook
{
    void ClearLastErrorMessage()
    {
        g_lastErrorMessage.clear();
    }

    const wchar_t* GetLastErrorMessage()
    {
        return g_lastErrorMessage.c_str();
    }

    VEHHOOK_STATUS SetLastError(VEHHOOK_STATUS status, const std::wstring& message)
    {
        g_lastErrorMessage = message;
        return status;
    }
}
