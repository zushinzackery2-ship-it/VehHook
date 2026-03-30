#pragma once

#include <stdint.h>
#include <Windows.h>

#if defined(__cplusplus)
#define VEHHOOK_EXTERN_C extern "C"
#else
#define VEHHOOK_EXTERN_C extern
#endif

#if defined(VEHHOOK_EXPORTS)
#define VEHHOOK_API VEHHOOK_EXTERN_C __declspec(dllexport)
#else
#define VEHHOOK_API VEHHOOK_EXTERN_C __declspec(dllimport)
#endif

#define VEHHOOK_VERSION 0x00010000u

typedef void* VEHHOOK_HANDLE;

typedef enum VEHHOOK_STATUS
{
    VEHHOOK_STATUS_SUCCESS = 0,
    VEHHOOK_STATUS_ALREADY_INITIALIZED = 1,
    VEHHOOK_STATUS_NOT_INITIALIZED = 2,
    VEHHOOK_STATUS_INVALID_ARGUMENT = 3,
    VEHHOOK_STATUS_NOT_FOUND = 4,
    VEHHOOK_STATUS_ALREADY_EXISTS = 5,
    VEHHOOK_STATUS_OUT_OF_MEMORY = 6,
    VEHHOOK_STATUS_PLATFORM_ERROR = 7,
    VEHHOOK_STATUS_CONFLICT = 8,
    VEHHOOK_STATUS_UNSUPPORTED = 9
} VEHHOOK_STATUS;

typedef enum VEHHOOK_TRIGGER_MODE
{
    VEHHOOK_TRIGGER_MODE_NONE = 0,
    VEHHOOK_TRIGGER_MODE_PAGE_GUARD = 1,
    VEHHOOK_TRIGGER_MODE_DEBUG_REGISTER = 2
} VEHHOOK_TRIGGER_MODE;

typedef enum VEHHOOK_OPTION_FLAGS
{
    VEHHOOK_OPTION_FLAG_NONE = 0x00000000u,
    VEHHOOK_OPTION_FLAG_AUTO_ENABLE = 0x00000001u,
    VEHHOOK_OPTION_FLAG_APPLY_TO_ALL_THREADS = 0x00000002u
} VEHHOOK_OPTION_FLAGS;

typedef struct VEHHOOK_OPTIONS
{
    uint32_t Size;
    VEHHOOK_TRIGGER_MODE TriggerMode;
    uint32_t Flags;
    uint32_t TargetThreadId;
    void* UserData;
} VEHHOOK_OPTIONS;

typedef struct VEHHOOK_HOOK_INFO
{
    uint32_t Size;
    void* TargetAddress;
    void* DetourAddress;
    VEHHOOK_TRIGGER_MODE TriggerMode;
    uint32_t Flags;
    uint32_t TargetThreadId;
    void* UserData;
    int32_t IsEnabled;
} VEHHOOK_HOOK_INFO;

typedef struct VEHHOOK_HOOK_COUNTS
{
    uint32_t Size;
    uint32_t TotalHookCount;
    uint32_t EnabledHookCount;
    uint32_t PageGuardHookCount;
    uint32_t EnabledPageGuardHookCount;
    uint32_t DebugRegisterHookCount;
    uint32_t EnabledDebugRegisterHookCount;
} VEHHOOK_HOOK_COUNTS;

VEHHOOK_API VEHHOOK_STATUS WINAPI VehHook_Initialize(void);
VEHHOOK_API void WINAPI VehHook_Shutdown(void);
VEHHOOK_API void WINAPI VehHook_GetDefaultOptions(VEHHOOK_OPTIONS* outOptions);
VEHHOOK_API VEHHOOK_STATUS WINAPI VehHook_CreateHook(void* targetAddress, void* detourAddress, const VEHHOOK_OPTIONS* options, VEHHOOK_HANDLE* outHandle);
VEHHOOK_API VEHHOOK_STATUS WINAPI VehHook_EnableHook(VEHHOOK_HANDLE hookHandle);
VEHHOOK_API VEHHOOK_STATUS WINAPI VehHook_DisableHook(VEHHOOK_HANDLE hookHandle);
VEHHOOK_API VEHHOOK_STATUS WINAPI VehHook_RemoveHook(VEHHOOK_HANDLE hookHandle);
VEHHOOK_API VEHHOOK_STATUS WINAPI VehHook_GetHookInfo(VEHHOOK_HANDLE hookHandle, VEHHOOK_HOOK_INFO* outInfo);
VEHHOOK_API VEHHOOK_STATUS WINAPI VehHook_GetHookCounts(VEHHOOK_HOOK_COUNTS* outCounts);
VEHHOOK_API VEHHOOK_STATUS WINAPI VehHook_ClearAllHooks(void);
VEHHOOK_API VEHHOOK_STATUS WINAPI VehHook_ClearHooksByMode(VEHHOOK_TRIGGER_MODE triggerMode);
VEHHOOK_API VEHHOOK_STATUS WINAPI VehHook_RefreshDebugRegisterHooks(void);
VEHHOOK_API uint32_t WINAPI VehHook_GetVersion(void);
VEHHOOK_API const wchar_t* WINAPI VehHook_GetLastErrorMessage(void);
