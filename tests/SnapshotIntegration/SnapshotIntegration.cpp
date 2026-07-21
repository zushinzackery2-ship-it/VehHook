#include <Windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>

#include "VehHook/VehHook.h"

namespace
{
    volatile LONG g_callCount = 0;

    __declspec(noinline) int SnapshotTarget(int value)
    {
        InterlockedIncrement(&g_callCount);
        return value + 7;
    }

    __declspec(noinline) int DetourTarget(int value)
    {
        return value + 1;
    }

    __declspec(noinline) int DetourReplacement(int value)
    {
        return value + 100;
    }

    struct WorkerRequest
    {
        HANDLE ReadyEvent;
        HANDLE RunEvent;
        DWORD ThreadId;
        int Result;
    };

    DWORD WINAPI SnapshotWorker(void* parameter)
    {
        WorkerRequest* request = static_cast<WorkerRequest*>(parameter);
        request->ThreadId = GetCurrentThreadId();
        SetEvent(request->ReadyEvent);
        WaitForSingleObject(request->RunEvent, INFINITE);
        request->Result = SnapshotTarget(90);
        return 0;
    }

    bool Require(bool condition, const char* message)
    {
        if (!condition)
        {
            std::fprintf(stderr, "FAILED: %s\n", message);
            return false;
        }
        return true;
    }
}

int main()
{
    if (!Require(VehHook_Initialize() == VEHHOOK_STATUS_SUCCESS, "initialize"))
    {
        return 1;
    }

    uint8_t expectedMemory[64] = {};
    for (uint32_t index = 0; index < sizeof(expectedMemory); ++index)
    {
        expectedMemory[index] = static_cast<uint8_t>(index ^ 0xA5u);
    }

    VEHHOOK_OPTIONS hookOptions = {};
    VehHook_GetDefaultOptions(&hookOptions);
    hookOptions.TriggerMode = VEHHOOK_TRIGGER_MODE_DEBUG_REGISTER;
    hookOptions.TargetThreadId = GetCurrentThreadId();

    VEHHOOK_SNAPSHOT_OPTIONS snapshotOptions = {};
    snapshotOptions.Size = sizeof(snapshotOptions);
    snapshotOptions.MemoryRangeCount = 3;
    snapshotOptions.MemoryRanges[0].AddressMode = VEHHOOK_MEMORY_ADDRESS_MODE_ABSOLUTE;
    snapshotOptions.MemoryRanges[0].Address = expectedMemory;
    snapshotOptions.MemoryRanges[0].Size = sizeof(expectedMemory);
    snapshotOptions.MemoryRanges[1].AddressMode = VEHHOOK_MEMORY_ADDRESS_MODE_ABSOLUTE;
    snapshotOptions.MemoryRanges[1].Address = reinterpret_cast<void*>(1);
    snapshotOptions.MemoryRanges[1].Size = 16;
    snapshotOptions.MemoryRanges[2].AddressMode = VEHHOOK_MEMORY_ADDRESS_MODE_REGISTER_RELATIVE;
    snapshotOptions.MemoryRanges[2].Register = VEHHOOK_REGISTER_RSP;
    snapshotOptions.MemoryRanges[2].Offset = 0;
    snapshotOptions.MemoryRanges[2].Size = 16;

    VEHHOOK_HANDLE snapshotHook = nullptr;
    const VEHHOOK_STATUS createStatus = VehHook_CreateSnapshotHook(
        reinterpret_cast<void*>(&SnapshotTarget),
        &hookOptions,
        &snapshotOptions,
        &snapshotHook);
    if (!Require(createStatus == VEHHOOK_STATUS_SUCCESS && snapshotHook != nullptr, "create snapshot hook"))
    {
        VehHook_Shutdown();
        return 2;
    }

    VEHHOOK_SNAPSHOT pendingSnapshot = {};
    pendingSnapshot.Size = sizeof(pendingSnapshot);
    if (!Require(VehHook_GetSnapshot(snapshotHook, &pendingSnapshot) == VEHHOOK_STATUS_NOT_READY, "snapshot is pending before hit"))
    {
        VehHook_Shutdown();
        return 3;
    }

    const int firstResult = SnapshotTarget(35);
    const int secondResult = SnapshotTarget(70);

    VEHHOOK_SNAPSHOT snapshot = {};
    snapshot.Size = sizeof(snapshot);
    const VEHHOOK_STATUS snapshotStatus = VehHook_GetSnapshot(snapshotHook, &snapshot);
    bool passed = true;
    passed &= Require(snapshotStatus == VEHHOOK_STATUS_SUCCESS, "get completed snapshot");
    passed &= Require(firstResult == 42 && secondResult == 77 && g_callCount == 2, "target execution continues after snapshot");
    passed &= Require(snapshot.Sequence == 1, "snapshot fires exactly once");
    passed &= Require(snapshot.ProcessId == GetCurrentProcessId() && snapshot.ThreadId == GetCurrentThreadId(), "process and thread identity");
    passed &= Require(snapshot.ExceptionCode == EXCEPTION_SINGLE_STEP, "single-step exception captured");
    passed &= Require(snapshot.InstructionPointer == reinterpret_cast<uint64_t>(&SnapshotTarget), "instruction pointer captured at target");
    passed &= Require(snapshot.Context.Rcx == 35, "first integer argument register captured");
    passed &= Require(snapshot.MemoryRangeCount == 3, "memory range count");
    passed &= Require(snapshot.Memory[0].Status == VEHHOOK_MEMORY_CAPTURE_STATUS_SUCCESS, "readable memory status");
    passed &= Require(snapshot.Memory[0].CapturedSize == sizeof(expectedMemory), "readable memory size");
    passed &= Require(std::memcmp(snapshot.Memory[0].Data, expectedMemory, sizeof(expectedMemory)) == 0, "readable memory contents");
    passed &= Require(snapshot.Memory[1].Status == VEHHOOK_MEMORY_CAPTURE_STATUS_UNREADABLE, "invalid memory is contained");
    passed &= Require(snapshot.Memory[1].CapturedSize == 0, "invalid memory captures no bytes");
    passed &= Require(snapshot.Memory[2].Status == VEHHOOK_MEMORY_CAPTURE_STATUS_SUCCESS, "register-relative stack capture status");
    passed &= Require(snapshot.Memory[2].RequestedAddress == reinterpret_cast<void*>(snapshot.Context.Rsp), "register-relative address resolution");
    passed &= Require(snapshot.Memory[2].CapturedSize == 16, "register-relative stack capture size");

    VEHHOOK_SNAPSHOT repeatedSnapshot = {};
    repeatedSnapshot.Size = sizeof(repeatedSnapshot);
    passed &= Require(VehHook_GetSnapshot(snapshotHook, &repeatedSnapshot) == VEHHOOK_STATUS_SUCCESS, "completed snapshot is readable repeatedly");
    passed &= Require(repeatedSnapshot.Sequence == snapshot.Sequence && repeatedSnapshot.TimestampQpc == snapshot.TimestampQpc, "completed snapshot remains immutable");

    passed &= Require(VehHook_RemoveHook(snapshotHook) == VEHHOOK_STATUS_SUCCESS, "remove completed snapshot hook");
    VEHHOOK_SNAPSHOT removedSnapshot = {};
    removedSnapshot.Size = sizeof(removedSnapshot);
    passed &= Require(VehHook_GetSnapshot(snapshotHook, &removedSnapshot) == VEHHOOK_STATUS_NOT_FOUND, "removed snapshot is unavailable");

    VEHHOOK_HANDLE detourHook = nullptr;
    const VEHHOOK_STATUS detourCreateStatus = VehHook_CreateHook(
        reinterpret_cast<void*>(&DetourTarget),
        reinterpret_cast<void*>(&DetourReplacement),
        &hookOptions,
        &detourHook);
    passed &= Require(detourCreateStatus == VEHHOOK_STATUS_SUCCESS, "create existing debug-register detour hook");
    passed &= Require(VehHook_EnableHook(detourHook) == VEHHOOK_STATUS_SUCCESS, "enable existing debug-register detour hook");
    passed &= Require(DetourTarget(23) == 123, "existing debug-register detour behavior remains intact");
    passed &= Require(VehHook_RemoveHook(detourHook) == VEHHOOK_STATUS_SUCCESS, "remove existing debug-register detour hook");

    WorkerRequest workerRequest = {};
    workerRequest.ReadyEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    workerRequest.RunEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE worker = CreateThread(nullptr, 0, &SnapshotWorker, &workerRequest, 0, nullptr);
    passed &= Require(workerRequest.ReadyEvent != nullptr && workerRequest.RunEvent != nullptr && worker != nullptr, "create cross-thread test resources");
    passed &= Require(WaitForSingleObject(workerRequest.ReadyEvent, 5000) == WAIT_OBJECT_0, "worker publishes thread identity");

    VEHHOOK_OPTIONS workerHookOptions = hookOptions;
    workerHookOptions.TargetThreadId = workerRequest.ThreadId;
    VEHHOOK_SNAPSHOT_OPTIONS workerSnapshotOptions = {};
    workerSnapshotOptions.Size = sizeof(workerSnapshotOptions);
    VEHHOOK_HANDLE workerSnapshotHook = nullptr;
    passed &= Require(VehHook_CreateSnapshotHook(reinterpret_cast<void*>(&SnapshotTarget), &workerHookOptions, &workerSnapshotOptions, &workerSnapshotHook) == VEHHOOK_STATUS_SUCCESS, "install snapshot on another thread");
    SetEvent(workerRequest.RunEvent);
    passed &= Require(WaitForSingleObject(worker, 5000) == WAIT_OBJECT_0, "cross-thread target returns normally");

    VEHHOOK_SNAPSHOT workerSnapshot = {};
    workerSnapshot.Size = sizeof(workerSnapshot);
    passed &= Require(VehHook_GetSnapshot(workerSnapshotHook, &workerSnapshot) == VEHHOOK_STATUS_SUCCESS, "read cross-thread snapshot");
    passed &= Require(workerSnapshot.ThreadId == workerRequest.ThreadId && workerSnapshot.Context.Rcx == 90, "cross-thread register context belongs to target thread");
    passed &= Require(workerRequest.Result == 97, "cross-thread target behavior remains intact");
    passed &= Require(VehHook_RemoveHook(workerSnapshotHook) == VEHHOOK_STATUS_SUCCESS, "remove cross-thread snapshot hook");
    CloseHandle(worker);
    CloseHandle(workerRequest.RunEvent);
    CloseHandle(workerRequest.ReadyEvent);
    VehHook_Shutdown();

    if (!passed)
    {
        return 4;
    }

    std::puts("Snapshot integration test passed.");
    return 0;
}
