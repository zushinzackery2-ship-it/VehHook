#include "TestStubs.h"

bool CreateAddStub(int addend, TestHookFunction* outFunction)
{
    if (outFunction == nullptr)
    {
        return false;
    }

    *outFunction = nullptr;

    BYTE code[16] = {};
    SIZE_T codeSize = 0;

#if defined(_M_X64)
    code[0] = 0x8B;
    code[1] = 0xC1;

    if (addend >= -128 && addend <= 127)
    {
        code[2] = 0x83;
        code[3] = 0xC0;
        code[4] = static_cast<BYTE>(addend & 0xFF);
        code[5] = 0xC3;
        codeSize = 6;
    }
    else
    {
        const int immediate = addend;
        code[2] = 0x05;
        CopyMemory(&code[3], &immediate, sizeof(immediate));
        code[7] = 0xC3;
        codeSize = 8;
    }
#elif defined(_M_IX86)
    code[0] = 0x8B;
    code[1] = 0x44;
    code[2] = 0x24;
    code[3] = 0x04;

    if (addend >= -128 && addend <= 127)
    {
        code[4] = 0x83;
        code[5] = 0xC0;
        code[6] = static_cast<BYTE>(addend & 0xFF);
        code[7] = 0xC2;
        code[8] = 0x04;
        code[9] = 0x00;
        codeSize = 10;
    }
    else
    {
        const int immediate = addend;
        code[4] = 0x05;
        CopyMemory(&code[5], &immediate, sizeof(immediate));
        code[9] = 0xC2;
        code[10] = 0x04;
        code[11] = 0x00;
        codeSize = 12;
    }
#else
    return false;
#endif

    void* executablePage = VirtualAlloc(nullptr, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (executablePage == nullptr)
    {
        return false;
    }

    CopyMemory(executablePage, code, codeSize);

    DWORD oldProtection = 0;
    if (!VirtualProtect(executablePage, 0x1000, PAGE_EXECUTE_READ, &oldProtection))
    {
        VirtualFree(executablePage, 0, MEM_RELEASE);
        return false;
    }

    FlushInstructionCache(GetCurrentProcess(), executablePage, codeSize);
    *outFunction = reinterpret_cast<TestHookFunction>(executablePage);
    return true;
}

void DestroyStub(TestHookFunction function)
{
    if (function != nullptr)
    {
        VirtualFree(reinterpret_cast<void*>(function), 0, MEM_RELEASE);
    }
}

void DestroyScenarioStubs(TestHookFunction& targetFunction, TestHookFunction& detourFunction)
{
    DestroyStub(detourFunction);
    DestroyStub(targetFunction);
    detourFunction = nullptr;
    targetFunction = nullptr;
}
