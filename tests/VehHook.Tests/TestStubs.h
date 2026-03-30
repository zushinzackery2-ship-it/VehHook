#pragma once

#include <Windows.h>

using TestHookFunction = int(__stdcall*)(int);

bool CreateAddStub(int addend, TestHookFunction* outFunction);
void DestroyStub(TestHookFunction function);
void DestroyScenarioStubs(TestHookFunction& targetFunction, TestHookFunction& detourFunction);
