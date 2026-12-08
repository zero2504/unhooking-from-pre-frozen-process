#pragma once
#include <Windows.h>
#include "Imports.h"

FARPROC MyGetProcAddress(HMODULE hModule, char* apiName);
HMODULE FindModuleBase(const wchar_t* moduleName);

void SetColor(int color);
void decrypt(unsigned char* code, int size);
