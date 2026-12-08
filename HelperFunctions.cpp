#include <Windows.h>
#include "Imports.h"

void SetColor(int color) {
    HANDLE hConsole = GetStdHandle(STD_OUTPUT_HANDLE);
    SetConsoleTextAttribute(hConsole, color);
}

void decrypt(unsigned char* code, int size) {
    for (int i = 0; i < size; i++) {
        code[i] ^= XOR_KEY;
    }
}

FARPROC MyGetProcAddress(HMODULE hModule, char* apiName)
{
    BYTE* base = (BYTE*)hModule;
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);

    IMAGE_DATA_DIRECTORY exportDirData = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exportDirData.VirtualAddress == 0)
        return NULL;

    IMAGE_EXPORT_DIRECTORY* exportDir = (IMAGE_EXPORT_DIRECTORY*)(base + exportDirData.VirtualAddress);

    DWORD* nameTable = (DWORD*)(base + exportDir->AddressOfNames);
    WORD* ordTable = (WORD*)(base + exportDir->AddressOfNameOrdinals);
    DWORD* funcTable = (DWORD*)(base + exportDir->AddressOfFunctions);


    for (DWORD i = 0; i < exportDir->NumberOfNames; ++i)
    {
        const char* name = (const char*)(base + nameTable[i]);
        if (_stricmp(name, apiName) == 0)
        {
            WORD ordinal = ordTable[i];
            DWORD rva = funcTable[ordinal];
            return (FARPROC)(base + rva);
        }
    }
    return NULL;
}


HMODULE FindModuleBase(const wchar_t* moduleName)
{

    PPEB peb = PPEB_CURRENT;
    PLIST_ENTRY head = &peb->Ldr->InLoadOrderModuleList;
    PLIST_ENTRY curr = head->Flink;

    while (curr != head)
    {
        PLDR_DATA_TABLE_ENTRY entry = CONTAINING_RECORD(curr, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);

        if (_wcsicmp(entry->BaseDllName.Buffer, moduleName) == 0)
        {
            return (HMODULE)entry->DllBase;
        }

        curr = curr->Flink;
    }
    return NULL;
}
