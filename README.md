# Unhooking from Pre-Frozen Process - Let it go

Unhooking ntdll by reading clean syscall stubs from a process frozen via Job Object before usermode code executes

---

## Table of Contents

- [Why Another Unhooking Article?](#why-another-unhooking-article)
- [About the Name](#about-the-name)
- [What Already Exists](#what-already-exists)
- [Background](#background)
  - [How a Syscall Is Made](#how-a-syscall-is-made)
  - [What EDR Hooking Does](#what-edr-hooking-does)
- [Technique in Brief](#technique-in-brief)
- [WinDbg Proof: It Actually Works](#windbg-proof-it-actually-works)
  - [The Frozen Process State](#the-frozen-process-state)
  - [The Child's ntdll Is Clean](#the-childs-ntdll-is-clean)
  - [Why Only LdrLoadDll Is Hooked](#why-only-ldrloaddll-is-hooked)
  - [Before Unhooking (the Local Process)](#before-unhooking-the-local-process)
  - [After Unhooking](#after-unhooking)
- [Limitations](#limitations)
- [A Note on Code Quality](#a-note-on-code-quality)
- [References](#references)

## Why Another Unhooking Article?

Let's be honest, usermode unhooking is not new. It has been around for years, and there are excellent articles that cover the subject far better and more comprehensively than this one. If you want a deep dive into how EDR hooking and unhooking works in general, go read these instead:

- [An Introduction to Bypassing User Mode EDR Hooks — MalwareTech](https://malwaretech.com/2023/12/an-introduction-to-bypassing-user-mode-edr-hooks.html)
- [How to Unhook a DLL Using C++ — ired.team](https://www.ired.team/offensive-security/defense-evasion/how-to-unhook-a-dll-using-c++)
- [A Tale of EDR Bypass Methods — s3cur3th1ssh1t](https://s3cur3th1ssh1t.github.io/A-tale-of-EDR-bypass-methods/)
- [A Practical Guide to Bypassing Userland API Hooking — Advania](https://www.advania.co.uk/blog/security/a-practical-guide-to-bypassing-userland-api-hooking/)
- And a lot more ...

So why write another one? Because despite everything we know, many EDRs still hook in usermode. And as long as they do, finding new sources for clean syscall stubs remains a worthwhile exercise. This article presents another way to obtain an "unhooked" copy of ntdll.dll from a process whose thread was frozen at the kernel level before user-mode code could be executed.

## About the Name

I do enjoy giving techniques fancy names, but I'll keep this one low-key for once and just "Let it go" (From Frozen). Just to avoid giving anyone a reason to complain.

## What Already Exists

Before introducing the frozen-process approach, here is a quick overview of the established unhooking techniques. Each reads a clean copy of ntdll.dll from a different source and overwrites the hooked `.text` section in the current process:

| # | Source | Method |
|---|--------|--------|
| 1 | Disk | Read ntdll.dll from `C:\Windows\System32\` |
| 2 | KnownDlls | Map `\KnownDlls\ntdll.dll` section object |
| 3 | Suspended Process | Perun's Fart - `CREATE_SUSPENDED` child |
| 4 | Web / Symbol Server | Download from Microsoft's symbol infrastructure |
| 5 | Debug Process | `DEBUG_PROCESS` flag on child creation |
| 6 | **Frozen Process** |  `JobObjectFreezeInformation` |

All of these work. Some are more detectable than others. The technique presented here reading from a pre-frozen process adds one more option to the toolbox.

## Background

For the full background on Job Objects, the freeze mechanism (`JobObjectFreezeInformation`, class 18), and `PROC_THREAD_ATTRIBUTE_JOB_LIST`, see my earlier [article](https://github.com/zero2504/Early-Cryo-Bird-Injections).
This section covers only what matters for understanding the proof, how syscalls work and what hooking does to them.

### How a Syscall Is Made

When usermode code needs to interact with the kernel, for example to allocate memory, access another process, or open a file it typically uses the Native API exposed by ntdll.dll. On x64 Windows, a typical syscall stub follows this pattern:

```asm
4C 8B D1       mov r10, rcx
B8 XX XX XX XX mov eax, <SSN>
0F 05          syscall
C3             ret
```

Although the general structure is consistent, SSNs vary across Windows builds and syscall implementations.

### What EDR Hooking Does

EDRs may inline-hook syscall stubs by replacing their initial instructions with a jump to an inspection routine. This redirects execution to the EDR before the syscall is issued.

#### Hooked API:
![Hooked API](https://github.com/user-attachments/assets/615e6755-07b0-47ea-93d3-5e3c2094611d)

#### Not Hooked API:
![Not Hooked API](https://github.com/user-attachments/assets/124fec16-f272-4374-93a8-773bf8e2d053)

## Technique in Brief

> Create a frozen child → read its clean ntdll → overwrite local hooks.

1. **Create a frozen Job Object.**
   `NtCreateJobObject` → `NtSetInformationJobObject` with `JobObjectFreezeInformation` (class 18), `Freeze = TRUE`.

2. **Spawn a child process into the frozen job.**
   `CreateProcess` with `PROC_THREAD_ATTRIBUTE_JOB_LIST` in the extended startup info. The child starts frozen - no usermode code runs.

3. **Read the child's ntdll.**
   `ReadProcessMemory` to retrieve the `.text` section of the child's ntdll.dll.

4. **Restore the syscall stubs.**
   Overwrite the hooked `.text` section in the current process with the clean bytes from the child.

The frozen child acts as a source of potentially unmodified syscall stubs. Conceptually, this resembles Perun's Fart, which also retrieves clean code from another process, but uses a different process-suspension approach.


## WinDbg Proof: It Actually Works

All verification was performed using WinDbg kernel debugging on a Windows system with an EDR installed, using `winver.exe` as the frozen child process.

### The Frozen Process State

**Command:**
```
!process 0 7 winver.exe
```

<img width="1297" height="388" alt="image" src="https://github.com/user-attachments/assets/eb561875-95ee-4c78-847d-dd945a486dc5" />

<img width="1323" height="475" alt="image" src="https://github.com/user-attachments/assets/313381c4-f871-4c4c-9cd8-03cfe9811582" />

&nbsp;

What to look for:
- `DeepFreeze` in the process flags
- Thread with `FreezeCount > 0`
- Zero `KernelTime` / `UserTime`  (no usermode code has executed)

The call stack of the frozen process was compared against that of a process created with `CREATE_SUSPENDED` and found to be identical, confirming that the thread is halted at the same point before any usermode initialization has occurred.

### The Child's ntdll Is Clean

Using `!chkimg -d ntdll` in the context of the frozen child process, we can compare the in-memory ntdll against the on-disk image byte by byte.

<img width="972" height="832" alt="image" src="https://github.com/user-attachments/assets/c88584f0-6d73-4c32-a713-8f56e0229ff1" />

*Screenshot: `!chkimg -d ntdll` in the frozen child - only 12 bytes differ*

Only 12 bytes differ from the original. All 12 are located at a single function `LdrLoadDll` and correspond to a trampoline placed by a kernel-mode component. Every Nt\* syscall stub remains in its original state with the clean `4C 8B D1 B8` prologue intact.


### Why Only LdrLoadDll Is Hooked

EDR hooking **in this environment** follows a two-phase pattern:

**Phase 1 - Kernel:** When a new process is created and ntdll.dll is mapped, a kernel-mode driver receives a `PsSetLoadImageNotifyRoutine` callback. During this callback, the driver patches `LdrLoadDll` with a 12-byte inline hook. This hook ensures that when the process starts loading DLLs, the EDR's usermode components get loaded first.

**Phase 2 - Usermode:** Under normal execution, `LdrLoadDll` is called during process initialization, the hook redirects it, and the EDR's usermode DLLs are injected into the process. These DLLs then place 5-byte relative JMP hooks on the Nt\* syscall stubs.

In a frozen (supended too) process, Phase 2 never occurs. The thread is frozen before any usermode code runs, so `LdrLoadDll` is never called, the usermode DLLs are never loaded, and the Nt\* stubs remain clean.

### Before Unhooking (the Local Process)

Running `!chkimg -d ntdll` in the parent process (the one performing the unhooking) shows extensive modifications across the entire `.text` section, dozens of Nt\* functions have been patched with inline hooks.

<img width="3072" height="1182" alt="WinDbg Splitscreen Hooked and Frozen Process before unhooking" src="https://github.com/user-attachments/assets/6212c864-abf3-4e01-97cf-439a68391701" />

*Screenshot: Left: parent process with hundreds of byte differences across ntdll. Right: frozen child with only 12 bytes different at LdrLoadDll.*

Disassembling any hooked function (e.g., `u ntdll!NtWriteVirtualMemory`) confirms the pattern: the original `mov r10, rcx` prologue has been replaced with a JMP instruction pointing to EDR inspection code.

<img width="966" height="767" alt="image" src="https://github.com/user-attachments/assets/a128cf76-9fe1-433b-b334-13d0af6768ca" />

### After Unhooking

After copying the `.text` section from the frozen child's ntdll over the local copy, `!chkimg -d ntdll` in the parent process confirms: the Nt\* hooks are gone. The syscall stubs have been restored to their original byte sequences.

<img width="3060" height="1180" alt="After Unhooking" src="https://github.com/user-attachments/assets/d87005db-88ba-475b-8cff-66d6dbbde50e" />

*Screenshot: After unhooking - Left: parent process now shows clean ntdll. Right: frozen child unchanged, still only the LdrLoadDll hook.*

Disassembling the previously hooked functions now shows the original stub structure.
The frozen child provided clean stubs, and the parent's ntdll has been restored.

<img width="907" height="181" alt="image" src="https://github.com/user-attachments/assets/3df51646-996f-4d41-8f41-3f211d64e32a" />


## Limitations

Usermode unhooking regardless of the source removes only Ring 3 inline hooks. It does not bypass:

- **Kernel callbacks** - `PsSetCreateProcessNotifyRoutine`, `PsSetLoadImageNotifyRoutine`, etc. continue to fire for every process and image load event.
- **Minifilter drivers** - file system and registry operations are monitored at the kernel level, independent of ntdll hooks.
- **ETW providers** - the kernel's Event Tracing infrastructure logs syscall activity regardless of usermode state.
- **Direct kernel-mode interception** - any driver-level monitoring that does not rely on usermode hooks.
- **And more ...**

The kernel continues to observe everything. Unhooking ntdll is one layer of a multi-layered defense, and removing the usermode component alone does not make a process invisible.


## A Note on Code Quality

The implementation is intentionally bare. This is proof-of-concept code written to demonstrate the concept.

## References

1. [Early Cryo Bird Injections — zero2504](https://github.com/zero2504/Early-Cryo-Bird-Injections)
2. [Abuse of the UWP Lifecycle and Windows Job Objects — Orange Cyberdefense](https://www.orangecyberdefense.com/global/blog/threat/attack-technique-abuse-of-the-uwp-lifecycle-and-windows-job-objects)
3. [An Introduction to Bypassing User Mode EDR Hooks — MalwareTech](https://malwaretech.com/2023/12/an-introduction-to-bypassing-user-mode-edr-hooks.html)
4. [How to Unhook a DLL Using C++ — ired.team](https://www.ired.team/offensive-security/defense-evasion/how-to-unhook-a-dll-using-c++)
5. [A Tale of EDR Bypass Methods — s3cur3th1ssh1t](https://s3cur3th1ssh1t.github.io/A-tale-of-EDR-bypass-methods/)
6. [A Practical Guide to Bypassing Userland API Hooking — Advania](https://www.advania.co.uk/blog/security/a-practical-guide-to-bypassing-userland-api-hooking/)
7. [Perun's Fart — Unhooking from a Suspended Process](https://blog.malwarebytes.com/threat-analysis/2023/06/peruns-fart/)
8. [PsSetLoadImageNotifyRoutine — Microsoft Docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetloadimagenotifyroutine)
