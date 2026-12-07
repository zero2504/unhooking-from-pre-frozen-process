# Unhooking from Pre-Frozen Process — Let it go


Unhooking ntdll by reading clean syscall stubs from a process frozen via Job Object before usermode code executes

---

## Why Another Unhooking Article?
Let's be honest, usermode unhooking is not new. It has been around for years, and there are excellent articles that cover the subject far better and more comprehensively than this one. If you want a deep dive into how EDR hooking and unhooking works in general, go read these instead:
- [An Introduction to Bypassing User Mode EDR Hooks — MalwareTech](https://malwaretech.com/2023/12/an-introduction-to-bypassing-user-mode-edr-hooks.html)
- [How to Unhook a DLL Using C++ — ired.team](https://www.ired.team/offensive-security/defense-evasion/how-to-unhook-a-dll-using-c++)
- [A Tale of EDR Bypass Methods — s3cur3th1ssh1t](https://s3cur3th1ssh1t.github.io/A-tale-of-EDR-bypass-methods/)
- [A Practical Guide to Bypassing Userland API Hooking — Advania](https://www.advania.co.uk/blog/security/a-practical-guide-to-bypassing-userland-api-hooking/)
- And a lot of more ...


So why write another one? Because despite everything we know, many EDRs still hook in usermode. And as long as they do, finding new sources for clean syscall stubs remains a worthwhile exercise. This article presents another way to obtain an "unhooked" copy of ntdll.dll from a process whose thread was frozen at the kernel level before user-mode code could be executed.


## About the Name
I do enjoy giving techniques fancy names, but I’ll keep this one low-key for once. Just to avoid giving anyone a reason to complain. :D


## What Already Exists
Before introducing the frozen-process approach, here is a quick overview of the established unhooking techniques. Each reads a clean copy of ntdll.dll from a different source and overwrites the hooked *.text* section in the current process:


1.  From disk
2.  From KnownDlls
3.  From a suspended process (Perun's Fart) 
4.  From the web / symbol server
5.  From a debug process

All of these work. Some are more detectable than others. The technique presented here reading from a pre-frozen process adds one more option to the toolbox.


## Background

For the full background on Job Objects, the freeze mechanism (JobObjectFreezeInformation, class 18), and PROC_THREAD_ATTRIBUTE_JOB_LIST, see my earlier [article](https://github.com/zero2504/Early-Cryo-Bird-Injections). 
This section covers only what matters for understanding the proof, how syscalls work and what hooking does to them.

### How a Syscall Is Made

When usermode code needs to interact with the kernel, for example to allocate memory, access another process, or open a file, it typically uses the Native API exposed by ntdll.dll.
On x64 Windows, a typical syscall stub follows this pattern:


```asm
4C 8B D1       mov r10, rcx
B8 XX XX XX XX mov eax, <SSN>
0F 05          syscall
C3             ret
```

Although the general structure is consistent, SSNs vary across Windows builds and syscall implementations.


### What EDR Hooking Does
EDRs may inline-hook syscall stubs by replacing their initial instructions with a jump to an inspection routine.
This replaces the original stub instructions and redirects execution to the EDR before the syscall is issued.

#### Hooked API:
<img width="816" height="167" alt="image" src="https://github.com/user-attachments/assets/615e6755-07b0-47ea-93d3-5e3c2094611d" />

#### Not Hooked API:
<img width="811" height="147" alt="image" src="https://github.com/user-attachments/assets/124fec16-f272-4374-93a8-773bf8e2d053" />


## Technique in Brief
Here's the concept:

1. Create a frozen Job Object. Use NtCreateJobObject and NtSetInformationJobObject with JobObjectFreezeInformation (class 18) and Freeze = TRUE.
2. Spawn a child process into the frozen job. Use PROC_THREAD_ATTRIBUTE_JOB_LIST with extended startup information to assign the child to the job at creation.
3. Read the child's ntdll. Retrieve the in-memory contents of ntdll.dll from the child process.
4. Restore the syscall stubs. Use the retrieved bytes to replace the corresponding hooked code in the current process.

The frozen child acts as a source of potentially unmodified syscall stubs. Conceptually, this resembles Perun's Fart, which also retrieves clean code from another process but uses a different process-suspension approach.

## WinDbg Proof: It Actually Works
All verification was performed using WinDbg kernel debugging on a Windows system with an EDR installed, using winver.exe as the frozen child process.

### The Frozen Process State
##### Command:
```sh
!process 0 7 winver.exe
```
<img width="1297" height="388" alt="image" src="https://github.com/user-attachments/assets/eb561875-95ee-4c78-847d-dd945a486dc5" />

<img width="1323" height="475" alt="image" src="https://github.com/user-attachments/assets/313381c4-f871-4c4c-9cd8-03cfe9811582" />

What to look for:
- DeepFreeze in the process flags
- Thread with FreezeCount > 0
- Zero KernelTime/UserTime (no usermode code has executed)


Other stuff to do so will be saved but visible for stalker :)
