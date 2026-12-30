#pragma once
#include <windows.h>

// Load `dll` into a suspended same-bitness process. Returns 0 on success, else
// a stage/error code.
static DWORD InjectDll(HANDLE process, const wchar_t* dll) {
  SIZE_T bytes = (lstrlenW(dll) + 1) * sizeof(wchar_t), written = 0;
  void* remote = VirtualAllocEx(process, NULL, bytes, MEM_COMMIT | MEM_RESERVE,
                                PAGE_READWRITE);
  if (!remote) return 0x10000 | GetLastError();
  if (!WriteProcessMemory(process, remote, dll, bytes, &written))
    return 0x20000 | GetLastError();
  // kernel32 has one base address per boot for all processes of the same
  // bitness.
  LPTHREAD_START_ROUTINE load = (LPTHREAD_START_ROUTINE)GetProcAddress(
      GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
  HANDLE thread = CreateRemoteThread(process, NULL, 0, load, remote, 0, NULL);
  if (!thread) return 0x30000 | GetLastError();
  DWORD wait = WaitForSingleObject(thread, 30000), module = 0;
  GetExitCodeThread(thread, &module);
  CloseHandle(thread);
  if (wait != WAIT_OBJECT_0) return 0x40000;
  VirtualFreeEx(process, remote, 0, MEM_RELEASE);
  return module ? 0 : 0x50000;
}
