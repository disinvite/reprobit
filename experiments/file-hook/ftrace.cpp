// ftrace.exe <command line...>   (log path in FTRACE_LOG; hook.dll beside this
// program)
#include <stdio.h>

#include "inject.h"

int wmain() {
  wchar_t* cmd = GetCommandLineW();
  if (*cmd == L'"') {
    cmd++;
    while (*cmd && *cmd != L'"') cmd++;
    if (*cmd) cmd++;
  } else
    while (*cmd && *cmd != L' ') cmd++;
  while (*cmd == L' ') cmd++;
  wchar_t dll[MAX_PATH];
  GetModuleFileNameW(NULL, dll, MAX_PATH);
  lstrcpyW(wcsrchr(dll, L'\\') + 1, L"hook.dll");
  STARTUPINFOW si = {sizeof(si)};
  PROCESS_INFORMATION pi;
  if (!CreateProcessW(NULL, cmd, NULL, NULL, TRUE, CREATE_SUSPENDED, NULL, NULL,
                      &si, &pi)) {
    fwprintf(stderr, L"start failed %lu\n", GetLastError());
    return 250;
  }
  DWORD err = InjectDll(pi.hProcess, dll);
  if (err) {
    fwprintf(stderr, L"inject failed %08lx\n", err);
    TerminateProcess(pi.hProcess, 251);
    return 251;
  }
  ResumeThread(pi.hThread);
  WaitForSingleObject(pi.hProcess, INFINITE);
  DWORD code = 252;
  GetExitCodeProcess(pi.hProcess, &code);
  return (int)code;
}
