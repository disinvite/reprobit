// File-open tracer for 32-bit processes. No CRT and no heap use, so the host's
// heap is untouched.
#include <windows.h>
#include <winternl.h>

#include "inject.h"
extern "C" int _fltused = 0;
#pragma function(memset, memcpy)

extern "C" void* __cdecl memset(void* d, int c, size_t n) {
  __stosb((unsigned char*)d, (unsigned char)c, n);
  return d;
}

extern "C" void* __cdecl memcpy(void* d, const void* s, size_t n) {
  __movsb((unsigned char*)d, (const unsigned char*)s, n);
  return d;
}

typedef NTSTATUS(NTAPI* CreateFn)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                  PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG,
                                  ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS(NTAPI* OpenFn)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                PIO_STATUS_BLOCK, ULONG, ULONG);
typedef NTSTATUS(NTAPI* AttrFn)(POBJECT_ATTRIBUTES, PVOID);
typedef NTSTATUS(NTAPI* InfoFn)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG);
typedef BOOL(WINAPI* ProcA)(LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES,
                            LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCSTR,
                            LPSTARTUPINFOA, LPPROCESS_INFORMATION);
typedef BOOL(WINAPI* ProcW)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES,
                            LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR,
                            LPSTARTUPINFOW, LPPROCESS_INFORMATION);

static CreateFn g_create;
static OpenFn g_open;
static AttrFn g_attr, g_fullAttr;
static InfoFn g_info;
static ProcA g_procA;
static ProcW g_procW;
static HANDLE g_log = INVALID_HANDLE_VALUE;
static SRWLOCK g_lock = SRWLOCK_INIT;
static wchar_t g_dll[MAX_PATH], g_exe[MAX_PATH];
static const wchar_t* g_exeName = g_exe;
static wchar_t g_wide[8192];
static char g_utf8[24576];
static BYTE g_root[4096];

// RBIT_MAP names a UTF-16 file of "from<TAB>to<LF>" lines in NT form. The first
// match wins: a file rule must equal the whole path, and a rule ending in a
// backslash replaces that prefix.
static wchar_t g_map[262144];
static DWORD g_mapLen;

static wchar_t Fold(wchar_t c) {
  return c >= L'A' && c <= L'Z' ? c + 32 : c == L'/' ? L'\\' : c;
}

struct Mapped {
  OBJECT_ATTRIBUTES oa;
  UNICODE_STRING name;
  wchar_t text[900], full[900];
};

static POBJECT_ATTRIBUTES Redirect(POBJECT_ATTRIBUTES in, Mapped* m) {
  if (!in || !in->ObjectName || !g_mapLen) return in;
  const wchar_t* s = in->ObjectName->Buffer;
  DWORD n = in->ObjectName->Length / 2, i = 0;
  if (in->RootDirectory) {
    // Win32 turns any path below the current folder, even an absolute one, into
    // an open relative to that folder's handle. Rebuild the full path so the
    // rules still apply. Other folder handles are left alone.
    // PEB.ProcessParameters
    BYTE* params = *(BYTE**)((BYTE*)__readfsdword(0x30) + 0x10);
    // CurrentDirectory.DosPath, followed by its Handle at +0x2C
    UNICODE_STRING* cwd = (UNICODE_STRING*)(params + 0x24);
    DWORD c = cwd->Length / 2;
    if (in->RootDirectory != *(HANDLE*)(params + 0x2C) ||
        4 + c + n > ARRAYSIZE(m->full))
      return in;
    DWORD o = 0;
    for (DWORD j = 0; j < 4; j++) m->full[o++] = L"\\??\\"[j];
    for (DWORD j = 0; j < c; j++) m->full[o++] = cwd->Buffer[j];
    for (DWORD j = 0; j < n; j++) m->full[o++] = s[j];
    s = m->full;
    n = o;
  }
  while (i < g_mapLen) {
    DWORD from = i;
    while (g_map[i] != L'\t') i++;
    DWORD fromLen = i - from, to = ++i;
    while (g_map[i] != L'\n') i++;
    DWORD toLen = i - to;
    i++;
    bool prefix = g_map[from + fromLen - 1] == L'\\';
    if (prefix ? n < fromLen : n != fromLen) continue;
    DWORD k = 0;
    while (k < fromLen && Fold(s[k]) == Fold(g_map[from + k])) k++;
    if (k != fromLen || toLen + n - fromLen > ARRAYSIZE(m->text)) continue;
    DWORD o = 0;
    for (DWORD j = 0; j < toLen; j++) m->text[o++] = g_map[to + j];
    for (DWORD j = fromLen; j < n; j++) m->text[o++] = s[j];
    m->name.Buffer = m->text;
    m->name.Length = m->name.MaximumLength = (USHORT)(o * 2);
    m->oa = *in;
    m->oa.ObjectName = &m->name;
    m->oa.RootDirectory = NULL;
    return &m->oa;
  }
  return in;
}

static wchar_t* Put(wchar_t* p, const wchar_t* s, int n = -1) {
  wchar_t* end = g_wide + ARRAYSIZE(g_wide) - 2;
  for (int i = 0; (n < 0 ? s[i] != 0 : i < n) && p < end; i++) *p++ = s[i];
  return p;
}

static wchar_t* Hex(wchar_t* p, DWORD v) {
  for (int s = 28; s >= 0; s -= 4) *p++ = L"0123456789abcdef"[(v >> s) & 15];
  return p;
}

static void Log(const wchar_t* op, DWORD access, DWORD disposition,
                DWORD status, POBJECT_ATTRIBUTES oa, const wchar_t* text,
                POBJECT_ATTRIBUTES used = NULL) {
  DWORD saved = GetLastError();
  AcquireSRWLockExclusive(&g_lock);
  wchar_t* p = Hex(g_wide, GetCurrentProcessId());
  p = Put(p, L"\t");
  p = Put(p, g_exeName);
  p = Put(p, L"\t");
  p = Put(p, op);
  p = Put(p, L"\t");
  p = Hex(p, access);
  p = Put(p, L"\t");
  p = Hex(p, disposition);
  p = Put(p, L"\t");
  p = Hex(p, status);
  p = Put(p, L"\t");
  if (oa && oa->RootDirectory) {
    IO_STATUS_BLOCK io;
    if (g_info && g_info(oa->RootDirectory, &io, g_root, sizeof(g_root),
                         9 /*FileNameInformation*/) >= 0)
      p = Put(p, (wchar_t*)(g_root + 4), *(ULONG*)g_root / 2);
    else
      p = Put(p, L"?");
  }
  p = Put(p, L"\t");
  if (oa && oa->ObjectName)
    p = Put(p, oa->ObjectName->Buffer, oa->ObjectName->Length / 2);
  if (text) p = Put(p, text);
  p = Put(p, L"\t");
  if (used && used != oa)
    p = Put(p, used->ObjectName->Buffer, used->ObjectName->Length / 2);
  *p++ = L'\n';
  int n = WideCharToMultiByte(CP_UTF8, 0, g_wide, (int)(p - g_wide), g_utf8,
                              sizeof(g_utf8), NULL, NULL);
  DWORD done;
  WriteFile(g_log, g_utf8, n, &done, NULL);
  ReleaseSRWLockExclusive(&g_lock);
  SetLastError(saved);
}

static NTSTATUS NTAPI HookCreate(PHANDLE h, ACCESS_MASK a,
                                 POBJECT_ATTRIBUTES oa, PIO_STATUS_BLOCK io,
                                 PLARGE_INTEGER sz, ULONG attr, ULONG share,
                                 ULONG disp, ULONG opt, PVOID ea, ULONG eaLen) {
  Mapped m;
  POBJECT_ATTRIBUTES u = Redirect(oa, &m);
  NTSTATUS s = g_create(h, a, u, io, sz, attr, share, disp, opt, ea, eaLen);
  Log(L"CREATE", a, disp, s, oa, NULL, u);
  return s;
}

static NTSTATUS NTAPI HookOpen(PHANDLE h, ACCESS_MASK a, POBJECT_ATTRIBUTES oa,
                               PIO_STATUS_BLOCK io, ULONG share, ULONG opt) {
  Mapped m;
  POBJECT_ATTRIBUTES u = Redirect(oa, &m);
  NTSTATUS s = g_open(h, a, u, io, share, opt);
  Log(L"OPEN", a, 1, s, oa, NULL, u);
  return s;
}

static NTSTATUS NTAPI HookAttr(POBJECT_ATTRIBUTES oa, PVOID i) {
  Mapped m;
  POBJECT_ATTRIBUTES u = Redirect(oa, &m);
  NTSTATUS s = g_attr(u, i);
  Log(L"STAT", 0, 0, s, oa, NULL, u);
  return s;
}

static NTSTATUS NTAPI HookFullAttr(POBJECT_ATTRIBUTES oa, PVOID i) {
  Mapped m;
  POBJECT_ATTRIBUTES u = Redirect(oa, &m);
  NTSTATUS s = g_fullAttr(u, i);
  Log(L"STAT", 0, 0, s, oa, NULL, u);
  return s;
}

static void Follow(LPPROCESS_INFORMATION pi, DWORD flags, const wchar_t* what) {
  DWORD err = InjectDll(pi->hProcess, g_dll);
  Log(err ? L"INJECTFAIL" : L"SPAWN", pi->dwProcessId, 0, err, NULL, what);
  if (!(flags & CREATE_SUSPENDED)) ResumeThread(pi->hThread);
}

// The real folder this process was started in, set only when RBIT_CWD replaces
// it. A child opens its current folder before it can be hooked, so it has to
// start in a folder that exists; it switches to RBIT_CWD when the hook loads.
static wchar_t g_startW[MAX_PATH];
static char g_startA[MAX_PATH];

static BOOL WINAPI HookProcA(LPCSTR app, LPSTR cmd, LPSECURITY_ATTRIBUTES pa,
                             LPSECURITY_ATTRIBUTES ta, BOOL inh, DWORD f,
                             LPVOID env, LPCSTR cwd, LPSTARTUPINFOA si,
                             LPPROCESS_INFORMATION pi) {
  if (!cwd && g_startA[0]) cwd = g_startA;
  BOOL ok =
      g_procA(app, cmd, pa, ta, inh, f | CREATE_SUSPENDED, env, cwd, si, pi);
  if (ok) Follow(pi, f, L"CreateProcessA");
  return ok;
}

static BOOL WINAPI HookProcW(LPCWSTR app, LPWSTR cmd, LPSECURITY_ATTRIBUTES pa,
                             LPSECURITY_ATTRIBUTES ta, BOOL inh, DWORD f,
                             LPVOID env, LPCWSTR cwd, LPSTARTUPINFOW si,
                             LPPROCESS_INFORMATION pi) {
  if (!cwd && g_startW[0]) cwd = g_startW;
  BOOL ok =
      g_procW(app, cmd, pa, ta, inh, f | CREATE_SUSPENDED, env, cwd, si, pi);
  if (ok) Follow(pi, f, L"CreateProcessW");
  return ok;
}

static BYTE* g_pool;

// Four bytes as a number that reads in memory order when printed in hex.
static DWORD FirstBytes(const BYTE* p) {
  return (DWORD)p[0] << 24 | (DWORD)p[1] << 16 | (DWORD)p[2] << 8 | p[3];
}

// Both supported prologues start with exactly five position-independent bytes,
// the size of `jmp rel32`. A function that cannot be hooked is logged with its
// first eight bytes.
static bool Hook(HMODULE m, const char* name, void* replacement,
                 void** original) {
  BYTE* t = (BYTE*)GetProcAddress(m, name);
  // Follow import thunks (jmp [address]), as when kernel32 only forwards.
  for (int i = 0; t && i < 4 && t[0] == 0xFF && t[1] == 0x25; i++)
    t = **(BYTE***)(t + 2);
  bool syscallStub = t && t[0] == 0xB8;  // mov eax,n
  bool hotpatch = t && t[0] == 0x8B && t[1] == 0xFF && t[2] == 0x55 &&
                  t[3] == 0x8B &&
                  t[4] == 0xEC;  // mov edi,edi; push ebp; mov ebp,esp
  if (!syscallStub && !hotpatch) {
    wchar_t wide[64];
    int n = 0;
    for (; name[n] && n < 63; n++) wide[n] = name[n];
    wide[n] = 0;
    Log(L"NOHOOK", t ? FirstBytes(t) : 0, t ? FirstBytes(t + 4) : 0, 0, NULL,
        wide);
    return false;
  }
  BYTE* tramp = g_pool;
  g_pool += 16;
  for (int i = 0; i < 5; i++) tramp[i] = t[i];
  tramp[5] = 0xE9;
  *(LONG*)(tramp + 6) = (LONG)((t + 5) - (tramp + 10));
  *original = tramp;
  DWORD old;
  if (!VirtualProtect(t, 5, PAGE_EXECUTE_READWRITE, &old)) return false;
  t[0] = 0xE9;
  *(LONG*)(t + 1) = (LONG)((BYTE*)replacement - (t + 5));
  VirtualProtect(t, 5, old, &old);
  FlushInstructionCache(GetCurrentProcess(), t, 5);
  return true;
}

extern "C" BOOL WINAPI DllMain(HINSTANCE self, DWORD reason, LPVOID) {
  if (reason != DLL_PROCESS_ATTACH) return TRUE;
  static wchar_t path[MAX_PATH];
  GetModuleFileNameW(self, g_dll, MAX_PATH);
  GetModuleFileNameW(NULL, g_exe, MAX_PATH);
  for (wchar_t* c = g_exe; *c; c++)
    if (*c == L'\\') g_exeName = c + 1;
  if (!GetEnvironmentVariableW(L"FTRACE_LOG", path, MAX_PATH)) return FALSE;
  g_log =
      CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                  NULL, OPEN_ALWAYS, 0, NULL);
  if (g_log == INVALID_HANDLE_VALUE) return FALSE;
  if (GetEnvironmentVariableW(L"RBIT_MAP", path, MAX_PATH)) {
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, 0, NULL);
    DWORD got = 0;
    if (f == INVALID_HANDLE_VALUE ||
        !ReadFile(f, g_map, sizeof(g_map), &got, NULL) || !got ||
        got == sizeof(g_map) || g_map[got / 2 - 1] != L'\n')
      return FALSE;
    CloseHandle(f);
    g_mapLen = got / 2;
  }
  g_pool = (BYTE*)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE,
                               PAGE_EXECUTE_READWRITE);
  if (!g_pool) return FALSE;
  HMODULE nt = GetModuleHandleW(L"ntdll.dll"),
          k32 = GetModuleHandleW(L"kernel32.dll");
  g_info = (InfoFn)GetProcAddress(nt, "NtQueryInformationFile");
  bool ok = Hook(nt, "NtCreateFile", HookCreate, (void**)&g_create);
  ok = Hook(nt, "NtOpenFile", HookOpen, (void**)&g_open) && ok;
  ok = Hook(nt, "NtQueryAttributesFile", HookAttr, (void**)&g_attr) && ok;
  ok = Hook(nt, "NtQueryFullAttributesFile", HookFullAttr,
            (void**)&g_fullAttr) &&
       ok;
  ok = Hook(k32, "CreateProcessA", HookProcA, (void**)&g_procA) && ok;
  ok = Hook(k32, "CreateProcessW", HookProcW, (void**)&g_procW) && ok;
  if (GetEnvironmentVariableW(L"RBIT_CWD", path, MAX_PATH)) {
    if (GetCurrentDirectoryW(MAX_PATH, g_startW) >= MAX_PATH) g_startW[0] = 0;
    if (GetCurrentDirectoryA(MAX_PATH, g_startA) >= MAX_PATH) g_startA[0] = 0;
    if (!SetCurrentDirectoryW(path))
      Log(L"CWDFAIL", 0, 0, GetLastError(), NULL, path);
  }
  Log(ok ? L"ATTACH" : L"HOOKFAIL", 0, 0, 0, NULL, g_exe);
  return TRUE;  // a partial hook is reported in the log; never unload with
                // patched code live
}
