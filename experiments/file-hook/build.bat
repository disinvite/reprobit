@echo off
rem Build the 32-bit hook.dll and ftrace.exe with the newest installed Visual C++.
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSROOT=%%i"
if not defined VSROOT echo no Visual C++ installation found & exit /b 1
call "%VSROOT%\VC\Auxiliary\Build\vcvarsall.bat" x86 >nul 2>nul || exit /b 1
cd /d "%~dp0"
cl /nologo /W3 /O1 /GS- /LD /Zl /FIintrin.h hook.cpp /link /NODEFAULTLIB /ENTRY:DllMain /OUT:hook.dll kernel32.lib || exit /b 1
cl /nologo /W3 /O1 /MT ftrace.cpp /Fe:ftrace.exe || exit /b 1
