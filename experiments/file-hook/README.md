# File hook experiment

This checks whether reprobit could stop creating a patched copy of the source for every run, and stop using a mapped
`Z:` drive.

`ftrace.exe` starts a compiler tool with `hook.dll` loaded. The hook redirects file requests: recorded `Z:` paths go to
the normal source folder, to single patched files, or to a private output folder. Child processes are hooked too.
Nothing in reprobit uses this yet.

## Check

`check.py` runs small cases with the real MSVC 4.2 tools, once from real files on a `Z:` drive and once through the
hook. It requires the same exit codes, messages, code, data, relocations and symbols. Timestamps are ignored in the
linked program and debug sections are ignored in objects, because those differ between two normal builds as well.

It also fails if the hook was not active in every program, if a project path had no rule, or if a missing patch goes
unnoticed.

    build.bat
    python check.py --toolchain-root <MSVC 4.2 folder> --work <new folder>

`build.bat` needs Visual C++ with x86 support. The `.github/workflows/file-hook.yml` workflow builds the hook once on
Windows and runs the same binaries natively and under Wine.

## Settings

| Variable | Meaning |
|---|---|
| `RBIT_MAP` | UTF-16 file of `from<TAB>to` lines in NT form (`\??\Z:\...`). First match wins. A rule ending in `\` replaces a prefix; any other rule must match the whole path. |
| `RBIT_CWD` | Current folder to set once the hook is active. |
| `FTRACE_LOG` | Log file, required. One tab-separated line per file request or process start. |

## Known gaps

- Opens relative to a folder handle are redirected only for the current folder.
- Folder listings show the original file's size and time for a patched file.
- Program paths passed to `CreateProcess` are not redirected.
