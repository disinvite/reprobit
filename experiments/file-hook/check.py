"""Check that MSVC 4.2 gives the same results through the file hook as from real files.

Each case runs twice with the same command lines and environment:

* normal: a real Z: drive holding a complete copy of the source with the patches applied;
* hooked: no Z: drive; hook.dll redirects Z: paths to the clean source, the patches and a
  private output folder.

Runs on native Windows and under Wine. Needs hook.dll and ftrace.exe (build.bat) beside this file.
"""

from __future__ import annotations

import argparse
import os
import shutil
import struct
import subprocess
import sys
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from reprobit.classic_runtime_environment import _classic_producer_environment, _host_environment
from reprobit.toolchains import ClassicMSVCToolchain

HERE = Path(__file__).resolve().parent
WINDOWS = os.name == "nt"
HOST_DRIVE = "U:"  # Wine only: the drive letter that shows the Linux root to both prefixes
SRC, BUILD, TOOLS = r"Z:\project\src", r"Z:\project\build", r"Z:\project\MSVC420"
TEMP = r"Z:\Users\reprobit\AppData\Local\Temp"
OVERRIDES = {"WINEDLLOVERRIDES": "msvcrt40=n;msvcrt20=n", "WINEDEBUG": "-all"}

CLEAN = {
    "main.cpp": """#include <windows.h>
#include "shared.h"
int helper(int);
int main() { return helper(SHARED_VALUE) + lstrlenA("text"); }
""",
    "helper.cpp": "int helper(int p_value) { return p_value * 3; }\n",
    "inc/shared.h": "#define SHARED_VALUE 5\n",
    "prog.rc": '#include "shared.h"\n1 RCDATA BEGIN SHARED_VALUE END\n',
}
COMPILE = ("/nologo", "/c", "/W3", "/GX", "/O2", "/Zi", "/D", "WIN32", rf"/I{SRC}\inc")

Step = tuple[str, tuple[str, ...]]


def compile_step(name: str, *, source: str | None = None, extra: tuple[str, ...] = ()) -> Step:
    outputs = (rf"/Fo{BUILD}\{name}.obj", rf"/Fd{BUILD}\{name}.pdb")
    return "CL.EXE", (*COMPILE, *extra, *outputs, source or rf"{SRC}\{name}.cpp")


@dataclass(frozen=True)
class Case:
    steps: tuple[Step, ...]
    outputs: tuple[str, ...] = ("main.obj",)
    patches: Mapping[str, str] = field(default_factory=dict)  # below the source root
    private: Mapping[str, str] = field(default_factory=dict)  # written to the output folder first
    mirror: bool = False  # the patched source is also visible below BUILD\mirror
    fails: bool = False


CASES = {
    "clean source": Case((compile_step("main"),)),
    "changed source": Case(
        (compile_step("main"),),
        patches={"main.cpp": CLEAN["main.cpp"].replace("+ lstrlenA", "* lstrlenA")},
    ),
    "changed header": Case(
        (compile_step("main"),), patches={"inc/shared.h": "#define SHARED_VALUE 77\n"}
    ),
    "file that only exists as a patch": Case(
        (compile_step("generated"),),
        ("generated.obj",),
        patches={"generated.cpp": '#include "shared.h"\nint generated = SHARED_VALUE;\n'},
    ),
    # Win32 opens anything below the current folder relative to that folder's handle.
    "private header below the current folder": Case(
        (compile_step("main", source="s.cpp", extra=(rf"/I{BUILD}\private",)),),
        private={
            "s.cpp": '#include "own.h"\nint own() { return OWN_VALUE; }\n',
            "private/own.h": "#define OWN_VALUE 9\n",
        },
    ),
    "source mirror below the current folder": Case(
        (
            compile_step(
                "main",
                source="s.cpp",
                extra=("/X", rf"/I{BUILD}\mirror\inc"),
            ),
        ),
        patches={"inc/shared.h": "#define SHARED_VALUE 31\n"},
        private={"s.cpp": '#include "mirror/inc/shared.h"\nint value = SHARED_VALUE;\n'},
        mirror=True,
    ),
    "compile error": Case(
        (compile_step("main"),), (), patches={"main.cpp": "int main( {\n"}, fails=True
    ),
    "resource, library and link": Case(
        (
            compile_step("main"),
            compile_step("helper"),
            ("RC.EXE", ("/i", rf"{SRC}\inc", "/fo", rf"{BUILD}\prog.res", rf"{SRC}\prog.rc")),
            ("LIB.EXE", ("/nologo", rf"/out:{BUILD}\helper.lib", rf"{BUILD}\helper.obj")),
            (
                "LINK.EXE",
                (
                    "/nologo",
                    "/incremental:no",
                    "/subsystem:console",
                    rf"/out:{BUILD}\prog.exe",
                    rf"{BUILD}\main.obj",
                    rf"{BUILD}\prog.res",
                    rf"{BUILD}\helper.lib",
                    "kernel32.lib",
                ),
            ),
        ),
        ("main.obj", "helper.obj", "prog.res", "prog.exe"),
        patches={"inc/shared.h": "#define SHARED_VALUE 1234\n"},
    ),
}
PROGRAMS = {"CL.EXE": {"cl.exe", "c1xx.exe", "c2.exe"}, "LINK.EXE": {"link.exe", "cvtres.exe"}}

Result = tuple[int, bytes]


def write(root: Path, files: Mapping[str, str]) -> None:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.replace("\n", "\r\n").encode("ascii"))


def host(path: Path) -> str:
    """Spell a host path the way a Windows program sees it."""

    return str(path) if WINDOWS else HOST_DRIVE + str(path).replace("/", "\\")


def image_without_timestamps(data: bytes) -> bytes:
    """Zero the link time in the PE header and in every resource directory."""

    image = bytearray(data)
    pe = struct.unpack_from("<I", data, 60)[0]
    image[pe + 8 : pe + 12] = bytes(4)
    first = pe + 24 + struct.unpack_from("<H", data, pe + 20)[0]
    for at in range(first, first + 40 * struct.unpack_from("<H", data, pe + 6)[0], 40):
        if data[at : at + 8].rstrip(b"\0") != b".rsrc":
            continue
        base = struct.unpack_from("<I", data, at + 20)[0]
        pending = [0]
        while pending:
            directory = base + pending.pop()
            image[directory + 4 : directory + 8] = bytes(4)
            entries = sum(struct.unpack_from("<HH", data, directory + 12))
            for index in range(entries):
                child = struct.unpack_from("<I", data, directory + 16 + 8 * index + 4)[0]
                if child & 0x80000000:
                    pending.append(child & 0x7FFFFFFF)
    return bytes(image)


def significant(data: bytes) -> object:
    """Drop only what differs between two normal builds: timestamps and debug sections."""

    if data[:2] == b"MZ":
        return image_without_timestamps(data)
    if data[:2] != b"\x4c\x01":
        return data
    count = struct.unpack_from("<H", data, 2)[0]
    symbols = struct.unpack_from("<I", data, 8)[0]
    sections = []
    for index in range(count):
        at = 20 + 40 * index
        name = data[at : at + 8].rstrip(b"\0")
        size, raw, relocations, _, relocation_count = struct.unpack_from("<IIIIH", data, at + 16)
        if not name.startswith(b".debug"):
            body = data[raw : raw + size] if raw else b""
            table = data[relocations : relocations + 10 * relocation_count]
            sections.append((name, size, body, table, data[at + 36 : at + 40]))
    return sections, data[symbols:]


class Runner:
    def __init__(self, toolchain: Path, work: Path) -> None:
        self.toolchain, self.work = toolchain, work
        self.clean, self.drive = work / "clean", work / "drive"
        write(self.clean, CLEAN)
        (work / "xdg").mkdir(mode=0o700)
        for seat in (SRC, BUILD, TEMP):
            self.seat(seat).mkdir(parents=True)
        for name in ("bin", "include", "lib"):
            shutil.copytree(toolchain / name, self.seat(TOOLS) / name)
        # The spelling of INCLUDE can change section order, so both sides use reprobit's own.
        self.environment = _classic_producer_environment(
            ClassicMSVCToolchain("msvc_4_2", toolchain, logical_root=TOOLS), temp_directory=TEMP
        )

    def seat(self, logical: str) -> Path:
        return self.drive.joinpath(*logical[3:].split("\\"))

    def wine_environment(self, prefix: str) -> dict[str, str]:
        result = {**_host_environment(()), "PATH": os.environ["PATH"], "HOME": str(self.work)}
        result.update({k: v for k, v in self.environment.items() if k != "PATH"})
        return {
            **result,
            **OVERRIDES,
            "WINEPATH": self.environment["PATH"],
            "WINEPREFIX": str(self.work / prefix),
            "XDG_RUNTIME_DIR": str(self.work / "xdg"),  # Wine complains at random without it
        }

    def make_prefix(self, prefix: str, z_drive: Path | None) -> None:
        environment = self.wine_environment(prefix)
        # No menu entries, and no prompts to install Mono or Gecko, while the prefix is created.
        environment["WINEDLLOVERRIDES"] += ";winemenubuilder.exe=d;mscoree=;mshtml="
        subprocess.run(["wine", "wineboot", "--init"], env=environment, check=True, timeout=300)
        for name in ("TEMP", "TMP"):
            entry = [r"HKCU\Environment", "/v", name, "/t", "REG_SZ", "/d", TEMP, "/f"]
            subprocess.run(["wine", "reg", "add", *entry], env=environment, check=True, timeout=120)
        devices = self.work / prefix / "dosdevices"
        (devices / "u:").symlink_to("/")
        (devices / "z:").unlink(missing_ok=True)
        if z_drive is not None:
            (devices / "z:").symlink_to(z_drive)
        subprocess.run(["wineserver", "-w"], env=environment, check=True, timeout=120)

    def normal(self, case: Case, start: Callable[[list[str]], Result]) -> list[Result]:
        for seat in (SRC, BUILD):
            shutil.rmtree(self.seat(seat))
            self.seat(seat).mkdir()
        write(self.seat(SRC), {**CLEAN, **case.patches})
        write(self.seat(BUILD), case.private)
        if case.mirror:
            shutil.copytree(self.seat(SRC), self.seat(BUILD) / "mirror")
        return self.run(case, lambda tool, args: start([rf"{TOOLS}\bin\{tool}", *args]))

    def run(self, case: Case, start: Callable[[str, tuple[str, ...]], Result]) -> list[Result]:
        results = []
        for tool, arguments in case.steps:
            results.append(start(tool, arguments))
            if results[-1][0]:
                break
        return results

    def hooked(
        self, name: str, case: Case, *, use_patches: bool = True
    ) -> tuple[Path, list[Result]]:
        root = self.work / "hooked" / "".join(c if c.isalnum() else "-" for c in name)
        build, patches, temporary = root / "build", root / "patches", root / "temp"
        for path in (build, patches, temporary):
            path.mkdir(parents=True)
        write(build, case.private)
        write(patches, case.patches)
        roots = [SRC, *([rf"{BUILD}\mirror"] if case.mirror else [])]
        rules = [
            (rf"{seat}\{file}".replace("/", "\\"), host(patches / file))
            for seat in roots
            for file in (case.patches if use_patches else ())
        ]
        rules += [(seat + "\\", host(self.clean) + "\\") for seat in reversed(roots)]
        rules += [(BUILD + "\\", host(build) + "\\"), (TOOLS + "\\", host(self.toolchain) + "\\")]
        rules.append((TEMP + "\\", host(temporary) + "\\"))
        text = "".join(f"\\??\\{a}\t\\??\\{b}\n" for a, b in rules)
        (root / "map").write_bytes(text.encode("utf-16-le"))
        if WINDOWS:
            environment = {**_host_environment(()), **self.environment}
            environment["PATH"] += ";" + _host_environment(())["PATH"]
        else:
            environment = self.wine_environment("prefix-hooked")
        environment["RBIT_MAP"] = host(root / "map")
        environment["RBIT_CWD"] = BUILD + "\\"

        def start(tool: str, arguments: tuple[str, ...]) -> Result:
            environment["FTRACE_LOG"] = host(root / f"{tool}.log")
            command = [host(HERE / "ftrace.exe"), host(self.toolchain / "bin" / tool), *arguments]
            done = subprocess.run(
                command if WINDOWS else ["wine", *command],
                env=environment,
                cwd=build,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=180,
            )
            return done.returncode, done.stdout

        return root, self.run(case, start)


def log_problems(root: Path, case: Case) -> list[str]:
    """The hook must have been active in every program, with a rule for every project path."""

    problems = []
    for tool in dict.fromkeys(tool for tool, _ in case.steps):
        path = root / f"{tool}.log"
        if not path.is_file():
            problems.append(f"{tool}: no hook log")
            continue
        rows = [line.split("\t") for line in path.read_text("utf-8").splitlines()]
        for row in rows:
            if "FAIL" in row[2] or row[2] == "NOHOOK":
                problems.append(f"{tool}: {' '.join(row[1:8])}")
            seen = row[7].casefold() if row[2] in {"CREATE", "OPEN", "STAT"} else ""
            if not row[8] and any(
                seen.startswith(f"\\??\\{seat}\\".casefold()) for seat in (SRC, BUILD, TOOLS, TEMP)
            ):
                problems.append(f"{tool}: no rule for {row[7]}")
        attached = {row[1].casefold() for row in rows if row[2] == "ATTACH"}
        expected = PROGRAMS.get(tool, {tool.casefold()})
        if case.fails:
            expected = expected - {"c2.exe"}
        if not expected <= attached:
            problems.append(f"{tool}: hook not active in {sorted(expected - attached)}")
    return problems


def differences(
    case: Case, normal: Path, hooked: Path, a: list[Result], b: list[Result]
) -> list[str]:
    found = []
    if [code for code, _ in a] != [code for code, _ in b]:
        found.append(f"exit codes {[code for code, _ in a]} / {[code for code, _ in b]}")
    if [text.replace(b"\r", b"") for _, text in a] != [text.replace(b"\r", b"") for _, text in b]:
        found.append(f"messages {a!r} / {b!r}"[:1500])
    for name in case.outputs:
        x, y = normal / name, hooked / name
        if not x.is_file() or not y.is_file():
            found.append(f"{name} missing: normal {not x.is_file()}, hooked {not y.is_file()}")
        elif significant(x.read_bytes()) != significant(y.read_bytes()):
            found.append(f"{name} differs")
    return found


def run_normal(runner: Runner) -> dict[str, tuple[Path, list[Result]]]:
    """Run every case from real files, one at a time because all use the same Z: folders."""

    def all_cases(start: Callable[[list[str]], Result]) -> dict[str, tuple[Path, list[Result]]]:
        results = {}
        for index, (name, case) in enumerate(CASES.items()):
            result = runner.normal(case, start)
            kept = runner.work / "normal" / str(index)
            shutil.copytree(runner.seat(BUILD), kept)
            results[name] = (kept, result)
        return results

    if not WINDOWS:
        runner.make_prefix("prefix-normal", runner.drive)
        environment = runner.wine_environment("prefix-normal")

        def wine(command: list[str]) -> Result:
            done = subprocess.run(
                ["wine", *command],
                env=environment,
                cwd=runner.seat(BUILD),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=180,
            )
            return done.returncode, done.stdout

        return all_cases(wine)

    from reprobit.native_device_map import NativeDeviceMapLease
    from reprobit.process import CommandFailed, CommandSpec, ProcessSupervisor

    environment = {**_host_environment(()), **runner.environment}
    environment["PATH"] += ";" + _host_environment(())["PATH"]
    with ProcessSupervisor() as supervisor, NativeDeviceMapLease(runner.drive, "Z") as lease:

        def native(command: list[str]) -> Result:
            spec = CommandSpec.create(command, cwd=Path(BUILD), environment=environment)
            try:
                done = supervisor.run(spec, windows_lineage_planner=lease)
            except CommandFailed as error:
                done = error.result
            return done.returncode, done.output

        return all_cases(native)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--toolchain-root", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True, help="a folder that does not exist yet")
    options = parser.parse_args()
    options.work.mkdir(parents=True)
    runner = Runner(options.toolchain_root.resolve(strict=True), options.work.resolve())
    normal = run_normal(runner)
    print(f"normal builds: {len(normal)} cases done", flush=True)

    if not WINDOWS:
        runner.make_prefix("prefix-hooked", None)
    with ThreadPoolExecutor(4) as pool:  # concurrent jobs share every logical file name
        futures = {name: pool.submit(runner.hooked, name, case) for name, case in CASES.items()}
        hooked = {name: future.result() for name, future in futures.items()}
    if not WINDOWS and os.path.lexists(options.work.resolve() / "prefix-hooked/dosdevices/z:"):
        raise SystemExit("a Z: drive appeared in the hooked prefix")

    failed = 0

    def report(name: str, problems: list[str]) -> None:
        nonlocal failed
        failed += bool(problems)
        print("FAIL" if problems else "ok  ", name, flush=True)
        for problem in problems[:12]:
            print("      ", problem, flush=True)

    for name, case in CASES.items():
        expected, a = normal[name]
        root, b = hooked[name]
        problems = differences(case, expected, root / "build", a, b) + log_problems(root, case)
        if bool(a[-1][0]) != case.fails:
            problems.insert(0, f"the normal build itself gave an unexpected result: {a!r}"[:1500])
        report(name, problems)

    # These must differ. If they do not, the comparison above proves nothing.
    name = "changed header"
    root, b = runner.hooked("control", CASES[name], use_patches=False)
    problems = differences(CASES[name], normal[name][0], root / "build", normal[name][1], b)
    caught = problems == ["main.obj differs"]
    report("control: a missing patch is noticed", [] if caught else [f"got {problems}"])
    if (runner.clean / "generated.cpp").exists() or {
        p.relative_to(runner.clean).as_posix() for p in runner.clean.rglob("*") if p.is_file()
    } != set(CLEAN):
        report("clean source untouched", ["files were added or removed"])
    print(f"{failed} failed" if failed else "all passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
