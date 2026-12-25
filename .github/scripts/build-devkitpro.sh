#!/bin/sh
set -eu
BUILD_TIMEOUT_SECONDS=${BUILD_TIMEOUT_SECONDS:-1800}
CROSS_BUILD_DIR=${CMAKE_CROSS_BUILD_DIR:-build-switch}
CROSS_INSTALL_PREFIX=${CMAKE_CROSS_INSTALL_PREFIX:-"$CROSS_BUILD_DIR/install"}
CROSS_BUILD_TYPE=${CMAKE_CROSS_BUILD_TYPE:-Release}
CMAKE_PARALLEL_LEVEL=${CMAKE_BUILD_PARALLEL_LEVEL:-2}
TEST_BUILD_DIR=${SWITCH_TEST_BUILD_DIR:-build-switch-tests}

run_with_timeout() {
  limit=$1; label=$2; shift 2
  echo "== START: $label (timeout ${limit}s) =="
  if timeout --signal=TERM --kill-after=5s "${limit}s" "$@"; then status=0; else status=$?; fi
  echo "== END: $label (exit $status) =="
  return "$status"
}

: "${DEVKITPRO:?DEVKITPRO must point to the devkitPro installation}"
DEVKITA64="$DEVKITPRO/devkitA64"
LIBNX="$DEVKITPRO/libnx"
CC="$DEVKITA64/bin/aarch64-none-elf-gcc"
AR="$DEVKITA64/bin/aarch64-none-elf-ar"
RANLIB="$DEVKITA64/bin/aarch64-none-elf-ranlib"
for tool in "$CC" "$AR" "$RANLIB"; do
  test -x "$tool" || { echo "Required Switch tool not found: $tool" >&2; exit 1; }
done
test -d "$LIBNX/include" || { echo "libnx headers not found: $LIBNX/include" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "Python 3 is required to enumerate CTest targets" >&2; exit 1; }

SWITCH_CFLAGS="-Wno-pedantic -D__SWITCH__ -D_DEFAULT_SOURCE=1 -I$LIBNX/include -march=armv8-a -mtune=cortex-a57 -mtp=soft -fPIE"
echo "== devkitPro Switch CMake cross-build =="
echo "== Compiler: $CC =="
echo "== Build directory: $CROSS_BUILD_DIR =="

mkdir -p "$CROSS_BUILD_DIR/.cmake/api/v1/query"
: > "$CROSS_BUILD_DIR/.cmake/api/v1/query/codemodel-v2"
run_with_timeout "$BUILD_TIMEOUT_SECONDS" "CMake configure $CROSS_BUILD_DIR" cmake -S . -B "$CROSS_BUILD_DIR" -G "Unix Makefiles" \
  -DCMAKE_SYSTEM_NAME=Generic -DCMAKE_SYSTEM_PROCESSOR=aarch64 \
  -DCMAKE_C_COMPILER="$CC" -DCMAKE_AR="$AR" -DCMAKE_RANLIB="$RANLIB" \
  -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY -DCMAKE_C_FLAGS_INIT="$SWITCH_CFLAGS" \
  -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DCMAKE_BUILD_TYPE="$CROSS_BUILD_TYPE" \
  -DCMAKE_INSTALL_PREFIX="$CROSS_INSTALL_PREFIX" \
  -Dsctp_build_shared_lib=OFF -Dsctp_build_programs=ON -Dsctp_build_fuzzer=OFF \
  -Dsctp_werror=OFF -Dsctp_pedantic=OFF -Dsctp_debug=OFF -Dsctp_inet=ON -Dsctp_inet6=OFF \
  -DSCTP_USE_MBEDTLS_SHA1=OFF

run_with_timeout "$BUILD_TIMEOUT_SECONDS" "CMake build $CROSS_BUILD_DIR" cmake --build "$CROSS_BUILD_DIR" --target usrsctp --parallel "$CMAKE_PARALLEL_LEVEL" --verbose
run_with_timeout "$BUILD_TIMEOUT_SECONDS" "CMake install $CROSS_BUILD_DIR" cmake --install "$CROSS_BUILD_DIR"
test -s "$CROSS_INSTALL_PREFIX/lib/libusrsctp.a"
test -f "$CROSS_INSTALL_PREFIX/include/usrsctp.h"
echo "== Cross-compiled library installed =="
ls -lh "$CROSS_INSTALL_PREFIX/lib/libusrsctp.a"

python3 - "$CROSS_BUILD_DIR" "$TEST_BUILD_DIR" "$CC" "$DEVKITPRO" "$CROSS_INSTALL_PREFIX" <<'PYTHON'
import json, re, shlex, subprocess, sys
from pathlib import Path

build_dir, test_dir = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
compiler, devkitpro, install = sys.argv[3], Path(sys.argv[4]).resolve(), Path(sys.argv[5]).resolve()
source_root, libnx = Path.cwd().resolve(), Path(sys.argv[4]).resolve() / "libnx"

def fail(message):
    raise SystemExit(f"::error::{message}")

try:
    tests = json.loads(subprocess.check_output(
        ["ctest", "--test-dir", str(build_dir), "--show-only=json-v1"], text=True
    )).get("tests", [])
except (OSError, subprocess.CalledProcessError, json.JSONDecodeError) as error:
    fail(f"Could not enumerate CTest registrations: {error}")
if not tests:
    fail("CTest did not register any tests")

# CTest omits the command field for some cross-compiled target commands.
# Recover the generated command and arguments from CTestTestfile.cmake.
registered_commands = {}
for test_file in build_dir.rglob("CTestTestfile.cmake"):
    for line in test_file.read_text().splitlines():
        line = line.strip()
        if not line.startswith("add_test(") or not line.endswith(")"):
            continue
        try:
            fields = shlex.split(line[len("add_test("):-1])
        except ValueError:
            continue
        if len(fields) >= 2:
            registered_commands[fields[0]] = fields[1:]


reply_dir = build_dir / ".cmake/api/v1/reply"
indexes = sorted(reply_dir.glob("index-*.json"), key=lambda p: p.stat().st_mtime)
if not indexes:
    fail("CMake File API did not return a codemodel index")
index = json.loads(indexes[-1].read_text())
ref = index.get("reply", {}).get("codemodel-v2")
if not ref:
    fail("CMake File API response has no codemodel-v2")
model = json.loads((reply_dir / ref["jsonFile"]).read_text())
targets = {}
for target_ref in model["configurations"][0].get("targets", []):
    target = json.loads((reply_dir / target_ref["jsonFile"]).read_text())
    if target.get("type") == "EXECUTABLE":
        targets[target["name"]] = target

def source_for(target):
    found = []
    for source in target.get("sources", []):
        path = Path(source["path"])
        if not path.is_absolute():
            path = source_root / path
        if path.suffix == ".c" and path.name != "programs_helper.c":
            found.append((path.resolve(), source.get("compileGroupIndex")))
    if len(found) != 1:
        fail(f"Expected one C test source for {target['name']}, found {len(found)}")
    return found[0]

def flags_for(target, group_index):
    groups = target.get("compileGroups", [])
    if group_index is None or group_index >= len(groups):
        fail(f"No compile group found for target {target['name']}")
    group, flags = groups[group_index], []
    flags.extend("-D" + item["define"] for item in group.get("defines", []))
    for item in group.get("includes", []):
        flags.extend(["-I", item["path"]])
    for item in group.get("compileCommandFragments", []):
        flags.extend(shlex.split(item["fragment"]))
    return flags

test_dir.mkdir(parents=True, exist_ok=True)
apps = test_dir / "apps"
apps.mkdir(parents=True, exist_ok=True)
with (test_dir / "manifest.tsv").open("w") as manifest:
    for test in tests:
        name = test["name"]
        command = test.get("command") or registered_commands.get(name, [])
        if not command:
            fail(f"Could not resolve the generated CTest command for {name}")
        executable = Path(command[0]).name
        target = targets.get(executable)
        if target is None:
            fail(f"CTest test {name} refers to missing executable target {executable}")
        source, group_index = source_for(target)
        if not source.is_file():
            fail(f"Missing test source for {name}: {source}")
        no_args_main = bool(re.search(r"\bmain\s*\(\s*void\s*\)", source.read_text(errors="replace")))
        argv = [name] + command[1:]
        obj = test_dir / ("obj-" + name)
        obj.mkdir(parents=True, exist_ok=True)
        test_obj, helper_obj = obj / "test.o", obj / "programs_helper.o"
        entry_src, entry_obj = obj / "entry.c", obj / "entry.o"
        elf, nro = obj / (name + ".elf"), apps / (name + ".nro")
        cflags = [
            "-O2", "-Wall", "-D__SWITCH__", "-D_DEFAULT_SOURCE=1", "-include", "arpa/inet.h",
            "-march=armv8-a", "-mtune=cortex-a57", "-mtp=soft", "-fPIE",
            "-I" + str(libnx / "include"), "-I" + str(install / "include"),
            "-I" + str(source_root / "programs"), "-I" + str(source_root / "usrsctplib"),
        ] + flags_for(target, group_index) + ["-Wno-pedantic"]
        subprocess.run([compiler, *cflags, "-Dmain=usrsctp_test_main", "-c", str(source), "-o", str(test_obj)], check=True)
        subprocess.run([compiler, *cflags, "-c", str(source_root / "programs/programs_helper.c"), "-o", str(helper_obj)], check=True)
        objects = [str(test_obj), str(entry_obj), str(helper_obj)]
        stdio_source = source_root / "programs/stdio_switch.c"
        if stdio_source.is_file():
            stdio_obj = obj / "stdio_switch.o"
            subprocess.run([compiler, *cflags, "-c", str(stdio_source), "-o", str(stdio_obj)], check=True)
            objects.append(str(stdio_obj))
        if no_args_main:
            entry = "#include <stddef.h>\nextern int usrsctp_test_main(void);\nint main(void) { return usrsctp_test_main(); }\n"
        else:
            entry_lines = ["#include <stddef.h>\n", "extern int usrsctp_test_main(int, char **);\n"]
            socket_init = name in ("ekr_loop", "ekr_loop_upcall")
            if socket_init:
                entry_lines += ["#include <stdlib.h>\n", "#include <switch.h>\n",
                    "int main(void) { Result rc = socketInitializeDefault(); if (R_FAILED(rc)) return EXIT_FAILURE; "]
            else:
                entry_lines.append("int main(void) { ")
            entry_lines.append("char *argv[] = {" + ", ".join(json.dumps(arg) for arg in argv) + ", NULL}; ")
            entry_lines.append(f"int result = usrsctp_test_main({len(argv)}, argv); ")
            if socket_init:
                entry_lines.append("socketExit(); ")
            entry_lines.append("return result; }\n")
            entry = "".join(entry_lines)
        entry_src.write_text(entry)
        subprocess.run([compiler, *cflags, "-c", str(entry_src), "-o", str(entry_obj)], check=True)
        subprocess.run([
            compiler, f"-specs={devkitpro / 'libnx/switch.specs'}",
            "-march=armv8-a", "-mtune=cortex-a57", "-mtp=soft", "-fPIE",
            "-o", str(elf), *objects,
            *(["-Wl,--wrap=printf", "-Wl,--wrap=fprintf", "-Wl,--wrap=perror"] if stdio_source.is_file() else []),
            "-L" + str(install / "lib"), "-L" + str(libnx / "lib"),
            "-lusrsctp", "-lpthread", "-lnx",
        ], check=True)
        nacp = obj / (name + ".nacp")
        subprocess.run(["nacptool", "--create", name, "usrsctp", "0.1.0", str(nacp)], check=True)
        subprocess.run(["elf2nro", str(elf), str(nro), "--nacp=" + str(nacp)], check=True)
        properties = {item["name"]: item.get("value") for item in test.get("properties", [])}
        timeout = properties.get("TIMEOUT", 120)
        try:
            duration = max(1000, int(float(timeout) * 1000))
        except (TypeError, ValueError):
            duration = 120000
        manifest.write(f"{name}\t{duration}\n")
        print(f"Built {name} from {source.relative_to(source_root)} ({duration} ms)")
print(f"== Built {len(tests)} registered CTest applications ==")
PYTHON

echo "== Switch test manifest =="
cat "$TEST_BUILD_DIR/manifest.tsv"
