"""Opt-in observation of one final Rust/MSVC link invocation on hosted Windows.

Raw argv, response files, executable paths and native diagnostics are not output.
Observed direct archive inputs are not an exhaustive MSVC library-resolution set.
"""
import hashlib
from contextlib import contextmanager
import ctypes
import json
import os
from pathlib import Path, PureWindowsPath
import re
import runpy
import subprocess
import sys
import stat
import uuid
import time

HERE = Path(__file__).resolve().parent
W = runpy.run_path(str(HERE / "project-windows-desktop-link-witness.py"))
need = W["need"]
CAP = 16 * 1024**2
HASH_CAP = 4 * 1024**3
ARG_CAP = 16000
HEX = re.compile(r"[0-9a-f]{64}\Z")


def body(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def path_under(root, name):
    # Do not even inspect names outside the lexical owned tree. The existing
    # path checker subsequently verifies actual root identity and no reparse.
    candidate = Path(name)
    if not candidate.is_absolute() or ".." in candidate.parts:
        return None
    try:
        candidate.relative_to(root)
    except ValueError:
        return None
    return W["held_path"](root, candidate)


def response_tokens(raw):
    # The hash is authoritative; this tokenizer recognizes the common Rust
    # Windows response encoding only. It is not MSVC's full response grammar.
    try:
        if raw.startswith(b"\xff\xfe"):
            value = raw[2:].decode("utf-16-le")
        elif raw.startswith(b"\xfe\xff"):
            return None
        else:
            value = raw.decode("utf-8-sig")
    except UnicodeError:
        return None
    if "\0" in value or len(value) > CAP:
        return None
    # Rust's response generator writes each escaped argument on its own line.
    # Only recognize direct literal single tokens; do not infer nested quoting,
    # backslash escape semantics, or split arbitrary multi-token lines.
    items = []
    for line in value.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith('"') and line.endswith('"') and '"' not in line[1:-1]:
            items.append(line[1:-1])
        elif not any(c.isspace() for c in line) and '"' not in line:
            items.append(line)
        else:
            return None
        if len(items) > ARG_CAP:
            return None
    return items


def unresolved_archive_row(ordinal, arg, role):
    """Public metadata only. No arbitrary external file/path is read or exposed."""
    value = arg.split(":", 1)[1] if role in ("defaultlib", "nodefaultlib", "wholearchive", "libpath") and ":" in arg else arg
    # Bare public-style archive names only. Outside/relative-directory operands
    # retain their role and ordinal but suppress their path and basename.
    path = PureWindowsPath(value)
    plain = bool(value) and path.name == value and not any(c in value for c in "/\\:")
    form = "bare" if plain else ("absolute" if path.is_absolute() else "relative_or_directive")
    basename = value.lower() if plain and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}(?:\.lib|\.rlib)?", value) and role != "libpath" else None
    return {"ordinal": ordinal, "role": role, "pathForm": form, "basename": basename,
            "resolutionVerified": False}


def note_unresolved(result, ordinal, arg, role):
    rows = result["unresolvedArchiveArgumentRows"]
    need(len(rows) < 1024, "Unresolved archive projection bound")
    rows.append(unresolved_archive_row(ordinal, arg, role))
    result["unresolvedArchiveArguments"] += 1


def validate_unresolved_projection(result):
    rows = result["unresolvedArchiveArgumentRows"]
    need(type(rows) is list and len(rows) <= 1024 and
         type(result["unresolvedArchiveArguments"]) is int and result["unresolvedArchiveArguments"] == len(rows),
         "Unresolved count mismatch")
    last = -1
    for row in rows:
        need(type(row) is dict and set(row) == {"ordinal", "role", "pathForm", "basename", "resolutionVerified"},
             "Unresolved projection schema")
        ordinal = row["ordinal"]
        need(type(ordinal) is int and last < ordinal < ARG_CAP and row["role"] in
             ("defaultlib", "nodefaultlib", "wholearchive", "libpath", "unresolved_operand") and
             row["pathForm"] in ("bare", "absolute", "relative_or_directive") and
             row["resolutionVerified"] is False, "Unresolved projection identity")
        name = row["basename"]
        need(name is None or (row["pathForm"] == "bare" and row["role"] != "libpath" and
             type(name) is str and name == name.lower() and re.fullmatch(r"[a-z0-9][a-z0-9_.+-]{0,127}(?:\.lib|\.rlib)?", name)),
             "Unresolved basename projection")
        last = ordinal


def inspect_arguments(args, scratch, target):
    need(type(args) is list and 0 < len(args) <= ARG_CAP and all(type(a) is str for a in args),
         "Final linker argument bounds")
    encoded = body(args)
    need(len(encoded) <= CAP, "Final linker argument byte bound")
    result = {"argumentCount": len(args), "argumentEncoding": "ordered-json-string-list-v1",
              "argumentSha256": sha(encoded), "responseFiles": [], "directArchiveInputs": [],
              "unresolvedArchiveArguments": 0, "unresolvedArchiveArgumentRows": [], "unparsedResponseFiles": 0,
              "archiveListComplete": False, "librarySearchResolved": False}
    observed = []
    expanded = []
    total = 0
    deadline = time.monotonic() + 180
    for arg in args:
        if arg.startswith("@"):
            path = path_under(scratch, arg[1:])
            need(path is not None, "Response is not inside owned scratch")
            row = W["file_hash"](scratch, path, CAP, deadline)
            total += row["bytes"]
            need(total <= CAP and len(result["responseFiles"]) < 32, "Response aggregate bound")
            with path.open("rb") as stream:
                raw = stream.read(row["bytes"] + 1)
            need(len(raw) == row["bytes"] and sha(raw) == row["sha256"], "Response changed")
            tokens = response_tokens(raw)
            row["tokenizationRecognized"] = tokens is not None
            result["responseFiles"].append(row)
            observed.append((scratch, path, row))
            if tokens is None:
                result["unparsedResponseFiles"] += 1
            else:
                expanded.extend(tokens)
                need(len(expanded) <= ARG_CAP, "Expanded response argument bound")
        else:
            expanded.append(arg)
            need(len(expanded) <= ARG_CAP, "Expanded argument bound")
    seen = set()
    for ordinal, arg in enumerate(expanded):
        if arg.startswith("@"):
            result["unparsedResponseFiles"] += 1
            continue
        # A /DEFAULTLIB directive has library search semantics, not a direct
        # archive operand. Keep it unresolved even if its value is a path.
        upper = arg.upper()
        directive = next((role for role in ("defaultlib", "nodefaultlib", "wholearchive")
                          if upper in ("/" + role.upper(), "-" + role.upper()) or
                          upper.startswith(("/" + role.upper() + ":", "-" + role.upper() + ":"))), None)
        if directive is not None:
            note_unresolved(result, ordinal, arg, directive)
            continue
        # /LIBPATH is search configuration, never a direct archive. Record
        # every occurrence (directories normally have no archive suffix)
        # without reading or disclosing the path or resolving any library.
        if upper in ("/LIBPATH", "-LIBPATH") or upper.startswith(("/LIBPATH:", "-LIBPATH:")):
            note_unresolved(result, ordinal, arg, "libpath")
            continue
        path = Path(arg)
        if path.suffix.lower() not in (".lib", ".rlib"):
            continue
        actual = path_under(target, arg)
        if actual is None:
            note_unresolved(result, ordinal, arg, "unresolved_operand")
            continue
        ident = W["path_identity"](actual.lstat())
        if ident in seen:
            continue
        seen.add(ident)
        need(total + actual.stat().st_size <= HASH_CAP, "Archive observation aggregate bound")
        row = W["file_hash"](target, actual, 512 * 1024**2, deadline, ident)
        total += row["bytes"]
        need(total <= HASH_CAP and len(seen) <= 1024, "Archive observation aggregate bound")
        # Only a bounded public-style basename and exact ordinal, never paths.
        need(W["ARCHIVE"].fullmatch(actual.name), "Archive basename outside projection")
        result["directArchiveInputs"].append({"ordinal": ordinal, "basename": actual.name.lower(), **row})
        observed.append((target, actual, row))
    validate_unresolved_projection(result)
    return result, observed


def hash_executable(path):
    # This is deliberately separate from the archive helper. Windows named
    # stat synthesizes execute bits for .exe/.com/.bat/.cmd; fd stat need not.
    with held_executable(path) as result:
        return result


def executable_handle_mismatches(named, opened):
    fields = []
    if not stat.S_ISREG(named.st_mode) or not stat.S_ISREG(opened.st_mode):
        fields.append("regular_type")
    if named.st_dev != opened.st_dev:
        fields.append("volume")
    if named.st_ino <= 0 or named.st_ino != opened.st_ino:
        fields.append("file_id")
    if named.st_size != opened.st_size:
        fields.append("size")
    if named.st_mtime_ns != opened.st_mtime_ns:
        fields.append("mtime")
    if named.st_nlink <= 0 or named.st_nlink != opened.st_nlink:
        fields.append("link_count")
    mask = ~0o111 if os.name == "nt" else ~0
    if (named.st_mode & mask) != (opened.st_mode & mask):
        fields.append("nonexecute_mode")
    if getattr(opened, "st_file_attributes", 0) & 1024:
        fields.append("reparse")
    return fields


def named_executable_identity(info):
    return (W["path_identity"](info), info.st_size, info.st_mtime_ns, info.st_ctime_ns,
            getattr(info, "st_birthtime_ns", None), info.st_nlink)


def verify_executable_handle(named, opened):
    mismatch = executable_handle_mismatches(named, opened)
    # Fixed, non-sensitive field labels only; never include a path, timestamp,
    # inode or contents in a public failure message.
    need(not mismatch, "Held executable identity differs: " + ",".join(mismatch))


@contextmanager
def held_executable(path):
    """Pin the exact ordinary file against normal replacement/writes during launch."""
    import msvcrt
    from ctypes import wintypes
    actual = W["held_path"](path.parent, path)
    before = actual.lstat()
    need(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= 64 * 1024**2,
         "Executable image size/type")
    named_identity = named_executable_identity(before)
    deadline = time.monotonic() + 30
    kernel = ctypes.WinDLL("kernel32", use_last_error=True, winmode=0x800)
    create = kernel.CreateFileW
    create.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    create.restype = wintypes.HANDLE
    handle = create(str(actual), 0x80000000, 1, None, 3, 0x00200000, None)
    need(handle != ctypes.c_void_p(-1).value, "Cannot hold linker image")
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
        kernel.CloseHandle(handle)
        raise
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        verify_executable_handle(before, info)
        held_identity = named_executable_identity(info)

        def recheck():
            named = W["held_path"](path.parent, actual)
            need(named_executable_identity(named.lstat()) == named_identity,
                 "Executable named identity changed")
            current = os.fstat(stream.fileno())
            need(named_executable_identity(current) == held_identity,
                 "Executable held identity changed")
            verify_executable_handle(before, current)

        recheck()
        digest = hashlib.sha256()
        remaining = 64 * 1024**2
        count = 0
        while True:
            need(time.monotonic() < deadline, "Executable image hash deadline")
            chunk = stream.read(min(1024**2, remaining + 1))
            if not chunk:
                break
            count += len(chunk)
            remaining -= len(chunk)
            need(remaining >= 0, "Linker image bound")
            digest.update(chunk)
        need(count == before.st_size and count > 0, "Linker image size")
        recheck()
        yield {"bytes": count, "sha256": digest.hexdigest()}
        recheck()


def known_program_files():
    """OS-owned x86/x64 Program Files roots; no caller environment or PATH."""
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("data1", wintypes.DWORD), ("data2", wintypes.WORD),
                    ("data3", wintypes.WORD), ("data4", ctypes.c_ubyte * 8)]

    # Explicit System32 DLL search, and machine known-folder identifiers.
    shell = ctypes.WinDLL("shell32.dll", winmode=0x800)
    ole = ctypes.WinDLL("ole32.dll", winmode=0x800)
    get = shell.SHGetKnownFolderPath
    get.argtypes = (ctypes.POINTER(GUID), wintypes.DWORD, wintypes.HANDLE,
                    ctypes.POINTER(ctypes.c_void_p))
    get.restype = ctypes.c_long  # HRESULT
    release = ole.CoTaskMemFree
    release.argtypes = (ctypes.c_void_p,)
    release.restype = None

    def folder(identifier):
        guid = GUID.from_buffer_copy(uuid.UUID(identifier).bytes_le)
        value = ctypes.c_void_p()
        try:
            status = get(ctypes.byref(guid), 0, None, ctypes.byref(value))
            need(status == 0 and bool(value.value), "Program Files known-folder lookup failed")
            name = ctypes.wstring_at(value)
            need(0 < len(name) <= 32767, "Program Files known-folder path bound")
            root = W["canonical_owned_name"](Path(name))
            need(stat.S_ISDIR(root.lstat().st_mode), "Program Files known-folder is not a directory")
            return root
        finally:
            if value.value:
                release(value)

    x86 = folder("7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E")
    x64 = folder("6D809377-6AF0-444B-8957-A3773F02200E")
    need(W["path_identity"](x86.lstat()) != W["path_identity"](x64.lstat()),
         "Program Files architecture roots are not distinct")
    return x86, x64


def tool_path(_env):
    # os.environ on Windows uppercases keys when copied to a plain dict.
    # Resolve these two machine folders through the OS, regardless of missing,
    # upper-case or mixed-case caller environment entries.
    program, program64 = known_program_files()
    where = W["held_path"](program, program / "Microsoft Visual Studio/Installer/vswhere.exe")
    query = [str(where), "-latest", "-products", "*", "-requires",
             "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"]
    raw = subprocess.check_output(query, timeout=15)
    need(0 < len(raw) <= 4096, "Visual Studio installation output bound")
    root = Path(raw.decode("utf-8").strip())
    allowed = [program, program64]
    approved = [base for base in allowed if root.is_absolute() and root.is_relative_to(base)]
    need(bool(approved), "Visual Studio installation outside Program Files")
    root = W["held_path"](approved[0], root)
    version_path = W["held_path"](root, root / "VC/Auxiliary/Build/Microsoft.VCToolsVersion.default.txt")
    need(0 < version_path.stat().st_size <= 1024, "VC tools version file bound")
    version = version_path.read_text(encoding="utf-8-sig").strip()
    need(re.fullmatch(r"14\.[0-9]{1,3}\.[0-9]{1,8}", version), "VC tools version syntax")
    linker = W["held_path"](root, root / "VC/Tools/MSVC" / version / "bin/Hostx64/x64/link.exe")
    return linker, version


def prepare(work, source, target, env):
    scratch = work / "prelink-scratch"
    scratch.mkdir()
    runner = work / "prelink-proxy"
    runner.mkdir()
    # Name is link.exe for MSVC flavor inference; Rust's pinned toolchain
    # builds this small std-only forwarding executable outside Cargo.
    proxy = runner / "link.exe"
    linker, version = tool_path(env)
    linker_bytes = hash_executable(linker)
    subprocess.run(["rustc", "--edition=2021", str(HERE / "windows-desktop-prelink-proxy.rs"),
                    "--target", "x86_64-pc-windows-msvc", "-o", str(proxy)],
                   cwd=source, env=env, check=True, timeout=120)
    proxy_hash = hash_executable(proxy)
    child_env = dict(env, TEMP=str(scratch), TMP=str(scratch),
                     NSH_PRELINK_PYTHON=str(Path(sys.executable).resolve(strict=True)),
                     NSH_PRELINK_HELPER=str(Path(__file__).resolve(strict=True)),
                     NSH_PRELINK_TARGET=str(target), NSH_PRELINK_SCRATCH=str(scratch),
                     NSH_PRELINK_LINKER=str(linker), NSH_PRELINK_LINKER_SHA=linker_bytes["sha256"],
                     NSH_PRELINK_RECEIPT=str(runner / "receipt.json"))
    return proxy, child_env, linker_bytes, proxy_hash, version


def invoke(args):
    e = os.environ
    linker = Path(e["NSH_PRELINK_LINKER"])
    scratch = Path(e["NSH_PRELINK_SCRATCH"])
    target = Path(e["NSH_PRELINK_TARGET"])
    receipt = Path(e["NSH_PRELINK_RECEIPT"])
    with held_executable(linker) as before:
        invoke_held(args, e, linker, scratch, target, receipt, before)


def invoke_held(args, e, linker, scratch, target, receipt, before):
    need(before["sha256"] == e["NSH_PRELINK_LINKER_SHA"], "Linker identity differs from preflight")
    result, observed = inspect_arguments(args, scratch, target)
    # Exactly one invocation is allowed. Reservation is durable within this proof
    # scratch; do not write a successful receipt before the actual link succeeds.
    with receipt.with_suffix(".intent").open("xb") as stream:
        stream.write(b"one final linker invocation\n")
    digest = hashlib.sha256()
    size = 0
    with subprocess.Popen([str(linker), *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
        try:
            while True:
                chunk = proc.stdout.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                need(size <= CAP, "Linker diagnostics bound")
                digest.update(chunk)
            need(proc.wait() == 0, "Observed linker failure")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
    # Compare pre/post named bytes; this is an isolated hosted build witness,
    # not a defence against a privileged concurrent toolchain modification.
    need(hash_executable(linker) == before, "Linker changed during call")
    deadline = time.monotonic() + 180
    for root, path, row in observed:
        need(W["file_hash"](root, path, row["bytes"], deadline) ==
             {k: row[k] for k in ("bytes", "sha256")}, "Input changed during link")
    result.update({"schemaVersion": 1, "linkerExecutable": before, "linkExitCode": 0,
                   "linkerDiagnosticBytes": size, "linkerDiagnosticSha256": digest.hexdigest(),
                   "rawArgumentsIncluded": False, "rawResponseIncluded": False,
                   "rawNativeDiagnosticsIncluded": False})
    raw = body(result)
    need(len(raw) <= 2 * 1024**2, "Prelink receipt bound")
    with receipt.open("xb") as stream:
        stream.write(raw)


def finish(work, linker_bytes, proxy_hash, version):
    path = W["held_path"](work, work / "prelink-proxy/receipt.json")
    need(0 < path.stat().st_size <= 2 * 1024**2, "Missing prelink receipt")
    result = W["parse_line"](path.read_bytes())
    need(result["schemaVersion"] == 1 and result["linkExitCode"] == 0
         and result["linkerExecutable"] == linker_bytes and result["rawArgumentsIncluded"] is False
         and result["rawResponseIncluded"] is False and result["rawNativeDiagnosticsIncluded"] is False,
         "Prelink receipt differs")
    validate_unresolved_projection(result)
    need(result["directArchiveInputs"], "No direct archive was observed in actual link")
    result.update({"proxyExecutable": proxy_hash, "selectedVCToolsVersion": version,
                   "explicitLinkerSelectionNotDefaultEquivalence": True,
                   "retentionPolicy": "review-all-443-locked-normal-and-build-packages",
                   "completeLtoMembershipProven": False, "noticePolicyApproved": False})
    return result


if __name__ == "__main__":
    try:
        invoke(sys.argv[1:])
    except Exception:
        # No raw arguments/path/child diagnostics on a public proof failure.
        print("prelink_witness_refused", file=sys.stderr)
        sys.exit(1)
