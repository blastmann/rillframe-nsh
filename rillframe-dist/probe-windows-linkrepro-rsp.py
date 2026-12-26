"""Opt-in, inert Windows linker input-report microproof. No production link."""
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import re
import runpy
import stat
import subprocess
import sys
import tempfile
import time

REPO = "blastmann/rillframe-nsh"
WORKFLOW = ".github/workflows/rillframe-windows-linkrepro-rsp-proof.yml"
LINK_SHA = "5aaf9365fabd86eb2a7f3fccd85c835e1453c462a93d44270058ba583414c276"
VC_VERSION = "14.52.37025"
CAP = 16384
ROLES = ("entry_object", "direct_archive", "search_archive", "default_archive")
SOURCES = {
    "entry": b"extern int direct_value(void); extern int search_value(void); extern int default_value(void);\nint fixture_entry(void){ return direct_value()+search_value()+default_value(); }\n",
    "direct": b"int direct_value(void){ return 11; }\n",
    "search": b"int search_value(void){ return 22; }\n",
    "default": b"int default_value(void){ return 33; }\n",
}
FLAGS = {"releaseAuthorized": False, "publishEligible": False, "rawPayloadIncluded": False,
         "productionCandidateBuilt": False, "actualLinkClosureVerified": False,
         "completeToolchainIdentityVerified": False, "defaultLinkerEquivalenceVerified": False,
         "linkedBomVerified": False, "noticePolicyApproved": False, "distributionRightsReviewed": False,
         "fixtureExecutionPerformed": False, "sourceCorrespondenceVerified": False}
HERE = Path(__file__).resolve().parent
VCTIP = runpy.run_path(str(HERE / "probe-windows-linkrepro-vctip.py"))
PHASES = ("eligibility", "host_environment", "runner_temp", "tool_select", "tool_pin",
          "system_directories", "fixture_source", "compile_entry", "compile_direct", "compile_search",
          "compile_default", "archive_direct", "archive_search", "archive_default", "input_hash",
          "fixture_link", "response_read", "response_parse", "response_exact", "output_verify",
          "scratch_cleanup", "receipt")
JOB_PHASES = ("not_started", "create_job", "configure_job", "prepare_handles", "create_root",
              "assign_root", "resume_root", "wait_root", "wait_drain", "complete")
ERRORS = frozenset(("request_scope", "request_identity", "hosted_windows_only", "runner_temp",
    "fixture_windows_x64", "fixture_system_directory", "fixture_environment_path",
    "fixture_vs_reparse", "fixture_vs_path_type", "fixture_vs_roots", "fixture_vs_root",
    "fixture_vs_missing_or_ambiguous", "pinned_linker", "fixture_tool_changed", "fixture_process_scope",
    "fixture_job_create", "fixture_job_limits", "fixture_job_assign", "fixture_job_resume",
    "fixture_job_accounting", "fixture_command_failed", "fixture_command_timeout",
    "fixture_file_links", "fixture_file_changed", "fixture_output_scope", "fixture_inputs_not_exact",
    "fixture_inputs_changed", "fixture_source_changed", "fixture_pe", "receipt_bound",
    "fixture_coff_size", "fixture_coff_header", "fixture_coff_symbols", "fixture_coff_section",
    "fixture_helper_path", "fixture_helper_changed", "fixture_helper_times", "fixture_helper_cleanup", "fixture_helper_after",
    "fixture_helper_directory", "fixture_helper_late_member",
    "rsp_bound", "rsp_encoding", "rsp_line_endings", "rsp_row_bound", "fixture_roles",
    "fixture_alias", "rsp_grammar", "rsp_path_syntax", "rsp_duplicate_role"))


class Diagnostic:
    """Fixed non-reproducing observations for the failed invocation only."""
    def __init__(self):
        self.phase = "eligibility"
        self.job_phase = "not_started"
        self.root_exit_code = None
        self.active_processes = None
        self.command_started = None
        self.response_bytes = None
        self.response_rows = None
        self.helper_preflight = None
        self.helper_observation = None

    def enter(self, phase):
        need(phase in PHASES, "diagnostic_phase")
        self.phase = phase
        self.job_phase = "not_started"
        self.root_exit_code = None
        self.active_processes = None
        self.command_started = None
        self.helper_observation = None

    def job(self, phase):
        need(phase in JOB_PHASES, "diagnostic_job_phase")
        self.job_phase = phase

    def failure(self, exc):
        code = exc.args[0] if type(exc) is ValueError and len(exc.args) == 1 and type(exc.args[0]) is str and exc.args[0] in ERRORS else None
        if code is None:
            code = "os_error" if isinstance(exc, OSError) else "value_error" if isinstance(exc, ValueError) else "other_error"
        return {"schemaVersion": 1, "purpose": "linkrepro-inert-fixture-failure-observation",
                "phase": self.phase, "jobPhase": self.job_phase, "reason": code,
                "commandElapsedMs": min(600000, max(0, int((time.monotonic()-self.command_started)*1000))) if self.command_started is not None else None,
                "rootExitCode": self.root_exit_code, "activeProcessCount": self.active_processes,
                "responseBytes": self.response_bytes, "responseRows": self.response_rows,
                "helperPreflight": self.helper_preflight, "helperObservation": self.helper_observation,
                "rawNativeDiagnosticsIncluded": False, "releaseAuthorized": False}


def need(ok, code):
    if not ok:
        raise ValueError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode("ascii")


def request(env):
    need(env.get("GITHUB_REPOSITORY") == REPO and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
         and env.get("GITHUB_REF") == "refs/heads/main" and env.get("GITHUB_RUN_ATTEMPT") == "1"
         and env.get("GITHUB_ACTIONS") == "true"
         and env.get("GITHUB_WORKFLOW_REF") == REPO + "/" + WORKFLOW + "@refs/heads/main"
         and env.get("PROBE_LINKREPRO_RSP") == "true", "request_scope")
    need(re.fullmatch("[0-9a-f]{40}", env.get("GITHUB_SHA", "")) is not None
         and re.fullmatch("[1-9][0-9]{0,17}", env.get("GITHUB_RUN_ID", "")) is not None, "request_identity")
    return {"repository": REPO, "sourceRef": "refs/heads/main", "recipeHeadSha": env["GITHUB_SHA"],
            "runAttempt": 1, "runId": int(env["GITHUB_RUN_ID"]), "workflowPath": WORKFLOW}


def windows_name(value):
    need(type(value) is str and 3 <= len(value) <= 259 and not any(ord(c) < 32 or c == '"' for c in value),
         "rsp_path_syntax")
    need(re.match(r"^[A-Za-z]:\\", value) and "/" not in value and ":" not in value[2:]
         and all(p not in ("", ".", "..") and not p.endswith((".", " ")) for p in value[3:].split("\\")),
         "rsp_path_syntax")
    return PureWindowsPath(value)


def parse_response(raw, fixed):
    """Recognize only documented quoted absolute path-per-line grammar.

    Unknown names are counted, never returned, opened, or attributed. A result
    is not an accepted proof unless all and only exact fixture names occur.
    No general response tokenizer or inference from library search order.
    """
    need(type(raw) is bytes and 0 < len(raw) <= CAP, "rsp_bound")
    try:
        if raw.startswith(b"\xff\xfe"):
            encoding, text = "utf16le-bom", raw[2:].decode("utf-16-le")
        elif raw.startswith(b"\xef\xbb\xbf"):
            encoding, text = "utf8-bom", raw[3:].decode("utf-8")
        else:
            encoding, text = "ascii", raw.decode("ascii")
    except UnicodeError:
        raise ValueError("rsp_encoding") from None
    need("\0" not in text and "\r" not in text.replace("\r\n", ""), "rsp_line_endings")
    lines = text.replace("\r\n", "\n").split("\n")
    if lines[-1] == "":
        lines.pop()
    need(0 < len(lines) <= 32, "rsp_row_bound")
    need(type(fixed) is dict and set(fixed) == set(ROLES), "fixture_roles")
    expected = {str(windows_name(str(v))): k for k, v in fixed.items()}
    need(len(expected) == len(ROLES), "fixture_alias")
    roles = []
    unknown = 0
    for line in lines:
        need(re.fullmatch(r'"[^"]+"', line) is not None and len(line) <= 261, "rsp_grammar")
        path = windows_name(line[1:-1])
        role = expected.get(str(path))
        if role is None:
            unknown += 1
        else:
            need(role not in roles, "rsp_duplicate_role")
            roles.append(role)
    return {"encoding": encoding, "grammar": "quoted-absolute-path-per-line-v1",
            "rowCount": len(lines), "recognizedRoles": roles, "unknownRowCount": unknown,
            "allExactFixtureInputsObserved": unknown == 0 and set(roles) == set(ROLES)}


def system_directories(W):
    """Resolve machine Windows directories through OS APIs, not the environment."""
    import ctypes
    from ctypes import wintypes as w
    need(os.name == "nt" and sys.maxsize > 2**32, "fixture_windows_x64")
    kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)

    def folder(name):
        api = getattr(kernel, name)
        api.argtypes = (w.LPWSTR, w.UINT)
        api.restype = w.UINT
        buffer = ctypes.create_unicode_buffer(32768)
        size = api(buffer, len(buffer))
        need(0 < size < len(buffer) and len(buffer.value) == size, "fixture_system_directory")
        path = W["canonical_owned_name"](Path(buffer.value))
        need(path.is_absolute() and stat.S_ISDIR(path.lstat().st_mode), "fixture_system_directory")
        return path

    windows = folder("GetWindowsDirectoryW")
    system = folder("GetSystemDirectoryW")
    expected = W["held_path"](windows, windows / "System32")
    need(system == expected and
         W["path_identity"](system.lstat()) == W["path_identity"](expected.lstat()), "fixture_system_directory")
    return windows, system


def child_env(scratch, tool_parent, windows, system):
    # No caller environment is accepted, including arbitrary SYSTEMROOT.
    # These two machine directories and the tool parent are prevalidated.
    need(all(";" not in str(p) and not any(ord(c) < 32 for c in str(p))
             for p in (scratch, tool_parent, windows, system)), "fixture_environment_path")
    return {"SYSTEMROOT": str(windows), "WINDIR": str(windows),
            "PATH": str(tool_parent) + ";" + str(system),
            "TMP": str(scratch), "TEMP": str(scratch)}


# Exact finite candidate layout for the observed VS x64 toolset. Do not run
# vswhere (which would introduce another executable/ambient search process),
# enumerate arbitrary installations or search PATH. If the hosted image has
# a different layout, fail before compiler execution and review separately.
VS_FAMILIES = ("2022", "2026", "17", "18")
VS_EDITIONS = ("Enterprise", "Professional", "Community", "BuildTools")


def candidate_linker(W, roots):
    def ordinary_path(root, names):
        current = root
        for i, name in enumerate(names):
            current = current / name
            try:
                info = current.lstat()
            except FileNotFoundError:
                return None
            need(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 1024,
                 "fixture_vs_reparse")
            need(stat.S_ISREG(info.st_mode) if i == len(names)-1 else stat.S_ISDIR(info.st_mode),
                 "fixture_vs_path_type")
        return W["held_path"](root, current)

    need(len(roots) == 2 and len({W["path_identity"](r.lstat()) for r in roots}) == 2,
         "fixture_vs_roots")
    matches = []
    suffix = ("VC","Tools","MSVC",VC_VERSION,"bin","Hostx64","x64","link.exe")
    for root in roots:
        need(root.is_absolute() and ";" not in str(root), "fixture_vs_root")
        for family in VS_FAMILIES:
            for edition in VS_EDITIONS:
                path = ordinary_path(root, ("Microsoft Visual Studio",family,edition,*suffix))
                if path is not None:
                    matches.append(path)
    need(len(matches) == 1, "fixture_vs_missing_or_ambiguous")
    return matches[0], VC_VERSION

def pinned_link_row(version, initial, actual):
    expected = {"bytes": 3592544, "sha256": LINK_SHA}
    need(version == VC_VERSION and initial == expected and actual == expected,
         "pinned_linker")
    return expected


def run_owned(argv, cwd, env, diagnostic, timeout=60, helper_guard=None):
    """Silent bounded fixture process; suspended root in kill-on-close Job."""
    import ctypes
    from ctypes import wintypes as w
    import _winapi
    import msvcrt
    need(os.name == "nt" and Path(argv[0]).is_absolute() and 0 < timeout <= 60, "fixture_process_scope")
    kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)

    class Limits(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong), ("PerJobUserTimeLimit", ctypes.c_longlong),
                    ("LimitFlags", w.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", w.DWORD),
                    ("Affinity", ctypes.c_size_t), ("PriorityClass", w.DWORD), ("SchedulingClass", w.DWORD)]

    class Io(ctypes.Structure):
        _fields_ = [(n, ctypes.c_ulonglong) for n in ("ReadOperationCount", "WriteOperationCount",
                    "OtherOperationCount", "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

    class Extended(ctypes.Structure):
        _fields_ = [("BasicLimitInformation", Limits), ("IoInfo", Io)] + [
            (n, ctypes.c_size_t) for n in ("ProcessMemoryLimit", "JobMemoryLimit",
                                          "PeakProcessMemoryUsed", "PeakJobMemoryUsed")]

    class Accounting(ctypes.Structure):
        _fields_ = [(n, ctypes.c_longlong) for n in ("TotalUserTime", "TotalKernelTime",
                    "ThisPeriodTotalUserTime", "ThisPeriodTotalKernelTime")] + [
                    (n, w.DWORD) for n in ("TotalPageFaultCount", "TotalProcesses",
                                          "ActiveProcesses", "TotalTerminatedProcesses")]

    def api(name, args, result):
        f = getattr(kernel, name); f.argtypes = args; f.restype = result
        return f

    create = api("CreateJobObjectW", (w.LPVOID, w.LPCWSTR), w.HANDLE)
    configure = api("SetInformationJobObject", (w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD), w.BOOL)
    assign = api("AssignProcessToJobObject", (w.HANDLE, w.HANDLE), w.BOOL)
    terminate = api("TerminateJobObject", (w.HANDLE, w.UINT), w.BOOL)
    query = api("QueryInformationJobObject", (w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD, ctypes.POINTER(w.DWORD)), w.BOOL)
    resume = api("ResumeThread", (w.HANDLE,), w.DWORD)
    job = process = thread = None
    inherited = []
    assigned = complete = False
    drain_started = None
    helper_attempted = False
    diagnostic.command_started = time.monotonic()
    deadline = diagnostic.command_started + timeout
    try:
        diagnostic.job("create_job")
        job = create(None, None)
        need(bool(job), "fixture_job_create")
        diagnostic.job("configure_job")
        limits = Extended()
        limits.BasicLimitInformation.LimitFlags = 0x2000
        need(bool(configure(job, 9, ctypes.byref(limits), ctypes.sizeof(limits))), "fixture_job_limits")
        diagnostic.job("prepare_handles")
        with open(os.devnull, "rb") as ni, open(os.devnull, "wb") as no:
            current = _winapi.GetCurrentProcess()
            for f in (ni, no):
                inherited.append(_winapi.DuplicateHandle(current, msvcrt.get_osfhandle(f.fileno()),
                    current, 0, True, _winapi.DUPLICATE_SAME_ACCESS))
            si = subprocess.STARTUPINFO(dwFlags=_winapi.STARTF_USESTDHANDLES,
                hStdInput=inherited[0], hStdOutput=inherited[1], hStdError=inherited[1],
                lpAttributeList={"handle_list": inherited})
            diagnostic.job("create_root")
            process, thread, _, _ = _winapi.CreateProcess(argv[0], subprocess.list2cmdline(argv),
                None, None, True, 0x4 | 0x08000000, env, str(cwd), si)
            diagnostic.job("assign_root")
            need(bool(assign(job, process)), "fixture_job_assign")
            assigned = True
            diagnostic.job("resume_root")
            need(resume(thread) == 1, "fixture_job_resume")
        _winapi.CloseHandle(thread); thread = None
        for h in inherited:
            _winapi.CloseHandle(h)
        inherited.clear()
        diagnostic.job("wait_root")
        while time.monotonic() < deadline:
            if _winapi.WaitForSingleObject(process, 0) == _winapi.WAIT_OBJECT_0:
                diagnostic.root_exit_code = _winapi.GetExitCodeProcess(process)
                need(diagnostic.root_exit_code == 0, "fixture_command_failed")
                diagnostic.job("wait_drain")
                info = Accounting()
                need(bool(query(job, 1, ctypes.byref(info), ctypes.sizeof(info), None)), "fixture_job_accounting")
                diagnostic.active_processes = int(info.ActiveProcesses)
                if info.ActiveProcesses == 0:
                    diagnostic.job("complete")
                    complete = True
                    return {"mode": "normal_drain"}
                if drain_started is None:
                    drain_started = time.monotonic()
                if (helper_guard is not None and not helper_attempted and
                    VCTIP["eligible"](diagnostic.phase, diagnostic.root_exit_code, diagnostic.active_processes,
                                      time.monotonic()-drain_started)):
                    helper_attempted = True
                    before_total = int(info.TotalProcesses)
                    row = helper_guard(job, process, deadline, terminate, query, before_total)
                    if row is not None:
                        # A verified cleanup is still not success until the
                        # same owned Job has zero live processes.
                        while time.monotonic() < deadline:
                            need(bool(query(job, 1, ctypes.byref(info), ctypes.sizeof(info), None)), "fixture_job_accounting")
                            diagnostic.active_processes = int(info.ActiveProcesses)
                            need(VCTIP["stable_job_count"](before_total, int(info.TotalProcesses)), "fixture_helper_late_member")
                            if info.ActiveProcesses == 0:
                                diagnostic.job("complete")
                                complete = True
                                return row
                            time.sleep(.01)
                        raise ValueError("fixture_helper_cleanup")
            time.sleep(.01)
        # Last bounded accounting observation before terminating our owned job.
        info = Accounting()
        if query(job, 1, ctypes.byref(info), ctypes.sizeof(info), None):
            diagnostic.active_processes = int(info.ActiveProcesses)
        raise ValueError("fixture_command_timeout")
    finally:
        if process is not None and not complete:
            if assigned:
                terminate(job, 1)
            else:
                try:
                    _winapi.TerminateProcess(process, 1)
                except OSError:
                    pass
        if job:
            _winapi.CloseHandle(job)
        if process is not None and not complete:
            _winapi.WaitForSingleObject(process, 5000)
        for h in [thread, process, *inherited]:
            if h is not None:
                _winapi.CloseHandle(h)


def read_exact(W, root, path, cap):
    actual = W["held_path"](root, path)
    need(actual.lstat().st_nlink == 1, "fixture_file_links")
    row = W["file_hash"](root, actual, cap, time.monotonic()+10)
    with actual.open("rb") as stream:
        raw = stream.read(cap+1)
    need(row == {"bytes": len(raw), "sha256": sha(raw)} and
         W["file_hash"](root, actual, cap, time.monotonic()+10) == row, "fixture_file_changed")
    return raw, row


def pe_fixture(raw):
    need(len(raw) >= 256 and raw[:2] == b"MZ", "fixture_pe")
    off = int.from_bytes(raw[60:64], "little")
    need(64 <= off <= len(raw)-26 and raw[off:off+4] == b"PE\0\0" and
         raw[off+4:off+6] == b"\x64\x86" and
         int.from_bytes(raw[off+22:off+24], "little") & 0x2000 and
         raw[off+24:off+26] == b"\x0b\x02", "fixture_pe")


def probe(env, diagnostic):
    diagnostic.enter("eligibility")
    identity = request(env)
    diagnostic.enter("host_environment")
    need(os.name == "nt" and env.get("RUNNER_OS") == "Windows" and env.get("RUNNER_ENVIRONMENT") == "github-hosted",
         "hosted_windows_only")
    P = runpy.run_path(str(HERE / "observe-windows-desktop-prelink.py"))
    W = P["W"]
    diagnostic.enter("runner_temp")
    root = W["canonical_owned_name"](Path(env["RUNNER_TEMP"]))
    need(stat.S_ISDIR(root.lstat().st_mode), "runner_temp")
    output = root / "nsh-linkrepro-rsp-proof"
    output.mkdir()
    with tempfile.TemporaryDirectory(prefix="nsh-linkrepro-private-", dir=root) as name:
        scratch = W["held_path"](root, Path(name))
        clibs = scratch / "searched"
        clibs.mkdir()
        diagnostic.enter("tool_select")
        linker, version = candidate_linker(W, P["known_program_files"]())
        diagnostic.enter("tool_pin")
        initial_linker = P["hash_executable"](linker)
        pinned_link_row(version, initial_linker, initial_linker)
        tools = {"link": linker, "cl": W["held_path"](linker.parent, linker.parent / "cl.exe"),
                 "lib": W["held_path"](linker.parent, linker.parent / "lib.exe")}
        tool_rows = {}
        for role, path in tools.items():
            tool_rows[role] = P["hash_executable"](path)
        pinned_link_row(version, initial_linker, tool_rows["link"])
        diagnostic.enter("system_directories")
        windows, system = system_directories(W)
        clean = child_env(scratch, linker.parent, windows, system)
        # Exact sibling only; no telemetry flags, global settings or tool replacement.
        compile_observations = {}

        def invoke(role, args, guard=None):
            with P["held_executable"](tools[role]) as held:
                need(held == tool_rows[role], "fixture_tool_changed")
                if role == "link":
                    pinned_link_row(version, initial_linker, held)
                observation = run_owned([str(tools[role]), *args], scratch, clean, diagnostic, helper_guard=guard)
                need(P["hash_executable"](tools[role]) == held, "fixture_tool_changed")
                return observation

        with VCTIP["prepare"](P, W, linker.parent) as (helper, diagnostic.helper_preflight):
            for role, raw in SOURCES.items():
                diagnostic.enter("fixture_source")
                source = scratch / (role + ".c")
                with source.open("xb") as f:
                    f.write(raw)
                diagnostic.enter("compile_" + role)
                obj = scratch / (role + ".obj")
                need(not os.path.lexists(obj), "fixture_output_scope")
                def verify_object():
                    raw, row = read_exact(W, scratch, obj, 1024**2)
                    VCTIP["coff_object"](raw)
                    return row
                def guard(job, process, deadline, terminate, query, before_total):
                    row, diagnostic.helper_observation = VCTIP["drain_verified"](P, W, helper, job, process, deadline, verify_object, terminate, query, before_total)
                    return row
                observation = invoke("cl", ["/nologo", "/c", "/TC", "/GS-", "/Zl", "/Od", "/Fo" + str(obj), str(source)],
                                     guard=guard if helper is not None else None)
                validated = verify_object()
                if observation["mode"] == "verified_vctip_owned_cleanup":
                    need(observation["coffInput"] == validated, "fixture_helper_after")
                else:
                    observation["coffInput"] = validated
                compile_observations[role] = observation
        fixed = {"entry_object": scratch / "entry.obj", "direct_archive": scratch / "direct.lib",
                 "search_archive": clibs / "search.lib", "default_archive": clibs / "default.lib"}
        for role in ("direct", "search", "default"):
            diagnostic.enter("archive_" + role)
            invoke("lib", ["/nologo", "/MACHINE:X64", "/OUT:" + str(fixed[role + "_archive"]), str(scratch / (role + ".obj"))])
        diagnostic.enter("input_hash")
        before = {k: read_exact(W, scratch, p, 1024**2)[1] for k, p in fixed.items()}
        rsp = scratch / "actual.rsp"
        dll = scratch / "fixture.dll"
        need(not rsp.exists() and not dll.exists() and len(str(rsp)) < 260, "fixture_output_scope")
        args = ["/nologo", "/DLL", "/NOENTRY", "/MACHINE:X64", "/INCREMENTAL:NO", "/EXPORT:fixture_entry",
                "/OUT:" + str(dll), "/IMPLIB:" + str(scratch / "fixture-import.lib"),
                "/LIBPATH:" + str(clibs), str(fixed["entry_object"]), str(fixed["direct_archive"]),
                "search.lib", "/DEFAULTLIB:default.lib", "/LINKREPROFULLPATHRSP:" + str(rsp)]
        diagnostic.enter("fixture_link")
        invoke("link", args)
        diagnostic.enter("response_read")
        raw, rsp_row = read_exact(W, scratch, rsp, CAP)
        diagnostic.response_bytes = len(raw)
        diagnostic.enter("response_parse")
        observation = parse_response(raw, fixed)
        diagnostic.response_rows = observation["rowCount"]
        # Fixed observations only, no file path, argument, stdout, symbol or DLL output.
        print("linkrepro_fixture_observation", canonical(observation).decode("ascii").strip(), flush=True)
        diagnostic.enter("response_exact")
        need(observation["allExactFixtureInputsObserved"], "fixture_inputs_not_exact")
        diagnostic.enter("output_verify")
        need(before == {k: read_exact(W, scratch, p, 1024**2)[1] for k,p in fixed.items()}, "fixture_inputs_changed")
        for role, data in SOURCES.items():
            need(read_exact(W, scratch, scratch/(role+".c"), 4096)[0] == data, "fixture_source_changed")
        pe, pe_row = read_exact(W, scratch, dll, 1024**2)
        pe_fixture(pe)
        row = {**identity, **FLAGS, "schemaVersion": 1,
               "purpose": "msvc-linkrepro-full-path-rsp-inert-fixture",
               "selectedVCToolsVersion": version, "tools": tool_rows,
               "sourceDigests": {k: {"bytes": len(v), "sha256": sha(v)} for k,v in SOURCES.items()},
               "fixedInputIdentities": before, "compileObservations": compile_observations,
               "helperPreflight": diagnostic.helper_preflight,
               "responseFile": rsp_row, "responseObservation": observation,
               "fixtureDll": pe_row, "fixtureLinkExitCode": 0, "rawResponseIncluded": False,
               "rawArgumentsIncluded": False, "rawNativeDiagnosticsIncluded": False}
        diagnostic.enter("scratch_cleanup")
    diagnostic.enter("receipt")
    # Owned scratch gone before any output artifact exists.
    raw = canonical(row)
    need(0 < len(raw) <= CAP, "receipt_bound")
    with (output / "linkrepro-rsp-review-only.json").open("xb") as f:
        f.write(raw)


if __name__ == "__main__":
    diagnostic = Diagnostic()
    try:
        probe(os.environ, diagnostic)
    except Exception as exc:
        # Never print exception strings, tracebacks, raw command output/argv,
        # response text or path/tool/environment values.
        print("linkrepro_microproof_refused " + canonical(diagnostic.failure(exc)).decode("ascii").strip(),
              file=sys.stderr, flush=True)
        sys.exit(1)
