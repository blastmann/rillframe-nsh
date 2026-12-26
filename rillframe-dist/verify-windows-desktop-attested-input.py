"""Read-only verification of the exact future attested Windows desktop release input.

This is not a promoter, publisher, or legal reviewer. No workflow is activated.
An explicit already obtained Actions transport ZIP is validated against official
read-only metadata and gh's actual signature verification, never caller JSON.
"""
import argparse
import base64
import hashlib
import contextlib
import ctypes
from ctypes import wintypes
from io import BytesIO
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import tempfile
import threading
import time
import zipfile

HERE = Path(__file__).resolve().parent
S = runpy.run_path(str(HERE / "check-windows-desktop-upload-scope.py"))
M = S["M"]
REPO_ID = 1493890331
OWNER_ID = 2032369
WORKFLOW_ID = 456676196
WORKFLOW_TEMPLATE_SHA = "c6274ca55826c182629aaf43da50559a640f9bdfdc262eaa7fb7b2fc862526f4"
GRAPH_COUNT = 443
ARTIFACT = "nsh-windows-x64-desktop-v1-d3d11-release-input"
WORKFLOW_URI = f"https://github.com/{M['REPOSITORY']}/{M['WORKFLOW']}@refs/heads/main"
REPO_URI = f"https://github.com/{M['REPOSITORY']}"
PREDICATE = "https://slsa.dev/provenance/v1"
MAX_TRANSPORT = 104 << 20
MAX_API = 8 << 20
SHA40 = re.compile(r"[a-f0-9]{40}\Z")
REQUIRED_STEPS = {
    "read-only-scope": {"Read reviewed policy and existing independent approval requirements"},
    "windows-desktop-release-build": {
        "Recheck exact scope after independent environment review",
        "Build exact reviewed release input without intermediate upload",
        "Verify exact approval pin and invoke byte-level release input checks",
        "Attest exact engine ZIP and its authenticated receipt",
        "Recheck immutable byte commitments after attestation",
        "Upload stable Windows desktop release input",
    },
}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def positive(n):
    return type(n) is int and 0 < n < 10**19


def file_identity(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)


def local_file(path, maximum):
    """Explicit ordinary local input; no symlink/junction, hardlink, traversal or directory."""
    path = Path(os.path.abspath(path))
    for part in reversed((path, *path.parents)):
        info = part.lstat()
        need(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 1024,
             "Linked input path")
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= maximum,
         "Input size/type outside bound")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        need(file_identity(opened) == file_identity(before), "Input changed at open")
        raw = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
    need(len(raw) == before.st_size and file_identity(before) == file_identity(after)
         and file_identity(after) == file_identity(path.lstat()), "Input changed during read")
    return raw


MAX_GH = 128 << 20
_GH = None


@contextlib.contextmanager
def trusted_gh(path, expected_sha):
    """Hold a reviewed Windows executable and every ancestor against replacement."""
    need(os.name == "nt", "Trusted gh execution currently requires Windows")
    S["sha_pin"](expected_sha)
    raw_path = os.fspath(path)
    need(not any(part in (".", "..", "") for part in re.split(r"[\\/]", raw_path)[1:]), "Unsafe gh executable path")
    path = Path(raw_path)
    need(path.is_absolute() and re.fullmatch(r"[A-Za-z]:", path.drive)
         and all(part not in (".", "..") and ":" not in part and not part.endswith((".", " "))
                 for part in path.parts[1:])
         and "~" not in str(path) and path.name.lower() == "gh.exe", "Unsafe gh executable path")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
    kernel.GetDriveTypeW.restype = wintypes.UINT
    need(kernel.GetDriveTypeW(str(path.anchor)) == 3, "gh must be on a fixed local drive")
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                    wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    kernel.GetFinalPathNameByHandleW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    kernel.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    kernel.GetWindowsDirectoryW.argtypes = [wintypes.LPWSTR, wintypes.UINT]
    kernel.GetWindowsDirectoryW.restype = wintypes.UINT
    import msvcrt
    invalid = ctypes.c_void_p(-1).value
    handles = []
    def hold(part, directory):
        flags = 0x00200000 | (0x02000000 if directory else 0)  # OPEN_REPARSE_POINT, BACKUP_SEMANTICS
        # Deny write/delete on each held path; fail closed if already in use.
        h = kernel.CreateFileW(str(part), 0x80 if directory else 0x80000000,
                               1, None, 3, flags, None)
        need(h not in (None, invalid), "Cannot hold exact gh path")
        handles.append(h)
        buf = ctypes.create_unicode_buffer(32768)
        n = kernel.GetFinalPathNameByHandleW(h, buf, len(buf), 0)
        need(0 < n < len(buf) and buf.value.startswith('\\\\?\\')
             and os.path.normcase(buf.value[4:]) == os.path.normcase(str(part)), "Aliased gh path")
        info = part.lstat()
        need(not getattr(info, "st_file_attributes", 0) & 1024
             and (stat.S_ISDIR(info.st_mode) if directory else
                  stat.S_ISREG(info.st_mode) and info.st_nlink == 1), "Linked or nonordinary gh path")
        return h
    try:
        for ancestor in reversed(path.parents):
            hold(ancestor, True)
        h = hold(path, False)
        fd = msvcrt.open_osfhandle(h, os.O_RDONLY | os.O_BINARY)
        handles.pop()  # descriptor owns the final handle
        with os.fdopen(fd, "rb") as stream:
            def check():
                before = os.fstat(stream.fileno())
                need(0 < before.st_size <= MAX_GH and before.st_nlink == 1
                     and file_identity(before) == file_identity(path.lstat()), "gh identity changed")
                stream.seek(0)
                raw = stream.read(MAX_GH + 1)
                need(len(raw) == before.st_size and raw.startswith(b"MZ")
                     and hashlib.sha256(raw).hexdigest() == expected_sha
                     and file_identity(before) == file_identity(os.fstat(stream.fileno()))
                     and file_identity(before) == file_identity(path.lstat()), "gh digest/identity mismatch")
            check()
            root = ctypes.create_unicode_buffer(32768)
            n = kernel.GetWindowsDirectoryW(root, len(root))
            need(0 < n < len(root), "Cannot establish trusted Windows directory")
            yield path, root.value, check
            check()
    finally:
        for h in reversed(handles):
            kernel.CloseHandle(h)


@contextlib.contextmanager
def gh_session(path, expected_sha):
    global _GH
    need(_GH is None, "Nested gh verification session")
    with trusted_gh(path, expected_sha) as (exe, windows, check):
        token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
        need(bool(token), "Explicit read-only GH_TOKEN or GITHUB_TOKEN required")
        with tempfile.TemporaryDirectory(prefix="nsh-gh-config-") as config:
            env = {"SystemRoot": windows, "WINDIR": windows, "GH_PROMPT_DISABLED": "1",
                   "GH_TOKEN": token, "GH_CONFIG_DIR": config}
            _GH = (exe, str(Path(windows) / "System32"), env, check)
            try:
                yield
            finally:
                _GH = None


def gh_json(args):
    need(_GH is not None, "Trusted gh session required")
    exe, cwd, env, check = _GH
    check()
    # Exact routes and limit 10 attestations bound the expected response scope.
    cmd = [str(exe), *args]
    deadline = time.monotonic() + 60
    with subprocess.Popen(cmd, executable=str(exe), cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as proc:
        received = []
        def reader():
            received.append(proc.stdout.read(MAX_API + 1))
        worker = threading.Thread(target=reader, daemon=True)
        worker.start()
        try:
            worker.join(max(0, deadline - time.monotonic()))
            need(not worker.is_alive() and len(received) == 1 and 0 < len(received[0]) <= MAX_API,
                 "GitHub response missing, timed out or outside bound")
            need(proc.wait(timeout=max(0, deadline - time.monotonic())) == 0, "GitHub verification failed")
        finally:
            if proc.poll() is None:
                # This is only the subprocess created by this read-only call.
                proc.kill()
                proc.wait(timeout=5)
            worker.join(5)
        check()
        return M["read_json"](received[0])


def api(path):
    if not isinstance(path, str) or path.startswith("/") or ".." in path.split("/"):
        raise ValueError("Unexpected GitHub route")
    return gh_json(["api", "--hostname", "github.com", "--method", "GET", f"repos/{M['REPOSITORY']}/{path}"])


def exact_content(get, path, revision, maximum):
    row = get(f"contents/{path}?ref={revision}")
    need(row.get("path") == path and row.get("type") == "file" and row.get("encoding") == "base64"
         and positive(row.get("size")) and row["size"] <= maximum, "Missing exact registered content")
    content = row.get("content")
    need(isinstance(content, str) and len(content) <= (maximum * 4 // 3 + maximum // 30 + 100),
         "Content encoding outside bound")
    raw = base64.b64decode("".join(content.splitlines()), validate=True)
    git_blob = hashlib.sha1(f"blob {len(raw)}\0".encode("ascii") + raw).hexdigest()
    need(len(raw) == row["size"] and git_blob == row.get("sha"), "Registered content byte identity mismatch")
    return raw


def run_metadata(get, identity):
    n, recipe = identity["runId"], identity["recipeHeadSha"]
    run = get(f"actions/runs/{n}")
    expected = {"id": n, "run_attempt": 1, "workflow_id": WORKFLOW_ID,
                "head_branch": "main", "head_sha": recipe, "event": "workflow_dispatch",
                "path": M["WORKFLOW"], "status": "completed", "conclusion": "success"}
    need(all(type(run.get(k)) is type(v) and run[k] == v for k, v in expected.items())
         and run.get("repository", {}).get("id") == REPO_ID
         and run.get("head_repository", {}).get("id") == REPO_ID, "Wrong hosted producer run")
    actor = [run.get(name, {}).get("id") for name in ("actor", "triggering_actor")]
    need(all(positive(i) for i in actor), "Unknown workflow actor")
    jobs = get(f"actions/runs/{n}/attempts/1/jobs?per_page=100")
    rows = jobs.get("jobs")
    need(type(jobs.get("total_count")) is int and jobs["total_count"] == 2
         and isinstance(rows, list) and len(rows) == 2
         and {j.get("name") for j in rows} == set(REQUIRED_STEPS), "Wrong producer job scope")
    for j in rows:
        need(j.get("run_id") == n and j.get("run_attempt") == 1 and j.get("head_sha") == recipe
             and j.get("status") == "completed" and j.get("conclusion") == "success", "Wrong producer job identity")
        steps = j.get("steps")
        need(isinstance(steps, list) and len(steps) <= 100, "Missing producer step evidence")
        for name in REQUIRED_STEPS[j["name"]]:
            matches = [x for x in steps if x.get("name") == name]
            need(len(matches) == 1 and matches[0].get("status") == "completed"
                 and matches[0].get("conclusion") == "success", "Missing successful protected producer step")
    S["environment_ok"](get)  # current visible protections, not an administrator-bypass claim
    reviews = get(f"actions/runs/{n}/approvals")
    need(isinstance(reviews, list) and len(reviews) <= 100, "Missing protected approval history")
    scoped = []
    for review in reviews:
        environments = review.get("environments")
        need(isinstance(environments, list), "Malformed approval history")
        if any(e.get("name") == S["ENVIRONMENT"] for e in environments):
            scoped.append(review)
    need(len(scoped) == 1 and scoped[0].get("state") == "approved"
         and positive(scoped[0].get("user", {}).get("id"))
         and scoped[0]["user"]["id"] not in actor, "No exact independent protected approval")


def artifact_metadata(get, identity, artifact_id, transport):
    result = get(f"actions/runs/{identity['runId']}/artifacts?per_page=100")
    rows = result.get("artifacts")
    need(type(result.get("total_count")) is int and result["total_count"] == 1
         and isinstance(rows, list) and len(rows) == 1, "Unexpected producer artifact scope")
    a = rows[0]
    workflow = a.get("workflow_run", {})
    need(type(a.get("id")) is int and a["id"] == artifact_id and a.get("name") == ARTIFACT
         and a.get("expired") is False and a.get("size_in_bytes") == len(transport)
         and a.get("digest") == "sha256:" + M["sha"](transport)
         and workflow.get("id") == identity["runId"] and workflow.get("head_sha") == identity["recipeHeadSha"]
         and workflow.get("head_branch") == "main"
         and workflow.get("repository_id") == REPO_ID and workflow.get("head_repository_id") == REPO_ID,
         "Wrong producer artifact identity, size, digest or run")


def transport_members(raw):
    with zipfile.ZipFile(BytesIO(raw)) as z:
        rows = z.infolist()
        need(len(rows) == len(S["OUT_NAMES"]) and {i.filename for i in rows} == S["OUT_NAMES"]
             and sum(i.file_size for i in rows) <= MAX_TRANSPORT, "Unexpected transport members")
        for item in rows:
            limit = S["MAX_PAYLOAD"] if item.filename == M["ARCHIVE"] else 2 << 20
            need(item.orig_filename == item.filename and not item.is_dir() and 0 < item.file_size <= limit
                 and not item.flag_bits & 1 and stat.S_IFMT(item.external_attr >> 16) in {0, stat.S_IFREG}
                 and item.compress_type in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED},
                 "Invalid transport ZIP member")
        return {i.filename: z.read(i) for i in rows}


def official_attest(path, recipe):
    # Only the successful output of actual gh verification is authoritative;
    # no caller-supplied result/bundle or user-selected trust root is accepted.
    return gh_json(["attestation", "verify", str(path), "--hostname", "github.com",
                    "--repo", M["REPOSITORY"], "--cert-identity", WORKFLOW_URI, "--signer-digest", recipe,
                    "--source-ref", "refs/heads/main", "--source-digest", recipe,
                    "--deny-self-hosted-runners", "--predicate-type", PREDICATE,
                    "--format", "json", "--limit", "10"])


def verified_statement(rows, identity, subjects):
    need(isinstance(rows, list) and len(rows) == 1, "Expected one officially verified attestation per subject")
    result = rows[0].get("verificationResult", {})
    cert = result.get("signature", {}).get("certificate", {})
    recipe, n = identity["recipeHeadSha"], identity["runId"]
    expected = {"issuer": "https://token.actions.githubusercontent.com",
                "subjectAlternativeName": WORKFLOW_URI,
                "buildSignerURI": WORKFLOW_URI, "buildSignerDigest": recipe,
                "buildConfigURI": WORKFLOW_URI, "buildConfigDigest": recipe,
                "runnerEnvironment": "github-hosted", "sourceRepositoryURI": REPO_URI,
                "sourceRepositoryDigest": recipe, "sourceRepositoryRef": "refs/heads/main",
                "sourceRepositoryIdentifier": str(REPO_ID), "sourceRepositoryOwnerIdentifier": str(OWNER_ID),
                "sourceRepositoryVisibilityAtSigning": "public", "buildTrigger": "workflow_dispatch",
                "runInvocationURI": f"{REPO_URI}/actions/runs/{n}/attempts/1"}
    need(all(cert.get(k) == v for k, v in expected.items()), "Wrong cryptographically verified certificate run identity")
    stamps = result.get("verifiedTimestamps")
    statement = result.get("statement", {})
    expected_subjects = [{"name": k, "digest": {"sha256": v}} for k, v in subjects.items()]
    actual = statement.get("subject")
    need(isinstance(stamps, list) and len(stamps) > 0
         and statement.get("_type") == "https://in-toto.io/Statement/v1"
         and statement.get("predicateType") == PREDICATE
         and isinstance(actual, list) and len(actual) == len(expected_subjects)
         and all(x in actual for x in expected_subjects), "Wrong verified attestation subjects or timestamp")


def verify(transport, *, run, recipe, artifact_id, policy_sha, dll_sha, approval_sha,
           get=api, attest=official_attest):
    need(isinstance(transport, bytes) and 0 < len(transport) <= MAX_TRANSPORT
         and positive(run) and positive(artifact_id) and isinstance(recipe, str) and SHA40.fullmatch(recipe),
         "Invalid exact verification input")
    for pin in (policy_sha, dll_sha, approval_sha):
        S["sha_pin"](pin)
    identity = {"repository": M["REPOSITORY"], "workflowPath": M["WORKFLOW"], "sourceRef": M["SOURCE_REF"],
                "recipeHeadSha": recipe, "sourceRevision": M["SOURCE"], "sourceTree": M["TREE"],
                "cargoLockSha256": M["LOCK"], "runId": run, "runAttempt": 1}
    run_metadata(get, identity)
    artifact_metadata(get, identity, artifact_id, transport)
    workflow = exact_content(get, M["WORKFLOW"], recipe, 64 << 10)
    need(M["sha"](workflow) == WORKFLOW_TEMPLATE_SHA, "Producer recipe is not exact approved-upload template")
    source = get(f"git/commits/{M['SOURCE']}")
    need(source.get("sha") == M["SOURCE"] and source.get("tree", {}).get("sha") == M["TREE"],
         "Wrong pinned engine Git tree")
    policy = exact_content(get, "rillframe-dist/windows-desktop-release-policy.json", recipe, 2 << 20)
    parsed = M["read_json"](policy)
    need(M["sha"](policy) == policy_sha and parsed.get("sourceReviewed") is True
         and parsed.get("completeThirdPartyNoticeBundle") is True
         and type(parsed.get("auditedPackageCount")) is int and parsed["auditedPackageCount"] == GRAPH_COUNT,
         "Missing reviewed notice/BOM closure commitment")
    scope = S["scope"](identity, policy, dll_sha, approval_sha)
    members = transport_members(transport)
    with tempfile.TemporaryDirectory(prefix="nsh-desktop-attested-input-") as tmp:
        folder = Path(tmp)
        for name, raw in members.items():
            with (folder / name).open("xb") as stream:
                stream.write(raw)
        proof = S["verify_input"](folder, identity, policy, scope)
        subjects = {M["ARCHIVE"]: proof["archiveSha256"], M["RECEIPT"]: proof["receiptSha256"]}
        for name in subjects:
            verified_statement(attest(folder / name, recipe), identity, subjects)
        for name, raw in members.items():
            need(local_file(folder / name, MAX_TRANSPORT) == raw, "Verified staged bytes changed")
    return {"schemaVersion": 1, "purpose": "windows-desktop-attested-input-verification-only",
            **identity, "artifactId": artifact_id, "transportSha256": M["sha"](transport),
            **proof, "reviewPolicySha256": policy_sha, "egressApprovalSha256": approval_sha,
            "officialAttestationsVerified": True, "publishEligible": False, "releaseAuthorized": False,
            "appAdoptionAuthorized": False, "nativeProductAcceptance": False,
            "administratorBypassVerified": False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--gh-executable", required=True)
    p.add_argument("--gh-sha256", required=True)
    p.add_argument("--artifact-file", type=Path, required=True)
    p.add_argument("--run", type=int, required=True)
    p.add_argument("--recipe", required=True)
    p.add_argument("--artifact-id", type=int, required=True)
    p.add_argument("--policy-sha", required=True)
    p.add_argument("--dll-sha", required=True)
    p.add_argument("--approval-sha", required=True)
    args = p.parse_args()
    with gh_session(args.gh_executable, args.gh_sha256):
        result = verify(local_file(args.artifact_file, MAX_TRANSPORT), run=args.run, recipe=args.recipe,
                        artifact_id=args.artifact_id, policy_sha=args.policy_sha, dll_sha=args.dll_sha, approval_sha=args.approval_sha)
    print(M["json_bytes"](result).decode("ascii"), end="")


if __name__ == "__main__":
    main()
