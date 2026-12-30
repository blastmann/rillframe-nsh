"""Hosted-only 0.11.1 producer observations. Never emits a release, DLL or BOM approval."""
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys
import tomllib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SOURCE = "2216608bb9ffe4df3b27f1dce71cb1196ec05aab"
SOURCE_TREE = "a8134a857dc4188b8406cdd9de3ff29a8748ede1"
LOCK = "aeb71cf9a224e27cbeefed5c1c8782996916a4b5c858f0b925011596fcf95187"
WINDOWS_MANIFEST = "75b743d503f4785cdeceea85daf82242b6f2f957abc4881f4c42f38e44e21ac5"
CLI_MANIFEST = "3c04abd85e34bb7a546896879922016e4dca0a151e039d91001b93b08326f85d"
R4_RECIPE = "490c58c3fc9d7147eb9223cd81ac7964358b586c"
WORKFLOW = ".github/workflows/rillframe-windows-desktop-release-r2.yml"
REPO = "blastmann/rillframe-nsh"
TARGET = "x86_64-pc-windows-msvc"
RUST = "1.99.1"
FEATURES = "desktop-d3d11,net,websocket,media,webp,svg,shader,crypto,zlib"
MAX_JSON = 4 << 20
MAX_DLL = 128 << 20
MAX_CLI = 256 << 20
HEADERS = {
    "nsh_desktop_embed_v1.h": "2aa2496c586b965a6777c9bb9bba8ffad4e58778b55e005dffe3d380747d60bd",
    "nsh_desktop_embed_v2.h": "5767af116cc44489cde46ff000271e4cd90205a35faa11121abd295b8f333dd8",
    "nsh_desktop_embed_v3.h": "108d9a460466fd6ddc8ab3ed3963de7bf895de0d21f7596f01ee2eb48508cce9",
    "nsh_windows_d3d11_target_v1.h": "3fa57449a1174215bcdde3e885de950dc661c4225fcd25ac043023754dde94e0",
    "nsh_windows_d3d11_target_v2.h": "57781b9130e290d4279b95042dd494c6580419d55db6e44ac35bc046fa132687",
    "nsh_windows_desktop_host_v1.h": "3d8d16076e2561732a467a87c24526ed4fb78fd4fb935e51c2e38765d5dbf732",
}
FIXTURES = {
    "desktop-embed/App.tsx": "0a0574ba4d9bb3126a7e74b329b507c7cd027d7f0d7c38b39a55c4ae24b95959",
    "desktop-embed/nsh.json": "a78fb8cfec9a06d3e6cb0e06cf3bbcf199ea5ecd0598bc166396270ee091b17b",
    "windows-d3d11/App.tsx": "f64918f0f981da23062cdd5c165a97104b59180ba808d6c72f8ca94f0e45f007",
    "windows-d3d11/nsh.json": "0bdb7ae92eaf377cac95cd0fda4457fc40e80dafba296f6bb3fa404a715cae93",
}
EXPORTS = tuple(sorted(("nsh_desktop_embed_query_v1", "nsh_desktop_embed_query_v2",
                        "nsh_desktop_embed_query_v3", "nsh_windows_d3d11_target_query_v1",
                        "nsh_windows_d3d11_target_query_v2", "nsh_windows_desktop_host_query_v1")))
FOREIGN = (
    ("test-desktop-embed.py", "Generic desktop ABI: packaged JS roundtrip, event, bounds and owner/close gates passed", ("--expect-d3d11",)),
    ("test-desktop-host-r2.py", "R2 desktop ABI: real JS wake/request/post, v2 window options, owner identity and native/ABI close passed", ()),
    ("test-desktop-host-r3.py", "R3 desktop ABI: visible owner close, independent wake, hidden evaluation readback and old queries passed", ()),
)
RECIPE_PATHS = {WORKFLOW, *["rillframe-dist/" + name for name in (
    "audit-windows-counted-license-bom.py", "fixtures/desktop-embed/App.tsx", "fixtures/desktop-embed/nsh.json",
    "test-desktop-embed.py", "test-desktop-host-r2.py", "test-desktop-host-r3.py",
    "windows-0111-owned-native.py", "windows-0111-pe-review.py", "windows-desktop-source-paths.py",
    "observe-windows-0111-producer.py", "test-windows-0111-producer-observation.py", "WINDOWS-0111-PRODUCER-OBSERVATION.md",
    "test-windows-all-six-abi-headers.c", "windows-0111-runtime-observation.py",
)]}
NEGATIVE = ("publishEligible", "noticePolicyApproved", "linkedBomVerified", "releaseAuthorized",
            "sourceCompletenessVerified", "sourceCorrespondenceVerified", "relinkVerified", "promotionAuthorized",
            "completeToolchainIdentityVerified")
EVIDENCE_NAMES = {"producer-evidence.json", "cargo-review.json", "workspace-asset-candidates.json"}
HEX = re.compile(r"[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")


def need(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def sha_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def hosted_identity(env, head, tree):
    ref = env.get("GITHUB_REF", "")
    need(env.get("GITHUB_ACTIONS") == "true" and env.get("RUNNER_ENVIRONMENT") == "github-hosted"
         and env.get("RUNNER_OS") == "Windows" and env.get("GITHUB_REPOSITORY") == REPO
         and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch" and env.get("GITHUB_RUN_ATTEMPT") == "1"
         and ref.startswith("refs/heads/") and ref != "refs/heads/main"
         and env.get("GITHUB_WORKFLOW_REF") == f"{REPO}/{WORKFLOW}@{ref}"
         and COMMIT.fullmatch(head) and COMMIT.fullmatch(tree)
         and head == env.get("GITHUB_SHA") == env.get("RF_EXPECTED_RECIPE_SHA")
         and tree == env.get("RF_EXPECTED_RECIPE_TREE")
         and re.fullmatch(r"[1-9][0-9]{0,18}", env.get("GITHUB_RUN_ID", "")),
         "Expected exact fresh hosted non-main producer observation")
    return {"repository": REPO, "workflowPath": WORKFLOW, "recipeRef": ref, "recipeHeadSha": head,
            "recipeTree": tree, "validatedSourceRevision": SOURCE, "validatedSourceTree": SOURCE_TREE,
            "sourceRunId": 52571014046, "sourceRunAttempt": 1,
            "runId": int(env["GITHUB_RUN_ID"]), "runAttempt": 1, "cargoLockSha256": LOCK}


def ordinary(path, limit):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400
         and 0 < info.st_size <= limit, "Invalid bounded producer file")
    raw = path.read_bytes()
    need(len(raw) == info.st_size, "Producer file changed")
    return raw


def write_json(path, value):
    raw = (json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")
    need(0 < len(raw) <= MAX_JSON, "Producer evidence exceeds bound")
    with path.open("xb") as f:
        f.write(raw)


def exact_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "Duplicate evidence key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Nonfinite")))


def run(argv, *, cwd=ROOT, env=None, timeout=90):
    return subprocess.check_output(argv, cwd=cwd, env=env, text=True, encoding="utf-8", timeout=timeout).strip()


def validate_fixture_compiler_version(version, head):
    # nsh-cli's pinned build.rs stamps the stable package version with the
    # first seven ASCII hex digits of the actual checkout HEAD, not SOURCE
    # (the earlier validated source ancestor) and not a bare package version.
    need(type(head) is str and COMMIT.fullmatch(head) is not None, "Invalid CLI recipe identity")
    expected = f"nsh 0.11.1 ({head[:7]})"
    need(type(version) is str and version == expected,
         f"Fixture compiler identity differs; expected {expected}")


def attest_source_paths():
    need(run(["git", "rev-parse", SOURCE + "^{tree}"]) == SOURCE_TREE, "Previously validated source tree differs")
    subprocess.run(["git", "merge-base", "--is-ancestor", SOURCE, "HEAD"], cwd=ROOT, check=True, timeout=30)
    need(set(run(["git", "diff", "--name-only", SOURCE, "HEAD"]).splitlines()) == RECIPE_PATHS,
         "Recipe candidate changes are not exact source-only allowlist")
    need(not run(["git", "status", "--porcelain", "--untracked-files=all"]), "Candidate checkout not clean")
    for path, expected in ((ROOT / "Cargo.lock", LOCK), (ROOT / "crates/nsh-platform-windows/Cargo.toml", WINDOWS_MANIFEST),
                           (ROOT / "crates/nsh-cli/Cargo.toml", CLI_MANIFEST),
                           *((HERE / name, expected) for name, expected in HEADERS.items()),
                           *((HERE / "fixtures" / name, expected) for name, expected in FIXTURES.items())):
        need(sha_file(path) == expected, "Reviewed lock/header/fixture changed")
    need(tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"] == "0.11.1",
         "CLI and engine source version differs")


def asset_candidates(graph):
    # Public tracked workspace paths only. Do not claim these are linked or
    # inventory arbitrary registry/runner files. Graph/embedded review follows.
    selected = {row["name"] for row in graph["packages"] if "source" in row and row["source"] is None}
    roots, missing = [], []
    for name in sorted(selected):
        need(re.fullmatch(r"[A-Za-z0-9_-]+", name), "Invalid workspace package name")
        path = ROOT / "crates" / name / "Cargo.toml"
        if path.is_file() and tomllib.loads(path.read_text(encoding="utf-8"))["package"]["name"] == name:
            roots.append(f"crates/{name}")
        else:
            missing.append(name)
    files = []
    suffixes = {".ttf", ".otf", ".woff", ".woff2", ".wasm", ".dll", ".lib", ".obj", ".a", ".bin", ".ico", ".png", ".zip", ".gz"}
    if roots:
        rows = subprocess.check_output(["git", "ls-tree", "-rlz", "HEAD", "--", *roots], cwd=ROOT, timeout=60)
        need(not rows or rows.endswith(b"\0"), "Malformed tracked tree framing")
        for raw in rows.split(b"\0")[:-1]:
            meta, sep, path = raw.decode("utf-8").partition("\t")
            need(sep and len(meta.split()) == 4, "Malformed tracked workspace tree row")
            mode, kind, blob, length = meta.split()
            if kind != "blob" or Path(path).suffix.lower() not in suffixes:
                continue
            need(mode in ("100644", "100755") and COMMIT.fullmatch(blob) and length.isdecimal()
                 and not path.startswith('"') and ".." not in Path(path).parts and ":" not in path and "\\" not in path,
                 "Unsafe public source asset observation")
            files.append({"path": path, "gitBlob": blob, "size": int(length)})
    need(len(files) <= 2000, "Workspace asset candidate inventory exceeds bound")
    return {"claim": "Public selected workspace tracked asset candidates only; not linked/native inventory", "roots": roots,
            "unmatchedWorkspacePackages": missing, "files": sorted(files, key=lambda x: x["path"])}


def native_decision(observation):
    # Recompute the pinned policy from a closed observation, independently
    # of the producer's declared required/missing/extra/delayed verdict.
    need(type(observation) is dict and set(observation) == {
        "sha256", "size", "machine", "exports", "imports", "delayImports", "importObservation"
    }, "Incomplete DLL PE observation")
    sha, size = observation["sha256"], observation["size"]
    need(type(sha) is str and HEX.fullmatch(sha) is not None
         and type(size) is int and 256 <= size <= MAX_DLL
         and observation["machine"] == "AMD64"
         and observation["exports"] == list(EXPORTS), "Invalid DLL identity/export observation")
    for key in ("imports", "delayImports"):
        names = observation[key]
        need(type(names) is list and len(names) <= 512
             and all(type(name) is str and re.fullmatch(r"[a-z0-9_.-]{1,251}\.dll", name) for name in names)
             and names == sorted(set(names)), "Invalid PE import inventory")
    pe = runpy.run_path(str(HERE / "windows-0111-pe-review.py"))
    expected = pe["import_review"](observation["imports"], observation["delayImports"], observe_imports=True)
    declared = observation["importObservation"]
    need(type(declared) is dict and set(declared) == set(expected)
         and type(declared["required"]) is bool and declared == expected,
         "Contradictory PE import observation")
    return not expected["required"]


def verify_evidence(directory, paths):
    need(directory.is_dir() and not directory.is_symlink(), "Expected evidence directory")
    need({p.name for p in directory.iterdir()} == EVIDENCE_NAMES | {"SHA256SUMS"}, "Unexpected evidence members")
    raws = {name: ordinary(directory / name, MAX_JSON) for name in EVIDENCE_NAMES}
    sums = "".join(f"{digest(raws[name])}  {name}\n" for name in sorted(raws)).encode("ascii")
    need(ordinary(directory / "SHA256SUMS", 1024) == sums, "Evidence digest differs")
    receipt = exact_json(raws["producer-evidence.json"])
    need(receipt["schema"] in ("nsh-windows-0111-producer-observation-v1", "nsh-windows-0111-producer-observation-v2", "nsh-windows-0111-producer-observation-v3")
         and all(receipt[key] is False for key in NEGATIVE)
         and receipt["cargoReviewSha256"] == digest(raws["cargo-review.json"])
         and receipt["workspaceAssetsSha256"] == digest(raws["workspace-asset-candidates.json"]), "Evidence authority/hash differs")
    graph = exact_json(raws["cargo-review.json"])
    need(graph["sourceRevision"] == receipt["recipeHeadSha"] and graph["sourceTree"] == receipt["recipeTree"]
         and graph["cargoLockSha256"] == receipt["cargoLockSha256"] == LOCK
         and graph["normalAndBuildCount"] == receipt["normalAndBuildCount"] == len(graph["packages"])
         and graph["normalCount"] == receipt["normalCount"], "Evidence graph identity differs")
    test_names = set(runpy.run_path(str(HERE / "check-windows-0111-source.py"))["TESTS"])
    test_names.add("desktop_embed::d3d11::tests::d3d_owner_lease")
    need(set(receipt["foreignAbi"]) == {name for name, _, _ in FOREIGN}
         and set(receipt["nativeRust"]) == test_names, "Incomplete native verdict inventory")
    status = receipt["status"]
    cli = receipt.get("cli")
    if cli is not None:
        need(type(cli) is dict and set(cli) == {"version", "sha256", "size"}
             and type(cli["sha256"]) is str and HEX.fullmatch(cli["sha256"]) is not None
             and type(cli["size"]) is int and 0 < cli["size"] <= MAX_CLI,
             "Incomplete fixture compiler observation")
        validate_fixture_compiler_version(cli["version"], receipt["recipeHeadSha"])
    if status in ("IMPORT_REVIEW_REQUIRED", "ABI_TESTS_PASSED_GRAPH_UNAPPROVED"):
        need(cli is not None, "Missing fixture compiler observation")
    dll = receipt.get("dll")
    admitted = False
    if dll is not None:
        admitted = native_decision(dll)
        need(receipt.get("dllSha256") == dll["sha256"], "Inconsistent DLL digest observation")
    else:
        need(receipt.get("dllSha256") is None, "DLL digest without PE observation")
    if status in ("IMPORT_REVIEW_REQUIRED", "ABI_TESTS_PASSED_GRAPH_UNAPPROVED"):
        need(dll is not None and receipt["cHeaderChecks"] == "3/3 passed", "Incomplete DLL/C header observation")
    runtime = runpy.run_path(str(HERE / "windows-0111-runtime-observation.py"))
    info = receipt.get("runtimeObservation")
    v3 = receipt["schema"].endswith("-v3")
    preflight = receipt.get("runtimePowerShellPreflight")
    partial = receipt.get("runtimeObservationPartial")
    if v3:
        need("runtimePowerShellPreflight" in receipt and "runtimeObservationPartial" in receipt, "Incomplete v3 observation fields")
        if preflight is not None:
            runtime["validate_system_runtime"](preflight, [])
        if status in ("IMPORT_REVIEW_REQUIRED", "ABI_TESTS_PASSED_GRAPH_UNAPPROVED") or cli is not None:
            need(preflight is not None and preflight["signature"]["status"] == "Valid", "Missing successful runtime PowerShell preflight")
        if partial is not None:
            need(dll is not None and partial["systemRuntime"] is None, "Runtime partial PE identity differs")
            runtime["validate"](partial, dll, allow_partial=True)
            if info is None:
                need(status == "PRODUCER_OBSERVATION_FAILED" and receipt["failedStage"] == "runtime-import-observation"
                     and set(receipt["foreignAbi"].values()) == set(receipt["nativeRust"].values()) == {"NOT_RUN"},
                     "Partial runtime evidence cannot claim native execution")
            else:
                need({**info, "systemRuntime": None} == partial, "Complete runtime evidence differs from partial")
        if receipt["failedStage"] == "runtime-import-observation":
            need(status == "PRODUCER_OBSERVATION_FAILED" and dll is not None and runtime["runtime_delta"](dll)
                 and info is None and receipt["cHeaderChecks"] == "NOT_RUN"
                 and set(receipt["foreignAbi"].values()) == set(receipt["nativeRust"].values()) == {"NOT_RUN"},
                 "Runtime import observation failed before header/native execution")
        if receipt["failedStage"] == "runtime-system-preflight":
            need(status == "PRODUCER_OBSERVATION_FAILED" and cli is None and dll is None and partial is None and info is None
                 and receipt["cHeaderChecks"] == "NOT_RUN"
                 and (preflight is None or preflight["signature"]["status"] != "Valid")
                 and set(receipt["foreignAbi"].values()) == set(receipt["nativeRust"].values()) == {"NOT_RUN"},
                 "Runtime PowerShell preflight failure cannot claim build or native execution")
    else:
        need(preflight is None and partial is None, "Unexpected older runtime evidence fields")
    if info is not None:
        need((v3 or receipt["schema"].endswith("-v2")) and dll is not None, "Runtime evidence schema/PE mismatch")
        runtime["validate"](info, dll)
        if v3:need(partial is not None, "Missing earlier partial runtime observation")
    if (v3 or receipt["schema"].endswith("-v2")) and dll is not None and runtime["runtime_delta"](dll) and status == "IMPORT_REVIEW_REQUIRED":
        need(info is not None, "Missing exact runtime delta observation")
    if status == "IMPORT_REVIEW_REQUIRED":
        need(receipt["failedStage"] is None and not admitted
             and set(receipt["foreignAbi"].values()) == set(receipt["nativeRust"].values()) == {"NOT_RUN_UNREVIEWED_IMPORTS"},
             "Import review cannot claim native execution")
    elif status == "ABI_TESTS_PASSED_GRAPH_UNAPPROVED":
        need(receipt["failedStage"] is None and admitted
             and receipt["cHeaderChecks"] == "3/3 passed"
             and set(receipt["foreignAbi"].values()) == set(receipt["nativeRust"].values()) == {"PASS"},
             "Incomplete actual ABI observation")
    else:
        need(status == "PRODUCER_OBSERVATION_FAILED" and receipt["failedStage"], "Unknown producer verdict")
    for raw in raws.values():
        paths["require_no_private_paths"](raw)
    return receipt


def main():
    need(os.name == "nt", "Hosted Windows producer only")
    head = run(["git", "rev-parse", "HEAD"])
    tree = run(["git", "rev-parse", "HEAD^{tree}"])
    identity = hosted_identity(os.environ, head, tree)
    attest_source_paths()
    paths = runpy.run_path(str(HERE / "windows-desktop-source-paths.py"))
    pe = runpy.run_path(str(HERE / "windows-0111-pe-review.py"))
    native = runpy.run_path(str(HERE / "windows-0111-owned-native.py"))
    source_tests = runpy.run_path(str(HERE / "check-windows-0111-source.py"))
    runner = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    work = runner / f"nsh-0111-producer-{identity['runId']}"
    cargo_home = runner / "nsh-desktop-cargo"
    need(not work.exists() and not cargo_home.exists(), "Fresh hosted producer scratch required")
    work.mkdir(); cargo_home.mkdir()
    target = work / "cargo"; temp = work / "temp"; temp.mkdir()
    evidence = work / "evidence"; evidence.mkdir()
    env = dict(os.environ, CARGO_HOME=str(cargo_home), CARGO_TARGET_DIR=str(target),
               RUSTUP_TOOLCHAIN=f"{RUST}-{TARGET}", CARGO_INCREMENTAL="0", NSH_CHANNEL="stable", TEMP=str(temp), TMP=str(temp))
    for key in ("RUSTFLAGS", "CFLAGS", "CL", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_TARGET",
                "CARGO_PROFILE_RELEASE_LTO", "CARGO_PROFILE_RELEASE_CODEGEN_UNITS"):
        env.pop(key, None)
    paths["checked_hosted_paths"](env, ROOT, work)
    maps = [(work, "/build/nsh-win-desktop"), (cargo_home, "/build/cargo"), (Path.home(), "/build/host"),
            (runner, "/build/runner"), (ROOT, "/build/recipe")]
    rust_maps, msvc_maps = paths["mapping_arguments"](maps)
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(rust_maps + ["-C", "link-arg=/PDBALTPATH:nsh_platform_windows.pdb", "-C", "link-arg=/Brepro"])
    env["CL"] = " ".join(msvc_maps)
    env["CC_ENABLE_DEBUG_OUTPUT"] = "1"
    rust = run(["rustc", "--version"], env=env)
    need(rust.startswith(f"rustc {RUST} "), "Wrong producer Rust version")
    profile = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["profile"]["release"]
    need(profile["lto"] == "fat" and profile["codegen-units"] == 1, "Producer release profile differs")
    receipt = {"schema": "nsh-windows-0111-producer-observation-v3", "runtimeObservation": None,
               "runtimePowerShellPreflight": None, "runtimeObservationPartial": None, **identity, **dict.fromkeys(NEGATIVE, False),
               "r4RecipeReference": R4_RECIPE, "target": TARGET, "features": FEATURES.split(","), "rustc": rust,
               "expectedExports": list(EXPORTS), "headerSha256": HEADERS, "fixtureSourceSha256": FIXTURES,
               "cli": None, "fixtureBundles": {}, "dll": None, "dllSha256": None, "cHeaderChecks": "NOT_RUN", "foreignAbi": {},
               "nativeRust": {}, "status": "NOT_RUN", "failedStage": None}
    # Obtain the actual current target graph and archive/license observations,
    # not an old normalized or guessed BOM. No raw DLL is an evidence member.
    audit = evidence / "cargo-review.json"
    subprocess.run([sys.executable, "-B", str(HERE / "audit-windows-counted-license-bom.py"), str(ROOT), str(audit), "--prepare-locked"],
                   cwd=ROOT, env=env, check=True, timeout=900)
    graph = exact_json(ordinary(audit, MAX_JSON))
    need(graph["sourceRevision"] == head and graph["sourceTree"] == tree and graph["cargoLockSha256"] == LOCK
         and graph["target"] == TARGET and graph["features"] == FEATURES.split(",")
         and graph["normalAndBuildCount"] == len(graph["packages"]) > 0, "Wrong actual graph observation")
    workspace = evidence / "workspace-asset-candidates.json"
    write_json(workspace, asset_candidates(graph))
    receipt["cargoReviewSha256"] = sha_file(audit)
    receipt["workspaceAssetsSha256"] = sha_file(workspace)
    receipt["normalCount"] = graph["normalCount"]
    receipt["normalAndBuildCount"] = graph["normalAndBuildCount"]
    failure = None
    stage = "runtime-system-preflight"
    try:
        runtime = runpy.run_path(str(HERE / "windows-0111-runtime-observation.py"))
        system_preflight = runtime["system_observation"]([])
        runtime["validate_system_runtime"](system_preflight, [])
        receipt["runtimePowerShellPreflight"] = system_preflight
        need(system_preflight["signature"]["status"] == "Valid", "System runtime preflight signature not valid")
        stage = "same-source-cli"
        subprocess.run(["cargo", "build", "--locked", "--release", "--target", TARGET, "-p", "nsh-cli", "--bin", "nsh"],
                       cwd=ROOT, env=env, check=True, timeout=2400)
        cli = target / TARGET / "release/nsh.exe"
        raw = ordinary(cli, MAX_CLI)
        version = run([str(cli), "--version"], cwd=work, env=env)
        validate_fixture_compiler_version(version, head)
        receipt["cli"] = {"version": version, "sha256": digest(raw), "size": len(raw)}
        stage = "same-version-fixtures"
        bundles = {}
        for name, folder in (("generic", HERE / "fixtures/desktop-embed"), ("d3d11", HERE / "fixtures/windows-d3d11")):
            destination = work / name; destination.mkdir()
            subprocess.run([str(cli), "build", str(folder), "--release", "--out", str(destination)], cwd=work, env=env, check=True, timeout=180)
            bundle = destination / "bundle.nshc"
            body = ordinary(bundle, 16 << 20)
            bundles[name] = bundle
            receipt["fixtureBundles"][name] = {"sha256": digest(body), "size": len(body)}
        need(sha_file(cli) == receipt["cli"]["sha256"], "Fixture compiler changed")
        stage = "locked-dll"
        switches = ["--locked", "--release", "--target", TARGET, "-p", "nsh-platform-windows", "--lib", "--no-default-features", "--features", FEATURES]
        link_map = work / "desktop-link.map"
        subprocess.run(["cargo", "rustc", *switches, "--crate-type", "cdylib", "--", "-C", f"link-arg=/MAP:{link_map}"],
                       cwd=ROOT, env=env, check=True, timeout=2400)
        dll = target / TARGET / "release/nsh_platform_windows.dll"
        initial = ordinary(dll, MAX_DLL)
        paths["require_no_private_paths"](initial, env)
        need(link_map.is_file() and 0 < link_map.stat().st_size <= 64 << 20, "Missing bounded link map")
        stage = "static-pe"
        receipt["dll"] = pe["inspect"](initial, expected_exports=EXPORTS, observe_imports=True)
        receipt["dllSha256"] = digest(initial)
        need(receipt["dllSha256"] == receipt["dll"]["sha256"], "Static PE digest differs")
        runtime = runpy.run_path(str(HERE / "windows-0111-runtime-observation.py"))
        if runtime["runtime_delta"](receipt["dll"]):
            stage = "runtime-import-observation"
            detailed = pe["inspect"](initial, expected_exports=EXPORTS, observe_imports=True, observe_runtime_symbols=True)
            symbols = detailed.pop("runtimeImportedSymbols")
            need(detailed == receipt["dll"], "Detailed PE identity differs")
            receipt["runtimeObservationPartial"] = runtime["partial_observation"](dll, detailed, symbols, link_map, target / TARGET, ROOT)
            receipt["runtimeObservation"] = runtime["complete_observation"](receipt["runtimeObservationPartial"], detailed)
        stage = "c-header-layouts"
        clang = Path(os.environ["LIBCLANG_PATH"]) / "clang.exe"
        need(clang.is_file(), "Hosted Clang unavailable")
        for header in ("test-desktop-embed-v2-header.c", "test-windows-desktop-host-v1-header.c", "test-windows-all-six-abi-headers.c"):
            subprocess.run([str(clang), "--target=x86_64-pc-windows-msvc", "-std=c11", "-Werror", "-fsyntax-only", str(HERE / header)],
                           cwd=ROOT, env=env, check=True, timeout=90)
        receipt["cHeaderChecks"] = "3/3 passed"
        if not native_decision(receipt["dll"]):
            receipt["status"] = "IMPORT_REVIEW_REQUIRED"
            receipt["foreignAbi"] = {name: "NOT_RUN_UNREVIEWED_IMPORTS" for name, _, _ in FOREIGN}
            receipt["nativeRust"] = {name: "NOT_RUN_UNREVIEWED_IMPORTS" for name in (*source_tests["TESTS"], source_tests["D3D_FIXTURE_TEST"])}
        else:
            # Re-run the unmodified strict old import contract before any load.
            pe["inspect"](initial, expected_exports=EXPORTS)
            stage = "foreign-abi"
            for name, marker, flags in FOREIGN:
                proof = native["capture_native_proof"]([sys.executable, str(HERE / name), str(dll), str(bundles["generic"]), *flags], work, env, timeout=120)
                need(proof.strip() == marker, "Unexpected actual native foreign proof")
                receipt["foreignAbi"][name] = "PASS"
            stage = "d3d-owner-and-native-release-tests"
            test_data = work / "d3d-test-data"; test_data.mkdir()
            testenv = dict(env, NSH_D3D11_FIXTURE_BUNDLE=str(bundles["d3d11"]), NSH_D3D11_FIXTURE_DATA=str(test_data))
            tests = (*source_tests["TESTS"], source_tests["D3D_FIXTURE_TEST"])
            for name in tests:
                command = ["cargo", "test", *switches, name, "--", "--exact", "--test-threads=1"]
                if name == source_tests["D3D_FIXTURE_TEST"]:
                    command.append("--ignored")
                proof = native["capture_native_proof"](command, ROOT, testenv, timeout=900)
                source_tests["verify_test"](proof, name)
                receipt["nativeRust"][name] = "PASS"
            receipt["status"] = "ABI_TESTS_PASSED_GRAPH_UNAPPROVED"
        need(sha_file(dll) == receipt["dllSha256"], "Observed DLL changed")
        attest_source_paths()
    except (OSError, ValueError, subprocess.SubprocessError, KeyError) as problem:
        failure = problem
        receipt["failedStage"] = stage
        receipt["status"] = "PRODUCER_OBSERVATION_FAILED"
    for name, _, _ in FOREIGN:
        receipt["foreignAbi"].setdefault(name, "NOT_RUN")
    for name in (*source_tests["TESTS"], source_tests["D3D_FIXTURE_TEST"]):
        receipt["nativeRust"].setdefault(name, "NOT_RUN")
    write_json(evidence / "producer-evidence.json", receipt)
    with (evidence / "SHA256SUMS").open("x", encoding="ascii", newline="\n") as out:
        for name in sorted(EVIDENCE_NAMES):
            out.write(f"{sha_file(evidence / name)}  {name}\n")
    verify_evidence(evidence, paths)
    # Only exact metadata with authority flags false is ever uploaded, including
    # a bounded failure receipt if the graph was successfully observed first.
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="ascii", newline="\n") as out:
        out.write(f"evidence_ready=true\nrun_id={identity['runId']}\n")
    print(json.dumps({"status": receipt["status"], "normalCount": receipt["normalCount"],
                      "normalAndBuildCount": receipt["normalAndBuildCount"], "publishEligible": False,
                      "failedStage": receipt["failedStage"]}))
    if failure is not None:
        raise failure


if __name__ == "__main__":
    main()
