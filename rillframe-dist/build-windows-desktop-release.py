"""Dry-run builder for the independent Windows NSH desktop release input."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import zipfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
REPOSITORY = "blastmann/rillframe-nsh"
WORKFLOW = ".github/workflows/rillframe-windows-desktop-release-build.yml"
SOURCE_REF = "refs/heads/main"
ENGINE_REF = "refs/heads/codex/windows-desktop-release-source-r1"
SOURCE = "a8ebc845274f0780a5138e8e693568ec8ee54648"
TREE = "49ce52c51225badedced905e53923f578915b071"
LOCK = "1c2566cf97a4ee28fde21e17cc8461d9d18a587c6f323d21852e2f507f884042"
TARGET = "x86_64-pc-windows-msvc"
RUST = "1.99.1"
FEATURES = "desktop-d3d11,net,websocket,media,webp,svg,shader,crypto,zlib".split(",")
PURPOSE = "windows-desktop-release-input"
INTENDED_PACKAGE_TAG = "nsh-windows-desktop-v1-r1"
ARCHIVE = "nsh-windows-x64-desktop-v1-d3d11.zip"
BOM = "release-bom.json"
RECEIPT = "release-receipt.json"
DLL = "bin/nsh_platform_windows.dll"
FIXTURE_CLI = "1ff9c19b83dc765628fc8b461cede035677002d6379de7f25f6e82408e931e58"
HEADERS = {
    "include/nsh_desktop_embed_v1.h", "include/nsh_windows_d3d11_target_v1.h",
    "include/nsh_windows_d3d11_target_v2.h", "LICENSE-APACHE",
}
NOTICE = re.compile(r"licenses/[A-Za-z0-9][A-Za-z0-9._+-]{0,109}/[A-Za-z0-9][A-Za-z0-9._+-]{0,129}\Z")
HASH = re.compile(r"[0-9a-f]{64}\Z")
inspect_pe = runpy.run_path(str(HERE / "windows-desktop-pe.py"))["inspect_file"]
PATHS = runpy.run_path(str(HERE / "windows-desktop-source-paths.py"))


def sha(body):
    return hashlib.sha256(body).hexdigest()


def json_bytes(data):
    return (json.dumps(data, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")


def read_json(body):
    def unique_pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"Duplicate JSON key {key}")
            result[key] = value
        return result
    def nonfinite(value):
        raise ValueError(f"Non-finite JSON number {value}")
    return json.loads(body.decode("utf-8"), object_pairs_hook=unique_pairs, parse_constant=nonfinite)


def endpoints(cwd, *args):
    return subprocess.check_output(["git", *args], cwd=cwd, text=True).strip()


def file_entry(raw):
    return {"sha256": sha(raw), "size": len(raw)}


def trusted_file(root, member, limit=8 * 1024 * 1024):
    path = root
    for part in member.split("/"):
        if not re.fullmatch(r"[A-Za-z0-9.+_-]+", part) or part in {".", ".."}:
            raise ValueError("Unsafe reviewed pathname")
        path = path / part
        if path.is_symlink() or getattr(path.lstat(), "st_file_attributes", 0) & 1024:
            raise ValueError("Linked reviewed path")
    if not path.is_file() or not 0 < path.stat().st_size <= limit:
        raise ValueError("Invalid reviewed file size/type")
    return path.read_bytes()


def reviewed_legal(policy, bom_data, raw_bom, exact_notice, graph_ids, *, release_source=None):
    revision, tree, headers = (SOURCE, TREE, HEADERS) if release_source is None else release_source
    fixed = {"format": 1, "target": TARGET, "sourceRevision": revision, "sourceTree": tree,
             "lockSha256": LOCK, "features": FEATURES, "bomSha256": sha(raw_bom),
             "auditedPackageCount": len(graph_ids), "sourceReviewed": True,
             "completeThirdPartyNoticeBundle": True}
    if set(policy) != set(fixed) | {"staticMembers"} or any(type(policy[k]) is not type(v) or policy[k] != v for k, v in fixed.items()):
        raise ValueError("Exact reviewed policy is missing or incorrect")
    no_hash = {k: fixed[k] for k in ("format", "target", "sourceRevision", "sourceTree")}
    if set(bom_data) != set(no_hash) | {"packages", "nativeNotices"} or any(type(bom_data[k]) is not type(v) or bom_data[k] != v for k, v in no_hash.items()):
        raise ValueError("Exact reviewed BOM metadata mismatch")
    pins = policy["staticMembers"]
    if not isinstance(pins, dict) or not headers <= set(pins) or len({p.casefold() for p in pins}) != len(pins):
        raise ValueError("Invalid reviewed static members")
    if any(not isinstance(h, str) or not HASH.fullmatch(h) for h in pins.values()):
        raise ValueError("Reviewed static member digest invalid")
    permitted = set(pins) - headers
    if not permitted or any(not NOTICE.fullmatch(p) or any(s in {".", ".."} for s in p.split("/")) for p in permitted):
        raise ValueError("Invalid notice closure member")
    def list_notices(entries):
        if not isinstance(entries, list) or not entries or any(not isinstance(p, str) or p not in permitted for p in entries) or len(set(entries)) != len(entries):
            raise ValueError("Invalid BOM notice references")
        return set(entries)
    packages = bom_data["packages"]
    if not isinstance(packages, dict) or set(packages) != graph_ids:
        raise ValueError("BOM does not cover exact audited graph")
    declared = list_notices(bom_data["nativeNotices"])
    for paths in packages.values():
        declared |= list_notices(paths)
    if declared != permitted or set(exact_notice) != set(pins):
        raise ValueError("BOM notices are not the exact reviewed files")
    for member, digest in pins.items():
        if sha(exact_notice[member]) != digest:
            raise ValueError(f"Incorrect approved content: {member}")


def hosted_identity():
    def env(key, expected=None):
        data = os.environ.get(key, "")
        if not data or expected is not None and data != expected:
            raise ValueError(f"Unexpected hosted identity in {key}")
        return data
    recipe = endpoints(REPO, "rev-parse", "HEAD")
    env("GITHUB_ACTIONS", "true")
    env("RUNNER_ENVIRONMENT", "github-hosted")
    env("GITHUB_REPOSITORY", REPOSITORY)
    env("GITHUB_EVENT_NAME", "workflow_dispatch")
    env("GITHUB_REF", "refs/heads/main")
    env("GITHUB_SHA", recipe)
    env("GITHUB_WORKFLOW_REF", f"{REPOSITORY}/{WORKFLOW}@refs/heads/main")
    run_id = env("GITHUB_RUN_ID")
    attempt = env("GITHUB_RUN_ATTEMPT")
    if not re.fullmatch(r"[1-9][0-9]{0,18}", run_id) or attempt != "1":
        raise ValueError("Only fresh main workflow invocation allowed")
    return {"repository": REPOSITORY, "workflowPath": WORKFLOW, "sourceRef": SOURCE_REF,
            "recipeHeadSha": recipe, "sourceRevision": SOURCE, "sourceTree": TREE,
            "cargoLockSha256": LOCK, "runId": int(run_id), "runAttempt": 1}


def package(out, dll, raw_policy, raw_bom, members, identity, graph_ids, *, release_source=None):
    if not 0 < len(raw_policy) <= 2 << 20 or not 0 < len(raw_bom) <= 2 << 20 or not 0 < len(dll) <= 64 << 20:
        raise ValueError("Stable input exceeds reviewed verifier bounds")
    if any(not 0 < len(body) <= 512 << 10 for body in members.values()):
        raise ValueError("Reviewed notice/header outside verifier bounds")
    reviewed_legal(read_json(raw_policy), read_json(raw_bom), raw_bom, members, graph_ids,
                   release_source=release_source)
    identity = {**identity, "reviewPolicySha256": sha(raw_policy)}
    payload = {**members, DLL: dll, BOM: raw_bom}
    manifest = {"schemaVersion": 1, "purpose": PURPOSE, "provenance": identity,
                "target": TARGET, "abiMajor": 1, "features": FEATURES, "bomSha256": sha(raw_bom),
                "files": {key: file_entry(value) for key, value in payload.items()}}
    out.mkdir(exist_ok=False)
    manifest_raw = json_bytes(manifest)
    if len(manifest_raw) > 2 << 20 or len(manifest_raw) + sum(map(len, payload.values())) > 96 << 20:
        raise ValueError("Expanded stable ZIP exceeds verifier bounds")
    archive = out / ARCHIVE
    with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as dest:
        for name, value in sorted({**payload, "provenance.json": manifest_raw}.items()):
            zi = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            zi.external_attr = 0o100644 << 16
            dest.writestr(zi, value, compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)
    archived = archive.read_bytes()
    sidecar = f"{sha(archived)}  {ARCHIVE}\n".encode("ascii")
    (out / (ARCHIVE + ".sha256")).write_bytes(sidecar)
    (out / BOM).write_bytes(raw_bom)
    receipt = {"schemaVersion": 1, "purpose": PURPOSE, "publishEligible": False, **identity,
               "files": {key: file_entry(value) for key, value in {
                   ARCHIVE: archived, ARCHIVE + ".sha256": sidecar, BOM: raw_bom}.items()}}
    (out / RECEIPT).write_bytes(json_bytes(receipt))


def validate_package_mode(enabled, hosted, reviewed, link, prelink, quarantine, skip, offline):
    if enabled and (type(hosted) is not dict or type(hosted.get("runAttempt")) is not int
                    or hosted["runAttempt"] != 1 or reviewed or link or prelink or quarantine or skip or offline):
        raise ValueError("Reviewed package requires fresh full hosted build without review-only flags")


def committed_recipe_file(path):
    raw = path.read_bytes()
    git_raw = subprocess.check_output(
        ["git", "show", f"HEAD:{path.relative_to(REPO).as_posix()}"], cwd=REPO)
    if raw != git_raw:
        raise ValueError("Reviewed recipe bytes changed inside workflow")
    return raw


def build(args):
    if sys.platform != "win32" or os.environ.get("PROCESSOR_ARCHITECTURE") != "AMD64":
        raise ValueError("Native Windows x64 is required")
    if sha(args.compiler.read_bytes()) != FIXTURE_CLI:
        raise ValueError("Fixture compiler differs from reviewed release")
    hosted = hosted_identity() if os.environ.get("GITHUB_ACTIONS") == "true" else None
    link_witness = getattr(args, "link_witness", False)
    prelink_witness = getattr(args, "prelink_witness", False)
    candidate_plan = getattr(args, "candidate_quarantine_plan", None)
    reviewed_package = getattr(args, "package_reviewed", False)
    validate_package_mode(reviewed_package, hosted, args.reviewed, link_witness,
                          prelink_witness, candidate_plan, args.skip_native_regression, args.offline)
    package_lane = None
    if reviewed_package:
        package_lane = runpy.run_path(str(HERE / "prepare-windows-desktop-release-notices.py"))
        committed_recipe_file(package_lane["POLICY"])
        committed_recipe_file(package_lane["BOM"])
    candidate_lane = None
    if candidate_plan is not None:
        candidate_lane = runpy.run_path(str(HERE / "windows-desktop-candidate-quarantine-lane.py"))
        candidate_lane["validate_mode"](True, hosted, link_witness, prelink_witness, args.reviewed,
                                        args.skip_native_regression, args.offline)
        candidate_plan = candidate_lane["read_plan"](candidate_plan, os.environ)
    if prelink_witness and not link_witness:
        raise ValueError("Prelink witness requires existing hosted link review")
    if link_witness and (hosted is None or args.reviewed or args.skip_native_regression):
        raise ValueError("Link witness requires full hosted review-only invocation")
    ref = ENGINE_REF.replace("refs/heads/", "refs/remotes/origin/", 1) if hosted else SOURCE
    if endpoints(REPO, "rev-parse", ref) != SOURCE or endpoints(REPO, "rev-parse", SOURCE + "^{tree}") != TREE:
        raise ValueError("Engine public source ref or tree differs")
    work = args.out.resolve()
    hosted_roots = PATHS["checked_hosted_paths"](os.environ, REPO, work) if hosted else ()
    work.mkdir(exist_ok=False, parents=True)
    source = work / "source"
    subprocess.run(["git", "-c", "core.autocrlf=false", "worktree", "add", "--detach", str(source), SOURCE], cwd=REPO, check=True)
    if sha((source / "Cargo.lock").read_bytes()) != LOCK:
        raise ValueError("Lock bytes differ")
    for name, folder in (("generic", HERE / "fixtures/desktop-embed"),
                         ("d3d11", source / "rillframe-dist/fixtures/windows-d3d11")):
        dest = work / name
        dest.mkdir()
        subprocess.run([str(args.compiler), "build", str(folder), "--release"], cwd=dest, check=True)
    test_data = work / "d3d11-test-data"
    test_data.mkdir()
    target = work / "cargo"
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), RUSTUP_TOOLCHAIN=RUST)
    for key in ("RUSTFLAGS", "CFLAGS", "CL", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_TARGET",
                "CARGO_PROFILE_RELEASE_LTO", "CARGO_PROFILE_RELEASE_CODEGEN_UNITS"):
        env.pop(key, None)
    cli = subprocess.check_output(["rustc", "--version"], cwd=source, env=env, text=True).strip()
    if not cli.startswith(f"rustc {RUST} "):
        raise ValueError("Wrong Rust compiler")
    cargo_home = Path(env.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
    mappings = [(work, "/build/nsh-win-desktop"), (cargo_home, "/build/cargo"), (Path.home(), "/build/host")]
    if hosted_roots:
        mappings.extend([(hosted_roots[0], "/build/runner"), (hosted_roots[1], "/build/recipe")])
    rust_maps, msvc_maps = PATHS["mapping_arguments"](mappings)
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(
        rust_maps + ["-C", "link-arg=/PDBALTPATH:nsh_platform_windows.pdb", "-C", "link-arg=/Brepro"])
    # The pinned QuickJS crate replaces CFLAGS internally, but native CL
    # arguments still apply. /pathmap alone is ignored by Microsoft CL.
    env["CL"] = " ".join(msvc_maps)
    switches = ["--locked", "--release", "--target", TARGET, "-p", "nsh-platform-windows",
                "--lib", "--no-default-features", "--features", ",".join(FEATURES)]
    if args.offline:
        switches.insert(0, "--offline")
    link_map = work / "desktop-link.map"
    command = ["cargo", "rustc", *switches, "--crate-type", "cdylib", "--", "-C",
               f"link-arg=/MAP:{link_map}"]
    if link_witness:
        WITNESS = runpy.run_path(str(HERE / "project-windows-desktop-link-witness.py"))
        command.insert(2, "--message-format=json-render-diagnostics")
        if prelink_witness:
            PRELINK = runpy.run_path(str(HERE / "observe-windows-desktop-prelink.py"))
            proxy, observed_env, linker_bytes, proxy_hash, version = PRELINK["prepare"](work, source, target, env)
            command += ["-C", f"linker={proxy}", "-C", "linker-flavor=msvc"]
        else:
            observed_env = env
        events, event_sha, event_bytes = WITNESS["capture"](command, source, observed_env)
        if prelink_witness:
            prelink = PRELINK["finish"](work, linker_bytes, proxy_hash, version)
    else:
        subprocess.run(command, cwd=source, env=env, check=True)
    dll_path = target / TARGET / "release" / "nsh_platform_windows.dll"
    pe = inspect_pe(dll_path)
    PATHS["require_no_private_paths"](dll_path.read_bytes(), env)
    if not link_map.is_file() or not 0 < link_map.stat().st_size <= 64 * 1024 * 1024:
        raise ValueError("Missing or invalid linker map")
    # The map and local compiler diagnostics are never shipped as package members.
    map_raw = link_map.read_bytes()
    pe["linkMapSha256"] = sha(map_raw)
    if link_witness:
        # Observe the exact first build before any native test can alter Cargo outputs.
        details = WITNESS["snapshot"](events, map_raw, source, target)
        del events
        rust_verbose = subprocess.check_output(["rustc", "-vV"], cwd=source, env=env)
        cargo_version = subprocess.check_output(["cargo", "--version"], cwd=source, env=env)
        if not 0 < len(rust_verbose) <= 4096 or not 0 < len(cargo_version) <= 4096:
            raise ValueError("Unexpected toolchain observation size")
        toolchain = {"rustcVerboseSha256": sha(rust_verbose), "cargoVersionSha256": sha(cargo_version),
                     "pinnedRustToolchain": RUST, "releaseLto": "fat", "releaseCodegenUnits": 1,
                     "actualLinkerExecutableIdentityVerified": False}
    (work / "pe-review.json").write_bytes(json_bytes(pe))
    synthetic = work / "generic/.nsh/out/bundle.nshc"
    abi_result = subprocess.run([sys.executable, str(HERE / "test-desktop-embed.py"), str(dll_path), str(synthetic),
                    "--expect-d3d11"], cwd=work, check=True)
    if not args.skip_native_regression:
        d3d_fixture = work / "d3d11/.nsh/out/bundle.nshc"
        testenv = dict(env, NSH_D3D11_FIXTURE_BUNDLE=str(d3d_fixture), NSH_D3D11_FIXTURE_DATA=str(test_data))
        test_command = ["cargo", "test", *switches, "d3d_owner_lease", "--", "--ignored"]
        if candidate_lane is None and not reviewed_package:
            proof = subprocess.check_output(test_command, cwd=source, env=testenv, text=True)
            print(proof, end="")
        else:
            # Same bounded owned native regression used in quarantine, but
            # only package output (no raw native logs) can leave this lane.
            native_lane = candidate_lane or runpy.run_path(str(HERE / "windows-desktop-candidate-quarantine-lane.py"))
            proof = native_lane["capture_native_proof"](test_command, source, testenv)
        if "test result: ok. 1 passed; 0 failed;" not in proof:
            raise ValueError("Exact D3D11 native regression must pass")
    if endpoints(source, "status", "--porcelain"):
        raise ValueError("Pinned build checkout modified")
    cargo_evidence = work / "cargo-review.json"
    subprocess.run([sys.executable, str(HERE / "audit-windows-counted-license-bom.py"), str(source),
                    str(cargo_evidence), *([] if args.offline else ["--prepare-locked"])],
                   cwd=work, env=env, check=True)
    evidence = read_json(cargo_evidence.read_bytes())
    if link_witness:
        if sha(link_map.read_bytes()) != pe["linkMapSha256"] or sha(dll_path.read_bytes()) != pe["sha256"]:
            raise ValueError("Initial linked evidence changed during regression")
        witness = WITNESS["report"](hosted, details, event_sha, event_bytes, pe["linkMapSha256"],
                                    pe, cargo_evidence.read_bytes(), toolchain)
        if prelink_witness:
            witness["explicitPrelinkWitness"] = prelink
        body = json_bytes(witness)
        if len(body) > 2 * 1024 * 1024:
            raise ValueError("Projected link witness outside bound")
        with (work / "link-review-only.json").open("xb") as stream:
            stream.write(body)
    if candidate_lane is not None:
        # This branch is reached only after the exact native ABI and ignored
        # D3D owner-lease tests, audit, same-run explicit link witness and
        # unchanged actual PE/map checks. It never enters --reviewed packaging.
        native_gate = candidate_lane["observed_native_gate"](hosted, dll_path.read_bytes(), abi_result.returncode, proof)
        quarantine = runpy.run_path(str(HERE / "assemble-windows-desktop-candidate-quarantine.py"))
        receipt = quarantine["assemble"](work, candidate_plan, native_gate=native_gate)
        public = candidate_lane["sanitized_receipt"](receipt, hosted, native_gate)
        with (work / candidate_lane["RECEIPT_NAME"]).open("xb") as stream:
            stream.write(public)
        print("Hosted candidate material quarantine verified; metadata only; release not authorized.")
        return
    if reviewed_package:
        initial = dll_path.read_bytes()
        if sha(initial) != pe["sha256"]:
            raise ValueError("Linked DLL changed during native regression")
        # Refuse any unexpected native regression report before package creation.
        native_lane["observed_native_gate"](hosted, initial, abi_result.returncode, proof)
        if sha(cargo_evidence.read_bytes()) != package_lane["A"]["GRAPH"]:
            raise ValueError("Exact reviewed locked audit differs")
        inventory = runpy.run_path(str(HERE / "project-windows-desktop-notice-inventory.py"))[
            "projection"](cargo_evidence.read_bytes())
        members, raw_bom, raw_policy = package_lane["require_reviewed"](
            *package_lane["collect"](work, source, cargo_home, json_bytes(inventory)))
        if raw_policy != committed_recipe_file(package_lane["POLICY"]) or raw_bom != committed_recipe_file(package_lane["BOM"]):
            raise ValueError("Reviewed notice recipe or BOM changed")
        if dll_path.read_bytes() != initial or endpoints(source, "status", "--porcelain"):
            raise ValueError("Tested DLL or pinned source changed during notice materialization")
        graph_ids = {f'{p["name"]}-{p["version"]}' for p in evidence["packages"]}
        out = work / "release-input"
        package(out, initial, raw_policy, raw_bom, members, hosted, graph_ids)
        checked = runpy.run_path(str(HERE / "check-windows-desktop-upload-scope.py"))["verify_input"](
            out, hosted, raw_policy, {"reviewPolicySha256": sha(raw_policy), "engineDllSha256": sha(initial)})
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="ascii", newline="\n") as stream:
            for key, value in checked.items():
                if not HASH.fullmatch(value):
                    raise ValueError("Invalid candidate byte commitment")
                stream.write(f"{key}={value}\n")
        print(json.dumps({"intendedReleaseTag": INTENDED_PACKAGE_TAG, "publishEligible": False,
                          **checked}, sort_keys=True))
        return
    if not args.reviewed:
        print(json.dumps({"status": "verification-only: reviewed notice policy absent",
                          "publishEligible": False, "pe": pe, "sourceRevision": SOURCE}, sort_keys=True))
        return
    if args.skip_native_regression or hosted is None:
        raise ValueError("Only full fresh verified hosted run can stage official receipt")
    reviewed = args.reviewed.resolve()
    # A future reviewed policy must land in the recipe. A run argument may
    # not substitute a mutable review supplied by an untrusted branch.
    checked_policy = HERE / "windows-desktop-release-policy.json"
    if not checked_policy.is_file():
        raise ValueError("Reviewed policy not registered")
    raw_policy = checked_policy.read_bytes()
    git_policy = subprocess.check_output(["git", "show", f"HEAD:{checked_policy.relative_to(REPO).as_posix()}"],
                                         cwd=REPO)
    if raw_policy != git_policy:
        raise ValueError("Reviewed policy changed inside workflow")
    raw_bom = trusted_file(reviewed, BOM)
    policy = read_json(raw_policy)
    members = {}
    for name in policy["staticMembers"]:
        if name in HEADERS:
            real = source / ("rillframe-dist/" + name.split("/")[1] if name.startswith("include/") else name)
            members[name] = real.read_bytes()
        else:
            members[name] = trusted_file(reviewed, name)
    graph_ids = {f'{p["name"]}-{p["version"]}' for p in evidence["packages"]}
    package(work / "release-input", dll_path.read_bytes(), raw_policy, raw_bom, members, hosted, graph_ids)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--out", required=True, type=Path)
    cli.add_argument("--compiler", required=True, type=lambda p: Path(p).resolve())
    cli.add_argument("--reviewed", type=Path, help=argparse.SUPPRESS)
    cli.add_argument("--package-reviewed", action="store_true", help="exact reviewed ordinary hosted package candidate")
    cli.add_argument("--offline", action="store_true")
    cli.add_argument("--link-witness", action="store_true", help="hosted review-only map/Cargo metadata")
    cli.add_argument("--prelink-witness", action="store_true", help="explicit hosted MSVC proxy review only")
    cli.add_argument("--skip-native-regression", action="store_true", help="local linker triage only")
    cli.add_argument("--candidate-quarantine-plan", type=Path, help="exact reviewed plan for hosted metadata-only quarantine")
    args = cli.parse_args()
    if args.skip_native_regression and os.environ.get("GITHUB_ACTIONS") == "true":
        cli.error("Native regression required on GitHub")
    build(args)


if __name__ == "__main__":
    main()
