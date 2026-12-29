"""Normal hosted r2/r3/r4 candidates: exact reviewed additive desktop source.
Default profile remains r2. No public Release is created; r1 stays independent.
"""
import argparse
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys

HERE = Path(__file__).resolve().parent
B = runpy.run_path(str(HERE / "build-windows-desktop-release.py"))
N = runpy.run_path(str(HERE / "prepare-windows-desktop-release-notices.py"))
PE = runpy.run_path(str(HERE / "windows-desktop-pe.py"))
S = runpy.run_path(str(HERE / "check-windows-desktop-upload-scope.py"))
sha, canonical, exact_json = B["sha"], B["json_bytes"], B["read_json"]
SOURCE = "10883202d54a918ff24d9b5abda280c2509b897e"
TREE = "13d609a103f41f3364245585c2e5df8b2aab21f7"
ENGINE_REF = "refs/remotes/origin/codex/windows-desktop-release-source-r2"
WORKFLOW = ".github/workflows/rillframe-windows-desktop-release-r2.yml"
TAG = "nsh-windows-desktop-v1-r2"
OLD_MANIFEST = "d87742dc533d277d80b6b765148f888d757ca7e606b36ea207a127c6b440e64b"
NEW_MANIFEST = "cbe94d08c3c4fcc48fcdf17ba5f62f39953e3ba0158ac277a7e9ff970517ae86"
NEW_HEADERS = {
    "include/nsh_desktop_embed_v2.h": "5767af116cc44489cde46ff000271e4cd90205a35faa11121abd295b8f333dd8",
    "include/nsh_windows_desktop_host_v1.h": "3d8d16076e2561732a467a87c24526ed4fb78fd4fb935e51c2e38765d5dbf732",
}
HEADERS = B["HEADERS"] | set(NEW_HEADERS)
RELEASE_SOURCE = (SOURCE, TREE, HEADERS)
EXPORTS = tuple(sorted((*PE["EXPORTS"], "nsh_desktop_embed_query_v2", "nsh_windows_desktop_host_query_v1")))
POLICY = HERE / "windows-desktop-r2-release-policy.json"
BOM = HERE / "windows-desktop-r2-release-bom.json"
SOURCE_NOTICE = "licenses/native-components/SOURCE-AND-RUNTIME.txt"
OPTIONS_TESTS = {
    "desktop_embed::options_tests::invalid_options_rejected_without_creation",
    "desktop_embed::options_tests::options_apply_only_initial_public_configuration",
    "desktop_embed::options_tests::v2_invalid_option_buffers_rejected_before_read_or_create",
    "desktop_embed::options_tests::v2_invalid_options_leave_no_retired_handle",
    "desktop_embed::options_tests::version_queries_keep_v1_and_v2_separate",
}
HOST_TESTS = {
    "desktop_embed::host::tests::live_host_window_and_view_scoped_wake",
    "desktop_embed::host::tests::query_layout_and_closed_lookup",
}
PROFILE = "r2"
V3_TESTS = {
    "desktop_embed::v3_tests::snapshot_guard_is_owner_thread_wide_and_resets",
    "desktop_embed::v3_tests::v3_separate_query_and_snapshot_bounds",
    "desktop_embed::v3_tests::close_control_coalesces_independent_of_full_queue",
}


IMAGE_TLS_TESTS = {
    "image::tests::image_callback_cancellation_during_own_tls_destruction_does_not_panic",
    "image::tests::image_callback_cancellation_handles_reentrancy_and_releases_borrow_before_drop",
}
IMAGE_TLS_FILTER = "image::tests::image_callback_cancellation"


def select_profile(profile):
    """One explicit immutable reviewed profile per CLI invocation.

    The existing r2 constants and all validation paths remain the default;
    there is no user-supplied source, policy, exports, or manifest override.
    """
    global PROFILE, SOURCE, TREE, ENGINE_REF, TAG, NEW_HEADERS, HEADERS
    global RELEASE_SOURCE, EXPORTS, POLICY, BOM, HOST_TESTS
    if profile == PROFILE:
        return
    need(PROFILE == "r2" and profile in ("r3", "r4"), "Unsupported or mixed reviewed package profile")
    PROFILE = profile
    if profile == "r3":
        SOURCE = "1dea92f4cba2f37a13fe622f4e74a39ddf780dba"
        TREE = "4a6a45ea8a298f732f7d00d8f1a4e728dfc838ac"
        ENGINE_REF = "refs/remotes/origin/codex/windows-desktop-release-source-r3"
        TAG = "nsh-windows-desktop-v1-r3"
    else:
        SOURCE = "712c77097c1fed5e9a5f4a4713837355352920bb"
        TREE = "c46cd85c2136036c574c2d576fb1ea5df994296a"
        ENGINE_REF = "refs/remotes/origin/codex/windows-desktop-release-source-r4-candidate"
        TAG = "nsh-windows-desktop-v1-r4"
    NEW_HEADERS = {**NEW_HEADERS, "include/nsh_desktop_embed_v3.h":
        "108d9a460466fd6ddc8ab3ed3963de7bf895de0d21f7596f01ee2eb48508cce9"}
    HEADERS = B["HEADERS"] | set(NEW_HEADERS)
    RELEASE_SOURCE = (SOURCE, TREE, HEADERS)
    EXPORTS = tuple(sorted((*EXPORTS, "nsh_desktop_embed_query_v3")))
    POLICY = HERE / f"windows-desktop-{profile}-release-policy.json"
    BOM = HERE / f"windows-desktop-{profile}-release-bom.json"
    HOST_TESTS = HOST_TESTS | {
        "desktop_embed::host::tests::native_v3_close_is_owner_control_not_window_destruction",
        "desktop_embed::host::tests::evaluation_snapshot_refuses_any_ordinary_shared_draw",
    }


def need(ok, message):
    if not ok:
        raise ValueError(message)


def hosted_identity():
    recipe = B["endpoints"](B["REPO"], "rev-parse", "HEAD")
    required = {
        "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
        "GITHUB_REPOSITORY": B["REPOSITORY"], "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REF": "refs/heads/main", "GITHUB_SHA": recipe,
        "GITHUB_WORKFLOW_REF": f'{B["REPOSITORY"]}/{WORKFLOW}@refs/heads/main',
        "GITHUB_RUN_ATTEMPT": "1",
    }
    need(all(os.environ.get(k) == v for k, v in required.items()), "Wrong reviewed hosted identity")
    run = os.environ.get("GITHUB_RUN_ID", "")
    need(re.fullmatch(r"[1-9][0-9]{0,18}", run), "Invalid run")
    return dict(repository=B["REPOSITORY"], workflowPath=WORKFLOW, sourceRef=B["SOURCE_REF"],
                recipeHeadSha=recipe, sourceRevision=SOURCE, sourceTree=TREE,
                cargoLockSha256=B["LOCK"], runId=int(run), runAttempt=1)


def normalize_audit(raw):
    """Only two source identity fields and exact changed workspace manifest
    can differ from the already independently reviewed 443-package audit.
    The caller compares the normalized whole report against the old exact digest.
    """
    need(0 < len(raw) <= 4 << 20, "Audit outside bound")
    report = exact_json(raw)
    need(report["sourceRevision"] == SOURCE and report["sourceTree"] == TREE, "Wrong reviewed audit identity")
    rows = [row for row in report["packages"] if row["name"] == "nsh-platform-windows"]
    need(len(rows) == 1 and rows[0]["source"] is None and rows[0]["manifestSha256"] == NEW_MANIFEST,
         "Unexpected r2 workspace dependency manifest")
    report["sourceRevision"], report["sourceTree"] = B["SOURCE"], B["TREE"]
    rows[0]["manifestSha256"] = OLD_MANIFEST
    return canonical(report)


def old_inventory(actual_audit):
    normalized = normalize_audit(actual_audit)
    need(sha(normalized) == N["A"]["GRAPH"], "Actual reviewed desktop graph/notice evidence drift")
    return canonical(runpy.run_path(str(HERE / "project-windows-desktop-notice-inventory.py"))[
        "projection"](normalized))


def update_reviewed_manifest(old_bom, old_policy):
    """Derive reviewed r2 pins from r1 checked notice recipe; no new license selection."""
    bom, policy = exact_json(old_bom), exact_json(old_policy)
    need(policy["staticMembers"][SOURCE_NOTICE] == sha(N["EXTRA_NOTICE"]), "Old source notice pin differs")
    need(not set(NEW_HEADERS) & set(policy["staticMembers"]), "New header already present")
    notice = N["EXTRA_NOTICE"].replace(B["SOURCE"].encode("ascii"), SOURCE.encode("ascii"))
    need(notice != N["EXTRA_NOTICE"] and B["SOURCE"].encode("ascii") not in notice, "Source notice did not update")
    bom.update(sourceRevision=SOURCE, sourceTree=TREE)
    raw_bom = canonical(bom)
    policy.update(sourceRevision=SOURCE, sourceTree=TREE, bomSha256=sha(raw_bom))
    policy["staticMembers"].update(NEW_HEADERS)
    policy["staticMembers"][SOURCE_NOTICE] = sha(notice)
    return raw_bom, canonical(policy), notice


def committed_r2():
    old_bom = B["committed_recipe_file"](N["BOM"])
    old_policy = B["committed_recipe_file"](N["POLICY"])
    bom, policy, notice = update_reviewed_manifest(old_bom, old_policy)
    need(bom == B["committed_recipe_file"](BOM) and policy == B["committed_recipe_file"](POLICY),
         "Exact reviewed committed policy/BOM differs")
    return bom, policy, notice


def collect_r2(work, source, cargo_home, audit):
    expected_bom, expected_policy, notice = committed_r2()
    inventory = old_inventory(audit)
    # Old corpus materialization still requires ALL old exact license hashes,
    # read from checked current public source bytes and locked crate archives.
    members, old_bom, old_policy = N["require_reviewed"](
        *N["collect"](work, source, cargo_home, inventory, workspace_git=source))
    bom, policy, new_notice = update_reviewed_manifest(old_bom, old_policy)
    need((bom, policy, new_notice) == (expected_bom, expected_policy, notice), "Reviewed material policy drift")
    for member, expected in NEW_HEADERS.items():
        raw = N["A"]["read"](source, "rillframe-dist/" + member.split("/")[1], 512 << 10)
        need(sha(raw) == expected, "New header differs")
        members[member] = raw
    members[SOURCE_NOTICE] = notice
    graph = set(exact_json(bom)["packages"])
    B["reviewed_legal"](exact_json(policy), exact_json(bom), bom, members, graph,
                        release_source=RELEASE_SOURCE)
    return members, bom, policy, graph


def verify_directory(directory, identity, expected):
    need(set(expected) == {"archiveSha256", "receiptSha256", "dllSha256"}
         and all(type(v) is str and B["HASH"].fullmatch(v) for v in expected.values()), "Bad build commitments")
    bom, policy, _ = committed_r2()
    need(B["trusted_file"](directory, B["BOM"], 2 << 20) == bom, "Downloaded reviewed BOM differs")
    observed = S["verify_input"](directory, identity, policy,
                                 {"reviewPolicySha256": sha(policy), "engineDllSha256": expected["dllSha256"]},
                                 release_source=RELEASE_SOURCE, expected_exports=EXPORTS)
    need(observed == expected, "Downloaded reviewed package differs from actual build")
    return (f'{observed["archiveSha256"]}  {B["ARCHIVE"]}\n'
            f'{observed["receiptSha256"]}  {B["RECEIPT"]}\n').encode("ascii")


def exact_native_tests(proof, names):
    lines = proof.splitlines()
    tests = [line for line in lines if line.startswith("test ") and not line.startswith("test result:")]
    results = [line for line in lines if line.startswith("test result:")]
    expected = {f"test {name} ... ok" for name in names}
    need(len(tests) == len(expected) and set(tests) == expected and len(results) == 1
         and re.fullmatch(rf"test result: ok\. {len(expected)} passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out; finished in [0-9]+(?:\.[0-9]+)?s", results[0]),
         "Exact reviewed native tests failed or ambiguous")


def exact_native_test_listing(proof, names):
    lines = [line for line in proof.splitlines() if line]
    expected = {f"{name}: test" for name in names}
    need(len(lines) == len(expected) + 1 and set(lines[:-1]) == expected
         and lines[-1] == f"{len(expected)} tests, 0 benchmarks",
         "Exact reviewed native test listing differs")


def build(out, compiler):
    identity = hosted_identity()
    need(sys.platform == "win32" and os.environ.get("PROCESSOR_ARCHITECTURE") == "AMD64", "Native Windows x64 required")
    committed_r2()
    need(sha(compiler.read_bytes()) == B["FIXTURE_CLI"], "Fixture compiler differs")
    need(B["endpoints"](B["REPO"], "rev-parse", ENGINE_REF) == SOURCE
         and B["endpoints"](B["REPO"], "rev-parse", SOURCE + "^{tree}") == TREE, "Pinned reviewed public source differs")
    work = out.resolve()
    roots = B["PATHS"]["checked_hosted_paths"](os.environ, B["REPO"], work)
    work.mkdir(exist_ok=False, parents=True)
    source = work / "source"
    subprocess.run(["git", "-c", "core.autocrlf=false", "worktree", "add", "--detach", str(source), SOURCE],
                   cwd=B["REPO"], check=True)
    need(sha((source / "Cargo.lock").read_bytes()) == B["LOCK"]
         and sha((source / "crates/nsh-platform-windows/Cargo.toml").read_bytes()) == NEW_MANIFEST, "Reviewed lock/manifest differs")
    for name, folder in (("generic", HERE / "fixtures/desktop-embed"),
                         ("d3d11", source / "rillframe-dist/fixtures/windows-d3d11")):
        dest = work / name
        dest.mkdir()
        subprocess.run([str(compiler), "build", str(folder), "--release"], cwd=dest, check=True)
    test_data = work / "d3d11-test-data"
    test_data.mkdir()
    target = work / "cargo"
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), RUSTUP_TOOLCHAIN=B["RUST"])
    for key in ("RUSTFLAGS", "CFLAGS", "CL", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_TARGET",
                "CARGO_PROFILE_RELEASE_LTO", "CARGO_PROFILE_RELEASE_CODEGEN_UNITS"):
        env.pop(key, None)
    need(subprocess.check_output(["rustc", "--version"], cwd=source, env=env, text=True).startswith(f'rustc {B["RUST"]} '), "Wrong Rust compiler")
    cargo_home = Path(env["CARGO_HOME"]).resolve()
    mappings = [(work, "/build/nsh-win-desktop"), (cargo_home, "/build/cargo"),
                (Path.home(), "/build/host"), (roots[0], "/build/runner"), (roots[1], "/build/recipe")]
    rust_maps, msvc_maps = B["PATHS"]["mapping_arguments"](mappings)
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(rust_maps + [
        "-C", "link-arg=/PDBALTPATH:nsh_platform_windows.pdb", "-C", "link-arg=/Brepro"])
    env["CL"] = " ".join(msvc_maps)
    switches = ["--locked", "--release", "--target", B["TARGET"], "-p", "nsh-platform-windows",
                "--lib", "--no-default-features", "--features", ",".join(B["FEATURES"])]
    link_map = work / "desktop-link.map"
    subprocess.run(["cargo", "rustc", *switches, "--crate-type", "cdylib", "--", "-C",
                    f"link-arg=/MAP:{link_map}"], cwd=source, env=env, check=True)
    dll_path = target / B["TARGET"] / "release" / "nsh_platform_windows.dll"
    initial = dll_path.read_bytes()
    pe = PE["inspect"](initial, expected_exports=EXPORTS)
    B["PATHS"]["require_no_private_paths"](initial, env)
    need(link_map.is_file() and 0 < link_map.stat().st_size <= 64 << 20, "Missing linker map")
    native = runpy.run_path(str(HERE / "windows-desktop-candidate-quarantine-lane.py"))
    synthetic = work / "generic/.nsh/out/bundle.nshc"
    foreign_tests = [
            ("test-desktop-embed.py", "Generic desktop ABI: packaged JS roundtrip, event, bounds and owner/close gates passed", ["--expect-d3d11"]),
            ("test-desktop-host-r2.py", "R2 desktop ABI: real JS wake/request/post, v2 window options, owner identity and native/ABI close passed", [])]
    if PROFILE in ("r3", "r4"):
        foreign_tests.append(("test-desktop-host-r3.py", "R3 desktop ABI: visible owner close, independent wake, hidden evaluation readback and old queries passed", []))
    for script, marker, flags in foreign_tests:
        proof = native["capture_native_proof"]([sys.executable, str(HERE / script), str(dll_path), str(synthetic), *flags],
                                              work, env, timeout=90)
        need(proof.strip() == marker, "Unexpected foreign native ABI proof")
        print(marker)
    testenv = dict(env, NSH_D3D11_FIXTURE_BUNDLE=str(work / "d3d11/.nsh/out/bundle.nshc"),
                   NSH_D3D11_FIXTURE_DATA=str(test_data))
    # Same target/profile; first one compiles the pinned native Rust harness,
    # subsequent filters reuse it. No second engine DLL or release rebuild.
    native_tests = [
            ("d3d_owner_lease", {native["D3D_TEST"]}, ["--ignored"]),
            ("desktop_embed::options_tests", OPTIONS_TESTS, []),
            ("desktop_embed::host::tests", HOST_TESTS, [])]
    if PROFILE in ("r3", "r4"):
        subprocess.run([sys.executable, "-B", str(source / "rillframe-dist/test-desktop-v3-source.py")], cwd=source, check=True)
        native_tests.append(("desktop_embed::v3_tests", V3_TESTS, []))
    if PROFILE == "r4":
        listing = native["capture_native_proof"](
            ["cargo", "test", *switches, IMAGE_TLS_FILTER, "--", "--list"], source, testenv)
        exact_native_test_listing(listing, IMAGE_TLS_TESTS)
        native_tests.append((IMAGE_TLS_FILTER, IMAGE_TLS_TESTS, []))
    for pattern, names, flags in native_tests:
        proof = native["capture_native_proof"](["cargo", "test", *switches, pattern, "--", *flags, "--test-threads=1"], source, testenv)
        exact_native_tests(proof, names)
        print(f"Actual native {pattern}: {len(names)}/{len(names)}")
    need(dll_path.read_bytes() == initial and not B["endpoints"](source, "status", "--porcelain"),
         "Tested DLL or pinned source changed")
    audit = work / "cargo-review.json"
    subprocess.run([sys.executable, str(HERE / "audit-windows-counted-license-bom.py"), str(source),
                    str(audit), "--prepare-locked"], cwd=work, env=env, check=True)
    members, bom, policy, graph = collect_r2(work, source, cargo_home, audit.read_bytes())
    need(dll_path.read_bytes() == initial and not B["endpoints"](source, "status", "--porcelain"), "Reviewed tested bytes/source drift")
    release = work / "release-input"
    B["package"](release, initial, policy, bom, members, identity, graph, release_source=RELEASE_SOURCE)
    observed = S["verify_input"](release, identity, policy,
                                 {"reviewPolicySha256": sha(policy), "engineDllSha256": pe["sha256"]},
                                 release_source=RELEASE_SOURCE, expected_exports=EXPORTS)
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="ascii", newline="\n") as stream:
        for key, value in observed.items():
            need(B["HASH"].fullmatch(value), "Invalid commitment")
            stream.write(f"{key}={value}\n")
    print(f"Reviewed normal candidate {TAG}: native tests and exact package commitments verified; no Release publication.")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--profile", choices=("r2", "r3", "r4"), default="r2")
    subs = cli.add_subparsers(dest="mode", required=True)
    build_cli = subs.add_parser("build")
    build_cli.add_argument("--out", type=Path, required=True)
    build_cli.add_argument("--compiler", type=lambda p: Path(p).resolve(), required=True)
    verify = subs.add_parser("verify")
    verify.add_argument("--directory", type=Path, required=True)
    subject = verify.add_mutually_exclusive_group(required=True)
    subject.add_argument("--emit-subjects", type=Path)
    subject.add_argument("--compare-subjects", type=Path)
    args = cli.parse_args()
    select_profile(args.profile)
    if args.mode == "build":
        build(args.out, args.compiler)
        return
    expected = {key: os.environ[var] for key, var in (
        ("archiveSha256", "NSH_CANDIDATE_ARCHIVE_SHA256"),
        ("receiptSha256", "NSH_CANDIDATE_RECEIPT_SHA256"),
        ("dllSha256", "NSH_CANDIDATE_DLL_SHA256"))}
    subjects = verify_directory(args.directory, hosted_identity(), expected)
    if args.emit_subjects:
        with args.emit_subjects.open("xb") as stream:
            stream.write(subjects)
    else:
        need(not args.compare_subjects.is_symlink() and args.compare_subjects.read_bytes() == subjects,
             "Attested reviewed subjects changed")
    print("Exact reviewed same-run package commitments verified; no Release publication.")


if __name__ == "__main__":
    main()
