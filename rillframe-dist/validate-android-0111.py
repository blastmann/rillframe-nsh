#!/usr/bin/env python3
"""Manual own-fork Android 0.11.1 migration validation; never a release."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import zipfile

REPO = "blastmann/rillframe-nsh"
REF = "refs/heads/dot/nsh-0111-android-validation"
SOURCE_TREE = "bbba838d7894066a5218b1d921cc4bc3294a0285"
PREVIOUS_VALIDATION_COMMIT = "3c0d09bb1ca32f1d6ec786e763e29d25ded3e298"
PREVIOUS_VALIDATION_TREE = "3644d639a5e603ac8750597f98d4cbfa3efe0e3e"
CORRECTION_PATHS = {".github/workflows/rillframe-packages.yml", "rillframe-dist/validate-android-0111.py"}
LOCK_SHA = "b1654ecddebcfddec14f23cce0442e708479602df4f28f6cbdbdf417a68e9cb0"
MANIFEST_SHA = "88a30badb5a30aa4c92132340d255a55714f1dceef44c8de66d56ffe4642d390"
WORKFLOW_PATHS = {
    ".github/workflows/rillframe-packages.yml",
    "rillframe-dist/validate-android-0111.py",
    "rillframe-dist/ANDROID-0111-VALIDATION.md",
}
ABIS = {"arm64-v8a": (2, 183), "armeabi-v7a": (1, 40), "x86_64": (2, 62)}

def require(ok, why):
    if not ok:
        raise SystemExit(why)

def output(*args):
    return subprocess.check_output(args, text=True).strip()

def sha(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

def preflight():
    # No shell interpolation of dispatch input, and no permission beyond
    # the exact reviewed first attempt in the authorized public fork.
    for key, expected in (
        ("GITHUB_REPOSITORY", REPO), ("GITHUB_REF", REF),
        ("GITHUB_EVENT_NAME", "workflow_dispatch"), ("GITHUB_RUN_ATTEMPT", "1"),
        ("RILLFRAME_ANDROID_CANDIDATE", "true"),
    ):
        require(os.environ.get(key) == expected, f"wrong validation context: {key}")
    revision = os.environ.get("EXPECTED_REVISION", "")
    tree = os.environ.get("EXPECTED_TREE", "")
    for value in (revision, tree):
        require(re.fullmatch("[0-9a-f]{40}", value), "missing or invalid reviewed Git pin")
    require(output("git", "rev-parse", "HEAD") == revision == os.environ.get("GITHUB_SHA"), "revision mismatch")
    require(output("git", "rev-parse", "HEAD^{tree}") == tree, "tree mismatch")
    require(output("git", "rev-parse", "HEAD^1") == PREVIOUS_VALIDATION_COMMIT, "reviewed validation parent mismatch")
    require(output("git", "rev-parse", "HEAD^1^{tree}") == PREVIOUS_VALIDATION_TREE, "reviewed validation parent tree mismatch")
    require(output("git", "rev-parse", "HEAD~2^{tree}") == SOURCE_TREE, "reviewed source parent mismatch")
    require(set(output("git", "diff", "--name-only", "HEAD~2", "HEAD").splitlines()) == WORKFLOW_PATHS, "unexpected candidate source changes")
    require(set(output("git", "diff", "--name-only", "HEAD^1", "HEAD").splitlines()) == CORRECTION_PATHS, "unexpected validation correction")
    require(not output("git", "status", "--porcelain", "--untracked-files=no"), "tracked source changed")
    require(sha("Cargo.lock") == LOCK_SHA and sha("Cargo.toml") == MANIFEST_SHA, "unexpected dependency graph input")
    print(f"validation-only revision={revision} tree={tree} sourceParentTree={SOURCE_TREE}; compact Sheet NOT ADMITTED", flush=True)

def run(*args):
    print("+", *args, flush=True)
    subprocess.run(args, check=True)

def toolchain():
    require(output("rustc", "--version").startswith("rustc 1.99.1 "), "unexpected Rust compiler")
    require(os.environ.get("RUSTUP_TOOLCHAIN") == "1.99.1", "wrong Rustup toolchain selection")
    require(output("rustup", "show", "active-toolchain").startswith("1.99.1-x86_64-unknown-linux-gnu"), "unexpected active Rustup toolchain")
    print(output("cargo", "--version"), flush=True)
    print(output("rustc", "-Vv"), flush=True)
    # No lockfile update or new dependency graph can be hidden in this lane.
    graph = json.loads(output("cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"))
    wanted = {"nsh-cli", "nsh-core", "nsh-base", "nsh-platform-android", "xtask"}
    actual = {p["name"]: p["version"] for p in graph["packages"] if p["name"] in wanted}
    require(actual == {name: "0.11.1" for name in wanted}, "wrong workspace package graph")
    preflight()

def exact_tests(args, names):
    cmd = ["cargo", "test", "--locked", *args]
    listing = output(*cmd, "--", "--list")
    for name in names:
        require(listing.splitlines().count(f"{name}: test") == 1, f"test not registered exactly once: {name}")
        print(f"running exact test: {name}", flush=True)
        result = subprocess.run([*cmd, "--", name, "--exact", "--test-threads=1"], check=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        print(result.stdout, flush=True)
        lines = result.stdout.splitlines()
        named = [line for line in lines if re.fullmatch(r"test .+ \.\.\. .+", line)]
        summaries = [line for line in lines if line.startswith("test result:")]
        require(lines.count("running 1 test") == 1 and named == [f"test {name} ... ok"],
                f"missing, wrong or duplicate named test receipt: {name}")
        require(len(summaries) == 1 and re.fullmatch(
            r"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out; finished in [0-9]+(?:\.[0-9]+)?s",
            summaries[0]), f"missing or malformed full test result: {name}")

def host_tests():
    toolchain()
    run(sys.executable, "-B", "crates/nsh-platform-android/tests/video-audio-focus-source.py")
    exact_tests(["-p", "nsh-cli", "--bin", "nsh"], [
        "android::tests::runtime_profile_and_native_libraries_are_exact_and_opt_in",
        "android::tests::tv_launcher_and_picture_in_picture_are_independent_opt_ins",
        "package::tests::android_selected_product_runtime_never_lowers_or_globally_raises_min_sdk",
        "package::tests::android_min_sdk_defaults_and_is_checked",
    ])
    exact_tests(["-p", "nsh-core", "--lib"], [
        "element::events::tests::video_progress_distinguishes_absent_and_false_focus_fields",
    ])
    exact_tests(["-p", "nsh-base", "--test", "base"], [
        "popups::popover_touch_backdrop_is_hidden_from_assistive_technologies",
        "popups::popover_touch_backdrop_explicit_exposure_preserves_pointer_dismissal",
    ])
    exact_tests(["-p", "xtask"], [
        "android::tests::a_command_opcode_is_used_once",
        "android::tests::an_aar_carries_the_rules_that_keep_the_runtime_and_its_profile",
    ])
    preflight()

def focus_fixture():
    home = Path(os.environ["KOTLIN_HOME"])
    android = Path(os.environ["ANDROID_HOME"]) / "platforms/android-35/android.jar"
    out = Path(os.environ["RUNNER_TEMP"]) / "video-focus-regression"
    require(android.is_file() and not out.exists(), "Android fixture prerequisites absent or stale")
    run(str(home / "bin/kotlinc"), "-jvm-target", "17", "-classpath", str(android), "-d", str(out),
        "crates/nsh-platform-android/kotlin/com/longbridge/nsh/VideoAudioFocus.kt",
        "crates/nsh-platform-android/tests/kotlin/VideoAudioFocusRegression.kt")
    run("java", "-cp", os.pathsep.join(map(str, (out, home / "lib/kotlin-stdlib.jar", android))),
        "com.longbridge.nsh.VideoAudioFocusRegression")
    print("injected VideoAudioFocus regression PASS (no actual player/device)", flush=True)

def android_compile(abi):
    require(abi in ABIS, "unexpected ABI")
    toolchain()
    if abi == "arm64-v8a":
        focus_fixture()
    runtime = Path("target/android/release")
    require(not runtime.exists(), "stale Android runtime output")
    run("cargo", "--locked", "xtask", "android", "--release", "--abi", abi)
    require((runtime / "android-host-min-sdk.txt").read_bytes() == b"28\n", "missing exact product minimum")
    require({p.name for p in (runtime / "lib").iterdir()} == {abi}, "wrong ABI output set")
    dex = runtime / "classes.dex"
    with dex.open("rb") as stream:
        require(stream.read(4) == b"dex\n", "invalid dex output")
    lib = runtime / "lib" / abi / "libnsh.so"
    with lib.open("rb") as stream:
        elf = stream.read(20)
    cls, machine = ABIS[abi]
    require(elf[:4] == b"\x7fELF" and elf[4] == cls and elf[5] == 1
            and int.from_bytes(elf[18:20], "little") == machine, "wrong ELF ABI")
    with zipfile.ZipFile(runtime / "classes.jar") as jar:
        expected = {"com/longbridge/nsh/VideoAudioFocus.class", "com/longbridge/nsh/RillframeHost.class",
                    "com/longbridge/nsh/MpvComponent.class", "com/longbridge/nsh/Native.class"}
        require(expected <= set(jar.namelist()) and "kotlin/Unit.class" not in jar.namelist(), "wrong host class closure")
    with zipfile.ZipFile(runtime / "kotlin-stdlib.jar") as jar:
        require("kotlin/Unit.class" in jar.namelist(), "missing Kotlin standard library")
    for p in (dex, lib, runtime / "symbols" / abi / "libnsh.so", runtime / "classes.jar",
              runtime / "kotlin-stdlib.jar", runtime / "android-host-min-sdk.txt"):
        print(f"{p}: {p.stat().st_size} bytes sha256={sha(p)}", flush=True)
    preflight()
    print(f"{abi} native + Java/Kotlin host compile only; NOT an APK/device/Sheet/Store or release acceptance", flush=True)

def self_test():
    # No toolchain, network, or source mutation: exercise the actual
    # validator with injected Git receipts and exact test-list results.
    from unittest.mock import patch
    revision, tree = "a" * 40, "b" * 40
    env = {
        "GITHUB_REPOSITORY": REPO, "GITHUB_REF": REF,
        "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
        "RILLFRAME_ANDROID_CANDIDATE": "true", "GITHUB_SHA": revision,
        "EXPECTED_REVISION": revision, "EXPECTED_TREE": tree,
    }
    receipts = {
        ("git", "rev-parse", "HEAD"): revision,
        ("git", "rev-parse", "HEAD^{tree}"): tree,
        ("git", "rev-parse", "HEAD^1"): PREVIOUS_VALIDATION_COMMIT,
        ("git", "rev-parse", "HEAD^1^{tree}"): PREVIOUS_VALIDATION_TREE,
        ("git", "rev-parse", "HEAD~2^{tree}"): SOURCE_TREE,
        ("git", "diff", "--name-only", "HEAD~2", "HEAD"): "\n".join(sorted(WORKFLOW_PATHS)),
        ("git", "diff", "--name-only", "HEAD^1", "HEAD"): "\n".join(sorted(CORRECTION_PATHS)),
        ("git", "status", "--porcelain", "--untracked-files=no"): "",
    }
    hashes = {"Cargo.lock": LOCK_SHA, "Cargo.toml": MANIFEST_SHA}
    cases = 0
    def check_env(overrides=None, changed=None, altered=None, success=False):
        nonlocal cases
        cases += 1
        try:
            with patch.dict(os.environ, env | (overrides or {}), clear=True), \
                 patch(__name__ + ".output", side_effect=lambda *args: (receipts | (changed or {}))[args]), \
                 patch(__name__ + ".sha", side_effect=lambda path: (hashes | (altered or {}))[str(path)]):
                preflight()
        except SystemExit:
            require(not success, "valid synthetic preflight rejected")
        else:
            require(success, "invalid synthetic preflight accepted")
    check_env(success=True)
    for key, value in [
        ("GITHUB_REPOSITORY", "other/repo"), ("GITHUB_REF", "refs/heads/main"),
        ("GITHUB_EVENT_NAME", "push"), ("GITHUB_RUN_ATTEMPT", "2"),
        ("RILLFRAME_ANDROID_CANDIDATE", "false"), ("EXPECTED_REVISION", "bad"),
        ("EXPECTED_TREE", "c" * 40), ("GITHUB_SHA", "c" * 40),
    ]:
        check_env(overrides={key: value})
    for key, value in [
        (("git", "rev-parse", "HEAD^1"), "c" * 40),
        (("git", "rev-parse", "HEAD^1^{tree}"), "c" * 40),
        (("git", "rev-parse", "HEAD~2^{tree}"), "c" * 40),
        (("git", "diff", "--name-only", "HEAD~2", "HEAD"), "Cargo.lock"),
        (("git", "diff", "--name-only", "HEAD^1", "HEAD"), "Cargo.lock"),
        (("git", "status", "--porcelain", "--untracked-files=no"), " M Cargo.toml"),
    ]:
        check_env(changed={key: value})
    check_env(altered={"Cargo.lock": "0" * 64})
    summary = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 17 filtered out; finished in 0.01s"
    good = f"running 1 test\ntest wanted ... ok\n\n{summary}"
    for listing, receipt, success in [
        ("wanted: test", good, True),
        ("other: test", good, False),
        ("wanted: test\nwanted: test", good, False),
        ("wanted: test", summary, False),
        ("wanted: test", good.replace("test wanted ... ok", "test other ... ok"), False),
        ("wanted: test", good.replace("test wanted ... ok", "test wanted ... ok\ntest wanted ... ok"), False),
        ("wanted: test", good.replace("test wanted ... ok", "test wanted ... ok\ntest other ... ok"), False),
        ("wanted: test", good.replace("1 passed", "0 passed"), False),
        ("wanted: test", good.replace(summary, "test result: ok. 1 passed; 0 failed; 0 ignored"), False),
        ("wanted: test", good + "\n" + summary, False),
        ("wanted: test", good.replace("running 1 test", "running 2 tests"), False),
        ("wanted: test", good.replace("running 1 test", "running 1 test\nrunning 1 test"), False),
        ("wanted: test", good + "\ntest result: FAILED. 0 passed", False),
    ]:
        cases += 1
        try:
            with patch(__name__ + ".output", return_value=listing), \
                 patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, stdout=receipt)):
                exact_tests(["-p", "synthetic"], ["wanted"])
        except SystemExit:
            require(not success, "valid synthetic test receipt rejected")
        else:
            require(success, "zero/missing test falsely accepted")
    print(f"{cases} synthetic gate/receipt cases PASS (no actual GitHub run, compiler or package)", flush=True)

if __name__ == "__main__":
    if sys.argv[1:] == ["self-test"]:
        self_test()
    else:
        preflight()
        if sys.argv[1:] == ["preflight"]:
            pass
        elif sys.argv[1:] == ["host-tests"]:
            host_tests()
        elif len(sys.argv) == 3 and sys.argv[1] == "android-compile":
            android_compile(sys.argv[2])
        else:
            raise SystemExit("invalid validation action")
