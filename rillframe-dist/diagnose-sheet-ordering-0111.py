#!/usr/bin/env python3
"""One manual public-fork core-only diagnostic; never release or admit Sheet."""
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

REF = "refs/heads/dot/nsh-0111-sheet-ordering-diagnostic"
WITNESS = "0cc2e90e19180f343b3d4cc5cec15eb54756ace1"
WITNESS_TREE = "5f65162fd4bed1e7716912cf88a1fb2d26c60d4a"
BASE = "aa4797290a685e81e81152145d3eaf5db1963263"
BASE_TREE = "fe9a5ebe8a7cbedc14af02ec217c56d1f1ce785d"
TEST_FILE = "crates/nsh-core/src/core/tests/sheet_prior_native.rs"
PREFIX = "core::tests::sheet_prior_native::"
POSITIVES = tuple(PREFIX + name for name in (
    "sheet_ordinary_queue_emits_after_surviving_modal_child_teardown",
    "sheet_prior_request_oracle_finds_settled_close_teardown",
    "sheet_prior_request_is_not_admitted_for_close_reopen_supersession",
    "sheet_prior_request_rejects_modal_removed_and_reinserted_in_same_batch",
    "sheet_prior_request_rejects_same_batch_native_creation",
))
RED = PREFIX + "sheet_prior_capture_red_with_ordinary_queue"
SENTINEL = "capture must precede Remove/Delete"
LOCK_SHA = "b1654ecddebcfddec14f23cce0442e708479602df4f28f6cbdbdf417a68e9cb0"
MANIFEST_SHA = "88a30badb5a30aa4c92132340d255a55714f1dceef44c8de66d56ffe4642d390"
CMD = ["cargo", "test", "--locked", "-p", "nsh-core", "--lib", "--color", "never"]


def require(ok, why):
    if not ok:
        raise SystemExit(why)


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def sha(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def preflight():
    for key, expected in (
        ("GITHUB_REPOSITORY", "blastmann/rillframe-nsh"), ("GITHUB_REF", REF),
        ("GITHUB_EVENT_NAME", "workflow_dispatch"), ("GITHUB_RUN_ATTEMPT", "1"),
        ("RILLFRAME_ANDROID_CANDIDATE", "true"),
    ):
        require(os.environ.get(key) == expected, f"wrong diagnostic context: {key}")
    revision, tree = (os.environ.get(key, "") for key in ("EXPECTED_REVISION", "EXPECTED_TREE"))
    require(all(re.fullmatch("[0-9a-f]{40}", item) for item in (revision, tree)), "missing reviewed pins")
    for expr, expected in (("HEAD", revision), ("HEAD^{tree}", tree),
                           ("HEAD^1", WITNESS), ("HEAD^1^{tree}", WITNESS_TREE),
                           ("HEAD~2", BASE), ("HEAD~2^{tree}", BASE_TREE)):
        require(output("git", "rev-parse", expr) == expected, f"Git pin mismatch: {expr}")
    require(os.environ.get("GITHUB_SHA") == revision, "event revision mismatch")
    require(set(output("git", "diff", "--name-only", "HEAD~2", "HEAD^1").splitlines()) ==
            {TEST_FILE, "crates/nsh-core/src/core/tests/mod.rs"}, "unexpected witness changes")
    require(set(output("git", "diff", "--name-only", "HEAD^1", "HEAD").splitlines()) ==
            {".github/workflows/rillframe-packages.yml", "rillframe-dist/diagnose-sheet-ordering-0111.py"},
            "unexpected diagnostic changes")
    require(not output("git", "status", "--porcelain", "--untracked-files=no"), "tracked source changed")
    require(sha("Cargo.lock") == LOCK_SHA and sha("Cargo.toml") == MANIFEST_SHA, "dependency input changed")
    print(f"Sheet ordering diagnostic revision={revision} tree={tree}; production Sheet NOT ADMITTED", flush=True)


def verify_receipt(name, result, red=False):
    lines = result.stdout.splitlines()
    named = [line for line in lines if re.fullmatch(r"test .+ \.\.\. .+", line)]
    summaries = [line for line in lines if line.startswith("test result:")]
    status = "FAILED" if red else "ok"
    counts = "0 passed; 1 failed" if red else "1 passed; 0 failed"
    require(result.returncode == (101 if red else 0), f"wrong process exit: {name}")
    require(lines.count("running 1 test") == 1 and named == [f"test {name} ... {status}"],
            f"missing, wrong or duplicate test receipt: {name}")
    require(len(summaries) == 1 and re.fullmatch(
        rf"test result: {status}\. {counts}; 0 ignored; 0 measured; [0-9]+ filtered out; finished in [0-9]+(?:\.[0-9]+)?s",
        summaries[0]), f"wrong complete result: {name}")
    if red:
        # Cargo exit101 alone is not RED. The exact test must panic at the
        # one reviewed assertion source line, not a setup/compile assertion.
        location = re.escape(TEST_FILE) + r":106:[0-9]+:"
        panic = rf"thread '{re.escape(name)}'(?: \([0-9]+\))? panicked at {location}"
        matches = [i for i, line in enumerate(lines) if re.fullmatch(panic, line)]
        require(len(matches) == 1 and matches[0] + 1 < len(lines)
                and lines[matches[0] + 1] == SENTINEL
                and lines.count(SENTINEL) == 1, "expected assertion sentinel/location absent or duplicate")
        require(sum("panicked at " in line for line in lines) == 1, "unrelated panic")
        require(lines.count(f"    {name}") == 1, "missing or duplicate failed-test name")
        require(not any(line.startswith("error[E") or "could not compile" in line for line in lines),
                "compile error is not RED")


def host_tests():
    preflight()
    require(os.environ.get("RUSTUP_TOOLCHAIN") == "1.99.1" and
            output("rustc", "--version").startswith("rustc 1.99.1 ") and
            output("rustup", "show", "active-toolchain").startswith("1.99.1-x86_64-unknown-linux-gnu"),
            "unexpected pinned Rust toolchain")
    listing = output(*CMD, "--", "--list").splitlines()
    require({line for line in listing if line.startswith(PREFIX)} ==
            {f"{name}: test" for name in (*POSITIVES, RED)}, "unexpected Sheet witness inventory")
    for name in (*POSITIVES, RED):
        require(listing.count(f"{name}: test") == 1, f"test not registered exactly once: {name}")
        red = name == RED
        args = [*CMD, "--", name, "--exact", "--test-threads=1"]
        if red:
            args.append("--ignored")
        result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        print(result.stdout, flush=True)
        verify_receipt(name, result, red)
    preflight()
    print("Five named positive witnesses PASS; exact deliberate assertion RED observed. No capture implementation or Android/device acceptance.", flush=True)


def self_test():
    from types import SimpleNamespace
    good = "running 1 test\ntest NAME ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 17 filtered out; finished in 0.00s"
    good = good.replace("NAME", POSITIVES[0])
    fail = (f"running 1 test\ntest {RED} ... FAILED\n\nfailures:\n\n"
            f"---- {RED} stdout ----\n\nthread '{RED}' (112) panicked at {TEST_FILE}:106:5:\n"
            f"{SENTINEL}\n\nfailures:\n    {RED}\n\n"
            "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 17 filtered out; finished in 0.00s")
    cases = 0
    def check(name, raw, code, red, expected):
        nonlocal cases
        cases += 1
        try:
            verify_receipt(name, SimpleNamespace(stdout=raw, returncode=code), red)
        except SystemExit:
            require(not expected, "good synthetic receipt rejected")
        else:
            require(expected, "bad synthetic receipt accepted")
    check(POSITIVES[0], good, 0, False, True)
    check(RED, fail, 101, True, True)
    for raw, code in (
        ("error[E0145]: invalid\nerror: could not compile", 101),
        (fail, 0), (fail, 1), (fail.replace("FAILED", "ok"), 101),
        (fail.replace(SENTINEL, "setup assertion"), 101),
        (fail.replace(":106:5", ":105:5"), 101),
        (fail.replace(RED, "wrong_test"), 101),
        (fail.replace("0 passed; 1 failed", "0 passed; 2 failed"), 101),
        (fail + "\n" + SENTINEL, 101),
        (fail + "\nthread 'other' panicked at other.rs:1:1:", 101),
        (fail + "\nerror[E001]: bad", 101),
        (fail + "\nerror: could not compile", 101),
        (fail + f"\ntest {RED} ... FAILED", 101),
        (fail + "\n" + fail.splitlines()[-1], 101),
        (fail.replace("running 1 test", "running 2 tests"), 101),
        (fail.replace(f"    {RED}", "    other"), 101),
    ):
        check(RED, raw, code, True, False)
    for raw, code in ((good, 101), (good.replace(POSITIVES[0], "wrong"), 0),
                      (good + "\n" + good.splitlines()[-1], 0),
                      (good.replace("1 passed", "0 passed"), 0)):
        check(POSITIVES[0], raw, code, False, False)
    print(f"{cases} synthetic strict receipt cases PASS (no compiler invoked)")


if __name__ == "__main__":
    require(len(sys.argv) == 2 and sys.argv[1] in ("preflight", "host-tests", "self-test"), "unknown operation")
    {"preflight": preflight, "host-tests": host_tests, "self-test": self_test}[sys.argv[1]]()
