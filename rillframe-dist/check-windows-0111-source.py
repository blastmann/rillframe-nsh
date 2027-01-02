"""Hosted Windows source validation only: no DLL staging, package or Release."""
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
FEATURES = "desktop-d3d11,net,websocket,media,webp,svg,shader,crypto,zlib"
LEGACY_TESTS = (
    "desktop_embed::options_tests::invalid_options_rejected_without_creation",
    "desktop_embed::options_tests::options_apply_only_initial_public_configuration",
    "desktop_embed::options_tests::v2_invalid_option_buffers_rejected_before_read_or_create",
    "desktop_embed::options_tests::v2_invalid_options_leave_no_retired_handle",
    "desktop_embed::options_tests::version_queries_keep_v1_and_v2_separate",
    "desktop_embed::host::tests::live_host_window_and_view_scoped_wake",
    "desktop_embed::host::tests::query_layout_and_closed_lookup",
    "desktop_embed::host::tests::native_v3_close_is_owner_control_not_window_destruction",
    "desktop_embed::host::tests::evaluation_snapshot_refuses_any_ordinary_shared_draw",
    "desktop_embed::v3_tests::snapshot_guard_is_owner_thread_wide_and_resets",
    "desktop_embed::v3_tests::v3_separate_query_and_snapshot_bounds",
    "desktop_embed::v3_tests::close_control_coalesces_independent_of_full_queue",
    "image::tests::image_callback_cancellation_during_own_tls_destruction_does_not_panic",
    "image::tests::image_callback_cancellation_handles_reentrancy_and_releases_borrow_before_drop",
    "keyboard::tests::return_and_space_press_the_focused_control",
    "keyboard::tests::explicit_focus_waits_for_stable_window_scope",
    "keyboard::tests::pointerless_input_remains_a_tab_stop_unless_explicitly_excluded",
    "keyboard::tests::tab_passes_a_stop_at_no_size_and_a_hidden_focus_is_given_up",
    "keyboard::tests::focus_and_tab_walk_the_focus_stops",
    "access::uia::tests::get_focus_and_has_keyboard_focus_are_scoped_per_window",
    "access::uia::tests::is_keyboard_focusable_respects_disabled_and_focusable_prop",
)
TESTS = (*LEGACY_TESTS,
    "window::tests::a_later_creation_message_keeps_the_windows_data",
    "window::tests::data_of_a_window_that_was_not_made_is_released",
    "keyboard::tests::key_release_after_window_focus_loss_never_activates",
    "keyboard::tests::modal_or_alert_cancels_the_held_key_even_when_focus_returns",
    "cxx_guard::tests::a_call_that_returns_gives_its_value",
    "cxx_guard::tests::a_cxx_exception_fails_the_call_instead_of_the_process",
)
D3D_FIXTURE_TEST = "desktop_embed::d3d11::tests::d3d_owner_lease"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def source_gate(env, commit, tree):
    require(env.get("GITHUB_REPOSITORY") == "blastmann/rillframe-nsh"
            and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and env.get("RUNNER_OS") == "Windows"
            and env.get("GITHUB_RUN_ATTEMPT") == "1"
            and env.get("GITHUB_REF", "").startswith("refs/heads/")
            and env.get("GITHUB_REF") != "refs/heads/main"
            and re.fullmatch(r"[0-9a-f]{40}", commit)
            and re.fullmatch(r"[0-9a-f]{40}", tree)
            and env.get("GITHUB_SHA") == env.get("RF_EXPECTED_SOURCE_SHA") == commit
            and env.get("RF_EXPECTED_SOURCE_TREE") == tree,
            "Exact first-attempt reviewed Windows candidate only")


def verify_listing(output):
    listed = re.findall(r"^([\w:]+): test$", output, re.MULTILINE)
    require(len(listed) == len(set(listed)), "Duplicate test names")
    require(set(TESTS) | {D3D_FIXTURE_TEST} <= set(listed), "Missing reviewed native test inventory")


def verify_test(output, name):
    require(len(re.findall(r"^test " + re.escape(name) + r" \.\.\. ok$", output, re.MULTILINE)) == 1,
            f"Expected reviewed passing test: {name}")
    require(len(re.findall(r"^test result: ok\. 1 passed; 0 failed; 0 ignored;", output, re.MULTILINE)) == 1,
            f"Unexpected test count or result: {name}")


def run(args, timeout=90):
    return subprocess.check_output(args, cwd=ROOT, stderr=subprocess.STDOUT,
                                   text=True, encoding="utf-8", timeout=timeout)


def main():
    commit = run(["git", "rev-parse", "HEAD"]).strip()
    tree = run(["git", "rev-parse", "HEAD^{tree}"]).strip()
    source_gate(os.environ, commit, tree)
    require(not run(["git", "status", "--porcelain", "--untracked-files=all"]).strip(), "Candidate source changed")
    require(run(["rustc", "--version"]).strip().startswith("rustc 1.99.1 "), "Unexpected Rust compiler")
    for name in ("test-desktop-v3-source.py", "test-windows-keyboard-source.py", "test-windows-0111-source-gate.py"):
        subprocess.run([sys.executable, "-B", str(ROOT / "rillframe-dist" / name)], cwd=ROOT, check=True, timeout=90)
    cargo = ["cargo", "test", "--locked", "--target", "x86_64-pc-windows-msvc", "-p", "nsh-platform-windows", "--lib",
             "--no-default-features", "--features", FEATURES]
    output = run([*cargo, "--", "--list"], timeout=2400)
    print(output, end="")
    verify_listing(output)
    for name in TESTS:
        output = run([*cargo, name, "--", "--exact", "--test-threads=1"], timeout=120)
        print(output, end="")
        verify_test(output, name)
    require(not run(["git", "status", "--porcelain", "--untracked-files=all"]).strip(), "Test changed tracked source")
    print(f"Reviewed 0.11.1 Windows source tests: {len(TESTS)}/{len(TESTS)} passed")
    print("D3D owner fixture execution, foreign DLL ABI, package/license graph and publication: NOT_RUN")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        if error.output:
            print(error.output, end="", file=sys.stderr)
        raise
