"""Source-only checks supplement the Kotlin injected state-machine fixture.
Run: python -B crates/nsh-platform-android/tests/video-audio-focus-source.py
Not a replacement for Kotlin/JNI/device tests.
"""
from pathlib import Path
import re
import unittest

platform = Path(__file__).resolve().parent.parent
repo = platform.parent.parent
video = (platform / "java/com/longbridge/nsh/VideoBox.java").read_text()
focus = (platform / "kotlin/com/longbridge/nsh/VideoAudioFocus.kt").read_text()
host = (platform / "src/host.rs").read_text()
event = (repo / "crates/nsh-core/src/element/events.rs").read_text()
schema = (repo / "crates/nsh-core/src/js/host.rs").read_text()

def method(source, signature):
    start = source.index(signature)
    start = source.index("{", start)
    depth = 1
    for end in range(start + 1, len(source)):
        if source[end] == "{":
            depth += 1
        elif source[end] == "}":
            depth -= 1
            if depth == 0:
                return source[start:end + 1]
    raise AssertionError(signature)

class FocusSource(unittest.TestCase):
    def test_all_player_starts_share_the_preplay_gate(self):
        apply = method(video, "private void apply(boolean toggled)")
        self.assertEqual(re.findall(r"\b(?:p|mp|player)\.start\(\)", video), ["p.start()"])
        self.assertLess(apply.index("focus.canPlay("), apply.index("p.start()"))
        self.assertIn("if (player != p || !prepared || silenced) return", apply)
        self.assertIn("if (!admitted)", apply)
        self.assertIn("apply(true);", method(video, "public void start()"))
        self.assertIn("if (seekable(mp)) mp.seekTo(0);\n                apply(true);", video)

    def test_owner_teardown_and_upstream_lifecycle(self):
        release = method(video, "private void release()")
        self.assertLess(release.index("focus.release()"), release.index("player.release()"))
        self.assertIn("focus.release()", method(video, "void silence()"))
        self.assertIn("release();", method(video, "void destroy()"))
        self.assertIn("noisy.heard", method(video, "private void playingChanged()"))
        self.assertIn("keepAwake();", method(video, "private void playingChanged()"))
        for token in ("pausedProp", "ended = true", "reportProgress(mp.getDuration(), mp.getDuration())",
                      "if (mp != player || silenced) return", "if (seekable(player))", "p.setOnErrorListener"):
            self.assertIn(token, video)

    def test_transient_wait_and_stale_callbacks(self):
        self.assertIn("current == generation && abandon != null", focus)
        self.assertIn("generation == appliedGeneration", focus)
        self.assertIn("if (state == State.WAIT_FOR_PAUSE) release()", focus)
        self.assertIn("State.INTERRUPTED || state == State.WAIT_FOR_PAUSE", focus)
        self.assertIn("focus.blocksProgress()", method(video, "private void progress()"))
        self.assertIn("focus.retryAfterExplicitPlay()", method(video, "public void start()"))

    def test_focus_payload_does_not_change_normal_clock_fields(self):
        regular = method(video, "private void reportProgress")
        for field in ("audioFocusPaused", "audioFocusInterrupted"):
            self.assertNotIn(field, regular)
            self.assertIn(field, method(video, "private void notifyFocus(boolean"))
            self.assertIn(f'"{field}" => "{field}"', host)
            self.assertIn(f'{field}?: boolean', schema)
            self.assertIn(f'field(p, "{field}")', event)
        self.assertIn("video_progress_distinguishes_absent_and_false_focus_fields", event)

if __name__ == "__main__":
    unittest.main()
