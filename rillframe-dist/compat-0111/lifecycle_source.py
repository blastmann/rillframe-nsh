"""Fail-closed structure checks on the actual patched upstream lifecycle, not a native proof."""
from pathlib import Path
import sys

def verify(root):
    p = Path(root) / "crates/nsh-platform-android/java/com/longbridge/nsh"
    view, mounter, video = [(p / n).read_text(encoding="utf8") for n in ("NshView.java", "Mounter.java", "VideoBox.java")]
    def block(s, start, end):
        assert s.count(start) == 1
        a = s.index(start)
        return s[a:s.index(end, a) + len(end)]
    host = block(view, "void hostMessage(", "\n    }")
    assert host.index("if (!lifetime.accepts(handle)) return;") < host.index("handler.handle(")
    destroy = block(view, "public void destroy()", "\n    }")
    for name in ("Looper.myLooper()", "lifetime.beginClose()", "handle = 0", "mounter::destroyVideoBoxes",
                 "Native.destroy(taken)", "mounter.closeModals()", "mounter.destroyComponents()",
                 "mounter.cancelAnimations()", "endShaders()"):
        assert name in destroy
    assert destroy.index("handle = 0") < destroy.index("mounter::destroyVideoBoxes") < destroy.index("Native.destroy(taken)")
    video_boxes = block(mounter, "void destroyVideoBoxes()", "\n    }")
    assert "v instanceof VideoBox" in video_boxes and "((VideoBox) v)::destroy" in video_boxes
    assert "ViewLifetime.releaseAll(releases)" in video_boxes
    components = block(mounter, "void destroyComponents()", "\n    }")
    for old_cleanup in ("audio.release()", "clearMediaSession()", "dropAllKept()", "ComponentBox", "WebBox"):
        assert old_cleanup in components
    release = block(video, "private void release()", "\n    }")
    for action in ("removeCallbacks(progress)", "focus.release()", "oldPlayer.release()"):
        assert action in release
    assert release.index("player = null") < release.index("oldPlayer.release()")
    final_video = block(video, "void destroy()", "\n    }")
    assert final_video.index("if (destroyed) return;") < final_video.index("destroyed = true;") < final_video.index("release();")
    print("PASS: actual patched Java lifetime/media release hooks, prior cleanup retained")

if __name__ == "__main__":
    verify(sys.argv[1])
