"""JVM routing/cleanup probe using extracted production methods and inert Android doubles."""
from pathlib import Path
import subprocess
import sys
import tempfile

PROBE = """
import java.io.*;
final class SourceTest {
    String assetHttp, assetApk, route, source;
    File extension, dir;
    File extensionAsset(String path) { return extension; }
    File assetDirectory(String path) { return dir; }
    SourceTest getContext() { return this; }
    SourceTest getAssets() { return this; }
    File getCacheDir() { throw new AssertionError(); }
    InputStream open(String path) { throw new AssertionError(); }
    Descriptor openFd(String path) throws IOException { return new Descriptor(); }
    static class Descriptor implements AutoCloseable { public void close() {} }
    static class Uri { static String parse(String s) { return s; } }

    int fail, releases, cancels, abandoned, events, changes;
    boolean prepared, ended;
    Object progress;
    SourceTest host = this, mounter = this;
    interface Focus { void release(); }
    Focus focus = () -> abandoned++;
    int id;
    static class Native { static final int ERROR = 1; }
    void eventMap(int i, int kind, String[] keys, Object[] values) {
        if (player != null || releases != 1 || !values[0].equals("media source unavailable"))
            throw new AssertionError("bad failure cleanup or exposed URL");
        events++;
    }
    void removeCallbacks(Object r) { cancels++; }
    void playingChanged() { changes++; }
    class Player {
        void setDataSource(String uri) throws IOException {
            if (fail == 1) throw new IOException(uri);
            route = "string " + uri;
        }
        void setDataSource(SourceTest c, String uri) { route = "context " + uri; }
        void setDataSource(Descriptor fd) { route = "descriptor"; }
        void prepareAsync() { if (fail == 2) throw new IllegalStateException(source); }
        void release() { releases++; }
    }
    Player player;
    @SOURCE@
    @RELEASE@
    void attempt(String uri, String expected) {
        source = uri;
        route = null;
        Player p = player = new Player();
        @OPEN@
        if (fail == 0 && !expected.equals(route)) throw new AssertionError(uri);
    }
    public static void main(String[] args) {
        SourceTest t = new SourceTest();
        for (String uri : new String[]{"http://example.invalid/a", "https://example.invalid/b"})
            t.attempt(uri, "string " + uri);
        t.attempt("content://local/a", "context content://local/a");
        t.assetHttp = "https://example.invalid/";
        t.attempt("asset:/a", "string https://example.invalid/a");
        t.assetHttp = null;
        t.dir = new File("files");
        t.attempt("asset:/a", "string files/a");
        t.extension = new File("ext/a");
        t.attempt("asset:/a", "string ext/a");
        t.dir = t.extension = null;
        t.assetApk = "apk/";
        t.attempt("asset:/a", "descriptor");
        for (int fail : new int[]{1, 2}) {
            SourceTest bad = new SourceTest();
            bad.fail = fail;
            bad.prepared = bad.ended = true;
            bad.attempt("https://example.invalid/private", "");
            if (bad.events != 1 || bad.cancels != 1 || bad.abandoned != 1 || bad.prepared ||
                bad.ended || bad.changes != 1) throw new AssertionError("incomplete release");
            bad.release();
            if (bad.releases != 1) throw new AssertionError("double release");
        }
        System.out.println("PASS: 7 source routes, setDataSource and prepareAsync failures, repeated release");
    }
}
"""

def build(root):
    path = root / "crates/nsh-platform-android/java/com/longbridge/nsh"
    view = (path / "NshView.java").read_text()
    box = (path / "VideoBox.java").read_text()
    def block(src, prefix, stop):
        if src.count(prefix) != 1:
            raise ValueError(prefix)
        pos = src.index(prefix)
        return src[pos:src.index(stop, pos) + len(stop)]
    method = block(view, "void setMediaSource(", "\n    }")
    method = method.replace("android.media.MediaPlayer", "Player").replace("android.net.Uri", "Uri")
    method = method.replace("android.content.res.AssetFileDescriptor", "Descriptor")
    attempt = block(box, "try {\n            host.setMediaSource(", "\n        } catch")
    attempt += box.split(attempt, 1)[1].split("\n    }", 1)[0]
    release = block(box, "private void release()", "\n    }")
    return PROBE.replace("@SOURCE@", method).replace("@OPEN@", attempt).replace("@RELEASE@", release)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        file = Path(folder) / "SourceTest.java"
        file.write_text(build(Path(sys.argv[1])))
        subprocess.run(["java", file], cwd=folder, check=True)
