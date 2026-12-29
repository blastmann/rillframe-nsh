"""Cross-check the pinned Android encoder arm against the unmodified JVM model.

Run after candidate/source.py and candidate/wire.py. The test supplies only
the command types, test inputs, output container and object-table transport.
It does not run JNI, the Android service, or the Mounter event loop.
"""
from pathlib import Path
import subprocess
import sys
import tempfile


RUST = r"""
mod nsh_core {
    pub mod media_session {
        pub struct Metadata {
            pub title: String,
            pub artist: Option<String>,
            pub album: Option<String>,
        }
        pub struct Actions { pub play: bool, pub pause: bool, pub stop: bool }
        pub enum MediaSessionPlaybackState { None, Playing, Paused }
        pub enum MediaSessionCommand {
            SetMetadata(Option<Metadata>),
            SetActions(Actions),
            SetPlaybackState(MediaSessionPlaybackState),
            Other,
        }
    }
}
use nsh_core::media_session::{
    Actions, Metadata, MediaSessionCommand as Cmd, MediaSessionPlaybackState as State,
};
enum Command { MediaSession(Cmd) }
enum Obj { Str(String) }
#[derive(Default)]
struct Encoded { bytes: Vec<u8>, objects: Vec<Obj> }
@METHODS@

fn push(e: &mut Encoded, item: Cmd) {
    match Command::MediaSession(item) {
        @ARM@
    }
}

fn main() {
    let mut e = Encoded::default();
    for _ in 0..2 {
        push(&mut e, Cmd::SetMetadata(Some(Metadata {
            title: "Track 🎵".into(), artist: Some("Artist".into()), album: None,
        })));
    }
    push(&mut e, Cmd::SetMetadata(Some(Metadata {
        title: "Next".into(), artist: None, album: Some("Album".into()),
    })));
    for state in [State::Playing, State::Paused, State::None] {
        push(&mut e, Cmd::SetPlaybackState(state));
    }
    for bits in [1, 2, 4, 3, 5, 6, 7, 0] {
        push(&mut e, Cmd::SetActions(Actions {
            play: bits & 1 != 0, pause: bits & 2 != 0, stop: bits & 4 != 0,
        }));
    }
    push(&mut e, Cmd::SetMetadata(None));
    std::fs::write("batch.bin", e.bytes).unwrap();
    let strings: Vec<_> = e.objects.into_iter().map(|Obj::Str(s)| s).collect();
    std::fs::write("objects.txt", strings.join("\n")).unwrap();
}
"""

JAVA = r"""
package com.longbridge.nsh;
import java.nio.*;
import java.nio.file.*;

final class RoundTrip {
    private static void check(boolean ok, String field) {
        if (!ok) throw new AssertionError(field);
    }

    private static void read(MediaSessionModel model, ByteBuffer data, Object[] objects, boolean changed) {
        check(data.getInt() == 71, "wrong command");
        check(model.apply(data, objects) == changed, "unexpected state transition");
    }

    public static void main(String[] args) throws Exception {
        var data = ByteBuffer.wrap(Files.readAllBytes(Path.of("batch.bin"))).order(ByteOrder.LITTLE_ENDIAN);
        var objects = Files.readAllLines(Path.of("objects.txt")).toArray();
        var model = new MediaSessionModel();
        read(model, data, objects, true);
        check("Track 🎵".equals(model.title) && "Artist".equals(model.artist) && model.album == null, "initial metadata");
        read(model, data, objects, false);
        read(model, data, objects, true);
        check("Next".equals(model.title) && model.artist == null && "Album".equals(model.album), "replaced metadata");
        for (int expected : new int[] {MediaSessionModel.STATE_PLAYING,
                MediaSessionModel.STATE_PAUSED, MediaSessionModel.STATE_NONE}) {
            read(model, data, objects, true);
            check(model.playbackState == expected, "playback");
        }
        for (int bits : new int[] {1, 2, 4, 3, 5, 6, 7, 0}) {
            read(model, data, objects, true);
            check(model.canPlay == ((bits & 1) != 0) && model.canPause == ((bits & 2) != 0)
                    && model.canStop == ((bits & 4) != 0), "transport bits " + bits);
        }
        read(model, data, objects, true);
        check(!model.active() && model.artist == null && model.album == null, "clear");
        check(!data.hasRemaining() && objects.length == 6, "unexpected trailing payload");
        System.out.println("MediaSession opcode 71: all 15 commands decoded");
    }
}
"""


def extract(src, start, stop):
    if src.count(start) != 1 or src.count(stop) != 1:
        raise ValueError("ambiguous Android encoder boundaries")
    return src[src.index(start):src.index(stop, src.index(start))].strip()


def encoder(src):
    methods = extract(src, "impl Encoded {\n    #[inline]\n    fn int(", "/// `gpu_views` are the GPU views")
    arm = extract(src, "Command::MediaSession(command) => {", "Command::Notification(command) => {")
    return RUST.replace("@METHODS@", methods).replace("@ARM@", arm)


def main(root):
    platform = root.resolve() / "crates/nsh-platform-android"
    model = platform / "java/com/longbridge/nsh/MediaSessionModel.java"
    source = encoder((platform / "src/encode.rs").read_text(encoding="utf8"))
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        (work / "probe.rs").write_text(source, encoding="utf8")
        (work / "RoundTrip.java").write_text(JAVA, encoding="utf8")
        subprocess.run(["rustc", "--edition=2021", "probe.rs", "-o", "probe"], cwd=work, check=True)
        subprocess.run([work / "probe"], cwd=work, check=True)
        subprocess.run(["javac", "--release", "17", "-encoding", "UTF-8", "-d", ".", model,
                        "RoundTrip.java"], cwd=work, check=True)
        subprocess.run(["java", "-cp", ".", "com.longbridge.nsh.RoundTrip"], cwd=work, check=True)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
