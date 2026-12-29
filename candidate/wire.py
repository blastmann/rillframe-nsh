"""Read both ends of the Android command stream. Reject aliasing and format drift."""
from pathlib import Path
import re
import sys


def check(rs, java, model):
    # The first candidate uses upstream Sheet only. A later custom command needs
    # a new, independently reviewed opcode, payload and matching receiver.
    if re.search(r"handoff_?sheet_?exit", rs + java, re.I):
        raise ValueError("unreviewed Sheet extension")
    if len(re.findall(r"\be\.int\(\s*71\s*\)", rs)) != 1 or len(re.findall(r"\bcase\s+71\s*:", java)) != 1:
        raise ValueError("duplicate or absent MediaSession command")
    body = rs.split("Command::MediaSession(command) => {", 1)[-1].split("Command::Notification", 1)[0]
    if body == rs or "Command::MediaSession(command) => {" not in rs or "e.int(71);" not in body:
        raise ValueError("Rust command is not MediaSession")
    if not re.search(r"case 71:\s*\{\s*mediaSessions\(\)\.command\(b, objects\);\s*break;", java):
        raise ValueError("Java command is not MediaSession")
    for opcode, variant in enumerate(("SetMetadata(None)", "SetMetadata(Some(meta))",
                                      "SetPlaybackState(state)", "SetActions(actions)")):
        if not re.search(re.escape("M::" + variant) + r"\s*=>\s*\{?\s*e\.int\(" + str(opcode) + r"\)", body):
            raise ValueError("Rust subcommand mismatch")
    decoder = model.split("boolean apply(ByteBuffer b, Object[] objects) {", 1)[1].split("default:", 1)[0]
    if re.findall(r"case (\d+):", decoder) != ["0", "1", "2", "3"]:
        raise ValueError("Java subcommand mismatch")
    for src, words in ((body, ["e.string(meta.title)", "e.opt_string(meta.artist.as_deref())",
                              "e.opt_string(meta.album.as_deref())", "e.bool(actions.play)",
                              "e.bool(actions.pause)", "e.bool(actions.stop)"]),
                       (decoder, ["nextTitle = (String) objects[b.getInt()]", "nextArtist = optString(b, objects)",
                                  "nextAlbum = optString(b, objects)", "next = b.getInt()", "nextPlay = b.getInt()",
                                  "nextPause = b.getInt()", "nextStop = b.getInt()"])):
        for word in words:
            if word not in src:
                raise ValueError("payload drift: " + word)
            src = src.split(word, 1)[1]


def verify_wire(root):
    android = root / "crates/nsh-platform-android"
    package = android / "java/com/longbridge/nsh"
    rs, java, model = [p.read_text(encoding="utf8") for p in
                       (android / "src/encode.rs", package / "Mounter.java", package / "MediaSessionModel.java")]
    check(rs, java, model)
    for bad in [(rs.replace("e.int(71);", "e.int(76);"), java, model),
                (rs, java.replace("case 71:", "case 76:"), model),
                (rs + "\ne.int(71);", java, model), (rs, java + "\ncase 71:", model),
                (rs + "Command::HandoffSheetExit", java, model),
                (rs, java, model.replace("case 3:", "case 4:")),
                (rs.replace("actions.play", "actions.stop"), java, model)]:
        try:
            check(*bad)
        except ValueError:
            continue
        raise AssertionError("invalid protocol accepted")
    print("MediaSession 71: source pair matched, 7 corrupt variants rejected")


if __name__ == "__main__":
    verify_wire(Path(sys.argv[1]))
