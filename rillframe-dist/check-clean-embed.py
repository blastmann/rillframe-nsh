"""Source variant and output guard for a clean Android embedding host."""
from pathlib import Path
import re
import sys
import zipfile

platform = Path("crates/nsh-platform-android")
app_specific = re.compile(r"RillframeHost|Mpv(Component|EndReason|Unavailable)|MPVLib|PipComponent|"
                          r"Download(ServiceController|JobService|ForegroundService)|PlaybackForegroundService|"
                          r"RillframeDownloadServiceBridge|SessionCredentialStore|SystemVideoSession|"
                          r"sessionStoreInit|downloadServiceInit|downloadJob(Start|Stop)|downloadServiceTimeout|"
                          r"streamyfin\.|dev/rillframe/|dev\.rillframe\.|is/xyz/mpv/")
for folder in ("java", "kotlin", "src"):
    for f in (platform / folder).rglob("*"):
        if f.suffix in {".java", ".kt", ".rs"}:
            assert not app_specific.search(f.as_posix() + "\n" + f.read_text(encoding="utf-8")), f

with zipfile.ZipFile(sys.argv[1]) as jar:
    assert {"com/longbridge/nsh/NshView.class", "com/longbridge/nsh/NshHostReply.class",
            "com/longbridge/nsh/VideoAudioFocus.class"} <= set(jar.namelist())
    for name in jar.namelist():
        if name.endswith(".class"):
            assert not app_specific.search(name), name
            assert not app_specific.search(jar.read(name).decode("latin1")), name
print("PASS engine-only source and compiled APK-host classes")
