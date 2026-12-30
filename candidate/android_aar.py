"""Clean v0.11.1 AAR checks adapted from rillframe-dist/embed_engine.py (0bf86ad)."""
import hashlib
import io
import re
import stat
import struct
import zipfile

ABIS = ("arm64-v8a", "armeabi-v7a", "x86_64")
ELF = {"arm64-v8a": (2, 183), "armeabi-v7a": (1, 40), "x86_64": (2, 62)}
HOST = ("com/longbridge/nsh/", "org/rustls/platformverifier/")
BRIDGE = {f"com/longbridge/nsh/{name}.class" for name in ("NshView", "NshHostReply", "VideoBox", "MediaSessions", "Native", "VideoAudioFocus", "VideoAudioFocus$State", "ViewLifetime")}
APP_MARKERS = re.compile(
    rb"RillframeHost|RillframeDownloadServiceBridge|Mpv(?:Component|EndReason|Unavailable)|MPVLib|"
    rb"PipComponent|Download(?:ServiceController|JobService|ForegroundService)|PlaybackForegroundService|"
    rb"PlaybackAudioFocus|PlaybackTransport|SystemVideoSession|SessionCredentialStore|"
    rb"sessionStoreInit|downloadServiceInit|downloadJob(?:Start|Stop)|downloadServiceTimeout|"
    rb"streamyfin[./_]|dev[./_]rillframe[./_]|is[./_]xyz[./_]mpv[./_]"
)


def need(condition, message):
    if not condition:
        raise ValueError(message)


def archive_entries(archive, allowed_dirs, byte_limit, entry_limit):
    names = {}
    keys = set()
    total = 0
    for item in archive.infolist():
        name = item.filename
        mode = stat.S_IFMT(item.external_attr >> 16)
        need(name == item.orig_filename and name.casefold() not in keys and
             re.fullmatch(r"[A-Za-z0-9_.$+/-]+", name) and
             all(p not in ("", ".", "..") for p in name.removesuffix("/").split("/")) and
             item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED),
             f"Unsafe or duplicate embed entry: {name!r}")
        keys.add(name.casefold())
        total += item.file_size
        need(total <= byte_limit and len(keys) <= entry_limit, "Oversized embed archive")
        if item.is_dir():
            need(name in allowed_dirs and item.file_size == 0 and mode in (0, stat.S_IFDIR),
                 "Unexpected embed archive directory")
        else:
            need(mode in (0, stat.S_IFREG), "Non-regular embed archive entry")
            names[name] = item
    return names


def verify_classes(data):
    dirs = {"META-INF/"}
    for namespace in HOST:
        parts = namespace.rstrip("/").split("/")
        dirs.update("/".join(parts[:i]) + "/" for i in range(1, len(parts) + 1))
    with zipfile.ZipFile(io.BytesIO(data)) as jar:
        need(len(jar.infolist()) <= 4096, "Oversized embed classes.jar")
        for member in jar.infolist():
            need(not APP_MARKERS.search(member.filename.encode("utf-8")),
                 f"App-owned class/package in embedding: {member.filename}")
        names = archive_entries(jar, dirs, 32 * 1024**2, 4096)
        need(BRIDGE <= names.keys(), "Missing prebuilt engine host bridge")
        module = "META-INF/nsh_focus.kotlin_module"
        need(module in names and 0 < names[module].file_size <= 65536, "Missing Kotlin module")
        need(b"com/longbridge/nsh/ViewLifetime" in jar.read("com/longbridge/nsh/NshView.class"),
             "Disconnected view lifetime helper")
        need(b"com/longbridge/nsh/VideoAudioFocus" in jar.read("com/longbridge/nsh/VideoBox.class"),
             "Disconnected video focus helper")
        for name in names:
            need((name.startswith(HOST) and name.endswith(".class")) or
                 name in ("META-INF/MANIFEST.MF", module),
                 f"Unexpected non-engine payload in classes.jar: {name}")
            if name.endswith(".class"):
                payload = jar.read(name)
                need(len(payload) > 8 and payload.startswith(b"\xca\xfe\xba\xbe\x00\x00\x00\x3d"),
                     f"Invalid engine class: {name}")
                # Also inspect class references/method names, not only the list
                # of top-level classes; Native must not retain app-owned JNI.
                need(not APP_MARKERS.search(name.encode()) and not APP_MARKERS.search(payload),
                     f"App-owned class or JNI reference in embedding: {name}")


def verify_native(binary, abi):
    header = binary.read(65536)
    klass, machine = ELF[abi]
    need(len(header) >= 64 and header[:6] == b"\x7fELF" + bytes([klass, 1]) and
         header[16:20] == struct.pack("<HH", 3, machine), f"Wrong engine shared-library ELF for {abi}")
    if klass == 2:
        start = struct.unpack_from("<Q", header, 32)[0]
        width, count = struct.unpack_from("<HH", header, 54)
        row, layout, offsets = 56, "<Q", (8, 16, 48)
    else:
        start = struct.unpack_from("<I", header, 28)[0]
        width, count = struct.unpack_from("<HH", header, 42)
        row, layout, offsets = 32, "<I", (4, 8, 28)
    need(start >= (64 if klass == 2 else 52) and 0 < count <= 256 and width == row and
         start + width * count <= len(header), f"Invalid engine program headers for {abi}")
    loads = 0
    for index in range(count):
        at = start + index * width
        if struct.unpack_from("<I", header, at)[0] == 1:
            offset, address, alignment = (struct.unpack_from(layout, header, at + i)[0] for i in offsets)
            need(alignment >= 16384 and not alignment & (alignment - 1) and (offset - address) % alignment == 0,
                 f"No 16 KiB ELF LOAD alignment for {abi}")
            loads += 1
    need(loads, f"Missing ELF LOAD segments for {abi}")
    digest = hashlib.sha256(header)
    data = header
    while data:
        need(not APP_MARKERS.search(data), f"App-owned JNI marker in engine native library: {abi}")
        tail = data[-128:]
        following = binary.read(1024**2)
        digest.update(following)
        data = tail + following if following else b""
    return digest.hexdigest()

# Exact non-dev metadata emitted by v0.11.1 make_aar with MIN_SDK=28.
MANIFEST = b'''<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.longbridge.nsh">
    <uses-sdk android:minSdkVersion="28" />
    <!-- Keeps the receivers registered at run time to the app before
        Android 13, as `RECEIVER_NOT_EXPORTED` does from 13: androidx's
        name, so an app with androidx gets one permission. -->
    <permission android:name="${applicationId}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION" android:protectionLevel="signature" />
    <uses-permission android:name="${applicationId}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION" />
    <uses-permission android:name="android.permission.INTERNET" />
    <!-- The default network's callback (`network()`). -->
    <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />
    <!-- Text actions (Translate and the like) the selection menu offers,
        as TextView's: Android 11+ hides other apps' activities otherwise. -->
    <queries>
        <intent>
            <action android:name="android.intent.action.PROCESS_TEXT" />
            <data android:mimeType="text/plain" />
        </intent>
    </queries>
</manifest>
'''
METADATA = {
    "AndroidManifest.xml": MANIFEST,
    "proguard.txt": b"""# Native Shell: libnsh.so finds these classes and members by name over JNI
# and binds native methods by their Java names.
-keep class com.longbridge.nsh.** { *; }
# The WebSocket client's TLS verifier (rustls-platform-verifier) calls these
# over JNI.
-keep class org.rustls.platformverifier.** { *; }
""",
    "baseline-prof.txt": b"""HSPLcom/longbridge/nsh/**->**(**)**
Lcom/longbridge/nsh/**;
""",
    "R.txt": b"",
}


def verify_aar(aar):
    natives = {f"jni/{abi}/libnsh.so": abi for abi in ABIS}
    dirs = {"jni/", *(f"jni/{abi}/" for abi in ABIS)}
    with zipfile.ZipFile(aar) as archive:
        files = archive_entries(archive, dirs, 512 * 1024**2, 40)
        need(files.keys() == METADATA.keys() | natives.keys() | {"classes.jar"},
             "Unexpected AAR layout or ABIs")
        for name, expected in METADATA.items():
            need(files[name].file_size == len(expected) and archive.read(name) == expected,
                 f"Unexpected {name} (require API 28, release manifest, baseline and JNI rules)")
        need(0 < files["classes.jar"].file_size <= 16 * 1024**2, "Invalid classes.jar size")
        classes = archive.read("classes.jar")
        verify_classes(classes)
        sums = {name: hashlib.sha256(data).hexdigest()
                for name, data in {**METADATA, "classes.jar": classes}.items()}
        for name, abi in natives.items():
            with archive.open(name) as binary:
                sums[name] = verify_native(binary, abi)
        return sums
