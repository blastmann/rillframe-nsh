"""Reviewed clean Android embedding projection and engine-only AAR contract."""
import io
import re
import stat
import struct
import xml.etree.ElementTree as ET
import zipfile

BASE_REV = "2545a02ff1f78ce42ddcf9a722764589899c28d6"
BASE_TREE = "3382d8ef05f484a9017ba1f589987e9e2ca2c67a"
ENGINE_REV = "3c40b578ffc4fd377d57264976c4786ddc32c166"
ENGINE_TREE = "87c73e6c8cb8b05eae74a3e75d22a2d581e2d32f"
ABIS = ("arm64-v8a", "armeabi-v7a", "x86_64")
ELF = {"arm64-v8a": (2, 183), "armeabi-v7a": (1, 40), "x86_64": (2, 62)}
ANDROID = "{http://schemas.android.com/apk/res/android}"
HOST = ("com/longbridge/nsh/", "org/rustls/platformverifier/")
BRIDGE = {f"com/longbridge/nsh/{name}.class" for name in ("NshView", "NshHostReply", "VideoAudioFocus")}
APP_MARKERS = re.compile(
    rb"RillframeHost|RillframeDownloadServiceBridge|Mpv(?:Component|EndReason|Unavailable)|MPVLib|"
    rb"PipComponent|Download(?:ServiceController|JobService|ForegroundService)|PlaybackForegroundService|"
    rb"PlaybackAudioFocus|PlaybackTransport|SystemVideoSession|SessionCredentialStore|"
    rb"sessionStoreInit|downloadServiceInit|downloadJob(?:Start|Stop)|downloadServiceTimeout|"
    rb"streamyfin[./_]|dev[./_]rillframe[./_]|is[./_]xyz[./_]mpv[./_]"
)
PROJECTION = {"baseRevision": BASE_REV, "baseTree": BASE_TREE, "engineRevision": ENGINE_REV,
              "engineTree": ENGINE_TREE}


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
        for name in names:
            need((name.startswith(HOST) and name.endswith(".class")) or
                 name in ("META-INF/MANIFEST.MF", "META-INF/main.kotlin_module"),
                 f"Unexpected non-engine payload in classes.jar: {name}")
            if name.endswith(".class"):
                payload = jar.read(name)
                need(len(payload) > 8 and payload.startswith(b"\xca\xfe\xba\xbe"),
                     f"Invalid engine class: {name}")
                # Also inspect class references/method names, not only the list
                # of top-level classes; Native must not retain app-owned JNI.
                need(not APP_MARKERS.search(name.encode()) and not APP_MARKERS.search(payload),
                     f"App-owned class or JNI reference in embedding: {name}")


def verify_native(binary, abi, release_elf_check=None):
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
            need(alignment >= 16384 and (offset - address) % 16384 == 0,
                 f"No 16 KiB ELF LOAD alignment for {abi}")
            loads += 1
    need(loads, f"Missing ELF LOAD segments for {abi}")
    if release_elf_check:
        release_elf_check(header, abi)
    data = header
    while data:
        need(not APP_MARKERS.search(data), f"App-owned JNI marker in engine native library: {abi}")
        tail = data[-128:]
        following = binary.read(1024**2)
        data = tail + following if following else b""


def verify_engine_aar(aar, abis=ABIS, release_elf_check=None):
    required = {"AndroidManifest.xml", "classes.jar", "proguard.txt", "R.txt"}
    natives = {f"jni/{abi}/libnsh.so" for abi in abis}
    dirs = {"jni/", *(f"jni/{abi}/" for abi in abis)}
    with zipfile.ZipFile(aar) as archive:
        files = archive_entries(archive, dirs, 512 * 1024**2, 40)
        need(files.keys() == required | natives, "Wrong standalone engine AAR layout or ABIs")
        need(0 < files["AndroidManifest.xml"].file_size <= 65536 and
             0 < files["classes.jar"].file_size <= 16 * 1024**2, "Invalid engine manifest or classes.jar size")
        xml = archive.read("AndroidManifest.xml")
        need(not re.search(rb"<!\s*(?:DOCTYPE|ENTITY)|usesCleartextTraffic", xml, re.I),
             "Unexpected development or XML declaration in engine manifest")
        root = ET.fromstring(xml)
        api = root.findall("uses-sdk")
        need(root.tag == "manifest" and root.get("package") == "com.longbridge.nsh" and
             not root.findall("application") and len(api) == 1 and dict(api[0].attrib) == {ANDROID + "minSdkVersion": "28"},
             "Expected standalone NSH engine Android embedding API 28")
        verify_classes(archive.read("classes.jar"))
        for abi in abis:
            with archive.open(f"jni/{abi}/libnsh.so") as binary:
                verify_native(binary, abi, release_elf_check)
