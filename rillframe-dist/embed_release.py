"""Audit and normalize only the three files in the standalone Android embed artifact."""
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import xml.etree.ElementTree as ET
import zipfile

REPOSITORY = "blastmann/rillframe-nsh"
ARTIFACT = "rillframe-nsh-0.9.0-android-embed"
ASSET = ARTIFACT + ".zip"
ABIS = ("arm64-v8a", "armeabi-v7a", "x86_64")
OUTER = {"LICENSE-APACHE", "nsh.aar", "provenance.json"}
MAX = 512 * 1024**2
NDK_ABIS = {"arm64-v8a": (2, 183), "armeabi-v7a": (1, 40), "x86_64": (2, 62)}
ANDROID = "{http://schemas.android.com/apk/res/android}"
BRIDGE = ("com/longbridge/nsh/NshView.class", "com/longbridge/nsh/NshHostReply.class")


def need(test, message):
    if not test:
        raise ValueError(message)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def members(archive, allowed_dirs=()):
    names = {}
    seen = set()
    total = 0
    for entry in archive.infolist():
        name = entry.filename
        parts = name.removesuffix("/").split("/")
        mode = stat.S_IFMT(entry.external_attr >> 16)
        need(name == entry.orig_filename and not any(p in ("", ".", "..") for p in parts) and
             re.fullmatch(r"[A-Za-z0-9_.$+/-]+", name) and name.casefold() not in seen and
             entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED),
             f"Unsafe or duplicate archive entry: {name!r}")
        seen.add(name.casefold())
        if entry.is_dir():
            need(name in allowed_dirs and not entry.file_size and mode in (0, stat.S_IFDIR),
                 f"Unexpected archive directory: {name}")
        else:
            need(mode in (0, stat.S_IFREG), f"Non-regular archive entry: {name}")
            names[name] = entry
        total += entry.file_size
        need(total <= MAX and len(seen) <= 4096, "Embedding archive exceeds limits")
    return names


def verify_aar(aar, elf_loads, abis=ABIS):
    """Use the same AAR layout as the producer; also check the API/library contract."""
    required = {"AndroidManifest.xml", "classes.jar", "proguard.txt", "R.txt"}
    libraries = {f"jni/{abi}/libnsh.so" for abi in abis}
    with zipfile.ZipFile(aar) as archive:
        files = members(archive, {"jni/", *(f"jni/{abi}/" for abi in abis)})
        need(files.keys() == required | libraries, "Wrong standalone embed AAR layout or ABIs")
        need(0 < files["AndroidManifest.xml"].file_size <= 64 * 1024 and
             0 < files["classes.jar"].file_size <= 16 * 1024**2,
             "Invalid embedding manifest or classes.jar size")
        xml = archive.read("AndroidManifest.xml")
        need(b"<!" not in xml.replace(b"<!--", b"") and b"usesCleartextTraffic" not in xml,
             "Unexpected development Android manifest policy")
        root = ET.fromstring(xml)
        api = root.findall("uses-sdk")
        need(root.tag == "manifest" and root.get("package") == "com.longbridge.nsh" and
             not root.findall("application") and len(api) == 1 and dict(api[0].attrib) == {ANDROID + "minSdkVersion": "28"},
             "Expected standalone NSH Android embedding API 28")
        with zipfile.ZipFile(io.BytesIO(archive.read("classes.jar"))) as jar:
            need(len(jar.infolist()) <= 4096 and sum(i.file_size for i in jar.infolist()) <= 32 * 1024**2,
                 "Embedding Java archive exceeds limits")
            packages = ("com/longbridge/nsh/", "dev/rillframe/android/services/", "is/xyz/mpv/",
                        "org/rustls/platformverifier/")
            dirs = {"META-INF/"}
            for namespace in packages:
                parts = namespace.rstrip("/").split("/")
                dirs.update("/".join(parts[:i]) + "/" for i in range(1, len(parts) + 1))
            jar_files = members(jar, dirs)
            need(all((name.startswith(packages) and name.endswith(".class")) or
                     name in ("META-INF/MANIFEST.MF", "META-INF/main.kotlin_module") for name in jar_files),
                 "Unexpected non-host payload in the embedding classes.jar")
            for name in BRIDGE:
                need(name in jar_files and jar_files[name].file_size > 8, f"Missing prebuilt host bridge: {name}")
                with jar.open(name) as entry:
                    need(entry.read(4) == b"\xca\xfe\xba\xbe", f"Invalid host bridge class: {name}")
        for abi in abis:
            with archive.open(f"jni/{abi}/libnsh.so") as handle:
                data = handle.read(65536)
            klass, machine = NDK_ABIS[abi]
            need(len(data) >= 64 and data[:6] == b"\x7fELF" + bytes([klass, 1]) and
                 data[16:20] == struct.pack("<HH", 3, machine), f"Wrong shared-library ELF for {abi}")
            # Ensure a bounded, complete program header table before using the
            # existing NSH release verifier's 16 KiB PT_LOAD checks.
            if klass == 2:
                offset, width, count = struct.unpack_from("<Q", data, 32)[0], *struct.unpack_from("<HH", data, 54)
                row = 56
            else:
                offset, width, count = struct.unpack_from("<I", data, 28)[0], *struct.unpack_from("<HH", data, 42)
                row = 32
            need(offset >= (64 if klass == 2 else 52) and 0 < count <= 256 and width == row and
                 offset + width * count <= len(data), f"Invalid program headers for {abi}")
            elf_loads(data, abi)


def verify_directory(directory, out, proof, license_sha, elf_loads):
    need(directory.is_dir() and not directory.is_symlink() and
         {f.name for f in directory.iterdir()} == OUTER, "Missing or unexpected embedding artifact files")
    for name in OUTER:
        path = directory / name
        need(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= MAX,
             f"Invalid embedding artifact file: {name}")
    provenance = directory / "provenance.json"
    need(provenance.stat().st_size <= 8192 and (directory / "LICENSE-APACHE").stat().st_size <= 65536,
         "Embedding metadata exceeds limits")
    recipe = json.loads(provenance.read_text(encoding="utf-8"))
    aar = directory / "nsh.aar"
    need(recipe == {"format": 1, "sourceRevision": proof["sourceRevision"], "sourceTree": proof["sourceTree"],
                    "androidAbis": list(ABIS), "sha256": sha(aar), "githubActions": proof["githubActions"]},
         "Embedding archive checksum, source pins or hosted run/attempt mismatch")
    need(sha(directory / "LICENSE-APACHE") == license_sha, "Embedding Apache notice differs from the verified same-run NSH package")
    verify_aar(aar, elf_loads)
    # The inner AAR and metadata bytes stay unchanged. Fixed order, metadata
    # and storage (AAR is already compressed) make the wrapper reproducible.
    with zipfile.ZipFile(out, "x") as archive:
        for name in sorted(OUTER):
            item = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            item.create_system = 3
            item.external_attr = (stat.S_IFREG | 0o644) << 16
            with (directory / name).open("rb") as source, archive.open(item, "w") as target:
                shutil.copyfileobj(source, target)
    return sha(out)


def download(run, recipe, directory, gh_json):
    """Download only the exact attested Actions artifact; don't extract arbitrary paths."""
    listing = gh_json(f"actions/runs/{run}/artifacts?per_page=100")
    artifacts = listing["artifacts"]
    matches = [a for a in artifacts if a["name"] == ARTIFACT]
    need(listing["total_count"] == len(artifacts) and len(matches) == 1,
         "Expected exactly one embedding artifact from this run")
    artifact = matches[0]
    aid, checksum, size = (artifact[k] for k in ("id", "digest", "size_in_bytes"))
    need(type(aid) is int and aid > 0 and type(size) is int and 0 < size <= MAX and
         artifact["expired"] is False and re.fullmatch(r"sha256:[a-f0-9]{64}", checksum or ""),
         "Invalid or expired embedding Actions artifact")
    proof = gh_json(f"actions/artifacts/{aid}")
    need(all(proof[key] == artifact[key] for key in ("id", "name", "digest", "size_in_bytes", "expired")) and
         (proof["workflow_run"]["id"], proof["workflow_run"]["head_sha"]) == (int(run), recipe),
         "Embedding artifact metadata does not match the verified recipe run")
    zip_path = directory / "android-embed.actions.zip"
    with zip_path.open("xb") as output:
        subprocess.run(["gh", "api", f"repos/{REPOSITORY}/actions/artifacts/{aid}/zip"],
                       stdout=output, check=True, timeout=600)
    need(zip_path.stat().st_size == size and f"sha256:{sha(zip_path)}" == checksum, "Embedding Actions artifact digest mismatch")
    staging = directory / "android-embed"
    staging.mkdir()
    with zipfile.ZipFile(zip_path) as archive:
        files = members(archive)
        need(files.keys() == OUTER, "Unexpected files in embedding Actions artifact")
        for name in sorted(OUTER):
            with archive.open(files[name]) as source, (staging / name).open("xb") as target:
                shutil.copyfileobj(source, target)
    return staging
