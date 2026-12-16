"""Audit and normalize only the three files in the standalone Android embed artifact."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess
import zipfile

from embed_engine import ABIS, BRIDGE, ELF as NDK_ABIS, PROJECTION, verify_engine_aar

REPOSITORY = "blastmann/rillframe-nsh"
ARTIFACT = "rillframe-nsh-0.9.0-android-embed"
ASSET = ARTIFACT + ".zip"
OUTER = {"LICENSE-APACHE", "nsh.aar", "provenance.json"}
MAX = 512 * 1024**2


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
    verify_engine_aar(aar, abis, release_elf_check=elf_loads)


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
    need((proof["sourceRevision"], proof["sourceTree"]) == (PROJECTION["baseRevision"], PROJECTION["baseTree"]),
         "Legacy package is not the base of the reviewed clean engine projection")
    need(recipe == {"format": 2, **PROJECTION, "androidAbis": list(ABIS), "sha256": sha(aar),
                    "githubActions": proof["githubActions"]},
         "Embedding archive checksum, clean projection pins or hosted run/attempt mismatch")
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
