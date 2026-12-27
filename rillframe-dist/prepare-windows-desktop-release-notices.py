"""Materialize the exact notices and reviewed BOM for the ordinary desktop ZIP.

Reuses the existing locked-source notice collector; never stages a raw source
archive, linker input, SDK, CRT or app file in the package.
"""
import os
import stat
from pathlib import Path
import re
import runpy
import subprocess
import time
import urllib.error

HERE = Path(__file__).resolve().parent
S = runpy.run_path(str(HERE / "project-windows-desktop-notice-stage.py"))
A = runpy.run_path(str(HERE / "assemble-windows-desktop-candidate-quarantine.py"))
need, sha, canonical = A["need"], A["sha"], A["canonical"]
STAGE_SHA = "caca3c397f9c93ea726c6655e489235506e37559c8f0a8e8150c0fa7551a1901"
STAGE_BYTES = 4468294
POLICY = HERE / "windows-desktop-release-policy.json"
BOM = HERE / "windows-desktop-release-bom.json"
ZSTD = "zstd-sys-2.1.2+zstd.1.5.7"
WGL = "khronos_api-3.1.0"
WGL_SHA = "41e0a2182217b099b1628757956cb103cea9660e830f4d2f9fa07bf3a3679feb"
NATIVE = {
    "crates/nsh-base/fonts/katex.LICENSE.txt":
        ("katex-OFL.txt", "9e327347eb2b3604ccc0ddc40d93be2702b9d0e22075ee43036a75f84af5a343"),
    "crates/nsh-base/src/emoji_picker/emoji.LICENSE.txt":
        ("emoji-CLDR-LICENSE.txt", "a2b77d899f2f895b70cac930d41a43931f92917c6e1aead69b7ffd979ba3d89e"),
    "crates/nsh-js/third_party/llrt-types/LICENSE":
        ("llrt-types-Apache-2.0.txt", "58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd"),
}
# Exact upstream Apache NOTICE at awslabs/llrt/d9fd873e793c6551c5d92b2e31480f3279e3cd8d.
# The trailing space is part of the original 72-byte Git blob.
LLRT_NOTICE = b"LLRT\nCopyright Amazon.com, Inc. or its affiliates. All Rights Reserved.\x20"
LLRT_NOTICE_SHA = "53c5c653b7164c02212717b494d8010704cf966286b5f6a6e6d185fe8d29ceaf"
EXTRA_NOTICE = (
    "NSH Windows desktop engine, source revision " + A["SOURCE"] + "\n"
    "Public source: https://github.com/blastmann/rillframe-nsh/tree/" + A["SOURCE"] + "\n"
    "Cargo.lock and exact crate checksums: https://github.com/blastmann/rillframe-nsh/blob/" + A["SOURCE"] + "/Cargo.lock\n"
    "Notices conservatively include locked normal and build dependencies; this is not a per-symbol link map.\n"
    "Zstandard is distributed under its BSD-3-Clause option, not its alternative GPL option.\n"
    "The KaTeX font software remains SIL Open Font License 1.1.\n"
    "The built-in locale currency data is derived from CLDR 49.0.0 (cldr-numbers-full);\n"
    "the accompanying Unicode License V3 in emoji-CLDR-LICENSE.txt also covers this attribution.\n"
    "LLRT declaration sources are Apache-2.0, upstream awslabs/llrt revision\n"
    "d9fd873e793c6551c5d92b2e31480f3279e3cd8d; NSH projects the runtime exports.\n"
    "Windows platform APIs are supplied by Windows. A compatible Microsoft Visual C++\n"
    "v14 x64 runtime is required (VCRUNTIME140.dll); Store packaging uses the applicable\n"
    "Microsoft.VCLibs.140.00.UWPDesktop framework. No Microsoft SDK or CRT binary is bundled here.\n"
).encode("ascii")
# The license declaration cohort was reviewed for this exact locked graph.
# New or changed expressions require a new policy review, never silent selection.
PERMISSIVE = {
    "(Apache-2.0 OR MIT) AND BSD-3-Clause", "(MIT OR Apache-2.0) AND Unicode-3.0",
    "0BSD OR MIT OR Apache-2.0", "Apache-2.0", "Apache-2.0 AND ISC",
    "Apache-2.0 OR BSL-1.0", "Apache-2.0 OR ISC OR MIT", "Apache-2.0 OR MIT",
    "Apache-2.0 WITH LLVM-exception", "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
    "Apache-2.0/MIT", "BSD-2-Clause", "BSD-2-Clause OR Apache-2.0 OR MIT",
    "BSD-3-Clause", "BSD-3-Clause AND MIT", "BSD-3-Clause OR Apache-2.0",
    "BSD-3-Clause/MIT", "CC0-1.0", "CDLA-Permissive-2.0", "ISC", "MIT",
    "MIT / Apache-2.0", "MIT AND Apache-2.0", "MIT OR Apache-2.0",
    "MIT OR Apache-2.0 OR Zlib", "MIT OR Zlib OR Apache-2.0", "MIT/Apache-2.0",
    "Unicode-3.0", "Unlicense OR MIT", "Unlicense/MIT", "Zlib",
    "Zlib OR Apache-2.0 OR MIT",
}


def extract_wgl(gz, expected_archive, plain_limit):
    plain = S["bounded_plain"](gz, expected_archive, plain_limit)
    # Existing notice member selector caps notices, but this XML is 104058 B,
    # comfortably inside the same bound. Only its attribution is emitted.
    xml = S["select_members"](plain, WGL, {"api/xml/wgl.xml"}, {})["api/xml/wgl.xml"]
    need(sha(xml) == WGL_SHA, "WGL registry XML changed")
    comment = xml.split(b"<comment>", 1)[1].split(b"</comment>", 1)[0]
    need(sha(comment) == "0e658e29afa1efb28879143fdba54dd347784b7b73ea0fe187d7ef5c26d1b435",
         "WGL notice changed")
    return comment.strip() + b"\n"


def crc_notice(name, raw):
    if name == "derivative/combine.rs":
        first, sep, _ = raw.partition(b"\n\nconst GF2_DIM")
        need(sep and b"Mark Adler" in first and b"line-by-line translation" in first,
             "CRC derivative attribution changed")
        return first + b"\n"
    first, sep, _ = raw.partition(b"*/")
    need(sep and b"Copyright (C)" in first and b"This notice may not be removed" in first,
         "Zlib source notice changed")
    return first + b"*/\n"


def assemble_notices(stage, normal, specials, report, source_read, wgl):
    size, digest, _ = S["validate_private_stage"](stage, normal, specials)
    need(size == STAGE_BYTES and digest == STAGE_SHA, "Exact reviewed stage differs")
    rows = {f'{r["name"]}-{r["version"]}': r for r in report["packages"]}
    need(len(rows) == len(report["packages"]) == 443 and set(rows) == set(normal) and
         all(row["declaredLicense"] in PERMISSIVE for row in rows.values()), "Unreviewed license declaration")
    need(set(specials) == {"hexf-parse-0.2.1", "mac-0.1.1", "crc32c-0.6.9"},
         "Unexpected special notice review")
    members, packages, native = {}, {key: [] for key in rows}, []

    def put(member, raw, key=None):
        need(member not in members and 0 < len(raw) <= 512 * 1024 and b"\0" not in raw and
             re.fullmatch(r"licenses/[A-Za-z0-9][A-Za-z0-9._+-]{0,109}/[A-Za-z0-9][A-Za-z0-9._+-]{0,129}", member),
             "Notice member shape or duplicate")
        members[member] = raw
        (native if key is None else packages[key]).append(member)

    def staged(row):
        raw = A["read"](stage, row["reviewPath"], 512 * 1024)
        need(len(raw) == row["size"] and sha(raw) == row["sha256"], "Notice rehash differs")
        return raw

    for key, recs in sorted(normal.items()):
        if key == ZSTD:
            need(rows[key]["declaredLicense"] == "BSD-3-Clause" and
                 {"LICENSE.BSD-3-Clause", "zstd/LICENSE", "zstd/COPYING"} <=
                 {r["originalPath"] for r in recs}, "Zstd BSD option missing")
        for row in recs:
            # Explicit selection of BSD-3-Clause on Zstd (GPL alternative
            # excluded; the exact BSD license terms and copyright are retained).
            if key == ZSTD and row["originalPath"] == "zstd/COPYING":
                continue
            put(f"licenses/{key}/{Path(row['reviewPath']).name}", staged(row), key)
    for key, recs in sorted(specials.items()):
        for row in recs:
            name, raw = row["originalPath"], staged(row)
            leaf = Path(row["reviewPath"]).name
            if key == "crc32c-0.6.9":
                # Include only the original copyright/license blocks, not raw source.
                raw = crc_notice(name, raw)
                leaf += ".NOTICE.txt"
            put(f"licenses/{key}/{leaf}", raw, key)
    for path, (leaf, pin) in NATIVE.items():
        raw = source_read(path)
        need(sha(raw) == pin, "Embedded source notice changed")
        put(f"licenses/native-components/{leaf}", raw)
    need(sha(LLRT_NOTICE) == LLRT_NOTICE_SHA, "Upstream LLRT Apache NOTICE changed")
    put("licenses/native-components/llrt-types-NOTICE.txt", LLRT_NOTICE)
    put("licenses/native-components/WGL-Khronos-NOTICE.txt", wgl)
    put("licenses/native-components/SOURCE-AND-RUNTIME.txt", EXTRA_NOTICE)
    # Native-generated/WGL and selected embedded archives may be conservatively
    # part of the usage scope; the full per-package notice mapping is retained.
    for key in (WGL, "gl_generator-0.14.0", "glutin_wgl_sys-0.6.1",
                "quickjs-jit-sys-0.14.2", "ring-0.17.14", ZSTD, "crc32c-0.6.9",
                "tracing-core-0.1.36", "regex-syntax-0.8.11"):
        need(bool(packages[key]), "Native component terms missing")
        native.extend(packages[key])
    need(all(packages.values()) and len({name.casefold() for name in members}) == len(members),
         "Incomplete notice closure")
    for name in (*A["HEADERS"], "LICENSE-APACHE"):
        rel = "rillframe-dist/" + name if name.endswith(".h") else name
        raw = source_read(rel)
        need(0 < len(raw) <= 512 * 1024, "Header or license bound")
        members[("include/" + name) if name.endswith(".h") else name] = raw
    bom = dict(format=1, target=A["TARGET"], sourceRevision=A["SOURCE"], sourceTree=A["TREE"],
               packages={key: sorted(paths) for key, paths in sorted(packages.items())},
               nativeNotices=sorted(set(native)))
    raw_bom = canonical(bom)
    policy = dict(format=1, target=A["TARGET"], sourceRevision=A["SOURCE"], sourceTree=A["TREE"],
                  lockSha256=A["LOCK"], features=A["FEATURES"], bomSha256=sha(raw_bom),
                  auditedPackageCount=443, sourceReviewed=True, completeThirdPartyNoticeBundle=True,
                  staticMembers={name: sha(body) for name, body in sorted(members.items())})
    return members, raw_bom, canonical(policy)


def read_cache_archive(path, maximum):
    # Cargo caches legitimately use ordinary hardlinks. Read-only observation
    # may accept those; the locked registry SHA is rechecked by bounded_plain.
    # Nothing in this path ever writes/unlinks the cache or follows a reparse.
    A["regular_root"](path.parent)
    info = path.lstat()
    identity = lambda i: (i.st_dev, i.st_ino, i.st_mode, i.st_nlink, i.st_size, i.st_mtime_ns)
    need(stat.S_ISREG(info.st_mode) and info.st_nlink > 0 and
         not getattr(info, "st_file_attributes", 0) & 1024 and 0 < info.st_size <= maximum,
         "Invalid cached registry archive")
    with path.open("rb") as stream:
        need(identity(os.fstat(stream.fileno())) == identity(info), "Cached archive replaced")
        raw = stream.read(info.st_size + 1)
        need(len(raw) == info.st_size and identity(os.fstat(stream.fileno())) == identity(info)
             and identity(path.lstat()) == identity(info), "Cached archive changed")
    return raw


WORKSPACE_URL = f'https://raw.githubusercontent.com/{S["SUP"]["REPO"]}/'
WORKSPACE_PATHS = {"Cargo.lock", "LICENSE-APACHE"} | {
    f"crates/{name}/Cargo.toml" for name in S["WORKSPACE"]
}
EXTERNAL_GIT = re.compile(r"https://raw\.githubusercontent\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/[0-9a-f]{40}/[A-Za-z0-9_.+/-]+")
EXTERNAL_CRATE = re.compile(r"https://static\.crates\.io/crates/[A-Za-z0-9_.+-]+/[A-Za-z0-9_.+-]+\.crate")


def pinned_workspace_bytes(repo, url, maximum):
    """Read only the old exact reviewed workspace blobs already in Git.

    This is a byte source change, not a change to the pinned manifest/lock/
    license identities. The existing collector still checks every hash.
    Never fall back to mutable working-copy files or lazy network fetching.
    """
    prefix = WORKSPACE_URL + S["SUP"]["SOURCE"] + "/"
    need(url.startswith(prefix) and url[len(prefix):] in WORKSPACE_PATHS,
         "Unexpected pinned workspace request")
    path = url[len(prefix):]
    spec = S["SUP"]["SOURCE"] + ":" + path
    need(type(maximum) is int and 0 < maximum <= S["MAX_ARCHIVE"], "Invalid workspace blob bound")
    A["regular_root"](repo)
    env = dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1", GIT_OPTIONAL_LOCKS="0")
    def git(*args):
        return subprocess.check_output(["git", "-C", str(repo), *args], env=env, timeout=10)
    need(git("cat-file", "-t", spec).strip() == b"blob", "Wrong workspace object kind")
    size = git("cat-file", "-s", spec).strip()
    need(re.fullmatch(rb"[1-9][0-9]{0,8}", size) and int(size) <= maximum,
         "Pinned workspace object outside bound")
    raw = git("cat-file", "blob", spec)
    need(len(raw) == int(size), "Pinned workspace object size differs")
    return raw


def pinned_external_get(get, url, maximum, *, pause=time.sleep):
    """Retry only a fixed public source request on a transient HTTP status.
    The existing sequential reader and exact downstream hashes still apply.
    """
    pinned = (not url.startswith(WORKSPACE_URL) and
              (EXTERNAL_GIT.fullmatch(url) or EXTERNAL_CRATE.fullmatch(url)) and
              not set(url.split('/')) & {'.', '..'})
    for attempt in range(3):
        try:
            return get(url, maximum)
        except urllib.error.HTTPError as error:
            error.close()
            if not pinned or error.code not in {429, 502, 503, 504} or attempt == 2:
                raise
            pause(1 << attempt)
    raise AssertionError("Unreachable bounded public retry")


def collect(work, source, cargo_home, inventory, *, workspace_git=None):
    """Reuse exact post-build cache; r2 can read its pinned Git blobs locally."""

    stage = work / "reviewed-notice-stage"
    stage.mkdir(exist_ok=False)
    report, workspace, registry, refs = S["all_rows"](inventory)
    need(S["preflight_stage"](workspace, registry, refs) == STAGE_BYTES, "Notice preflight mismatch")

    class CargoCache(S["SequentialFetch"]):
        def get(self, url, maximum):
            if workspace_git is not None and url.startswith(WORKSPACE_URL):
                return pinned_workspace_bytes(workspace_git, url, maximum)
            match = re.fullmatch(r"https://static.crates.io/crates/[A-Za-z0-9_.+-]+/([A-Za-z0-9_.+-]+\.crate)", url)
            if match:
                cache = cargo_home / "registry/cache"
                if cache.is_dir():
                    A["regular_root"](cache)
                    names = list(cache.iterdir())
                    need(len(names) <= 32, "Unexpected registry cache population")
                    found = []
                    for index in names:
                        info = index.lstat()
                        need(stat.S_ISDIR(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 1024,
                             "Invalid registry index directory")
                        candidate = index / match[1]
                        try:
                            candidate.lstat()
                        except FileNotFoundError:
                            continue
                        found.append(candidate)
                    need(len(found) <= 1, "Ambiguous Cargo archive cache")
                    if found:
                        return read_cache_archive(found[0], maximum)
            if workspace_git is not None:
                return pinned_external_get(super().get, url, maximum)
            return super().get(url, maximum)

    fetch = CargoCache()
    S["SUP"]["check_lock"](fetch, registry)
    normal, specials, observations = {key: [] for key in workspace | registry}, {}, []
    def observe(key, gz, receipt):
        if key == WGL:
            observations.append(extract_wgl(gz, receipt["sha256"], receipt["plainBytes"]))
    S["workspace_stage"](fetch, workspace, stage, normal)
    S["stage_registry"](fetch, registry, refs, stage, normal, specials, archive_sink=observe)
    need(len(observations) == 1, "Missing actual WGL attribution input")
    result = assemble_notices(stage, normal, specials, report,
                              lambda path: A["read"](source, path, 512 * 1024), observations[0])
    return result


def require_reviewed(members, bom, policy):
    # These exact policy/BOM bytes enter the recipe review; no generated or
    # caller-supplied policy is admitted by a production invocation.
    need(POLICY.is_file() and BOM.is_file() and policy == POLICY.read_bytes() and bom == BOM.read_bytes(),
         "Reviewed package policy/BOM differs")
    return members, bom, policy
