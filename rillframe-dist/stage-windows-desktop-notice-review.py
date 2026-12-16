"""Build a private review-only notice tree from the pinned engine evidence.

This index is deliberately not release-bom.json and never grants publication.
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import runpy
import tarfile

HERE = Path(__file__).resolve().parent
CHECK = runpy.run_path(str(HERE / "check-windows-desktop-notices.py"))
LIMIT = 4 * 1024 * 1024
KEY = re.compile(r"[A-Za-z0-9.+_-]+\Z")


def text_payload(body, observed):
    if not 0 < len(body) <= LIMIT or b"\0" in body or len(body) != observed["size"] or CHECK["sha"](body) != observed["sha256"]:
        raise ValueError("Notice text/hash differs")
    return body


def mask_name(original):
    rel = PurePosixPath(original)
    if rel.as_posix() != original or any(not KEY.fullmatch(part) or part in {".", ".."} for part in rel.parts):
        raise ValueError("Unsafe notice name")
    return hashlib.sha256(original.encode("utf-8")).hexdigest()[:16] + "-" + rel.name


def stage_record(stage, package, original, body, observed, origin, index):
    raw = text_payload(body, observed)
    leaf = mask_name(original)
    if not KEY.fullmatch(package):
        raise ValueError("Unsafe notice namespace")
    loc = stage / "license-review-only" / package / leaf
    loc.parent.mkdir(parents=True, exist_ok=True)
    with loc.open("xb") as dest:
        dest.write(raw)
    index.append({"reviewPath": loc.relative_to(stage).as_posix(), "originalPath": original,
                  "origin": origin, "sha256": observed["sha256"], "size": observed["size"]})


def extract_registry(row, registry, stage, package, index):
    if not row["sourceArchiveVerified"]:
        raise ValueError("Unverified source archive")
    matches = list(registry.glob(f"*/{package}.crate"))
    if len(matches) != 1:
        raise ValueError(f"Ambiguous or missing Cargo source archive: {package}")
    path = matches[0]
    if path.is_symlink() or getattr(path.lstat(), "st_file_attributes", 0) & 1024 or not path.is_file():
        raise ValueError("Untrusted registry file")
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != row["sourceArchiveSha256"]:
            raise ValueError("Cargo archive mismatch")
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r:gz") as src:
            notices = row["notices"].copy()
            for member in src:
                if not member.name.startswith(package + "/"):
                    continue
                name = member.name.removeprefix(package + "/")
                if name not in row["notices"]:
                    continue
                if name not in notices or not member.isfile() or not 0 < member.size <= LIMIT:
                    raise ValueError("Ambiguous archive notice")
                raw = src.extractfile(member).read(LIMIT + 1)
                stage_record(stage, package, name, raw, notices.pop(name), "locked-registry-archive", index)
            if notices:
                raise ValueError("Missing candidate notice text")


DECLARATIONS = {
    "hexf-parse-0.2.1": {
        "author-declaration/Cargo.toml.orig": (344, "4a56dbdbc12054fd33b7a2634a45cbbe6fe12f5e6f4081002cbfa527f7220c70", None),
        "canonical/CC0-1.0.txt": (7048, "a2010f343487d3f7618affe54f789f5487602331c0a8d03f49e9a7c547cf0499", "CC0-1.0.txt"),
    },
    "mac-0.1.1": {
        "author-declaration/README.md": (484, "8edb7a912d295acf1e1cfeafdd19a6813a63b301c7bbfda3c67f65509bd8d8cc", None),
        "canonical/Apache-2.0.txt": (11358, "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30", "Apache-2.0.txt"),
    },
    "crc32c-0.6.9": {
        "derivative/combine.rs": (3292, "33c2ffe45b8f409f26566bc8fc35a713f5a71279e1ae3b77564b5423fd8d245b", None),
        "upstream-1.2.9/zlib.h": (96097, "f449530dc4cf182ab7acdaa4138e3cf8be6a9f1a7eaa7b7baf562c0e4f69af66", "2fa463bacfff79181df1a5270fb67cc679a53e71-zlib.h"),
        "upstream-1.2.11/zlib.h": (96239, "4ddc82b4af931ab55f44d977bde81bfbc4151b5dcdccc03142831a301b5ec3c8", "cacf7f1d4e3d44d871b605da3b647f07d718623f-zlib.h"),
    },
}


def stage_declarations(stage, registry, directory, keys):
    output = {}
    for key, selections in DECLARATIONS.items():
        if key not in keys:
            raise ValueError(f"Missing reviewed declaration crate {key}")
        if not keys[key]["sourceArchiveVerified"]:
            raise ValueError(f"Unverified declaration crate source {key}")
        files = list(registry.glob(f"*/{key}.crate"))
        if len(files) != 1 or files[0].is_symlink() or not files[0].is_file():
            raise ValueError(f"Ambiguous declaration source {key}")
        staged = []
        with files[0].open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != keys[key]["sourceArchiveSha256"]:
                raise ValueError("Wrong declaration source archive")
            stream.seek(0)
            with tarfile.open(fileobj=stream, mode="r:gz") as src:
                for name, (size, digest, external) in selections.items():
                    if external:
                        original = directory / external
                        if original.is_symlink() or getattr(original.lstat(), "st_file_attributes", 0) & 1024 or not original.is_file() or original.stat().st_size != size:
                            raise ValueError(f"Wrong review-only source {external}")
                        body = original.read_bytes()
                    else:
                        inside = "src/combine.rs" if key.startswith("crc32c-") else PurePosixPath(name).name
                        found = [x for x in src if x.name == f"{key}/{inside}"]
                        if len(found) != 1 or not found[0].isfile() or found[0].size != size:
                            raise ValueError(f"Wrong embedded declaration {key}/{inside}")
                        body = src.extractfile(found[0]).read(LIMIT + 1)
                    stage_record(stage, key, name, body, {"sha256": digest, "size": size},
                                 "requires-specific-policy-review", staged)
        output[key] = staged
    return output

def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("bom", type=Path)
    cli.add_argument("registry", type=Path)
    cli.add_argument("references", type=Path, help="directory with crate checksum copies and references/")
    cli.add_argument("workspace_license", type=Path)
    cli.add_argument("out", type=Path)
    cli.add_argument("--declarations", type=Path, help="optional exact downloaded context references")
    args = cli.parse_args()
    bom = CHECK["read_json"](args.bom)
    keys = {f'{r["name"]}-{r["version"]}': r for r in bom["packages"]}
    if len(keys) != len(bom["packages"]) or any(not KEY.fullmatch(k) for k in keys):
        raise ValueError("Ambiguous or invalid package identity")
    catalog = CHECK["read_json"](CHECK["REFS"])
    # Only discard the known obsolete unresolved CRC row for the verified pin.
    if "crc32c-0.6.9" in keys:
        if keys["crc32c-0.6.9"]["sourceArchiveSha256"] != "7f132a176423ee852e8f0a35d43088d1850966b50745be818a88b76f64b1c6cb":
            raise ValueError("Unexpected CRC update")
        catalog = [r for r in catalog if r["key"] != "crc32c-0.6.8"]
    verified = CHECK["verify_refs"](keys, catalog, args.references)
    args.out.mkdir(exist_ok=False)
    workspace_text = args.workspace_license.read_bytes()
    staged = {}
    for key, item in keys.items():
        records = []
        if item["status"] == "workspace-source-and-notice-matched":
            stage_record(args.out, key, "LICENSE-APACHE", workspace_text, item["notices"]["LICENSE-APACHE"],
                         "exact-workspace", records)
        elif item["notices"]:
            extract_registry(item, args.registry, args.out, key, records)
        for name, expected in verified.get(key, {}).get("notices", {}).items():
            source = CHECK["refs_cache_file"](args.references, key, *PurePosixPath(name).parts)
            # Keep Git repository root LICENSE distinct from packaged nested notices.
            stage_record(args.out, key, "upstream/" + name, source.read_bytes(), expected, "exact-upstream", records)
        staged[key] = records
    special = stage_declarations(args.out, args.registry, args.declarations, keys) if args.declarations else {}
    result = {"purpose": "windows-desktop-review-only-do-not-distribute", "publishEligible": False,
              "sourceRevision": bom["sourceRevision"], "sourceTree": bom["sourceTree"],
              "cargoLockSha256": bom["cargoLockSha256"], "packages": staged, "specialReviewEvidence": special,
              "missingNoticeEvidence": sorted(k for k, paths in staged.items() if not paths)}
    with (args.out / "notice-review-index.json").open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(json.dumps({"packages": len(staged), "stagedReferences": sum(len(p) for p in staged.values()),
                      "unresolved": result["missingNoticeEvidence"], "publishEligible": False}, sort_keys=True))


if __name__ == "__main__":
    main()
