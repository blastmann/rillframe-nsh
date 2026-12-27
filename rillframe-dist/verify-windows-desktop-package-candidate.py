"""Attest only the exact reviewed package bytes from the same hosted build."""
import argparse
import os
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
B = runpy.run_path(str(HERE / "build-windows-desktop-release.py"))
SCOPE = runpy.run_path(str(HERE / "check-windows-desktop-upload-scope.py"))


def verified_subjects(directory, identity, expected):
    if set(expected) != {"archiveSha256", "receiptSha256", "dllSha256"} or not all(
            type(v) is str and B["HASH"].fullmatch(v) for v in expected.values()):
        raise ValueError("Invalid same-run build commitments")
    raw_policy = B["committed_recipe_file"](HERE / "windows-desktop-release-policy.json")
    raw_bom = B["committed_recipe_file"](HERE / "windows-desktop-release-bom.json")
    if B["trusted_file"](directory, B["BOM"], 2 << 20) != raw_bom:
        raise ValueError("Downloaded BOM differs from reviewed recipe")
    checked = SCOPE["verify_input"](
        directory, identity, raw_policy, {"reviewPolicySha256": B["sha"](raw_policy),
                                           "engineDllSha256": expected["dllSha256"]})
    if checked != expected:
        raise ValueError("Downloaded package differs from actual same-run build commitments")
    return (f'{checked["archiveSha256"]}  {B["ARCHIVE"]}\n'
            f'{checked["receiptSha256"]}  {B["RECEIPT"]}\n').encode("ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", required=True, type=Path)
    method = parser.add_mutually_exclusive_group(required=True)
    method.add_argument("--emit-subjects", type=Path)
    method.add_argument("--compare-subjects", type=Path)
    args = parser.parse_args()
    expected = {key: os.environ[var] for key, var in (
        ("archiveSha256", "NSH_CANDIDATE_ARCHIVE_SHA256"),
        ("receiptSha256", "NSH_CANDIDATE_RECEIPT_SHA256"),
        ("dllSha256", "NSH_CANDIDATE_DLL_SHA256"))}
    subjects = verified_subjects(args.directory, B["hosted_identity"](), expected)
    if args.emit_subjects:
        with args.emit_subjects.open("xb") as stream:
            stream.write(subjects)
    else:
        if args.compare_subjects.is_symlink() or args.compare_subjects.stat().st_size != len(subjects) or args.compare_subjects.read_bytes() != subjects:
            raise ValueError("Attested package subjects changed")
    print("Exact same-run package commitments verified; no Release publication.")


if __name__ == "__main__":
    main()
