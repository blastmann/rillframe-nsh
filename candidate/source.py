"""Verify the unmodified public input before any target-specific changes."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tomllib

REV = "9b9260cd8ce04e797729e424c6188f79715bce85"
TREE = "e496987694122c944f96afd6172b954a14aa07db"
VERSION = "0.11.1"
LOCK = "b1654ecddebcfddec14f23cce0442e708479602df4f28f6cbdbdf417a68e9cb0"
LICENSE = "ec75427ad955e3c740f22e7dc3f6db6fc5b2cc1d9135c2af91cece8dd47a2d38"


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def verify_files(root):
    pkg = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf8"))["workspace"]["package"]
    if (pkg["version"], pkg["license"]) != (VERSION, "Apache-2.0"):
        raise ValueError("unexpected package identity")
    if sha(root / "Cargo.lock") != LOCK or sha(root / "LICENSE-APACHE") != LICENSE:
        raise ValueError("unexpected dependency lock or license")


def verify(root):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=root, text=True).strip()
    if git("show", "-s", "--format=%H:%T", "HEAD") != REV + ":" + TREE:
        raise ValueError("wrong source commit/tree")
    if git("status", "--porcelain", "--untracked-files=all"):
        raise ValueError("source checkout changed")
    verify_files(root)
    return dict(repository="longbridge/nsh", tag="v" + VERSION, commit=REV, tree=TREE,
                cargoLockSha256=LOCK, licenseSha256=LICENSE,
                recipe=os.environ["GITHUB_SHA"], run=os.environ["GITHUB_RUN_ID"],
                attempt=os.environ["GITHUB_RUN_ATTEMPT"], candidateOnly=True)


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1])), sort_keys=True))
