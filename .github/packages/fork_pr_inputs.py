"""Classify the dependency fork's latest release for its PR-only package check."""
import json
import re
import sys

from homebrew import ASSETS, VERSION

FORK_RELEASE = re.compile(r"nsh-0[.]9[.]0-(?:windows-desktop-v1-)?r[1-9][0-9]*")
REQUIRED = set(ASSETS.values()) | {name + ".sha256" for name in ASSETS.values()}


def classify(release):
    if not isinstance(release, dict) or release.get("draft") is not False or release.get("prerelease") is not False:
        raise ValueError("expected a published stable release from GitHub")
    tag, assets = release.get("tag_name"), release.get("assets")
    if not isinstance(tag, str) or not isinstance(assets, list):
        raise ValueError("malformed release tag or asset list")

    verified = {}
    for asset in assets:
        if not isinstance(asset, dict):
            raise ValueError("malformed release asset")
        name, state, size = (asset.get(k) for k in ("name", "state", "size"))
        if not isinstance(name, str) or not name or name in verified or state not in ("uploaded", "starter"):
            raise ValueError("malformed or duplicate release asset name/state")
        if type(size) is not int or size < 0:
            raise ValueError("malformed release asset size")
        verified[name] = state == "uploaded" and size > 0

    if FORK_RELEASE.fullmatch(tag):
        return "fixtures", ""
    if not re.fullmatch("v" + VERSION, tag):
        raise ValueError("unexpected latest release tag family")
    missing = sorted(name for name in REQUIRED if not verified.get(name))
    if missing:
        raise ValueError("regular upstream release is missing assets: " + ", ".join(missing))
    return "integration", tag


def main():
    mode, tag = classify(json.load(sys.stdin))
    print(f"mode={mode}\ntag={tag}")


if __name__ == "__main__":
    main()
