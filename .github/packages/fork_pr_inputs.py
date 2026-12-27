"""Classify the dependency fork's latest release for its PR-only package check."""
import json
import re
import sys

from homebrew import ASSETS, VERSION

R4_TAG = "nsh-0.9.0-r4"
R4_ASSETS = {
    "rillframe-nsh-0.9.0-windows-x64.zip": "sha256:d31c61e49af706d7469c029f2ec8fdfcdd69b78b618ae19ae8939e22de9481d9",
    "rillframe-nsh-0.9.0-linux-x64-android.zip": "sha256:7ac03b5f60452af3740139bf5c8b3c20f9b7d9204aa8bfaec51fe11b66db4bd1",
    "rillframe-nsh-0.9.0-android-embed.zip": "sha256:75cdbe4fe1df0ff4f076d3ed15bd60ba40d5b42c928a93c536f9059309d8e46c",
}
WINDOWS_RELEASE = re.compile(r"nsh-0[.]9[.]0-windows-desktop-v1-r[1-9][0-9]*")
WINDOWS_ARCHIVE = "nsh-windows-x64-desktop-v1-d3d11.zip"
WINDOWS_REVIEWED_RELEASE = re.compile(r"nsh-windows-desktop-v1-r[1-9][0-9]*")
WINDOWS_REVIEWED_ASSETS = {WINDOWS_ARCHIVE, WINDOWS_ARCHIVE + ".sha256",
                           "release-bom.json", "release-receipt.json"}
SHA256 = re.compile(r"sha256:[0-9a-f]{64}")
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
        verified[name] = (state == "uploaded" and size > 0, asset.get("digest"))

    if tag == R4_TAG:
        if set(verified) != set(R4_ASSETS) or any(
                verified[name] != (True, digest) for name, digest in R4_ASSETS.items()):
            raise ValueError("known independent r4 release has incomplete or changed assets")
        return "fixtures", ""
    if WINDOWS_REVIEWED_RELEASE.fullmatch(tag):
        if set(verified) != WINDOWS_REVIEWED_ASSETS or any(
                not uploaded or not isinstance(digest, str) or not SHA256.fullmatch(digest)
                for uploaded, digest in verified.values()):
            raise ValueError("reviewed Windows desktop release must have its four complete SHA-256 assets")
        return "fixtures", ""
    if WINDOWS_RELEASE.fullmatch(tag):
        uploaded, digest = verified.get(WINDOWS_ARCHIVE, (False, None))
        if set(verified) != {WINDOWS_ARCHIVE} or not uploaded or not isinstance(digest, str) or not SHA256.fullmatch(digest):
            raise ValueError("independent Windows desktop release must have its one complete SHA-256 asset")
        return "fixtures", ""
    if not re.fullmatch("v" + VERSION, tag):
        raise ValueError("unexpected latest release tag family")
    missing = sorted(name for name in REQUIRED if not verified.get(name, (False, None))[0])
    if missing:
        raise ValueError("regular upstream release is missing assets: " + ", ".join(missing))
    return "integration", tag


def main():
    mode, tag = classify(json.load(sys.stdin))
    print(f"mode={mode}\ntag={tag}")


if __name__ == "__main__":
    main()
