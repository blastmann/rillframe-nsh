"""Normalize Windows compiler source paths and reject workspace disclosure."""
import os
from pathlib import Path, PureWindowsPath
import re

PUBLIC_WORKSPACE_PATTERNS = {
    "private-worktree": re.compile(r"[/\\]\.(?:codex|ssh)[/\\]", re.I),
    "windows-user-workspace": re.compile(r"[a-z]:[/\\](?:users|documents and settings)[/\\]", re.I),
    "github-hosted-workspace": re.compile(r"[a-z]:[/\\]a[/\\]", re.I),
    "other-runner-workspace": re.compile(
        r"(?:^|[^A-Za-z0-9])(?:/home/(?:runner|buildkite-agent)/|/mnt/[a-z]/(?:users|a)/)", re.I),
    "absolute-debug-database": re.compile(r"[a-z]:[/\\][^\x00\r\n<>|?*]{0,255}\.pdb\b", re.I),
}


def walk_spellings(value):
    value = str(PureWindowsPath(value))
    if not PureWindowsPath(value).is_absolute() or any(c in value for c in '"=\r\n\0'):
        raise ValueError("Unsafe compiler mapping prefix")
    forms = {value, value.replace("\\", "/")}
    if len(value) > 2 and value[1] == ":":
        forms |= {p[0].swapcase() + p[1:] for p in forms}
    return sorted(forms)


def mapping_arguments(mappings):
    """MSVC uses first matching mapping; rustc uses last matching mapping."""
    formatted = [(str(PureWindowsPath(src)), target) for src, target in mappings]
    if len({p.casefold() for p, _ in formatted}) != len(formatted):
        raise ValueError("Ambiguous compiler source prefix")
    if any(not re.fullmatch(r"/build/[a-z0-9-]+", target) for _, target in formatted):
        raise ValueError("Unreviewed normalized diagnostics prefix")
    ordered = sorted(formatted, key=lambda item: (len(item[0]), item[0]))
    rust = [f"--remap-path-prefix={p}={target}" for src, target in ordered for p in walk_spellings(src)]
    msvc = ["/experimental:deterministic"] + [
        f'/pathmap:"{p}={target}"' for src, target in reversed(ordered) for p in walk_spellings(src)]
    return rust, msvc


def checked_hosted_paths(env, repo, work):
    """The user's device and its working directories cannot supply hosted builds."""
    def root(key):
        try:
            path = Path(env[key])
        except KeyError as e:
            raise ValueError(f"Missing hosted path signal: {key}") from e
        if not path.is_absolute() or not path.is_dir() or path.is_symlink():
            raise ValueError(f"Invalid hosted path signal: {key}")
        return path.resolve()
    runner = root("RUNNER_TEMP")
    checkout = root("GITHUB_WORKSPACE")
    if checkout != Path(repo).resolve() or not Path(work).resolve().is_relative_to(runner):
        raise ValueError("Build roots do not belong to this Actions runner")
    registry = Path(env.get("CARGO_HOME", "")).resolve()
    if registry != runner / "nsh-desktop-cargo":
        raise ValueError("Hosted builder requires neutral scratch Cargo registry")
    for candidate in (runner, checkout, registry, Path(work)):
        if not candidate.is_absolute():
            raise ValueError("Invalid path boundary")
        for part in (candidate, *candidate.parents):
            if part.exists() and (part.is_symlink() or getattr(part.lstat(), "st_file_attributes", 0) & 1024):
                raise ValueError("Reparse ancestry in hosted build path")
    return runner, checkout, registry


def private_path_findings(raw, roots=None):
    env = roots or {}
    ascii_text = raw.decode("ascii", errors="replace")
    # Search both alignments; an embedded UTF-16 diagnostic need not start at
    # an even byte offset in a PE section. Never print matched path bytes.
    variants = {"ascii": ascii_text}
    for shift in (0, 1):
        variants[f"utf16le-{shift}"] = raw[shift:].decode("utf-16le", errors="replace")
    patterns = PUBLIC_WORKSPACE_PATTERNS.copy()
    for key in ("RUNNER_TEMP", "GITHUB_WORKSPACE", "USERPROFILE", "CARGO_HOME"):
        source = env.get(key)
        if source and PureWindowsPath(source).is_absolute():
            forms = walk_spellings(source)
            patterns[f"configured-{key.lower()}"] = re.compile("|".join(re.escape(p) for p in forms), re.I)
    found = {}
    for encoding, text in variants.items():
        for label, marker in patterns.items():
            count = len(list(marker.finditer(text)))
            if count:
                found[f"{encoding}:{label}"] = count
    return found


def require_no_private_paths(raw, env=None):
    findings = private_path_findings(raw, os.environ if env is None else env)
    if findings:
        labels = ", ".join(f"{label}={count}" for label, count in sorted(findings.items()))
        raise ValueError(f"Build path disclosure refused (counts, no raw paths): {labels}")
