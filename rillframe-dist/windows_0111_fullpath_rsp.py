"""Dormant read-only projection for MSVC's documented actual-input RSP.

No linker/Win32/process/filesystem entrypoint. Caller must supply exact already
held input handles and canonical roots from the current root-link owner.
Names/paths/objects stay local. A post-link observation is not proof the first
link read those bytes, nor a complete archive member/source/rights proof.
"""
import hashlib
import json
import re
import time
import unicodedata
from contextlib import ExitStack
from pathlib import PureWindowsPath

APPROVED_POLICY_SHA256 = None
LINKER = {"bytes": 3592544, "sha256": "5aaf9365fabd86eb2a7f3fccd85c835e1453c462a93d44270058ba583414c276", "version": "14.52.37032.0"}
MAX_RSP = 16 << 20
MAX_ROWS = 16384
MAX_FILE = 512 << 20
MAX_TOTAL = 4 << 30
MAX_MAP = 64 << 20
MAX_ORIGINS = 32768
MAX_MEMBER_HEADER = 100000
MAX_SECONDS = 300
MAX_LONGNAMES = 8 << 20
HEX = re.compile(r"[0-9a-f]{64}\Z")
ADDRESS = re.compile(rb"^[ \t]*[0-9a-fA-F]{4}:[0-9a-fA-F]{8}[ \t]+")
ROW = re.compile(rb"^[ \t]*([0-9a-fA-F]{4}):([0-9a-fA-F]{8})[ \t]+([^ \t]+)[ \t]+([0-9a-fA-F]{8,16})[ \t]+(?:(?:f|i)[ \t]+){0,2}([^ \t]+)[ \t]*$")
ORIGIN = re.compile(rb"([A-Za-z0-9_.-]{1,180}):([A-Za-z0-9_.-]{1,200})\Z")
ROLES = frozenset(("target", "rust-target-lib", "msvc-lib", "sdk-um", "sdk-ucrt", "owned-root-scratch"))
SUFFIXES = frozenset((".obj", ".o", ".lib", ".rlib", ".res", ".def", ".exp"))

def need(ok, why):
    if not ok:
        raise ValueError(why)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def meta(raw):
    return {"bytes": len(raw), "sha256": sha(raw)}

def valid_meta(m, maximum):
    return (type(m) is dict and set(m) == {"bytes", "sha256"}
            and type(m["bytes"]) is int and 0 < m["bytes"] <= maximum
            and type(m["sha256"]) is str and HEX.fullmatch(m["sha256"]) is not None)

def path_literal(s):
    # Only local drive-qualified ordinary lexical path; no aliases, ADS,
    # devices, UNC, controls, wildcards, dot segments, or ambiguous endings.
    need(type(s) is str and 4 <= len(s) <= 32760
         and re.fullmatch(r"[A-Za-z]:\\[^\\]+(?:\\[^\\]+)*", s) is not None
         and all(ord(c) >= 32 and ord(c) != 127 and c not in '/"<>|?*' and not unicodedata.category(c).startswith("C") for c in s)
         and ":" not in s[2:], "noncanonical linker path")
    for part in s[3:].split("\\"):
        need(part not in (".", "..") and part[-1] not in ". ", "linker path segment alias")
        stem = part.split(".", 1)[0].upper()
        need(stem not in {"CON","PRN","AUX","NUL","CLOCK$","CONIN$","CONOUT$"} and not re.fullmatch(r"(?:COM|LPT)[1-9¹²³]", stem), "linker device alias")
    return PureWindowsPath(s)

def option(policy_sha, actual_linker, fresh_rsp):
    """Return exactly one future root option; no ambient LINK or tool discovery."""
    need(APPROVED_POLICY_SHA256 is not None and policy_sha == APPROVED_POLICY_SHA256,
         "FULLPATH_RSP_DORMANT")
    need(actual_linker == LINKER, "unreviewed exact LINK.exe")
    p = path_literal(fresh_rsp)
    need(p.name == "root-link-inputs.rsp" and len(fresh_rsp) < 260,
         "invalid owned input response output")
    return "/LINKREPROFULLPATHRSP:" + fresh_rsp

def parse_rsp(raw):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_RSP, "response byte bound")
    try:
        if raw.startswith(b"\xff\xfe"):
            s = raw[2:].decode("utf-16-le", "strict")
        elif raw.startswith(b"\xef\xbb\xbf"):
            s = raw[3:].decode("utf-8", "strict")
        else:
            # No guessed locale/ANSI code page for unmarked bytes.
            s = raw.decode("ascii", "strict")
    except UnicodeError:
        raise ValueError("unknown response encoding") from None
    need("\0" not in s and "\r" not in s.replace("\r\n", ""), "response control")
    lines = s.replace("\r\n", "\n").split("\n")
    if lines[-1] == "":
        lines.pop()
    need(0 < len(lines) <= MAX_ROWS, "response row bound")
    result = []
    for line in lines:
        # Exact documented one quoted absolute path per row; not a shell or
        # generic response parser. Unknown installed-tool grammar fails closed.
        need(len(line) >= 6 and line[0] == line[-1] == '"', "unrecognized input response row")
        value = line[1:-1]
        p = path_literal(value)
        need(p.suffix.lower() in SUFFIXES, "unrecognized input suffix")
        result.append(value)
    return result

def map_origins(raw):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_MAP, "map byte bound")
    section = None
    public = False
    counts = {"addressRows":0,"unparsedRows":0,"archiveRows":0,"otherRows":0}
    origins = set()
    # Same actual supported MAP grammar as current two-member proof.
    for line in raw.splitlines():
        need(len(line) <= 8192, "map line bound")
        if b"Publics by Value" in line and b"Lib:Object" in line:
            need(not public, "duplicate map public section")
            public = True
            section = "public"
            continue
        if b"Static symbols" in line:
            section = "static"
            continue
        if section is None or not ADDRESS.match(line):
            continue
        counts["addressRows"] += 1
        need(counts["addressRows"] <= 1000000, "map row bound")
        m = ROW.fullmatch(line)
        if m is None:
            counts["unparsedRows"] += 1
            continue
        m = ORIGIN.fullmatch(m[5])
        if m is None:
            counts["otherRows"] += 1
            continue
        counts["archiveRows"] += 1
        origins.add((m[1].lower(), m[2].lower()))
        need(len(origins) <= MAX_ORIGINS, "origin count bound")
    need(public and counts["addressRows"] > 0, "map public rows absent")
    return counts, sorted(origins)

class UnsupportedArchive(ValueError):
    pass

class Stream:
    """Hash all exact bytes while reading bounded chunks from an already-held file."""
    def __init__(self, chunks, expected, deadline):
        self.it = iter(chunks())
        self.buf = b""
        self.remaining = expected["bytes"]
        self.digest = hashlib.sha256()
        self.expected = expected
        self.deadline = deadline
    def take(self, n, collect=False):
        if not (0 <= n <= self.remaining):
            raise UnsupportedArchive("archive extent")
        value = bytearray()
        while n:
            need(time.monotonic() <= self.deadline, "input observation time bound")
            if not self.buf:
                self.buf = next(self.it, b"")
                need(type(self.buf) is bytes and 0 < len(self.buf) <= 1 << 20
                     and len(self.buf) <= self.remaining, "held chunk stream mismatch")
            used = min(n, len(self.buf))
            b, self.buf = self.buf[:used], self.buf[used:]
            self.digest.update(b)
            self.remaining -= used
            n -= used
            if collect:
                value.extend(b)
        return bytes(value)
    def finish(self):
        self.take(self.remaining)
        need(not self.buf and next(self.it, None) is None and self.digest.hexdigest() == self.expected["sha256"],
             "held input digest mismatch")

def archive_candidates(chunks, expected, wanted, *, deadline=None):
    """Bounded ar/COFF/GNU member names; unique exact leaf only, not load proof."""
    if deadline is None:
        deadline = time.monotonic() + MAX_SECONDS
    s = Stream(chunks, expected, deadline)
    found = {m:[] for m in wanted}
    longnames = None
    headers = 0
    unsupported = False
    def check(ok):
        if not ok:
            raise UnsupportedArchive("unknown archive structure")
    try:
        check(s.take(8, True) == b"!<arch>\n")
        while s.remaining:
            headers += 1
            check(headers <= MAX_MEMBER_HEADER and s.remaining >= 60)
            offset = expected["bytes"] - s.remaining
            h = s.take(60, True)
            size = h[48:58].strip()
            check(h[58:60] == b"\x60\n" and size.isdigit())
            n = int(size)
            check(n + (n & 1) <= s.remaining)
            name = h[:16].strip()
            if name == b"//":
                check(longnames is None and n <= MAX_LONGNAMES)
                longnames = s.take(n, True)
            elif name in (b"/", b"/SYM64/"):
                s.take(n)
            else:
                if name.startswith(b"/"):
                    check(name[1:].isdigit() and longnames is not None)
                    at = int(name[1:])
                    check(0 <= at < len(longnames) and (at == 0 or longnames[at-1] in (0,10)))
                    ends = [v for v in (longnames.find(b"\0",at),longnames.find(b"/\n",at)) if v >= 0]
                    check(bool(ends))
                    name = longnames[at:min(ends)]
                else:
                    check(not name.startswith(b"#1/"))
                    name = name.rstrip(b"/")
                check(bool(name) and b"\0" not in name)
                leaf = name.replace(b"\\",b"/").rsplit(b"/",1)[-1].lower()
                if leaf in found:
                    d = hashlib.sha256()
                    remain = n
                    while remain:
                        k = min(remain, 1 << 20)
                        d.update(s.take(k, True))
                        remain -= k
                    found[leaf].append({"offset":offset,"bytes":n,"sha256":d.hexdigest()})
                else:
                    s.take(n)
            if n & 1:
                check(s.take(1,True) in (b"\n",b"\0"))
    except UnsupportedArchive:
        unsupported = True
    # Do not convert a changed/short stream into an innocent unknown format.
    s.finish()
    if unsupported:
        return {m:{"status":"ARCHIVE_FORMAT_UNRESOLVED"} for m in wanted}
    return {m:({"status":"UNIQUE_HELD_MEMBER_CANDIDATE","member":rows[0]} if len(rows)==1
               else {"status":"MEMBER_MISSING" if not rows else "MEMBER_AMBIGUOUS"})
            for m,rows in found.items()}

def project(raw_rsp, raw_map, roots, direct_expected, held_file, *,
            expanded_argument_sha, dll, linker):
    """Return sanitized evidence only; no actual file opens here.

    held_file(literal_path, allowed_root, maximum) is the existing native
    owner adapter: canonical exact path+ancestor holds, FILE_SHARE_READ, no
    reparse/device, postcheck; returns context of {path,meta,chunks}. Caller
    must hold response/map/root output and all input contexts through replay.
    """
    need(linker == LINKER and type(expanded_argument_sha) is str and HEX.fullmatch(expanded_argument_sha)
         and valid_meta(dll,128<<20), "linker/output binding")
    need(type(roots) is dict and set(roots) <= ROLES and 0 < len(roots) <= len(ROLES),
         "input roots scope")
    placed = {k:path_literal(v) for k,v in roots.items()}
    need(len(set(placed.values())) == len(placed), "ambiguous roots")
    paths = parse_rsp(raw_rsp)
    counts, origins = map_origins(raw_map)
    need(type(direct_expected) is dict and 0 < len(direct_expected) <= MAX_ROWS
         and all(valid_meta(m,MAX_FILE) for m in direct_expected.values()), "direct input closure")
    # All exact preheld direct archive names must appear; no matching by
    # digest alone, alias, or basename. Preserve occurrence order in response.
    need(set(direct_expected) <= set(paths), "direct input absent in actual linker response")
    need(len({path_literal(p) for p in paths}) == len(set(paths)), "case-variant input alias")
    deadline = time.monotonic() + MAX_SECONDS
    rows = []
    mapped = {}
    archive_names = {}
    total = 0
    with ExitStack() as stack:
        for p in paths:
            need(time.monotonic() <= deadline, "input observation time bound")
            path = path_literal(p)
            role = [k for k,r in placed.items() if path != r and path.is_relative_to(r)]
            need(len(role)==1, "unknown or ambiguous input root")
            if p not in mapped:
                h = stack.enter_context(held_file(p,roots[role[0]],MAX_FILE))
                need(str(h["path"]) == p and valid_meta(h["meta"],MAX_FILE),
                     "held input path or metadata mismatch")
                if p in direct_expected:
                    need(h["meta"] == direct_expected[p], "preheld direct input changed")
                total += h["meta"]["bytes"]
                need(total <= MAX_TOTAL, "actual input aggregate bound")
                mapped[p] = h
                if path.suffix.lower() in (".lib",".rlib"):
                    need(path.name.isascii(), "unrecognized archive basename")
                    for stem in {path.stem.lower().encode("ascii"),path.name.lower().encode("ascii")}:
                        archive_names.setdefault(stem,set()).add(p)
            rows.append({"ordinal":len(rows),"pathSha256":sha(p.encode("utf-8")),
                         "role":role[0],"suffix":path.suffix.lower(),**mapped[p]["meta"]})
        by_path = {}
        evidence = {}
        for stem,member in origins:
            key = (stem,member)
            matches = archive_names.get(stem,set())
            if len(matches)!=1:
                evidence[key] = {"status":"ARCHIVE_ORIGIN_MISSING" if not matches else "ARCHIVE_ORIGIN_AMBIGUOUS"}
            else:
                p = next(iter(matches))
                by_path.setdefault(p,set()).add(member)
                evidence[key]={"resolvedPath":p}
        parsed = {p:archive_candidates(mapped[p]["chunks"],mapped[p]["meta"],wanted,deadline=deadline) for p,wanted in by_path.items()}
        out = []
        for stem,member in origins:
            old=evidence[(stem,member)]
            row={"originSha256":sha(stem+b":"+member)}
            if "resolvedPath" in old:
                p=old["resolvedPath"]
                row.update(archivePathSha256=sha(p.encode("utf-8")),**parsed[p][member])
            else:
                row.update(old)
            out.append(row)
    need(time.monotonic() <= deadline, "input observation time bound")
    # Returning after context exit is mandatory. Same-job second link under
    # these holds is still required; this post-link projection cannot assert
    # source/causality, relink, rights, or candidate retention.
    result = {"schema":1,"scope":"ACTUAL_INPUT_PATHS_AND_MAP_MEMBER_CANDIDATES_NOT_LINK_CLOSURE",
            "rsp":meta(raw_rsp),"map":meta(raw_map),"dll":dll,"linker":linker,
            "expandedArgumentSha256":expanded_argument_sha,"inputRows":rows,
            "uniqueInputCount":len(mapped),"inputBytes":total,"mapCounts":counts,
            "origins":out,"postLinkHeldBytesOnly":True,"rawNamesIncluded":False,
            "completeLinkedClosureVerified":False,"cleanRelinkVerified":False,
            "rightsApproved":False,"retentionAuthorized":False,"releaseAuthorized":False}
    need(len(json.dumps(result,sort_keys=True,separators=(",",":"),ensure_ascii=True)) <= 4<<20, "sanitized evidence bound")
    return result
