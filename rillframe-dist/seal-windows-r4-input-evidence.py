"""Project only bounded public neutral evidence after trusted hosted process exit."""
import argparse
import json
import os
from pathlib import Path
import re
import runpy

HERE=Path(__file__).resolve().parent
M=runpy.run_path(str(HERE/"test-windows-r4-hidden-input.py"))
LIMIT=1<<20
BOUNDARIES=frozenset(("unknown",*("Neutral smoke failed in "+p for p in ("before-map","ABI","create","mount","frame","close","unload"))))
BASE={"schema":1,"scope":"public-neutral-hidden-input","normalFunctionalSmoke":"NONPASS",
      "strictSystemTrust":"NOT_RUN","privateProductAcceptance":"NOT_RUN","releaseReady":False}
ROLES=frozenset(("package","system32","winsxs","runner-python"))


def need(ok):
    if not ok:raise ValueError("Malformed neutral evidence")


def digest(s):
    return type(s) is str and re.fullmatch(r"[a-f0-9]{64}",s) is not None


def read_pending(path):
    try:
        if not path.is_file() or path.is_symlink() or path.stat().st_size>LIMIT:return None
        with path.open("rb") as stream:raw=stream.read(LIMIT+1)
        if len(raw)>LIMIT:return None
        return M["unique_json"](raw)
    except (OSError,ValueError,TypeError,UnicodeError,RecursionError):return None


def exact(row,fields):
    return type(row) is dict and set(row)==set(fields)


def image_rows(rows):
    need(type(rows) is list and 0<len(rows)<=512)
    for r in rows:
        need(exact(r,("basename","role","size","sha256")) and type(r["basename"]) is str
             and re.fullmatch(r"[a-z0-9_.-]{1,127}\.(?:dll|exe|pyd)",r["basename"]) is not None
             and type(r["role"]) is str and r["role"] in ROLES
             and type(r["size"]) is int and 0<r["size"]<=192<<20 and digest(r["sha256"]))


def success(row):
    fields=set(BASE)|{"packageProvenance","actualInputMounted","physicalTypingTested","hiddenFrame","abiTables",
            "orderlyClose","moduleUnloaded","moduleCensus","archiveSha256","dllSha256","staticPe","fixture"}
    need(exact(row,fields))
    expected={**BASE,"normalFunctionalSmoke":"PASS","packageProvenance":"PINNED_OFFICIAL_BYTES","actualInputMounted":True,
              "physicalTypingTested":False,"orderlyClose":True,"moduleUnloaded":True,
              "archiveSha256":M["ARCHIVE_SHA"],"dllSha256":M["DLL_SHA"],"abiTables":list(M["EXPORTS"])}
    need(all(type(row[k]) is type(v) and row[k]==v for k,v in expected.items()))
    pe=row["staticPe"];expected_pe={"sha256":M["DLL_SHA"],"size":46072832,"machine":"AMD64","exports":list(M["EXPORTS"]),
                                     "imports":list(M["P"]["IMPORTS"]),"delayImports":[]}
    need(exact(pe,expected_pe) and json.dumps(pe,sort_keys=True)==json.dumps(expected_pe,sort_keys=True))
    fixture=row["fixture"]
    need(exact(fixture,("bundleSha256","capabilitiesSha256")) and all(digest(v) for v in fixture.values()))
    frame=row["hiddenFrame"]
    need(exact(frame,("sha256","width","height","bytes","distinctPixelsAtLeast8","inputSwatchPixels")) and digest(frame["sha256"])
         and all(type(frame[k]) is int for k in ("width","height","bytes","inputSwatchPixels"))
         and 0<frame["width"]<=4096 and 0<frame["height"]<=4096 and frame["bytes"]==frame["width"]*frame["height"]*4<=16<<20
         and frame["distinctPixelsAtLeast8"] is True and 64<=frame["inputSwatchPixels"]<=frame["width"]*frame["height"])
    census=row["moduleCensus"]
    need(exact(census,("status","before","mounted","after","observed")) and census["status"]=="HELD_FILE_OBSERVATION_ONLY")
    for phase in ("before","mounted","after","observed"):image_rows(census[phase])
    engine={"basename":"nsh_platform_windows.dll","role":"package","size":46072832,"sha256":M["DLL_SHA"]}
    need(all(not any(r["role"]=="package" for r in census[phase]) for phase in ("before","after"))
         and [r for r in census["mounted"] if r["role"]=="package"]==[engine]
         and [r for r in census["observed"] if r["role"]=="package"]==[engine]
         and all(r in census["observed"] for phase in ("before","mounted","after") for r in census[phase]))
    return row


def failure_boundary(row):
    fields=set(BASE)|{"packageProvenance","failureBoundary","archiveSha256","dllSha256","staticPe","fixture"}
    if not exact(row,fields):return "unknown"
    expected={**BASE,"packageProvenance":"PINNED_OFFICIAL_BYTES","archiveSha256":M["ARCHIVE_SHA"],"dllSha256":M["DLL_SHA"]}
    if not all(type(row[k]) is type(v) and row[k]==v for k,v in expected.items()):return "unknown"
    pe={"sha256":M["DLL_SHA"],"size":46072832,"machine":"AMD64","exports":list(M["EXPORTS"]),
        "imports":list(M["P"]["IMPORTS"]),"delayImports":[]}
    if json.dumps(row["staticPe"],sort_keys=True)!=json.dumps(pe,sort_keys=True):return "unknown"
    fixture=row["fixture"];boundary=row["failureBoundary"]
    if not exact(fixture,("bundleSha256","capabilitiesSha256")) or not all(digest(v) for v in fixture.values()):return "unknown"
    return boundary if type(boundary) is str and boundary in BOUNDARIES else "unknown"


def seal(pending,actual_exit):
    need(type(actual_exit) is int and -(1<<31)<=actual_exit<1<<32)
    if actual_exit==0:
        try:return {**success(pending),"trustedHostedProcessExitCode":actual_exit}
        except (ValueError,TypeError,KeyError):pass
    # Never forward arbitrary pending failure data, extra paths, or a pending
    # PASS from a nonzero process. Fixed vocabulary is independent of child.
    return {**BASE,"failureBoundary":failure_boundary(pending),"trustedHostedProcessExitCode":actual_exit}

def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--pending",required=True,type=Path);cli.add_argument("--receipt",required=True,type=Path)
    cli.add_argument("--actual-exit",required=True,type=int);args=cli.parse_args()
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted")
    root=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    need(args.pending.resolve().is_relative_to(root) and args.receipt.resolve().is_relative_to(root) and not args.receipt.exists())
    row=seal(read_pending(args.pending),args.actual_exit)
    raw=(json.dumps(row,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
    need(len(raw)<=LIMIT)
    with args.receipt.open("xb") as f:f.write(raw)
    if row["normalFunctionalSmoke"]!="PASS":raise SystemExit(1)


if __name__=="__main__":main()
