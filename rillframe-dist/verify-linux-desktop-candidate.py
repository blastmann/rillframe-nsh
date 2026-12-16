"""Verify exact candidate files and a detached Ed25519 pin. No publish path."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from linux_desktop_contract import *

ROOT=Path(__file__).resolve().parent


def parse(raw):
    def exact_object(pairs):
        val=dict(pairs)
        if len(val)!=len(pairs): raise ValueError("duplicate JSON keys")
        return val
    return json.loads(raw,object_pairs_hook=exact_object)


def need(condition,why):
    if not condition: raise ValueError(why)


def regular(path,max_size):
    f=os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),"rb")
    info=os.fstat(f.fileno())
    if not stat.S_ISREG(info.st_mode) or not 0<info.st_size<=max_size:
        f.close()
        raise ValueError("not a bounded regular file: "+str(path))
    return f


def checked_input(path,max_size):
    with regular(path,max_size) as stream:
        payload=stream.read(max_size+1)
    need(len(payload)<=max_size,"oversized signed input")
    return payload


def verified_lock(a,tmp):
    key=checked_input(a.public_key,4096)
    need(SHA_RE.fullmatch(a.trust_sha256 or "") and hashlib.sha256(key).hexdigest()==a.trust_sha256,
         "public key is not the externally pinned trust key")
    raw=checked_input(a.lock,MAX_META)
    signature=checked_input(a.signature,128)
    need(len(signature)==64,"bad Ed25519 signature length")
    files=[tmp/"key.pem",tmp/"lock",tmp/"signature"]
    for path,data in zip(files,(key,raw,signature)): path.write_bytes(data)
    typ=run("openssl","pkey","-in",str(files[0]),"-pubin","-text_pub","-noout")
    need(typ.startswith("ED25519 Public-Key:"),"only Ed25519 pin signatures accepted")
    verification=subprocess.run(["openssl","pkeyutl","-verify","-rawin","-pubin","-inkey",str(files[0]),
                                 "-in",str(files[1]),"-sigfile",str(files[2])],
                                 stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    need(verification.returncode==0,"detached lock signature verification failed")
    lock=parse(raw)
    need(type(lock) is dict and set(lock)=={"format","purpose","version","archiveSha256","archiveSize",
         "provenanceSha256","origin","hosted"} and
         (lock["format"],lock["purpose"],lock["version"])==(1,"linux-desktop-candidate-signed-pin",VERSION),
         "unexpected signed pin schema")
    need(type(lock["archiveSize"]) is int and 1<=lock["archiveSize"]<=MAX_ZIP
         and all(SHA_RE.fullmatch(lock.get(k,"")) for k in ("archiveSha256","provenanceSha256")),
         "invalid signed archive/hash fields")
    need(lock["origin"] in ("local-evaluation","github-hosted"),"unknown candidate origin")
    need((lock["origin"]=="local-evaluation")== (lock["hosted"] is None),"conflicting signed provenance")
    if lock["origin"]=="local-evaluation":
        need(a.allow_local_evaluation and not a.require_hosted,
             "local evaluation is not a hosted promotion input")
    return lock


def gh(path):
    endpoint="https://api.github.com/repos/"+REPO+path
    request=urllib.request.Request(endpoint,headers={"Accept":"application/vnd.github+json",
        "User-Agent":"NSH-Linux-desktop-readonly-preflight","X-GitHub-Api-Version":"2022-11-28"})
    with urllib.request.urlopen(request,timeout=30) as response: return parse(response.read(1024*1024))


def verify_hosted(lock,manifest,source):
    h=lock["hosted"]
    need(type(h) is dict and set(h)=={"runId","attempt","recipe","repository","artifactId","outerSha256"}
         and h["repository"]==REPO and GIT_RE.fullmatch(h["recipe"]) and SHA_RE.fullmatch(h["outerSha256"])
         and all(type(h[k]) is int and h[k]>0 for k in ("runId","attempt","artifactId")), "invalid hosted pin")
    need(manifest["hosted"]=={k:h[k] for k in ("runId","attempt","recipe","repository")},
         "hosted manifest and signed provenance mismatch")
    r=gh(f"/actions/runs/{h['runId']}")
    need((r["id"],r["run_attempt"],r["head_sha"],r["path"],r["event"],r["conclusion"],r["status"],
          r["repository"]["full_name"],r["head_repository"]["full_name"])
         ==(h["runId"],h["attempt"],h["recipe"],WORKFLOW,"workflow_dispatch","success","completed",REPO,REPO),
         "actual hosted build run mismatch")
    artifact=gh(f"/actions/artifacts/{h['artifactId']}")
    need((artifact["id"],artifact["name"],artifact["digest"],artifact["expired"],
         artifact["workflow_run"]["id"],artifact["workflow_run"]["head_sha"])
         ==(h["artifactId"],ARTIFACT,"sha256:"+h["outerSha256"],False,h["runId"],h["recipe"]),
         "actual hosted artifact metadata mismatch")
    need(source is not None,"exact raw hosted artifact is required")
    with regular(source,MAX_ZIP+1024*1024) as outer:
        need(os.fstat(outer.fileno()).st_size==artifact["size_in_bytes"] and
             hashlib.file_digest(outer,"sha256").hexdigest()==h["outerSha256"],
             "raw Actions archive differs from signed hosted digest")
        outer.seek(0)
        with zipfile.ZipFile(outer) as z:
            need(z.namelist()==[ARCHIVE] and z.getinfo(ARCHIVE).file_size==lock["archiveSize"],
                 "unexpected raw Actions archive layout")
            with z.open(ARCHIVE) as inner:
                need(hashlib.file_digest(inner,"sha256").hexdigest()==lock["archiveSha256"],
                     "hosted archive is not the verified candidate file")


def materialize(a,tmp,lock):
    with regular(a.archive,MAX_ZIP) as data:
        need(os.fstat(data.fileno()).st_size==lock["archiveSize"] and
             hashlib.file_digest(data,"sha256").hexdigest()==lock["archiveSha256"],
             "candidate archive differs from signed hash")
        data.seek(0)
        with zipfile.ZipFile(data) as z:
            need(len(z.namelist())==len(FILES)+1 and set(z.namelist())==FILES|{"provenance.json"},
                 "unexpected, duplicated or mistyped signed ZIP entries")
            exact_entry(z,"provenance.json",MAX_META)
            raw=z.read("provenance.json")
            need(hashlib.sha256(raw).hexdigest()==lock["provenanceSha256"],"provenance digest differs")
            m=parse(raw)
            need(set(m)=={"format","purpose","version","publishEligible","abiMajor","sourceRevision",
                 "sourceTree","sourceParent","publicBase","lockSha256","headerSha256","hosted","target","rustc",
                 "features","gtkBuildVersion","elf","fixtureSha256","cliSha256","licenseEvidence","files"},
                 "unexpected candidate manifest schema")
            pin=parse((ROOT/"linux-desktop-source.pin.json").read_bytes())
            need((m["format"],m["purpose"],m["version"],m["publishEligible"],m["abiMajor"],m["target"],
                  m["features"],m["cliSha256"])==(1,KIND,VERSION,False,ABI,TARGET,FEATURES,CLI_SHA),
                 "candidate profile/ABI/release policy mismatch")
            need(all(m[key]==pin[pkey] for key,pkey in [
                 ("sourceRevision","revision"),("sourceTree","tree"),("sourceParent","parent"),("publicBase","publicBase"),
                 ("lockSha256","lockSha256"),("headerSha256","headerSha256")]),
                 "source/header/toolchain lock differs")
            need(isinstance(m["gtkBuildVersion"],str) and re.fullmatch(r"4\.[0-9]+\.[0-9]+",m["gtkBuildVersion"])
                 and m["rustc"].startswith(f"rustc {RUST} ")
                 and SHA_RE.fullmatch(m["fixtureSha256"]) and set(m["files"])==FILES,
                 "candidate fixture/GTK/file schema differs")
            need(m["licenseEvidence"]==LICENSE_EVIDENCE,"attribution scope/provenance mismatch")
            if lock["origin"]=="github-hosted": verify_hosted(lock,m,a.actions_outer)
            else: need(m["hosted"] is None,"local lock has manufactured hosted provenance")
            for n in sorted(FILES):
                record=m["files"][n]
                info=exact_entry(z,n,MAX_BIN if n==BINARY else MAX_META)
                need(type(record) is dict and set(record)=={"sha256","size"} and
                     type(record["size"]) is int and record["size"]==info.file_size and
                     SHA_RE.fullmatch(record["sha256"]),"bad file record")
                path=tmp/n
                path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
                with z.open(info) as src,path.open("xb") as dst: shutil.copyfileobj(src,dst)
                need(digest(path)==record["sha256"],"file digest differs: "+n)
            need(digest(tmp/HEADER)==pin["headerSha256"] and
                 elf_receipt(tmp/BINARY)==m["elf"],"measured header/ELF ABI differs")
            need(all(digest(tmp/n)==expected for n,expected in NOTICES.items()),"published root notices differ")
            need(b"Apache License" in (tmp/"LICENSE-APACHE").read_bytes()[:200],"Apache license missing")
    if a.stage is not None:
        dest=a.stage.absolute()
        dest.mkdir(mode=0o700)
        for n in FILES:
            path=dest/n
            path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            with (tmp/n).open("rb") as src,path.open("xb") as f: shutil.copyfileobj(src,f)
            path.chmod(0o500 if n==BINARY else 0o400)
        (dest/"provenance.json").write_bytes(raw)
    print(json.dumps({"dryRun":True,"signature":"Ed25519 verified",
          "origin":lock["origin"],"publishEligible":False,"version":VERSION,
          "archiveSha256":lock["archiveSha256"],"elf":m["elf"],"hosted":m["hosted"]},sort_keys=True))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",required=True,type=Path)
    p.add_argument("--lock",required=True,type=Path)
    p.add_argument("--signature",required=True,type=Path)
    p.add_argument("--public-key",required=True,type=Path)
    p.add_argument("--trust-sha256",required=True)
    p.add_argument("--stage",type=Path,help="optional new private directory; verify before creating")
    p.add_argument("--actions-outer",type=Path)
    p.add_argument("--allow-local-evaluation",action="store_true")
    p.add_argument("--require-hosted",action="store_true")
    args=p.parse_args()
    try:
        with tempfile.TemporaryDirectory(prefix="nsh-gtk-verify-") as d:
            tmp=Path(d)
            materialize(args,tmp,verified_lock(args,tmp))
    except (ValueError,TypeError,AttributeError,KeyError,OSError,zipfile.BadZipFile,subprocess.SubprocessError) as e:
        sys.exit("GTK candidate verification failed: "+str(e))


if __name__=="__main__": main()
