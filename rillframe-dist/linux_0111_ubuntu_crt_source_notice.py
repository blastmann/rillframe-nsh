"""Verify exact official Ubuntu CRT source/notice candidate evidence; no release authority."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import zipfile

M="linux-0111-ubuntu-crt-source-notice-candidate.json"
Z="linux-0111-ubuntu-crt-source-notice-objects.zip"
M_SHA="8ed0c254e4868e86ad0569c03059277b8394ca0145828c6db1250e62ba06f9cd"
Z_SHA="0c89b45b5c0f183288d020b67373cc64bb785233ca96dae6c8a829403baba1f0"

def sha(b):return hashlib.sha256(b).hexdigest()

def need(ok,label):
    if not ok:raise ValueError(label)

def checksum_rows(raw):
    text=raw.split(b"Checksums-Sha256:"+bytes([10]),1)
    need(len(text)==2,"checksum section")
    result={}
    for line in text[1].splitlines():
        if not line.startswith(b" "):break
        m=re.fullmatch(rb" ([0-9a-f]{64}) ([0-9]+) ([^\s]+)",line)
        need(m is not None,"checksum row")
        name=m[3].decode("ascii")
        need(name not in result,"duplicate checksum")
        result[name]={"sha256":m[1].decode("ascii"),"bytes":int(m[2])}
    return result

def validate(root,*,crt_receipt=None):
    raw=(root/M).read_bytes()
    need(len(raw)==21449 and sha(raw)==M_SHA,"manifest identity")
    doc=json.loads(raw)
    pack=(root/Z).read_bytes()
    need(len(pack)==1347708 and sha(pack)==Z_SHA,"object ZIP identity")
    expected={r["sha256"]:r["bytes"] for r in doc["objectsZip"]["objects"]}
    need(len(expected)==46 and sum(expected.values())==1805596,"object count")
    objects={}
    with zipfile.ZipFile(root/Z) as z:
        rows=z.infolist()
        need(len(rows)==len(expected) and {r.filename for r in rows}==set(expected),"object set")
        for r in rows:
            need(stat.S_ISREG(r.external_attr>>16) and r.file_size==expected[r.filename],"object shape")
            b=z.read(r);need(sha(b)==r.filename,"object SHA")
            objects[r.filename]=b
    for k in ("rightsApproved","releaseAuthorized","consumerDefaultAuthorized","sourceOrigArchivesDownloaded",
              "trustedSignatureVerificationPerformed","localUnsafeCopyrightRead"):
        need(doc[k] is False,"authority")
    need(doc["relinkStatus"]=="NOT_RUN" and doc["officialBinaryCrtBytesMatch"] and doc["officialBinaryCopyrightSourceMatch"],"correspondence status")
    pkgs=doc["officialPackages"]
    need({(p["sourcePackage"],p["sourceVersion"]) for p in pkgs}=={
        ("gcc-13","13.3.0-6ubuntu2~24.04.1"),("glibc","2.39-0ubuntu8.12")},"package scope")
    crt_rows=[]
    for p in pkgs:
        n=p["sourcePackage"]
        meta={m["filename"]:objects[m["sha256"]] for m in p["metadataObjects"]}
        dsc,changes,info=(meta[n+s] for s in (".dsc",".changes",".buildinfo"))
        need(dsc.startswith(b"-----BEGIN PGP SIGNED MESSAGE-----") and
             not changes.startswith(b"-----BEGIN PGP") and not info.startswith(b"-----BEGIN PGP"),"signature shape")
        for k in ("changesSignaturePresent","buildinfoSignaturePresent","signatureCryptographicallyVerified"):
            need(p[k] is False,"signature authority")
        src=checksum_rows(dsc);ch=checksum_rows(changes);bi=checksum_rows(info)
        for r in p["sourceFiles"]:
            need(src[r["filename"]]=={k:r[k] for k in ("bytes","sha256")},"source checksum")
            if r["rawVerified"]:need(len(objects[r["sha256"]])==r["bytes"],"source object")
            else:need(int(r["officialHead"]["contentLength"])==r["bytes"] and r["officialHead"]["status"]==200,"source HEAD")
        for r in p["binaryPackages"]:
            need(ch[r["filename"]]==bi[r["filename"]]=={k:r[k] for k in ("bytes","sha256")},"binary metadata checksums")
        notice=p["officialCopyright"]
        need(notice["sameExactDebianSourceCopyright"] and len(objects[notice["sha256"]])==notice["bytes"],"official notice")
        need(any(x["path"]=="debian/copyright" and x["sha256"]==notice["sha256"] for x in p["selectedDebianSourceFiles"]),"notice source match")
        md=objects[p["officialPackageMd5sums"]["sha256"]]
        for r in p["officialBinaryMembers"]:
            needle=(r["packageObjectMd5"]+"  "+r["path"].removeprefix("/")).encode("ascii")
            need(md.splitlines().count(needle)==1 and sha(md)==r["packageManifestSha256"] and
                 r["exactOfficialBinaryMemberMatch"],"official object manifest")
            crt_rows.append(r)
    need(len(crt_rows)==5 and len({r["path"] for r in crt_rows})==5,"CRT count")
    if crt_receipt is not None:
        b=crt_receipt.read_bytes()
        need(sha(b)==doc["actualCrtProvenanceSha256"],"actual CRT receipt")
        rows={r["path"]:r for r in json.loads(b)["rows"]}
        need(all(all(rows[r["path"]][k]==r[k] for k in ("bytes","sha256","packageObjectMd5","packageManifestSha256"))
                 for r in crt_rows),"actual CRT correspondence")
    need(len(doc["upstreamSourceCandidates"])==15 and all(
        hashlib.sha1(b"blob "+str(r["bytes"]).encode()+bytes([0])+objects[r["sha256"]]).hexdigest()==r["gitBlobComputed"]
        for r in doc["upstreamSourceCandidates"]),"upstream exact blob")
    return doc

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--crt-receipt",type=Path)
    args=p.parse_args();validate(Path(__file__).resolve().parent,crt_receipt=args.crt_receipt)
    print("UBUNTU_CRT_SOURCE_NOTICE_CANDIDATES_MATCH_RELEASE_BLOCKED")
