"""Dormant retained-byte package role and inert package subject readback.

Live package admission intentionally awaits the actual reviewed candidate and
actual source/rights/relink proof. No caller-supplied claim can replace it.
"""
import argparse,hashlib,os,re,stat
from pathlib import Path
from windows_0111_package_adapter import ARCHIVE,BOM,RECEIPT,MAX_TOTAL,META,read,need,render_package,file_entry
from windows_0111_official_producer_input import read_producer
from windows_0111_reviewed_package_input import (ROOT,REVIEW_NAME,REVIEW_CAP,ordinary_read,
    reviewed_record,verified_review_inputs,official_get,official_download)
APPROVED_REVIEW_SHA256=None
ASSETS=(ARCHIVE,ARCHIVE+".sha256",BOM,RECEIPT)

def sha(raw):return hashlib.sha256(raw).hexdigest()
def hash_pin(value):return type(value) is str and re.fullmatch("[0-9a-f]{64}",value) is not None
def bounded_file(path,maximum):
    s=path.lstat()
    need(stat.S_ISREG(s.st_mode) and not path.is_symlink() and 0<s.st_size<=maximum,"ordinary bounded package file")
    body=path.read_bytes();after=path.lstat()
    need(len(body)==s.st_size and (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns),"held package readback changed")
    return body

def write_reviewed_package(output,parts):
    need(type(parts) is dict and set(parts)==set(ASSETS),"exact package assets")
    output=Path(output);need(output.is_absolute() and output.parent.resolve(strict=True)==output.parent and not output.exists() and not output.is_symlink(),"fresh ordinary output")
    output.mkdir(exist_ok=False)
    for name in ASSETS:
        raw=parts[name];need(type(raw) is bytes and 0<len(raw)<=(MAX_TOTAL if name==ARCHIVE else META),"package output bound")
        with (output/name).open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
        need(bounded_file(output/name,MAX_TOTAL if name==ARCHIVE else META)==raw,"package output readback")

def render_from_official_candidate(declaration,identity,later,policy,bom,source_closure,static,*,get,download,verify_official_review,output):
    # Only an independently admitted exact reviewed caller may invoke this
    # helper. The existing adapter's real official proof callback is mandatory;
    # producer metadata alone cannot authorize a package.
    transport,same_job=read_producer(declaration,identity,get=get,download=download)
    parts=render_package(declaration,identity,transport,same_job,later,policy,bom,source_closure,static,verify_official_review=verify_official_review)
    write_reviewed_package(output,parts)
    return {name:sha(raw) for name,raw in parts.items()}

def verified_subjects(directory,expected_archive,expected_receipt,expected_bom):
    directory=Path(directory)
    need(directory.is_absolute() and directory.resolve(strict=True)==directory and directory.is_dir(),"ordinary package directory")
    need(all(hash_pin(x) for x in (expected_archive,expected_receipt,expected_bom)),"exact first-job package digests")
    need({p.name for p in directory.iterdir()}==set(ASSETS),"exact downloaded package inventory")
    parts={name:bounded_file(directory/name,MAX_TOTAL if name==ARCHIVE else META) for name in ASSETS}
    need(sha(parts[ARCHIVE])==expected_archive and sha(parts[RECEIPT])==expected_receipt and sha(parts[BOM])==expected_bom,"first-job exact package digest mismatch")
    receipt=read(parts[RECEIPT])
    need(type(receipt.get("schemaVersion")) is int and receipt["schemaVersion"]==2
         and receipt.get("purpose")=="windows-desktop-0111-package-candidate"
         and all(receipt.get(k) is False for k in ("publishEligible","releaseAuthorized","consumerLockAuthorized","attestationVerified"))
         and receipt.get("files")=={k:file_entry(parts[k]) for k in (ARCHIVE,ARCHIVE+".sha256",BOM)}
         and parts[ARCHIVE+".sha256"]==f"{expected_archive}  {ARCHIVE}\n".encode("ascii"),"exact package receipt/assets")
    return f"{expected_archive}  {ARCHIVE}\n{expected_receipt}  {RECEIPT}\n".encode("ascii")

def require_actual_review(requested):
    # The actual candidate, official independent reader, and real rights,
    # complete source/relink review have not yet been received. This source
    # milestone has no active package or publication authority. Never derive
    # an approval from dispatch inputs or a synthetic test fixture.
    need(hash_pin(APPROVED_REVIEW_SHA256) and requested==APPROVED_REVIEW_SHA256,"ACTUAL_0111_REVIEW_NOT_ADMITTED")
    return reviewed_record(ordinary_read(ROOT/"rillframe-dist"/REVIEW_NAME,REVIEW_CAP),requested,APPROVED_REVIEW_SHA256)

def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest="action",required=True)
    package=sub.add_parser("package");package.add_argument("--review-sha",required=True);package.add_argument("--out",type=Path,required=True)
    verify=sub.add_parser("verify");verify.add_argument("--directory",type=Path,required=True)
    verify.add_argument("--archive-sha",required=True);verify.add_argument("--receipt-sha",required=True);verify.add_argument("--bom-sha",required=True)
    mode=verify.add_mutually_exclusive_group(required=True);mode.add_argument("--emit-subjects",type=Path);mode.add_argument("--compare-subjects",type=Path)
    a=p.parse_args()
    if a.action=="package":
        record=require_actual_review(a.review_sha)
        need(a.out.is_absolute() and a.out.parent.resolve(strict=True)==a.out.parent and not a.out.exists() and not a.out.is_symlink(),"fresh package output")
        inputs=verified_review_inputs(record,get=official_get,download=official_download,root=ROOT)
        parts=render_package(*inputs[:-1],verify_official_review=inputs[-1])
        write_reviewed_package(a.out,parts)
        return
    subjects=verified_subjects(a.directory,a.archive_sha,a.receipt_sha,a.bom_sha)
    if a.emit_subjects:
        with a.emit_subjects.open("xb") as f:f.write(subjects);f.flush();os.fsync(f.fileno())
    else:need(bounded_file(a.compare_subjects,1024)==subjects,"package subjects changed after attestation")

if __name__=="__main__":
    try:main()
    except (ValueError,OSError,KeyError):raise SystemExit("WINDOWS_0111_RETAINED_PACKAGE_NOT_ADMITTED_OR_NONPASS")
