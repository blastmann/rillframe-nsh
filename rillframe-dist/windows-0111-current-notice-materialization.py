"""Dormant Windows 0.11.1 current-profile bounded notice-byte collector.
No network, Cargo, output writes, package, SDK/CRT copies or release authority.
The two gzip/tar selection functions below are exact stable main490c58 bytes.
""" 
import hashlib,io,re,tarfile,zlib,runpy
from pathlib import Path
from contextlib import ExitStack,contextmanager
HERE=Path(__file__).resolve().parent
MAX_ARCHIVE=16*1024*1024
MAX_PLAIN=128*1024*1024
MAX_ALL_ARCHIVES=96*1024*1024
MAX_ALL_PLAIN=512*1024*1024
MAX_MEMBERS=100000
MAX_NOTICE=4*1024*1024
MAX_STAGE=16*1024*1024
PROOF="24a9a813642c34c3ca339f276dfc1e591c2de55fa353b680c50b986d3fbc9cce"
MANIFEST="2793a8978445446d6f7c6071b360659790153aa4be87b8ca4c19daf5ce7df66b"
KEY=re.compile(r"[A-Za-z0-9_.+-]{1,120}\Z")
HEX=re.compile(r"[0-9a-f]{64}\Z")
def need(ok,message):
    if not ok:raise ValueError(message)
def sha(b):return hashlib.sha256(b).hexdigest()
def bounded_plain(gz, expected_sha, remaining):
    need(18 <= len(gz) <= MAX_ARCHIVE and sha(gz)==expected_sha, "Registry archive size/digest differs")
    # ISIZE is only a preflight bound, never proof by itself. Exact archive
    # digest, single gzip EOF/CRC, no trailing members and actual decoded size
    # must all match before a tar parser sees the plain bytes.
    declared=int.from_bytes(gz[-4:],"little")
    need(0 < declared <= min(MAX_PLAIN,remaining), "Archive plain size budget exceeded")
    decoder=zlib.decompressobj(16+zlib.MAX_WBITS)
    try:
        raw=decoder.decompress(gz,declared+1)
    except zlib.error as exc:
        raise ValueError("Malformed registry gzip") from exc
    need(len(raw)==declared and decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail,
         "Oversized, truncated or trailing registry gzip")
    return raw


def select_members(plain, key, required, optional):
    need(0 < len(plain) <= MAX_PLAIN and not set(required)&set(optional), "Invalid tar selection")
    wanted={key+"/"+name: name for name in set(required)|set(optional)}
    found={}
    count=total=0
    with tarfile.open(fileobj=io.BytesIO(plain),mode="r:") as archive:
        for member in archive:
            count+=1
            total+=member.size
            need(count<=MAX_MEMBERS and 0<=member.size and total<=MAX_PLAIN, "Registry tar inventory outside bound")
            if member.name not in wanted:
                continue
            name=wanted[member.name]
            need(name not in found and member.type in (tarfile.REGTYPE,tarfile.AREGTYPE)
                 and member.sparse is None and 0<member.size<=MAX_NOTICE, "Invalid selected tar member")
            body=archive.extractfile(member).read(member.size+1)
            need(len(body)==member.size, "Selected tar member read differs")
            found[name]=body
    need(set(required)<=set(found), "Selected tar member absent")
    return found



def safe(name):
    return (type(name) is str and 0<len(name)<=512 and not name.startswith("/")
      and not any(ord(c)<32 or ord(c)==127 or c in "\\:" for c in name)
      and all(p not in ("",".","..") and not p.endswith((" ",".")) for p in name.split("/")))
def checked_row(row,body):
    need(type(row["bytes"]) is int and 0<row["bytes"]<=MAX_NOTICE
       and HEX.fullmatch(row["sha256"]) and len(body)==row["bytes"] and sha(body)==row["sha256"],"notice byte mismatch")
    return body
def current14(census,proof_raw,manifest_raw,parse):
    need(sha(proof_raw)==PROOF and sha(manifest_raw)==MANIFEST,"current14 pinned review objects changed")
    proof=parse(proof_raw); manifest=parse(manifest_raw)
    current={p["name"]+"@"+p["version"]:p for p in proof["verification"]["packages"]}
    need(len(current)==14 and set(current)==set(census["observedUnmatched"]) and not proof["verification"]["blocked"],"current14 exact unmatched set")
    registry={p["name"]+"@"+p["version"]:p for p in census["archives"]}
    selected={}
    for p in manifest["packages"]:
        k=p["name"]+"@"+p["version"]
        if k not in current:continue # historical four are preserved, not staged
        q=current[k]
        need(k not in selected and p["crateSha256"]==q["archiveSha256"]==registry[k]["sha256"]
             and q["observerNoticeStatus"]=="unmatched"
             and q["externalNoticeStatus"]=="PUBLISHER_NOTICE_CANDIDATE_REVIEW_REQUIRED"
             and len(p["publisherNotices"])==q["publisherNoticeCount"]
             and len(p["ancillaryMaterials"])==q["ancillaryMaterialCount"],"current14 archive/role mismatch")
        rows=[]
        prefix="materials/"+p["name"]+"-"+p["version"]+"/"
        for role,items in (("PUBLISHER_NOTICE_CANDIDATE",p["publisherNotices"]),("ANCILLARY_NOTICE_CANDIDATE",p["ancillaryMaterials"])):
            for row in items:
                need(safe(row["path"]) and row["path"].startswith(prefix)
                    and type(row["bytes"]) is int and 0<row["bytes"]<=MAX_NOTICE and HEX.fullmatch(row["sha256"]),"curated notice reference")
                rows.append((role,row))
        selected[k]={"bytes":p["crateArchiveBytes"],"rows":rows}
    need(set(selected)==set(current),"current14 manifest subset absent")
    pairs=[(k,r,body) for k,v in selected.items() for r,body in v["rows"]]
    need(len(pairs)==24 and len({b["path"] for _,_,b in pairs})==24
         and sum(r=="PUBLISHER_NOTICE_CANDIDATE" for _,r,_ in pairs)==15
         and sum(r=="ANCILLARY_NOTICE_CANDIDATE" for _,r,_ in pairs)==9,"current14 notice role count")
    return selected

def canonical_tar(plain,key):
    seen=set()
    with tarfile.open(fileobj=io.BytesIO(plain),mode="r:") as archive:
        for member in archive:
            name=member.name
            need(safe(name) and (name==key or name.startswith(key+"/")) and name not in seen
                 and (member.isdir() or (member.isfile() and member.sparse is None)),"unsafe/duplicate registry tar member")
            seen.add(name)
            need(len(seen)<=MAX_MEMBERS,"registry tar member budget")

def archive_notices(gz,archive,refs,curated,remaining):
    name,version=archive["name"],archive["version"]
    need(KEY.fullmatch(name) and KEY.fullmatch(version),"unsafe package identity")
    key=name+"-"+version
    plain=bounded_plain(gz,archive["sha256"],remaining)
    canonical_tar(plain,key)
    required={r["path"] for r in refs}
    need(len(required)==len(refs) and all(safe(p) for p in required),"duplicate/unsafe selected registry notice")
    embedded=[]
    if curated:
        need(len(gz)==curated["bytes"],"current14 archive length")
        for role,row in curated["rows"]:
            if row["kind"]=="embedded-attribution":
                p=row["origin"]["path"]
                need(safe(p) and row["origin"]["crateSha256"]==archive["sha256"],"embedded source archive identity")
                required.add(p);embedded.append(row)
    members=select_members(plain,key,required,set())
    for row in refs:checked_row(row,members[row["path"]])
    for row in embedded:
        original=members[row["origin"]["path"]]
        need(len(original)==row["sourceOriginalBytes"] and sha(original)==row["sourceOriginalSha256"],"embedded original mismatch")
        start,end=row["sourceByteRange"]
        need(type(start) is int and type(end) is int and 0<=start<end<=len(original),"embedded source range")
        checked_row(row,original[start:end])
    return {r["path"]:members[r["path"]] for r in refs},len(plain)

@contextmanager
def held_bytes(H,api,path,limit):
    with H["held_parents"](api,[path]),H["held_identity"](api,path,limit=limit) as held:
        raw=b"".join(held["chunks"]())
        need(0<len(raw)<=limit and held["meta"]=={"bytes":len(raw),"sha256":sha(raw)},"held input bytes differ")
        yield raw

def collect(approved_recipe,report,lock,patch,workspace,*,source,tree,source_root,cache_index):
    """Future trusted same-job caller only. Source/tree plus actual all-ten Git
    subtree/root projection independently checked by caller as adapter contract.
    No output files; only bounded in-memory candidate notice objects."""
    A=runpy.run_path(str(HERE/"windows-0111-source-census-adapter.py"))
    A["require_activation"](approved_recipe)
    census=A["project"](report,lock,patch,workspace,source=source,tree=tree)
    H=runpy.run_path(str(HERE/"windows-0111-final-link-proof.py"))
    api=H["api_scope"]()
    source_root=H["canonical"](source_root); cache_index=H["canonical"](cache_index)
    curated_root=source_root/"rillframe-dist"/"windows-0111-notice-candidate-intake"
    # Actual pinned current14 source files from same checkout, not network or an alternate cache.
    with held_bytes(H,api,source_root/"rillframe-dist"/"current14-actual-source-notice-proof.json",MAX_NOTICE) as proof, held_bytes(H,api,curated_root/"curated-notice-manifest.json",MAX_NOTICE) as manifest:
        curated=current14(census,proof,manifest,A["parse"])
        out={};total=0;compressed=plain=0
        def put(role,pkg,path,row,body):
            nonlocal total
            key=(role,pkg,path)
            need(key not in out and safe(path),"duplicate/unsafe material output")
            checked_row(row,body);total+=len(body)
            need(total<=MAX_STAGE and len(out)<843,"current notice stage budget")
            out[key]={"bytes":body,"sha256":row["sha256"]}
        refmap={}
        for row in census["noticeReferences"]:
            refmap.setdefault(row["package"],[]).append(row)
        for archive in census["archives"]:
            pkg=archive["name"]+"@"+archive["version"]
            need(KEY.fullmatch(archive["name"]) and KEY.fullmatch(archive["version"]),"registry file name")
            remaining=min(MAX_ARCHIVE,MAX_ALL_ARCHIVES-compressed)
            need(remaining>0,"registry archive byte budget")
            path=cache_index/(archive["name"]+"-"+archive["version"]+".crate")
            refs=refmap.pop(pkg,[])
            need(all(r["source"]==archive["source"] for r in refs),"registry notice source role")
            with held_bytes(H,api,path,remaining) as gz:
                selected,s=archive_notices(gz,archive,refs,curated.get(pkg),MAX_ALL_PLAIN-plain)
                compressed+=len(gz);plain+=s
                for r in refs:put("LOCKED_REGISTRY_NOTICE",pkg,r["path"],r,selected[r["path"]])
                if pkg in curated:
                    for role,row in curated[pkg]["rows"]:
                        with held_bytes(H,api,curated_root/row["path"],row["bytes"]) as body:
                            put(role,pkg,row["path"],row,body)
        # Exactly ten workspace manifest identities must also rebind actual held bytes.
        ws=A["parse"](workspace)["selectedWorkspaceRows"]
        need(set(refmap)=={r["id"] for r in ws},"workspace notice roles")
        with held_bytes(H,api,source_root/"LICENSE-APACHE",MAX_NOTICE) as notice:
            for row in ws:
                pkg=row["id"];name=pkg.split("@")[0]
                need(KEY.fullmatch(name),"workspace name")
                with held_bytes(H,api,source_root/"crates"/name/"Cargo.toml",MAX_NOTICE) as actual:
                    checked_row(row["manifest"],actual)
                refs=refmap[pkg]
                need(len(refs)==1 and refs[0]["source"] is None and refs[0]["path"]=="LICENSE-APACHE","workspace notice role")
                put("EXACT_WORKSPACE_NOTICE",pkg,"LICENSE-APACHE",refs[0],notice)
        need(len(out)==843 and sum(k[0]=="LOCKED_REGISTRY_NOTICE" for k in out)==809
            and sum(k[0]=="EXACT_WORKSPACE_NOTICE" for k in out)==10,"current candidate material count")
    return {"scope":"WINDOWS_0111_CURRENT_NOTICE_BYTES_CANDIDATE_ONLY","objects":out,"registryCompressedBytes":compressed,"registryPlainBytes":plain,
        "observedUnmatched":census["observedUnmatched"],"sourceCompletenessVerified":False,"linkedClosureVerified":False,
        "rightsApproved":False,"relinkVerified":False,"releaseAuthorized":False}
