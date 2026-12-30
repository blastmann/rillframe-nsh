#!/usr/bin/env python3
"""Collect actual map/material observations and declared locked graph; NOT a BOM approval."""
import argparse,hashlib,json,os,re,subprocess,sys,tomllib,tempfile,zipfile,tarfile,gzip,selectors,time,struct
from pathlib import Path

TARGETS={"android":("aarch64-linux-android","armv7-linux-androideabi","x86_64-linux-android"),"linux-cli":("x86_64-unknown-linux-gnu",)}
ROOT_PACKAGES={"android":"nsh-platform-android","linux-cli":"nsh-cli"}
SOURCE="9b9260cd8ce04e797729e424c6188f79715bce85"
TREE="e496987694122c944f96afd6172b954a14aa07db"
LOCK="b1654ecddebcfddec14f23cce0442e708479602df4f28f6cbdbdf417a68e9cb0"

def need(ok,label):
    if not ok:raise ValueError(label)

def sha(path,limit=1<<30):
    need(path.is_file() and 0<path.stat().st_size<=limit,"invalid material size")
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()

def call(args,cwd,limit=64<<20):
    data=subprocess.check_output(args,cwd=cwd,timeout=180)
    need(len(data)<=limit,"command evidence cap")
    return data

def scope_id(path,roots):
    p=path.resolve()
    for label,base in roots:
        if p.is_relative_to(base):return label+"/"+p.relative_to(base).as_posix()
    return None

# GNU ld and lld maps have different layout. Capture recognized actual file
# tokens and archive member selections; unrecognized/ambiguous presence is
# retained as unresolved, never treated as complete static linkage.
PATH_TOKEN=re.compile(r"(?P<path>/[^\s()<>]+?\.(?:rlib|a|o|so(?:\.[0-9]+)*))(?=\(|[\s:]|$)(?:\((?P<member>[^\r\n()]{1,4096})\))?")

def map_observations(content,roots,max_files=20000):
    rows={};unresolved=set();occurrences=0
    for line in content.splitlines():
        matches=list(PATH_TOKEN.finditer(line))
        for m in matches:
            occurrences+=1
            need(occurrences<=5000000,"map observation count cap")
            p=Path(m.group("path"));label=scope_id(p,roots);member=m.group("member")
            if not label or not p.is_file():
                unresolved.add(hashlib.sha256(m.group("path").encode()).hexdigest());continue
            if label not in rows:
                need(len(rows)<max_files,"linked file count cap")
                rows[label]={"identity":label,"bytes":p.stat().st_size,"sha256":sha(p),"observedMembers":set()}
            if member:
                # Member path labels can contain absolute build paths; preserve
                # opaque SHA only rather than leak or infer names.
                rows[label]["observedMembers"].add(hashlib.sha256(member.encode()).hexdigest())
        if not matches and (".rlib(" in line or ".a(" in line or line.lstrip().startswith("LOAD ")):
            unresolved.add(hashlib.sha256(line.encode()).hexdigest())
        need(len(unresolved)<=50000,"unresolved map cap")
    need(occurrences>0 and rows,"no actual material observations")
    for row in rows.values():row["observedMembers"]=sorted(row["observedMembers"]);row["observedMemberCount"]=len(row["observedMembers"])
    return {"observedOccurrences":occurrences,"files":[rows[k] for k in sorted(rows)],"unresolvedTokenSha256":sorted(unresolved),"linkedClosure":"UNREVIEWED_NOT_COMPLETE"}

def map_path_allowed(token,roots):
    value=token.rstrip(":,;]")
    # Only actual reviewed public paths or narrow Rust virtual/temporary paths.
    # Virtual path labels are not material identities.
    if ".." in Path(value).parts:return False
    if any(value==base.as_posix() or value.startswith(base.as_posix().rstrip("/")+"/") for _,base in roots):return True
    return re.fullmatch(r"/tmp/rustc[A-Za-z0-9_]+(?:/[^\s]+)?",value) is not None or re.fullmatch(r"/rustc/[0-9a-f]{40}(?:/[^\s]+)?",value) is not None or any(value.startswith(p) for p in ("/src/","/rust/","/home/.cargo/","/home/.rustup/"))


def retain_public_map(path,destination,roots):
    # Public hosted OSS build map only; no application source, user data,
    # raw compiler environment or credentials. Reject secret-shaped content.
    raw=path.read_bytes();need(0<len(raw)<=256<<20,"map byte bound")
    need(not re.search(rb"(?:gh[psour]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?i:Bearer)[ \t]+[A-Za-z0-9._~+/=-]{8,}|[A-Za-z]:[\\/]Users[\\/]|/\.ssh/|/\.aws/|/\.config/|https?://[^\s/]+:[^\s/]+@)",raw),"unexpected sensitive map content")
    # An unreviewed path is not automatically public. Preserve raw map identity,
    # but omit the ENTIRE affected line from export; never broaden a root based
    # on an unobserved token. The raw map stays in the ephemeral hosted job.
    text=raw.decode("utf8",errors="strict")
    redactions=[];exported=bytearray()
    for line in text.splitlines(keepends=True):
        line_bytes=line.encode("utf8")
        if any(not map_path_allowed(token,roots) for token in re.findall(r"(?<![A-Za-z0-9_./-])(/[^\s()<>\"']+)",line)):
            digest=hashlib.sha256(line_bytes).hexdigest();redactions.append(digest)
            need(len(redactions)<=50000,"unreviewed map line cap")
            exported.extend(("REDACTED_UNREVIEWED_PATH_LINE_SHA256 "+digest+"\n").encode("ascii"))
        else:exported.extend(line_bytes)
        need(len(exported)<=256<<20,"exported map byte cap")
    need(exported and (redactions or exported==raw),"map export integrity")
    with destination.open("xb") as f:
        with gzip.GzipFile(filename="",mode="wb",fileobj=f,mtime=0) as gz:gz.write(exported)
    need(destination.stat().st_size<=24<<20,"compressed map cap")
    return {"name":destination.name,"rawMapSha256":hashlib.sha256(raw).hexdigest(),"rawMapBytes":len(raw),"rawMapExported":not redactions,"exportedMapSha256":hashlib.sha256(exported).hexdigest(),"exportedMapBytes":len(exported),"redactedLineCount":len(redactions),"redactedLineSha256":redactions,"gzipSha256":sha(destination,24<<20),"gzipBytes":destination.stat().st_size}


def reachable(meta, package):
    packages={p["id"]:p for p in meta["packages"]};nodes={n["id"]:n for n in meta["resolve"]["nodes"]}
    roots=[k for k,p in packages.items() if p["name"]==package and p["source"] is None]
    need(len(roots)==1,"ambiguous root package")
    done=set();queue=list(roots)
    while queue:
        k=queue.pop()
        if k in done:continue
        done.add(k)
        for dep in nodes[k]["deps"]:
            if any(x.get("kind") in (None,"normal","build") for x in dep["dep_kinds"]):queue.append(dep["pkg"])
    return packages,nodes,done

def retained_notice(raw,destination):
    digest=hashlib.sha256(raw).hexdigest();p=destination/digest
    if p.exists():need(p.is_file() and not p.is_symlink() and sha(p,2<<20)==digest,"notice collision")
    else:
        with p.open("xb") as stream:stream.write(raw)
    return digest


def notice_candidates(folder,destination,proof):
    result=[]
    for p in sorted(folder.iterdir(),key=lambda p:p.name):
        if p.is_file() and not p.is_symlink() and re.search(r"^(LICENSE|LICENCE|COPYING|NOTICE|COPYRIGHT)(?:[._-]|$)",p.name,re.I):
            if 0<p.stat().st_size<=2<<20:
                raw=p.read_bytes();status=proof(p,raw)
                row={"name":p.name,"bytes":len(raw),"status":status}
                if status=="SOURCE_BYTES_MATCH":row["sha256"]=retained_notice(raw,destination)
                result.append(row)
            else:result.append({"name":p.name,"status":"UNRESOLVED_SIZE"})
    return result


def archive_notice_proof(archive,name,version):
    with tarfile.open(archive,"r:gz") as tar:
        expected={};count=0;expanded=0
        prefix=name+"-"+version+"/"
        for item in tar:
            count+=1;expanded+=item.size
            need(count<=100000 and 0<=expanded<=2<<30,"source archive expanded bound")
            if item.isfile() and item.name.startswith(prefix) and "/" not in item.name[len(prefix):] and 0<item.size<=2<<20 and re.search(r"^(LICENSE|LICENCE|COPYING|NOTICE|COPYRIGHT)(?:[._-]|$)",item.name[len(prefix):],re.I):
                key=item.name[len(prefix):];need(key not in expected,"duplicate source notice")
                with tar.extractfile(item) as stream:expected[key]=hashlib.sha256(stream.read((2<<20)+1)).hexdigest()
    return lambda path,raw: "SOURCE_BYTES_MATCH" if expected.get(path.name)==hashlib.sha256(raw).hexdigest() else "UNRESOLVED_SOURCE_MISMATCH"


def workspace_notice_proof(root):
    def proof(path,raw):
        try:matched=call(["git","show",SOURCE+":"+path.relative_to(root).as_posix()],root,2<<20)==raw
        except subprocess.CalledProcessError:matched=False
        return "SOURCE_BYTES_MATCH" if matched else "UNRESOLVED_SOURCE_MISMATCH"
    return proof


def inventory(meta,package,upstream,cargo_home,lock,notice_dir,*,patched_registry=None,target=None):
    # Default old graph/schema unchanged. The overlay is never ordinary pinned workspace source.
    patched_row=None
    if patched_registry is not None:
        import android_0111_quickjs_material_provenance as P
        patched_row=P.verified_inventory_row(meta,target,package,upstream,lock,patched_registry)
    packages,nodes,selected=reachable(meta,package)
    locked={(p["name"],p["version"],p.get("source")):p.get("checksum") for p in lock["package"]};out=[]
    for key in sorted(selected):
        p=packages[key];folder=Path(p["manifest_path"]).resolve().parent;source=p.get("source");name=p["name"];version=p["version"]
        row={"package":name,"version":version,"source":source,"declaredLicense":p.get("license"),"features":sorted(nodes[key]["features"]),"noticeCandidates":[],"sourceStatus":"UNRESOLVED"}
        if source is None and name=="quickjs-jit-macro" and version=="0.15.3":
            need(patched_row is not None,"unreviewed QuickJS path overlay")
            row.update(patched_row)
        elif folder.is_relative_to(upstream/"candidate-patches") or Path(p["manifest_path"]).is_relative_to(upstream/"candidate-patches"):
            need(False,"unreviewed candidate overlay workspace path")
        elif source and source.startswith("registry+") and folder.is_relative_to(cargo_home/"registry/src"):
            relative=folder.relative_to(cargo_home/"registry/src")
            expected=locked.get((name,version,source))
            candidate=cargo_home/"registry/cache"/relative.parts[0]/(name+"-"+version+".crate")
            if expected and candidate.is_file() and not candidate.is_symlink() and sha(candidate)==expected:
                row.update(sourceStatus="REGISTRY_ARCHIVE_HASH_MATCH",archiveSha256=expected,archiveBytes=candidate.stat().st_size,noticeCandidates=notice_candidates(folder,notice_dir,archive_notice_proof(candidate,name,version)))
        elif source is None and folder.is_relative_to(upstream):
            row.update(sourceStatus="PINNED_WORKSPACE_SOURCE",workspacePath=folder.relative_to(upstream).as_posix(),revision=SOURCE,tree=TREE,noticeCandidates=notice_candidates(folder,notice_dir,workspace_notice_proof(upstream)))
        # Git/non-registry or absent archive remains explicitly unresolved.
        out.append(row)
    return out

ABI={"aarch64-linux-android":"arm64-v8a","armv7-linux-androideabi":"armeabi-v7a","x86_64-linux-android":"x86_64"}
def gnu_note_ids(text):
    # GNU readelf wide mode places the description on the same owner/type
    # row; non-wide mode uses the immediately following line. Require the
    # exact GNU note type and descriptor length, not arbitrary "Build ID:".
    header=r"[ \t]*GNU[ \t]+0x([0-9a-fA-F]{1,8})[ \t]+NT_GNU_BUILD_ID \(unique build ID bitstring\)"
    tail=r"[ \t]+Build ID:[ \t]+([0-9a-f]+)[ \t]*"
    lines=text.splitlines();ids=[];bad=0;i=0
    while i<len(lines):
        line=lines[i];i+=1
        if "NT_GNU_BUILD_ID" not in line and "Build ID:" not in line:continue
        match=re.fullmatch(header+tail,line)
        if not match:
            head=re.fullmatch(header+r"[ \t]*",line)
            if head and i<len(lines):
                nxt=re.fullmatch(tail,lines[i])
                if nxt:
                    i+=1
                    size,digest=head[1],nxt[1]
                else:
                    bad+=1;continue
            else:
                bad+=1;continue
        else:size,digest=match[1],match[2]
        if int(size,16)*2!=len(digest):
            bad+=1;continue
        ids.append(digest)
    return ids,bad


def raw_gnu_note(path,*,target):
    # Independently read note headers from bounded physical ELF ranges. The
    # same physical note is often described by PT_NOTE and SHT_NOTE; dedup
    # ONLY identical record offsets, never independent duplicate IDs.
    machine,elfclass={"aarch64-linux-android":(183,2),"armv7-linux-androideabi":(40,1),"x86_64-linux-android":(62,2)}[target]
    size=path.stat().st_size
    need(path.is_file() and 52<=size<=1<<30,"raw ELF size")
    with path.open("rb") as f:
        def read_at(off,count,limit):
            need(0<=off<=size and 0<=count<=limit and count<=size-off,"raw ELF bounds")
            f.seek(off);data=f.read(count);need(len(data)==count,"raw ELF short read")
            return data
        ident=read_at(0,16,16)
        need(ident[:4]==b"\x7fELF" and ident[4:7]==bytes((elfclass,1,1)),"raw ELF class/endian")
        fmt="<HHIQQQIHHHHHH" if elfclass==2 else "<HHIIIIIHHHHHH"
        eh=struct.unpack(fmt,read_at(16,struct.calcsize(fmt),64))
        et,em,ev,entry,phoff,shoff,flags,ehsize,phentsize,phnum,shentsize,shnum,shstrndx=eh
        need(et==3 and em==machine and ev==1 and ehsize==16+struct.calcsize(fmt) and 0<phnum<=256 and 0<shnum<=4096,"raw ELF identity/header counts")
        pf="<IIQQQQQQ" if elfclass==2 else "<IIIIIIII"
        sf="<IIQQQQIIQQ" if elfclass==2 else "<IIIIIIIIII"
        need(phentsize==struct.calcsize(pf) and shentsize==struct.calcsize(sf),"raw ELF table strides")
        ranges=set()
        for i in range(phnum):
            row=struct.unpack(pf,read_at(phoff+i*phentsize,phentsize,64))
            if row[0]==4:
                off,count=(row[2],row[5]) if elfclass==2 else (row[1],row[4])
                ranges.add((off,count))
        for i in range(shnum):
            row=struct.unpack(sf,read_at(shoff+i*shentsize,shentsize,64))
            if row[1]==7:ranges.add((row[4],row[5]))
        need(0<len(ranges)<=256 and sum(n for _,n in ranges)<=4<<20,"raw ELF note range budget")
        notes={}
        for off,count in sorted(ranges):
            b=read_at(off,count,1<<20);cursor=0;rows=0
            while cursor<len(b):
                if len(b)-cursor<12:
                    need(not any(b[cursor:]),"raw ELF trailing note bytes");break
                namesz,descsz,typ=struct.unpack_from("<III",b,cursor);rows+=1
                need(rows<=4096 and namesz>0 and namesz<=4096 and descsz<=1<<20,"raw ELF note header")
                name_start=cursor+12
                desc_start=name_start+((namesz+3)&~3)
                end=desc_start+((descsz+3)&~3)
                need(end<=len(b),"raw ELF note bounds")
                name=b[name_start:name_start+namesz]
                if typ==3 and name.startswith(b"GNU"):
                    need(name==b"GNU\0" and descsz==20,"raw GNU build-id descriptor")
                    item=(off+cursor,off+desc_start,b[desc_start:desc_start+descsz].hex())
                    if item[0] in notes:need(notes[item[0]]==item,"raw GNU note alias mismatch")
                    notes[item[0]]=item
                cursor=end
        need(bool(notes),"raw GNU build-id missing")
        need(len(notes)==1,"raw GNU build-id duplicate")
        offset,desc_offset,digest=next(iter(notes.values()))
        return {"noteOffset":offset,"descriptorOffset":desc_offset,"buildId":digest}


def readelf_identity(raw,*,target,phase):
    # GNU readelf -W -n -d. Keep exact actual raw bytes hash and only fixed
    # finite diagnostic fields; never echo raw output, paths, or arbitrary names.
    need(target in set(ABI)|{"x86_64-unknown-linux-gnu"} and phase in ("raw-linked","packaged"),"ELF diagnostic scope")
    diag={"target":target,"phase":phase,"readelfBytes":len(raw),"readelfSha256":hashlib.sha256(raw).hexdigest(),
          "buildIdCount":0,"buildIdLengths":[],"neededCount":0,"neededUniqueCount":0,"neededNames":[],"otherNeededNameSha256":[],"neededMalformedCount":0,"status":"REVIEW_REQUIRED"}
    try:
        need(type(raw) is bytes and 0<len(raw)<=4<<20,"ELF readelf size")
        text=raw.decode("utf8",errors="strict")
        ids,bad=gnu_note_ids(text)
        markers=[line for line in text.splitlines() if "(NEEDED)" in line]
        needed=[]
        for line in markers:
            match=re.fullmatch(r"\s*0x[0-9a-fA-F]+\s+\(NEEDED\)\s+Shared library:\s*\[([A-Za-z0-9_.+-]{1,128})\]\s*",line)
            if match:needed.append(match[1])
        if target not in ABI:
            # Preserve the previous exact Linux root parser; it is not rebuilt
            # or reclassified by this Android-only correction.
            ids=re.findall(r"Build ID:\s*([0-9a-f]+)",text)
            needed=re.findall(r"\(NEEDED\).*?\[([^\]]+)\]",text)
        # Only known library basename grammar appears in public diagnostic
        # names. Anything else remains hashed (or counted malformed).
        safe=lambda x:re.fullmatch(r"(?:lib[A-Za-z0-9_.+-]{1,100}|ld-[A-Za-z0-9_.+-]{1,100})\.so(?:\.[0-9]+)*",x) is not None
        safe_names=sorted(set(x for x in needed if safe(x)))
        diag.update(buildIdMalformedCount=bad if target in ABI else 0,buildIdCount=len(ids),buildIdLengths=sorted(len(x) for x in ids)[:8],neededCount=len(markers),neededUniqueCount=len(set(needed)),
                    neededNames=safe_names[:64],otherNeededNameSha256=sorted({hashlib.sha256(x.encode()).hexdigest() for x in needed if not safe(x)})[:64],
                    neededMalformedCount=max(0,len(markers)-len(needed)))
        if target in ABI and bad:diag["status"]="BUILD_ID_MALFORMED"
        elif len(ids)!=1:diag["status"]="BUILD_ID_MISSING_OR_DUPLICATE"
        elif target in ABI and len(ids[0])!=40:diag["status"]="ANDROID_BUILD_ID_NOT_SHA1"
        elif not needed or len(set(needed))!=len(needed) or (target in ABI and (len(needed)!=len(markers) or len(needed)>64)):diag["status"]="NEEDED_MISSING_DUPLICATE_OR_MALFORMED"
        else:
            need(0<len(ids[0])<=128,"ELF build-id bound")
            diag["status"]="IDENTITY_OBSERVED"
            return {"buildId":ids[0],"needed":needed,"readelfSha256":diag["readelfSha256"]}
        raise ValueError("ELF build-id/dynamic dependency proof missing")
    except UnicodeError:
        diag["status"]="READELF_ENCODING_INVALID";raise ValueError("ELF readelf encoding") from None
    finally:
        print("ELF_IDENTITY_OBSERVATION "+json.dumps(diag,sort_keys=True,separators=(",",":")),flush=True)


def bounded_readelf(path,cwd):
    # Actual hosted Linux GNU readelf only; never execute the linked binary.
    # Read at most 4MiB plus one byte before terminating this owned process.
    p=subprocess.Popen(["readelf","-W","-n","-d",str(path)],cwd=cwd,stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=dict(os.environ,LC_ALL="C"))
    cap=4<<20;out=bytearray();deadline=time.monotonic()+60
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(p.stdout,selectors.EVENT_READ)
            while True:
                remaining=deadline-time.monotonic()
                if remaining<=0:raise ValueError("readelf time bound")
                if not sel.select(min(remaining,1)):continue
                block=os.read(p.stdout.fileno(),min(65536,cap-len(out)+1))
                if not block:break
                need(len(out)+len(block)<=cap,"readelf evidence cap")
                out.extend(block)
        need(p.wait(timeout=max(.05,deadline-time.monotonic()))==0,"readelf exit status")
        return bytes(out)
    finally:
        p.stdout.close()
        if p.poll() is None:p.kill();p.wait(timeout=10)


def elf_identity(path,cwd,*,target,phase):
    try:raw=bounded_readelf(path,cwd)
    except (ValueError,OSError,subprocess.SubprocessError):
        print("ELF_IDENTITY_OBSERVATION "+json.dumps({"target":target,"phase":phase,"status":"READELF_UNAVAILABLE"},sort_keys=True,separators=(",",":")),flush=True)
        raise ValueError("ELF readelf unavailable") from None
    if target not in ABI:return readelf_identity(raw,target=target,phase=phase)
    observed=None;note=None;note_status="MALFORMED_OR_UNAVAILABLE"
    try:observed=readelf_identity(raw,target=target,phase=phase)
    except ValueError:pass
    try:
        note=raw_gnu_note(path,target=target);note_status="PRESENT"
    except ValueError as exc:
        if str(exc)=="raw GNU build-id missing":note_status="ABSENT"
        elif str(exc)=="raw GNU build-id duplicate":note_status="DUPLICATE"
    except (OSError,struct.error):pass
    status="CONCORDANT" if observed and note and observed["buildId"]==note["buildId"] else "RAW_NOTE_OR_READELF_NONPASS"
    print("ELF_RAW_NOTE_OBSERVATION "+json.dumps({"target":target,"phase":phase,"status":status,"rawNoteStatus":note_status,"rawNote":note},sort_keys=True,separators=(",",":")),flush=True)
    need(status=="CONCORDANT","ELF readelf and raw GNU build-id proof missing or mismatched")
    return observed


def bind_binary(part,target,receipt,source,product):
    relative=Path(receipt["linkedOutput"])
    need(not relative.is_absolute() and ".." not in relative.parts,"raw linked output path")
    linked=(source/relative).resolve();need(linked.is_relative_to(source/"target") and sha(linked)==receipt["linkedSha256"] and linked.stat().st_size==receipt["linkedBytes"],"raw linked output differs")
    raw=None
    try:raw=elf_identity(linked,source,target=target,phase="raw-linked")
    except ValueError:pass
    if part=="linux-cli":
        need(sha(product)==receipt["linkedSha256"],"CLI not byte-identical to linked binary")
        packaged_sha=sha(product)
        packaged=None
        try:packaged=elf_identity(product,source,target=target,phase="packaged")
        except ValueError:pass
    else:
        with tempfile.TemporaryDirectory(prefix="nsh-aar-elf-") as tmp:
            p=Path(tmp)/"libnsh.so"
            with zipfile.ZipFile(product) as z:
                names=z.namelist();expected="jni/"+ABI[target]+"/libnsh.so"
                need(len(names)==len(set(names))==len({n.casefold() for n in names}) and names.count(expected)==1,"duplicate or missing packaged member")
                m=z.getinfo(expected)
                need(not m.is_dir() and m.file_size==receipt["linkedBytes"] and 0<m.file_size<=128<<20,"AAR linked member bound")
                with z.open(m) as stream,p.open("xb") as out:
                    while chunk:=stream.read(1<<20):out.write(chunk)
                need(p.stat().st_size==m.file_size,"AAR member size")
            packaged_sha=sha(p)
            packaged=None
            try:packaged=elf_identity(p,source,target=target,phase="packaged")
            except ValueError:pass
            # Upstream pack_aar copies symbols/<abi>/libnsh.so, not stripped lib/.
            need(packaged_sha==receipt["linkedSha256"],"AAR member not byte-identical to observed final link")
    need(raw is not None and packaged is not None,"ELF build-id/dynamic dependency proof missing")
    need(packaged["buildId"]==raw["buildId"] and packaged["needed"]==raw["needed"],"packaged ELF build-id/NEEDED mismatch")
    return {"rawLinkedSha256":receipt["linkedSha256"],"packagedElfSha256":packaged_sha,"rawLinkElf":raw,"packagedElf":packaged,"relation":"CLI_BYTE_IDENTICAL" if part=="linux-cli" else "AAR_MEMBER_BYTE_IDENTICAL"}


def verify_map_receipt(receipt,target,part,mapfile,root_witness=False,relink=False):
    fields={"target","package","version","mapSha256","mapBytes","rootExit","linkedOutput","linkedBytes","linkedSha256"}
    if root_witness:fields.update(("rootCodegenWitnessSha256","rootDriverPin"))
    if part=="linux-cli" and os.environ.get("NSH_LINUX_EFFECTIVE_AUDIT")=="1":fields.add("effectiveLinkerAuditSha256")
    if relink:need(root_witness and part=="android","relink observation scope");fields.add("relinkObservationSha256")
    need(target in TARGETS[part] and set(receipt)==fields and receipt["target"]==target and receipt["package"]==ROOT_PACKAGES[part] and receipt["version"]=="0.11.1" and type(receipt["rootExit"]) is int and receipt["rootExit"]==0 and receipt["mapSha256"]==sha(mapfile,256<<20) and receipt["mapBytes"]==mapfile.stat().st_size,"actual map receipt mismatch")


def bind_all_targets(part,maps,src,product,root_witness=False,relink=False):
    binaries={};receipts={};failed=[]
    for target in TARGETS[part]:
        try:
            receipt=json.loads((maps/(target+".json")).read_text(encoding="utf8"));m=maps/(target+".map")
            verify_map_receipt(receipt,target,part,m,root_witness,relink);receipts[target]=receipt
            binaries[target]=bind_binary(part,target,receipt,src,product)
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError,zipfile.BadZipFile):
            failed.append(target)
            print("ELF_BINDING_OBSERVATION "+json.dumps({"target":target,"status":"BINDING_FAILED"},sort_keys=True,separators=(",",":")),flush=True)
    need(not failed and set(binaries)==set(TARGETS[part]),"one or more actual per-target ELF bindings failed")
    return receipts,binaries


def verify_root_observation(receipt,target,src,maps,linked):
    from android_0111_root_link_witness import validate_root_receipt,expected_driver_pin
    path=maps/(target+".root-link.json")
    need(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<=1<<20,"missing bounded root witness")
    raw=path.read_bytes();need(hashlib.sha256(raw).hexdigest()==receipt["rootCodegenWitnessSha256"],"root witness digest differs")
    pin=expected_driver_pin(os.environ,target);need(receipt["rootDriverPin"]==pin,"root driver pin differs")
    direct=json.loads(raw);tokens=validate_root_receipt(direct,target,src,receipt,pin)
    unresolved=set(linked["unresolvedTokenSha256"]);observed={q["identity"]:q for q in linked["files"]}
    for q in direct["rootObjects"]:
        if q["pathTokenSha256"] not in unresolved:
            hit=observed.get(q["identity"])
            need(hit is not None and hit["bytes"]==q["bytes"] and hit["sha256"]==q["sha256"],"root object not present in actual map observations")
    # Keep the original unresolved inventory unchanged. This supplies inputs
    # to an independent source/LTO/relink review, not an automatic disposition.
    return {"actualDirectDriverWitness":direct,"matchedUnresolvedRootTokenSha256":sorted(tokens&unresolved),"otherUnresolvedTokenSha256":sorted(unresolved-tokens),"rootObjectSourceClosure":"NOT_REVIEWED","relinkStatus":"NOT_RUN","releaseAuthorized":False}

def verify_relink_observation(receipt,target,maps,out,direct,preflight,preflight_sha):
    from android_0111_actual_relink_capture import validate_relink_observation
    p=maps/(target+".relink-observation.json");need(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<=8<<20,"missing bounded relink observation")
    raw=p.read_bytes();digest=hashlib.sha256(raw).hexdigest();need(digest==receipt["relinkObservationSha256"],"relink observation digest differs")
    row=validate_relink_observation(raw,receipt,direct,preflight,preflight_sha,target)
    dest=out/(target+".relink-observation.json")
    with dest.open("xb") as fp:fp.write(raw)
    return {"name":dest.name,"bytes":len(raw),"sha256":digest,"actualRelink":row["actualRelink"],"status":row["status"],"rightsApproved":False,"releaseAuthorized":False}

def correlate_compiler_outputs(maps,target,metadata,graph,linked,src,cargo_home):
    root=maps/"compiler-output-candidates"
    if not root.is_dir():return {"matched":[],"scope":"NO_OUTPUT_CANDIDATES_NOT_LINKED_CLOSURE"}
    need(not root.is_symlink(),"compiler output candidate root");actual={q["identity"]:q for q in linked["files"]};declared={(q["package"],q["version"]):q for q in graph};packages={}
    for p in metadata["packages"]:
        manifest=Path(p["manifest_path"]).resolve();ident=scope_id(manifest,[("workspace",src),("cargo",cargo_home)])
        if ident is not None:packages.setdefault((p["name"],p["version"],ident),[]).append(p)
    rows=[];seen=set();count=0;total=0
    for p in root.iterdir():
        count+=1;need(count<=20000 and p.is_file() and not p.is_symlink() and re.fullmatch(r"[0-9a-f]{64}\.json",p.name) and 0<p.stat().st_size<=16384,"compiler output candidate bounds")
        raw=p.read_bytes();total+=len(raw);need(total<=32<<20 and hashlib.sha256(raw).hexdigest()+".json"==p.name,"compiler output candidate digest")
        q=json.loads(raw);need(set(q)=={"target","package","version","manifestIdentity","manifestSha256","outputIdentity","outputBytes","outputSha256","scope"} and q["scope"]=="ACTUAL_SUCCESSFUL_RUSTC_RLIB_CANDIDATE_NOT_LINKED_CLOSURE","compiler candidate shape")
        if q["target"]!=target:continue
        a=actual.get(q["outputIdentity"]);d=declared.get((q["package"],q["version"]));mp=packages.get((q["package"],q["version"],q["manifestIdentity"]),[])
        if a is None or d is None or len(mp)!=1:continue
        if (a["bytes"],a["sha256"])!=(q["outputBytes"],q["outputSha256"]):continue
        manifest=Path(mp[0]["manifest_path"]);need(manifest.is_file() and 0<manifest.stat().st_size<=2<<20 and sha(manifest,2<<20)==q["manifestSha256"],"compiler manifest identity")
        need(q["outputIdentity"] not in seen,"compiler output ambiguous package");seen.add(q["outputIdentity"])
        row={**q,"packageIdSha256":hashlib.sha256(mp[0]["id"].encode()).hexdigest(),"archiveSha256":d.get("archiveSha256"),"sourceStatus":d["sourceStatus"]}
        if d["sourceStatus"]=="PATCHED_REGISTRY_ARCHIVE":
            proof=d["patchedRegistryArchive"]
            need(q["manifestIdentity"]=="workspace/"+proof["relativePath"]+"/Cargo.toml" and q["manifestSha256"]==proof["manifest"]["sha256"] and row["packageIdSha256"]==proof["packageIdSha256"],"patched registry compiler manifest identity")
            row["patchedRegistryArchive"]=proof
        rows.append(row)
    return {"matched":sorted(rows,key=lambda q:q["outputIdentity"]),"scope":"ACTUAL_RLIB_HASH_AND_LOCKED_MANIFEST_CANDIDATES_NOT_LINKED_CLOSURE"}

def select_material_lock(part,src,product,cargo_home,frozen,quickjs,env):
    # Explicit independent candidate selector; the old flag alone still uses
    # the original reviewed four-patch lock and identical material schema.
    need(type(frozen) is bool and type(quickjs) is bool and (not quickjs or frozen),"explicit QuickJS material mode requires frozen compatibility")
    need(env.get("NSH_USE_QUICKJS_PATH_LOCK") in (None,"false","true") and quickjs==(env.get("NSH_USE_QUICKJS_PATH_LOCK")=="true"),"exact QuickJS material mode identity")
    selected_lock=LOCK;lock_proof=None;candidate_receipt_sha=None;patched_registry=None
    if frozen:
        from android_0111_producer_lock import verify_lock,verify_product_receipt,hosted_stage_gate
        if quickjs:
            import android_0111_frozen_quickjs_path_lock as FQ
            import android_0111_quickjs_material_provenance as P
            hosted_stage_gate(src,FQ.CANDIDATE_LOCK,env,quickjs_path=True)
            lock_proof=verify_lock(src,use_frozen=True,tracked_only=True,quickjs_path=True)
            need(lock_proof["mode"]=="FROZEN_QUICKJS_PATH_CANDIDATE_ONLY" and lock_proof["lockSha256"]==FQ.CANDIDATE_LOCK and lock_proof["receiptSha256"]==FQ.RECEIPT_SHA and lock_proof["sourceProjectionSha256"]==P.PROJECTION_SHA,"exact QuickJS selected lock proof")
            files=list((cargo_home/"registry/cache").glob("*/quickjs-jit-macro-0.15.3.crate"))
            need(len(files)==1 and sha(P.ordinary(files[0]),P.Q.ARCHIVE_BYTES)==P.Q.ARCHIVE_SHA,"exact original QuickJS registry archive retained")
            raw=P.bounded(FQ.MATERIAL/"resolver-receipt.json",1<<20)
            reviewed={"receiptSha256":FQ.RECEIPT_SHA,"newLockSha256":FQ.CANDIDATE_LOCK,"recipe":FQ.RECIPE,"recipeTree":FQ.RECIPE_TREE,"run":FQ.RUN}
            P.verified_receipt(raw,reviewed)
            patched_registry={"receipt":raw,"reviewed":reviewed,"archive":files[0]}
        else:
            from android_0111_frozen_four_patch_lock import CANDIDATE_LOCK
            hosted_stage_gate(src,CANDIDATE_LOCK,env)
            lock_proof=verify_lock(src,use_frozen=True,tracked_only=True)
        selected_lock=lock_proof["lockSha256"]
        if part=="android":
            if quickjs:candidate_receipt_sha=verify_product_receipt(product.parent/"candidate.json",sha(product),lock_proof,env,quickjs_path=True)
            else:candidate_receipt_sha=verify_product_receipt(product.parent/"candidate.json",sha(product),lock_proof,env)
        else:
            from linux_0111_frozen_cli import require_reviewed_linux_driver,verify_cli_receipt
            driver=require_reviewed_linux_driver(src,env,quickjs_path=True) if quickjs else require_reviewed_linux_driver(src,env)
            if quickjs:candidate_receipt_sha=verify_cli_receipt(product.parent/"receipt.json",sha(product),lock_proof,driver,env,quickjs_path=True)
            else:candidate_receipt_sha=verify_cli_receipt(product.parent/"receipt.json",sha(product),lock_proof,driver,env)
    else:
        need(sha(src/"Cargo.lock")==LOCK,"source lock identity")
        need(not call(["git","diff","--exit-code","--quiet","HEAD"],src),"source changes after producer")
    return selected_lock,lock_proof,candidate_receipt_sha,patched_registry

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--part",choices=TARGETS,required=True);parser.add_argument("--source",type=Path,required=True);parser.add_argument("--map-dir",type=Path,required=True);parser.add_argument("--product",type=Path,required=True);parser.add_argument("--out",type=Path,required=True);parser.add_argument("--frozen-four-patch-lock",action="store_true");parser.add_argument("--quickjs-path-lock",action="store_true");args=parser.parse_args()
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and os.environ.get("GITHUB_REPOSITORY")=="blastmann/rillframe-nsh","public hosted only")
    src=args.source.resolve();cargo_home=Path(os.environ.get("CARGO_HOME",str(Path.home()/".cargo"))).resolve();maps=args.map_dir.resolve();runner=Path(os.environ["RUNNER_TEMP"]).resolve()
    need(maps.parent==runner and call(["git","rev-parse","HEAD"],src).decode().strip()==SOURCE and call(["git","rev-parse","HEAD^{tree}"],src).decode().strip()==TREE,"source identity")
    selected_lock,lock_proof,candidate_receipt_sha,patched_registry=select_material_lock(args.part,src,args.product,cargo_home,args.frozen_four_patch_lock,args.quickjs_path_lock,os.environ)
    roots=[("workspace",src),("cargo",cargo_home),("rust",Path(call(["rustc","--print","sysroot"],src).decode().strip()).resolve()),("system-usr-lib",Path("/usr/lib").resolve()),("system-lib",Path("/lib").resolve())]
    if args.part=="android":roots.append(("android-ndk",Path(os.environ["ANDROID_NDK_HOME"]).resolve()))
    roots.append(("runner-temp",runner))
    notice_dir=args.out.parent/"notice-candidates";notice_dir.mkdir(parents=True,exist_ok=False)
    lock=tomllib.loads((src/"Cargo.lock").read_text(encoding="utf8"));result={"scope":"ACTUAL_MAP_AND_DECLARED_GRAPH_OBSERVATION_NOT_LINKED_BOM","part":args.part,"source":SOURCE,"tree":TREE,"cargoLockSha256":selected_lock,"productSha256":sha(args.product),"releaseAuthorized":False,"rightsStatus":"NOT_REVIEWED","targets":{}}
    if lock_proof is not None:result.update(lockSelection=lock_proof,candidateReceiptSha256=candidate_receipt_sha)
    root_witness=os.environ.get("NSH_AUDIT_ROOT_WITNESS")=="1"
    relink=os.environ.get("NSH_AUDIT_ROOT_RELINK")=="1"
    if relink:
        need(root_witness and args.part=="android" and args.frozen_four_patch_lock,"relink material scope")
        from android_0111_actual_relink_capture import read_preflight
        from android_0111_root_link_witness import pack
        pf,digest=read_preflight(os.environ);raw=pack(pf);name="android-relink-preflight.json"
        with (args.out.parent/name).open("xb") as fp:fp.write(raw)
        result["relinkPreflight"]={"name":name,"bytes":len(raw),"sha256":digest,"releaseAuthorized":False}
    receipts,binaries=bind_all_targets(args.part,maps,src,args.product.resolve(),root_witness,relink)
    for target in TARGETS[args.part]:
        receipt=receipts[target];m=maps/(target+".map")
        metadata=json.loads(call(["cargo","metadata","--locked","--offline","--format-version","1","--filter-platform",target],src))
        if lock_proof is not None:
            from android_0111_producer_lock import verify_frozen_metadata
            if args.quickjs_path_lock:verify_frozen_metadata(metadata,target,(src/"Cargo.lock").read_bytes(),quickjs_path=True,source_root=src)
            else:verify_frozen_metadata(metadata,target,(src/"Cargo.lock").read_bytes())
        rows=inventory(metadata,ROOT_PACKAGES[args.part],src,cargo_home,lock,notice_dir,patched_registry=patched_registry,target=target)
        tree_bytes=call(["cargo","tree","--locked","--offline","-p",ROOT_PACKAGES[args.part],"--target",target,"-e","normal,build","--prefix","none","--format","{p}|{f}"],src,16<<20)
        need(tree_bytes.strip(),"missing root-scoped cargo tree")
        linked=map_observations(m.read_text(encoding="utf8",errors="strict"),roots)
        retained=retain_public_map(m,args.out.parent/(target+".map.gz"),roots)
        need(retained["rawMapSha256"]==receipt["mapSha256"],"retained map digest mismatch")
        binary=binaries[target]
        result["targets"][target]={"actualMap":receipt,"binaryBinding":binary,"retainedPublicMap":retained,"rootScopedCargoTreeSha256":hashlib.sha256(tree_bytes).hexdigest(),"rootScopedCargoTreeLines":len(tree_bytes.splitlines()),"declaredNormalBuildGraph":rows,"linkedMaterialObservations":linked,"bomStatus":"CANDIDATES_NOT_REVIEWED", "sourceUnresolved":sum(r["sourceStatus"]=="UNRESOLVED" for r in rows)}
        if root_witness:result["targets"][target]["rootCodegenWitness"]=verify_root_observation(receipt,target,src,maps,linked)
        if args.part=="linux-cli" and os.environ.get("NSH_LINUX_EFFECTIVE_AUDIT")=="1":
            from linux_0111_actual_link_trace import validate_effective
            direct=json.loads((maps/(target+".root-link.json")).read_bytes())
            ep=maps/(target+".effective-linker.json")
            need(ep.is_file() and not ep.is_symlink() and 0<ep.stat().st_size<=1<<20,"effective linker receipt absent")
            er=ep.read_bytes();need(hashlib.sha256(er).hexdigest()==receipt["effectiveLinkerAuditSha256"],"effective linker receipt digest")
            result["targets"][target]["rootEffectiveLinkerAudit"]=validate_effective(json.loads(er),direct,Path(__file__).resolve().parent/"candidates/android-cli-0111-four-patches/linux-trace-preflight.json")
        if relink:
            result["targets"][target]["relinkObservation"]=verify_relink_observation(receipt,target,maps,args.out.parent,result["targets"][target]["rootCodegenWitness"]["actualDirectDriverWitness"],pf,digest)
            result["targets"][target]["compilerOutputCandidates"]=correlate_compiler_outputs(maps,target,metadata,rows,linked,src,cargo_home)
    args.out.parent.mkdir(parents=True,exist_ok=True)
    with args.out.open("x",encoding="utf8") as f:json.dump(result,f,sort_keys=True,separators=(",",":"));f.write("\n")
    need(args.out.stat().st_size<=48<<20 and sum(p.stat().st_size for p in notice_dir.iterdir())<=24<<20 and sum(p.stat().st_size for p in args.out.parent.glob("*.map.gz"))<=48<<20,"evidence byte cap")
    print("MATERIAL_OBSERVATION_COMPLETE_RELEASE_BLOCKED")

if __name__=="__main__":main()
