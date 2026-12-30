#!/usr/bin/env python3
"""Collect actual map/material observations and declared locked graph; NOT a BOM approval."""
import argparse,hashlib,json,os,re,subprocess,sys,tomllib,tempfile,zipfile,tarfile,gzip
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


def inventory(meta,package,upstream,cargo_home,lock,notice_dir):
    packages,nodes,selected=reachable(meta,package)
    locked={(p["name"],p["version"],p.get("source")):p.get("checksum") for p in lock["package"]};out=[]
    for key in sorted(selected):
        p=packages[key];folder=Path(p["manifest_path"]).resolve().parent;source=p.get("source");name=p["name"];version=p["version"]
        row={"package":name,"version":version,"source":source,"declaredLicense":p.get("license"),"features":sorted(nodes[key]["features"]),"noticeCandidates":[],"sourceStatus":"UNRESOLVED"}
        if source and source.startswith("registry+") and folder.is_relative_to(cargo_home/"registry/src"):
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
def elf_identity(path,cwd):
    raw=call(["readelf","-W","-n","-d",str(path)],cwd,4<<20).decode("utf8",errors="strict")
    ids=re.findall(r"Build ID:\s*([0-9a-f]+)",raw)
    needed=re.findall(r"\(NEEDED\).*?\[([^\]]+)\]",raw)
    need(len(ids)==1 and needed and len(set(needed))==len(needed),"ELF build-id/dynamic dependency proof missing")
    return {"buildId":ids[0],"needed":needed,"readelfSha256":hashlib.sha256(raw.encode()).hexdigest()}

def bind_binary(part,target,receipt,source,product):
    relative=Path(receipt["linkedOutput"])
    need(not relative.is_absolute() and ".." not in relative.parts,"raw linked output path")
    linked=(source/relative).resolve();need(linked.is_relative_to(source/"target") and sha(linked)==receipt["linkedSha256"] and linked.stat().st_size==receipt["linkedBytes"],"raw linked output differs")
    raw=elf_identity(linked,source)
    if part=="linux-cli":
        need(sha(product)==receipt["linkedSha256"],"CLI not byte-identical to linked binary")
        packaged=elf_identity(product,source);packaged_sha=sha(product)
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
            packaged=elf_identity(p,source);packaged_sha=sha(p)
            # Upstream pack_aar copies symbols/<abi>/libnsh.so, not stripped lib/.
            need(packaged_sha==receipt["linkedSha256"],"AAR member not byte-identical to observed final link")
    need(packaged["buildId"]==raw["buildId"] and packaged["needed"]==raw["needed"],"packaged ELF build-id/NEEDED mismatch")
    return {"rawLinkedSha256":receipt["linkedSha256"],"packagedElfSha256":packaged_sha,"rawLinkElf":raw,"packagedElf":packaged,"relation":"CLI_BYTE_IDENTICAL" if part=="linux-cli" else "AAR_MEMBER_BYTE_IDENTICAL"}


def verify_map_receipt(receipt,target,part,mapfile):
    need(target in TARGETS[part] and set(receipt)=={"target","package","version","mapSha256","mapBytes","rootExit","linkedOutput","linkedBytes","linkedSha256"} and receipt["target"]==target and receipt["package"]==ROOT_PACKAGES[part] and receipt["version"]=="0.11.1" and type(receipt["rootExit"]) is int and receipt["rootExit"]==0 and receipt["mapSha256"]==sha(mapfile,256<<20) and receipt["mapBytes"]==mapfile.stat().st_size,"actual map receipt mismatch")


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--part",choices=TARGETS,required=True);parser.add_argument("--source",type=Path,required=True);parser.add_argument("--map-dir",type=Path,required=True);parser.add_argument("--product",type=Path,required=True);parser.add_argument("--out",type=Path,required=True);args=parser.parse_args()
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and os.environ.get("GITHUB_REPOSITORY")=="blastmann/rillframe-nsh","public hosted only")
    src=args.source.resolve();cargo_home=Path(os.environ.get("CARGO_HOME",str(Path.home()/".cargo"))).resolve();maps=args.map_dir.resolve();runner=Path(os.environ["RUNNER_TEMP"]).resolve()
    need(maps.parent==runner and call(["git","rev-parse","HEAD"],src).decode().strip()==SOURCE and call(["git","rev-parse","HEAD^{tree}"],src).decode().strip()==TREE and sha(src/"Cargo.lock")==LOCK,"source identity")
    need(not call(["git","diff","--exit-code","--quiet","HEAD"],src),"source changes after producer")
    roots=[("workspace",src),("cargo",cargo_home),("rust",Path(call(["rustc","--print","sysroot"],src).decode().strip()).resolve()),("system-usr-lib",Path("/usr/lib").resolve()),("system-lib",Path("/lib").resolve())]
    if args.part=="android":roots.append(("android-ndk",Path(os.environ["ANDROID_NDK_HOME"]).resolve()))
    roots.append(("runner-temp",runner))
    notice_dir=args.out.parent/"notice-candidates";notice_dir.mkdir(parents=True,exist_ok=False)
    lock=tomllib.loads((src/"Cargo.lock").read_text(encoding="utf8"));result={"scope":"ACTUAL_MAP_AND_DECLARED_GRAPH_OBSERVATION_NOT_LINKED_BOM","part":args.part,"source":SOURCE,"tree":TREE,"cargoLockSha256":LOCK,"productSha256":sha(args.product),"releaseAuthorized":False,"rightsStatus":"NOT_REVIEWED","targets":{}}
    for target in TARGETS[args.part]:
        receipt=json.loads((maps/(target+".json")).read_text(encoding="utf8"));m=maps/(target+".map")
        verify_map_receipt(receipt,target,args.part,m)
        metadata=json.loads(call(["cargo","metadata","--locked","--offline","--format-version","1","--filter-platform",target],src))
        rows=inventory(metadata,ROOT_PACKAGES[args.part],src,cargo_home,lock,notice_dir)
        tree_bytes=call(["cargo","tree","--locked","--offline","-p",ROOT_PACKAGES[args.part],"--target",target,"-e","normal,build","--prefix","none","--format","{p}|{f}"],src,16<<20)
        need(tree_bytes.strip(),"missing root-scoped cargo tree")
        linked=map_observations(m.read_text(encoding="utf8",errors="strict"),roots)
        retained=retain_public_map(m,args.out.parent/(target+".map.gz"),roots)
        need(retained["rawMapSha256"]==receipt["mapSha256"],"retained map digest mismatch")
        binary=bind_binary(args.part,target,receipt,src,args.product.resolve())
        result["targets"][target]={"actualMap":receipt,"binaryBinding":binary,"retainedPublicMap":retained,"rootScopedCargoTreeSha256":hashlib.sha256(tree_bytes).hexdigest(),"rootScopedCargoTreeLines":len(tree_bytes.splitlines()),"declaredNormalBuildGraph":rows,"linkedMaterialObservations":linked,"bomStatus":"CANDIDATES_NOT_REVIEWED","sourceUnresolved":sum(r["sourceStatus"]=="UNRESOLVED" for r in rows)}
    args.out.parent.mkdir(parents=True,exist_ok=True)
    with args.out.open("x",encoding="utf8") as f:json.dump(result,f,sort_keys=True,separators=(",",":"));f.write("\n")
    need(args.out.stat().st_size<=48<<20 and sum(p.stat().st_size for p in notice_dir.iterdir())<=24<<20 and sum(p.stat().st_size for p in args.out.parent.glob("*.map.gz"))<=48<<20,"evidence byte cap")
    print("MATERIAL_OBSERVATION_COMPLETE_RELEASE_BLOCKED")

if __name__=="__main__":main()
