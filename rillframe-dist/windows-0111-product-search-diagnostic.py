"""Metadata-only exact root LIBPATH diagnosis. Never changes product grammar.

Only known expected public/source and already-owned search roots may be probed.
The hypothetical two-registry-role calculation is lexical, not admission.
"""
import hashlib,json,re
from pathlib import PureWindowsPath as W
MAX_ROWS=32
ROOT_ROLES=("target","owned-root-scratch","rust-target-lib","msvc-lib","msvc-atlmfc-lib","sdk-um","sdk-ucrt","cwd")
REGISTRY=(
 ("registry-windows-msvc-052","windows_x86_64_msvc","0.52.6",832564,"589f6da84c646204747d1270a2a5661ea66ed1cced2631d546fdfb155959f9ec","windows.0.52.0.lib",5210890,"24d8cbc445955b0d48041948a3c71ce2cddb948c089b25ec7106fadd9f3efde0"),
 ("registry-windows-msvc-053","windows_x86_64_msvc","0.53.1",837950,"d6bbff5f0aada427a1e5a6da5f1f98158182f26556f345ac9e04d36d0ebed650","windows.0.53.0.lib",5221340,"34b8a86432177dc82c1fe0d34a941502e27a3b3f36bd7e54d6b96a70530bb285"),
)
INDEX="index.crates.io-1949cf8c6b5b557f"
LOCK="4417a2b850fec4fea659715cbe6a492040fde86a2d882fb7d459cb4b383f9a9f"
ROLES=ROOT_ROLES+tuple(a[0] for a in REGISTRY)+("REGISTRY_OTHER","OTHER","MALFORMED")
HELD=("HELD_EXACT","HELD_CASE_ONLY","HOLD_REFUSED","NOT_OPENED")
def need(ok):
    if not ok:raise ValueError("exact search diagnostic refused")
def sha(b):return hashlib.sha256(b).hexdigest()
def expected_registry(cargo_home,graph):
    need(graph.get("cargoLockSha256")==LOCK and type(graph.get("packages")) is list)
    home=W(cargo_home);need(home.is_absolute() and str(home)==cargo_home)
    material={}
    for role,name,version,archive_bytes,archive_sha,leaf,lib_bytes,lib_sha in REGISTRY:
        matches=[x for x in graph["packages"] if x.get("name")==name and x.get("version")==version]
        need(len(matches)==1 and matches[0].get("scope")=="normal" and matches[0].get("sourceArchiveVerified") is True and matches[0].get("sourceArchiveSha256")==archive_sha and matches[0].get("source")=="registry+https://github.com/rust-lang/crates.io-index")
        key=name+"-"+version;root=home/"registry"/"src"/INDEX/key/"lib"
        material[role]={"root":str(root),"archive":str(home/"registry"/"cache"/INDEX/(key+".crate")),"library":str(root/leaf),"archiveMeta":{"bytes":archive_bytes,"sha256":archive_sha},"libraryMeta":{"bytes":lib_bytes,"sha256":lib_sha}}
    return material

def lexical_rows(args,roots,cwd,cargo_home,material,path):
    need(type(args) is list and 0<len(args)<=16000 and set(roots)<=set(ROOT_ROLES)-{"cwd"} and type(cwd) is str)
    base={*roots.values(),cwd};placed={r:path(n) for r,n in roots.items()};cwdpath=path(cwd)
    extras={r:path(m["root"]) for r,m in material.items()};registry=path(cargo_home)/"registry"/"src"
    rows=[];known={}
    for i,a in enumerate(args):
        prefix,colon,n=a.partition(":")
        if not prefix.isascii() or prefix.upper()!="/LIBPATH":continue
        need(len(rows)<MAX_ROWS)
        raw=n.encode("utf-8","surrogatepass");need(len(raw)<=32760)
        row={"ordinal":i,"utf8Length":len(raw),"operandSha256":sha(raw),"lexicalCanonical":False,"exactBase":False,"currentRootCount":0,"currentAccepted":False,"role":"MALFORMED","physical":"NOT_OPENED"}
        try:q=path(n) if colon else None
        except ValueError:q=None
        if q is not None:
            row["lexicalCanonical"]=str(q)==n
            matches=[r for r,v in placed.items() if q.is_relative_to(v)]
            row["currentRootCount"]=len(matches);row["exactBase"]=n in base
            row["currentAccepted"]=row["lexicalCanonical"] and (row["exactBase"] or len(matches)==1)
            extra=[r for r,v in extras.items() if q==v]
            row["role"]=("cwd" if q==cwdpath else matches[0] if len(matches)==1 else extra[0] if len(extra)==1 else "REGISTRY_OTHER" if q.is_relative_to(registry) else "OTHER")
            # Unknown, aliases and ambiguous paths are not opened. Case-only
            # matching expected directory is separately observable, not admitted.
            if row["lexicalCanonical"] and row["role"] in ROOT_ROLES+tuple(v[0] for v in REGISTRY):known[i]=n
        rows.append(row)
    return rows,known

def direct_profile(args,roots,materials,path,leaf):
    # Lexical operand categories only: no file selection/consumption claims.
    counts=dict.fromkeys(tuple(r for r in ROOT_ROLES if r!="cwd")+tuple(v[0] for v in REGISTRY)+("OTHER",),0)
    default_bare=other_bare=suppression=0
    for a in args:
        prefix,colon,value=a.partition(":")
        if prefix.startswith("/"):
            if not prefix.isascii():continue
            option=prefix.upper()
            if option=="/NODEFAULTLIB":suppression+=1;continue
            if option not in ("/DEF","/DEFAULTLIB","/WHOLEARCHIVE") or not colon:continue
            if option=="/DEFAULTLIB" and (value=="msvcrt" or leaf.fullmatch(value)):default_bare+=1;continue
            n=value
        elif a.startswith("-"):continue
        else:n=a
        if leaf.fullmatch(n):other_bare+=1;continue
        try:q=path(n)
        except ValueError:counts["OTHER"]+=1;continue
        roles=[r for r,v in roots.items() if q!=path(v) and q.is_relative_to(path(v))]
        exact=[r for r,v in materials.items() if str(q)==n==v["library"]]
        role=roles[0] if len(roles)==1 and str(q)==n else exact[0] if len(exact)==1 else "OTHER"
        counts[role]+=1
    return {"byRole":counts,"directPathCount":sum(counts.values()),"defaultlibBareOperandCount":default_bare,"otherBareOperandCount":other_bare,"nodefaultlibSuppressionCount":suppression}

def held_meta(h):
    if h is None:return None
    m=h["meta"];i=h["identity"];need(type(i) is tuple and len(i)==6 and all(type(x) is int and x>=0 for x in i) and i[3]==m["bytes"])
    return {**m,"identitySha256":sha(json.dumps(list(i),separators=(",",":")).encode("ascii"))}
def matches(m,expected):return m is not None and {k:m[k] for k in ("bytes","sha256")}==expected

def observe(args,roots,cwd,cargo_home,graph,path,search,env,hold_dirs,hold_file,present,default_meta,leaf_pattern):
    materials=expected_registry(cargo_home,graph)
    rows,names=lexical_rows(args,roots,cwd,cargo_home,materials,path)
    expected_bases=set(roots.values())|{cwd};all_names=expected_bases|set(names.values())
    # Native callbacks only receive known lexical candidates or exact roots.
    with hold_dirs(all_names) as dirs:
        need(set(dirs)<=all_names)
        for row in rows:
            n=names.get(row["ordinal"])
            if n is not None:row["physical"]=dirs.get(n,{}).get("status","HOLD_REFUSED")
        usable={n:v for n,v in dirs.items() if v.get("status") in ("HELD_EXACT","HELD_CASE_ONLY")}
        distinct={v["canonical"] for v in usable.values()}
        coverage=all(n in usable for n in all_names) and len(names)==len(rows)
        archive_rows=[];aug=dict(roots)
        for role,material in materials.items():
            selected=[x for x in rows if x["role"]==role]
            a={"role":role,"occurrences":len(selected),"sourceArchiveMatched":False,"extractedLibraryMatched":False,"archiveObserved":None,"libraryObserved":None}
            if selected and all(x["physical"] in ("HELD_EXACT","HELD_CASE_ONLY") for x in selected):
                # No arbitrary source directory or archive member read. Exact
                # known archive and extracted library bytes only.
                with hold_file(material["archive"],material["archiveMeta"]["bytes"]) as h:
                    a["archiveObserved"]=held_meta(h);a["sourceArchiveMatched"]=matches(a["archiveObserved"],material["archiveMeta"])
                with hold_file(material["library"],material["libraryMeta"]["bytes"]) as h:
                    a["libraryObserved"]=held_meta(h);a["extractedLibraryMatched"]=matches(a["libraryObserved"],material["libraryMeta"])
                if a["sourceArchiveMatched"] and a["extractedLibraryMatched"]:aug[role]=material["root"]
            archive_rows.append(a)
        def check(candidate):
            try:search(args,args,env,cwd,candidate,path);return True
            except ValueError:return False
        old=check(roots);hyp=check(aug)
        crt={"exactObservedTokenCount":sum(a.partition(":")[0].isascii() and a.partition(":")[0].upper()=="/DEFAULTLIB" and a.partition(":")[2]=="msvcrt" for a in args),"candidateDirectoryCount":len(distinct),"leafChecks":0,"competingObjects":0,"expectedPresent":False,"expectedBytesMatched":False,"expectedObserved":None,"coverageComplete":coverage,"probeErrors":0}
        wanted=str(path(roots["msvc-lib"])/"msvcrt.lib")
        for d in sorted(distinct):
            for leaf in ("msvcrt","msvcrt.lib"):
                n=str(path(d)/leaf);exists=present(n);need(exists is None or type(exists) is bool);crt["leafChecks"]+=1
                if exists is None:crt["probeErrors"]+=1;crt["coverageComplete"]=False;continue
                if n==wanted:crt["expectedPresent"]=exists
                elif exists:crt["competingObjects"]+=1
        if crt["expectedPresent"]:
            with hold_file(wanted,default_meta["bytes"]) as h:
                crt["expectedObserved"]=held_meta(h);crt["expectedBytesMatched"]=matches(crt["expectedObserved"],default_meta)
        result={"schema":1,"argumentCount":len(args),"rows":rows,"currentSearchPassed":old,"hypotheticalKnownRegistrySearchPassed":hyp,"physicalCoverageComplete":coverage,"registryMaterials":archive_rows,"crt":crt,"directScope":direct_profile(args,roots,materials,path,leaf_pattern),"actualProductAdmission":False,"productRootLinkInvoked":False}
    validate(result);return result

def valid_observed(row,cap):
    return row is None or (type(row) is dict and set(row)=={"bytes","sha256","identitySha256"} and type(row["bytes"]) is int and 0<row["bytes"]<=cap and all(type(row[k]) is str and re.fullmatch(r"[0-9a-f]{64}",row[k]) is not None for k in ("sha256","identitySha256")))
def validate(row):
    need(type(row) is dict and set(row)=={"schema","argumentCount","rows","currentSearchPassed","hypotheticalKnownRegistrySearchPassed","physicalCoverageComplete","registryMaterials","crt","directScope","actualProductAdmission","productRootLinkInvoked"} and type(row["schema"]) is int and row["schema"]==1 and row["actualProductAdmission"] is row["productRootLinkInvoked"] is False)
    n=row["argumentCount"];rows=row["rows"];need(type(n) is int and 0<n<=16000 and type(rows) is list and len(rows)<=min(MAX_ROWS,n))
    previous=-1;counts=dict.fromkeys(ROLES,0)
    for x in rows:
        need(type(x) is dict and set(x)=={"ordinal","utf8Length","operandSha256","lexicalCanonical","exactBase","currentRootCount","currentAccepted","role","physical"} and type(x["ordinal"]) is int and previous<x["ordinal"]<n and type(x["utf8Length"]) is int and 0<=x["utf8Length"]<=32760 and type(x["operandSha256"]) is str and re.fullmatch(r"[0-9a-f]{64}",x["operandSha256"]) is not None)
        need(all(type(x[k]) is bool for k in ("lexicalCanonical","exactBase","currentAccepted")) and type(x["currentRootCount"]) is int and 0<=x["currentRootCount"]<=7 and x["role"] in ROLES and x["physical"] in HELD and x["currentAccepted"] is (x["lexicalCanonical"] and (x["exactBase"] or x["currentRootCount"]==1)))
        if x["currentAccepted"]:need(x["role"] in ROOT_ROLES)
        need(x["physical"]=="NOT_OPENED" if x["role"] in ("REGISTRY_OTHER","OTHER","MALFORMED") or not x["lexicalCanonical"] else x["physical"]!="NOT_OPENED")
        counts[x["role"]]+=1;previous=x["ordinal"]
    need(all(type(row[k]) is bool for k in ("currentSearchPassed","hypotheticalKnownRegistrySearchPassed","physicalCoverageComplete")))
    if row["currentSearchPassed"]:need(all(x["currentAccepted"] for x in rows))
    if row["physicalCoverageComplete"]:need(all(x["physical"] in ("HELD_EXACT","HELD_CASE_ONLY") for x in rows))
    mats=row["registryMaterials"];need(type(mats) is list and len(mats)==2)
    for x,v in zip(mats,REGISTRY):
        need(type(x) is dict and set(x)=={"role","occurrences","sourceArchiveMatched","extractedLibraryMatched","archiveObserved","libraryObserved"} and x["role"]==v[0] and type(x["occurrences"]) is int and x["occurrences"]==counts[x["role"]] and all(type(x[k]) is bool for k in ("sourceArchiveMatched","extractedLibraryMatched")))
        for obs,flag,n,h in (("archiveObserved","sourceArchiveMatched",v[3],v[4]),("libraryObserved","extractedLibraryMatched",v[6],v[7])):
            observed=x[obs];need(valid_observed(observed,n) and x[flag] is matches(observed,{"bytes":n,"sha256":h}))
        if not x["occurrences"]:need(x["archiveObserved"] is x["libraryObserved"] is None and x["sourceArchiveMatched"] is x["extractedLibraryMatched"] is False)
    if row["hypotheticalKnownRegistrySearchPassed"]:
        qualified={x["role"] for x in mats if x["sourceArchiveMatched"] and x["extractedLibraryMatched"]}
        need(all(x["currentAccepted"] or x["role"] in qualified and x["lexicalCanonical"] and x["physical"] in ("HELD_EXACT","HELD_CASE_ONLY") for x in rows))
    c=row["crt"];need(type(c) is dict and set(c)=={"exactObservedTokenCount","candidateDirectoryCount","leafChecks","competingObjects","expectedPresent","expectedBytesMatched","expectedObserved","coverageComplete","probeErrors"} and all(type(c[k]) is int for k in ("exactObservedTokenCount","candidateDirectoryCount","leafChecks","competingObjects","probeErrors")) and 0<=c["exactObservedTokenCount"]<=n and all(type(c[k]) is bool for k in ("expectedPresent","expectedBytesMatched","coverageComplete")) and 0<=c["candidateDirectoryCount"]<=MAX_ROWS+len(ROOT_ROLES) and c["leafChecks"]==2*c["candidateDirectoryCount"] and 0<=c["competingObjects"]+c["probeErrors"]+int(c["expectedPresent"])<=c["leafChecks"] and c["competingObjects"]>=0 and c["probeErrors"]>=0 and all(type(c[k]) is bool for k in ("expectedPresent","expectedBytesMatched","coverageComplete")) and (not c["expectedBytesMatched"] or c["expectedPresent"]) and c["coverageComplete"] is (row["physicalCoverageComplete"] and c["probeErrors"]==0))
    need(valid_observed(c["expectedObserved"],8163522) and (c["expectedPresent"] or c["expectedObserved"] is None) and c["expectedBytesMatched"] is matches(c["expectedObserved"],{"bytes":8163522,"sha256":"e61d5927b64d5448675b403b3cb43c33ae737237408cc18a8944da3d27b8acdb"}))
    d=row["directScope"];allowed=set(ROOT_ROLES)-{"cwd"}|{v[0] for v in REGISTRY}|{"OTHER"}
    operands=("directPathCount","defaultlibBareOperandCount","otherBareOperandCount","nodefaultlibSuppressionCount")
    need(type(d) is dict and set(d)=={"byRole",*operands} and type(d["byRole"]) is dict and set(d["byRole"])==allowed and all(type(v) is int and 0<=v<=n for v in d["byRole"].values()) and all(type(d[k]) is int and 0<=d[k]<=n for k in operands) and sum(d["byRole"].values())==d["directPathCount"] and sum(d[k] for k in operands)<=n)
    return True
