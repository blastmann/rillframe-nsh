"""Current direct root MAP member evidence only; no Loaded/rights claim."""
import hashlib,re,struct,json,runpy
from contextlib import ExitStack
from pathlib import Path
MAX_MAP=64<<20
MAX_ARCHIVE=16<<20
GUARD="nsh_platform_windows_cxx_guard"
SYMBOL="__CxxFrameHandler4"
IMPORT="__imp___CxxFrameHandler4"
DLL="vcruntime140_1.dll"
TINY_SHA="8a0dfc04db938eb3507e0338acc396d53fc352f53021eb0a9a14cb733effea11"
VC_SHA="54707f836c459a6bab635ca0f91f46f25bab88559b40c6d69ed36c7a1563481b"
VC_SIZE=269956
HEX=re.compile(r"[0-9a-f]{64}\Z")
ROW=re.compile(rb"^[ \t]*([0-9a-fA-F]{4}):([0-9a-fA-F]{8})[ \t]+([^ \t]+)[ \t]+([0-9a-fA-F]{8,16})[ \t]+(?:(?:f|i)[ \t]+){0,2}([^ \t]+)[ \t]*$")
ADDR=re.compile(rb"^[ \t]*[0-9a-fA-F]{4}:[0-9a-fA-F]{8}[ \t]+")
ORIGIN=re.compile(rb"([A-Za-z0-9_.-]{1,180}):([A-Za-z0-9_.-]{1,200})\Z")
def need(ok,why="map member proof"):
    if not ok:raise ValueError(why)
def sha(b):return hashlib.sha256(b).hexdigest()
def meta(b):return {"sha256":sha(b),"bytes":len(b)}
def canonical(d):return json.dumps(d,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")+b"\n"
def historical(raw):
    need(type(raw) is bytes and sha(raw)==TINY_SHA,"exact actual tiny MAP grammar receipt")
    d=json.loads(raw);o=d["observations"];need(d["runId"]==52803889349 and d["recipeHeadSha"]=="d6d47aafee55c589f30e4ce677e5e758b712befd" and d["status"]=="ACTUAL_FORMAT_OBSERVED_REVIEW_REQUIRED" and d["failedStage"] is None)
    rows=[x["shape"].lower() for x in o["mapShape"]["lineFormats"]]
    need(any("nsh_cxx_guard" in x and "fixture_guard:#-cxx_guard.o" in x for x in rows) and any("__cxxframehandler4" in x and "vcruntime:vcruntime140_1.dll" in x for x in rows) and any("__imp___cxxframehandler4" in x and "vcruntime:vcruntime140_1.dll" in x for x in rows))
    need(o["verboseShape"]["recognizedVerbCounts"]=={"Found":0,"Loaded":0,"Referenced":0,"Searching":11} and o["existingParserFh4CausalRows"]==0 and o["existingParserMatchedKnownArchive"] is False and all(o["fh4"][k] is True for k in ("archiveMemberObserved","archiveUndefinedFh4","finalDumpbinFh4","objectUndefinedFh4")))
    return True
def locate_critical(expanded,env,cwd,target,linker,canonical_path):
    # Exactly two known leaf names, never recursively enumerate or guess
    # source directories. Every spelling from actual arguments/search roots
    # must be unique and canonical; no search-order assumption.
    names=(GUARD+".lib","vcruntime.lib");vc=linker.parents[3]/"lib/x64"
    dirs=[cwd];direct={n:[] for n in names}
    def literal_path(value):
        need(not any(x in (".","..") for x in re.split(r"[/\\]",value)),"critical raw dot path alias")
        return Path(value)
    need(len(expanded)<=65536)
    def critical_operand(value):
        p=Path(value)
        if p.name.casefold() not in direct:return
        p=literal_path(value)
        if p.is_absolute():direct[p.name.casefold()].append(p)
        else:need(str(p)==p.name and value==p.name,"unsupported relative critical archive operand")
    for a in expanded:
        if a.upper().startswith(("/LIBPATH:","-LIBPATH:")):dirs.append(literal_path(a[9:]))
        elif a.upper().startswith(("/DEFAULTLIB:","-DEFAULTLIB:","/WHOLEARCHIVE:","-WHOLEARCHIVE:","/NODEFAULTLIB:","-NODEFAULTLIB:")):
            critical_operand(a.split(":",1)[1])
        elif not a.startswith(("/", "-")) or Path(a).is_absolute():critical_operand(a)
    vals=[v for k,v in env.items() if k.casefold()=="lib"];need(len(vals)<=1)
    if vals:dirs.extend(literal_path(x) for x in vals[0].split(";") if x)
    need(len(dirs)<=256 and all(p.is_absolute() for p in dirs),"critical search root")
    result={}
    for n in names:
        hits=set()
        for p in [*direct[n],*(d/n for d in dirs)]:
            try:p.lstat()
            except FileNotFoundError:
                need(p not in direct[n],"explicit critical archive absent");continue
            need(p.is_file() and canonical_path(p)==p,"critical archive alias")
            hits.add(p)
        need(len(hits)==1,"critical archive missing or ambiguous")
        found=next(iter(hits))
        need((n=="vcruntime.lib" and found==vc/n) or (n!= "vcruntime.lib" and found.is_relative_to(target)),"critical archive outside exact root")
        result[n]=found
    return result
def parse_map(raw,guard_stem=GUARD):
    need(type(raw) is bytes and 0<len(raw)<=MAX_MAP)
    section=None;public=False;rows=0;unknown=0;origin_rows=0;other=0;critical={};origins=set()
    for ln in raw.splitlines():
        need(len(ln)<=8192)
        if b"Publics by Value" in ln and b"Lib:Object" in ln:need(not public);section="public";public=True;continue
        if b"Static symbols" in ln:section="static";continue
        if section is None or not ADDR.match(ln):continue
        rows+=1;need(rows<=1_000_000)
        m=ROW.fullmatch(ln)
        if m is None:unknown+=1;continue
        symbol,origin=m[3],m[5];match=ORIGIN.fullmatch(origin)
        if match:
            origin_rows+=1
            stem=match[1].decode("ascii").casefold();member=match[2].decode("ascii")
            origins.add((stem,member.casefold()));need(len(origins)<=131072)
        else:other+=1
        # Exact public names only; do not use substring or static aliases.
        if section=="public" and symbol in (b"nsh_cxx_guard",SYMBOL.encode(),IMPORT.encode()):
            name=symbol.decode("ascii");need(name not in critical and match is not None,"critical map row duplicate/missing origin")
            if name=="nsh_cxx_guard":need(stem==guard_stem and re.fullmatch(r"[0-9a-f]{16}-cxx_guard\.o",member),"guard exact map member")
            else:need(stem=="vcruntime" and member.casefold()==DLL,"FH4 exact map archive/member")
            critical[name]={"stem":stem,"member":member,"rowSha256":sha(ln),"rvaPlusBase":int(m[4],16)}
    need(public and rows>0 and set(critical)=={"nsh_cxx_guard",SYMBOL,IMPORT},"critical MAP public rows absent")
    return {"map":meta(raw),"addressRows":rows,"unparsedRows":unknown,"archiveOriginRows":origin_rows,"otherRows":other,"uniqueArchiveMemberOrigins":len(origins),"critical":critical}
def archive_members(raw):
    need(type(raw) is bytes and 8<len(raw)<=MAX_ARCHIVE and raw.startswith(b"!<arch>\n"))
    pos=8;members={};names={};long=None
    while pos<len(raw):
        need(len(members)<10000 and pos+60<=len(raw) and raw[pos+58:pos+60]==b"`\n")
        field=raw[pos+48:pos+58].strip();need(field.isdigit());n=int(field);end=pos+60+n;nxt=end+(n&1)
        need(end<=len(raw) and nxt<=len(raw) and (not n%2 or raw[end:nxt] in (b"\0",b"\n")))
        token=raw[pos:pos+16].strip();b=raw[pos+60:end];members[pos]=b;names[pos]=token
        if token==b"//":need(long is None);long=b
        pos=nxt
    need(pos==len(raw))
    resolved={}
    for at,token in names.items():
        if token in (b"/",b"//",b"/SYM64/"):continue
        if token.startswith(b"/"):
            need(token[1:].isdigit() and long is not None);i=int(token[1:]);need(0<=i<len(long) and (i==0 or long[i-1] in (0,10)))
            ends=[v for v in (long.find(b"\0",i),long.find(b"/\n",i)) if v>=0];need(ends);name=long[i:min(ends)]
        else:name=token.rstrip(b"/")
        need(name and b"\0" not in name);resolved[at]=name
    return members,names,resolved
def guard_member(raw,name):
    m,_,names=archive_members(raw)
    # A literal member may carry an original absolute object filename in
    # its COFF longname table; only its leaf is observed and unique.
    hits=[i for i,n in names.items() if n.replace(b"\\",b"/").rsplit(b"/",1)[-1].decode("ascii").casefold()==name.casefold()]
    need(len(hits)==1,"guard map archive member not unique");b=m[hits[0]]
    need(len(b)>=20 and (b[:2]==b"\x64\x86" or b[:4]==b"\0\0\xff\xff" and len(b)>=56 and b[6:8]==b"\x64\x86"))
    return meta(b)
def fh4_member(raw):
    m,names,resolved=archive_members(raw);keys=list(names);need(len(keys)>=3 and names[keys[0]]==names[keys[1]]==b"/")
    a=m[keys[0]];b=m[keys[1]];need(len(a)>=4 and len(b)>=8)
    n=struct.unpack_from(">I",a)[0];need(0<n<=65535 and 4+4*n<len(a));o1=struct.unpack_from(">"+str(n)+"I",a,4);s1=a[4+4*n:].split(b"\0")
    k=struct.unpack_from("<I",b)[0];need(0<k<=10000 and 8+4*k<len(b));o2=struct.unpack_from("<"+str(k)+"I",b,4);n2=struct.unpack_from("<I",b,4+4*k)[0];need(0<n2<=65535 and 8+4*k+2*n2<len(b));idx=struct.unpack_from("<"+str(n2)+"H",b,8+4*k);s2=b[8+4*k+2*n2:].split(b"\0")
    need(len(s1)==n+1 and len(s2)==n2+1 and s1[-1]==s2[-1]==b"" and all(s1[:-1]) and all(s2[:-1]) and set(o1)<=set(resolved) and set(o2)==set(resolved) and len(set(o2))==k and all(1<=i<=k for i in idx))
    found=[]
    for symbol in (SYMBOL.encode(),IMPORT.encode()):
        one=[o1[i] for i,s in enumerate(s1[:-1]) if s==symbol];two=[o2[idx[i]-1] for i,s in enumerate(s2[:-1]) if s==symbol]
        need(len(one)==len(two)==1 and one==two,"FH4 import indexes differ");found.append(one[0])
    need(found[0]==found[1] and resolved[found[0]].lower()==DLL.encode());member=m[found[0]]
    need(len(member)>=20)
    sig1,sig2,ver,machine,_,size,_,flags=struct.unpack_from("<HHHHIIHH",member)
    need((sig1,sig2,ver,machine,flags)==(0,0xffff,0,0x8664,4) and size==len(member)-20 and member[20:].lower()==(SYMBOL+"\0"+DLL+"\0").encode().lower() and member[20:].split(b"\0")[0]==SYMBOL.encode(),"FH4 exact short import member")
    return {**meta(member),"memberOffset":found[0]}
def pe_fh4(raw):
    need(type(raw) is bytes and 256<=len(raw)<=128<<20 and raw[:2]==b"MZ")
    def read(fmt,pos):
        need(0<=pos<=len(raw)-struct.calcsize(fmt));return struct.unpack_from(fmt,raw,pos)
    pe=read("<I",60)[0];need(raw[pe:pe+4]==b"PE\0\0")
    machine,sections,_,_,_,opts,flags=read("<HHIIIHH",pe+4);o=pe+24
    need(machine==0x8664 and 0<sections<=96 and flags&0x2000 and opts>=128 and read("<H",o)[0]==0x20b and read("<I",o+108)[0]>=2)
    base=read("<Q",o+24)[0];parts=[]
    for i in range(sections):
        at=o+opts+40*i
        vsize,rva,size,ptr=read("<IIII",at+8);need(not size or ptr>0 and ptr+size<=len(raw))
        parts.append((rva,max(vsize,size),size,ptr))
    def locate(rva,n):
        hits=[(ptr+rva-a,ptr+size) for a,span,size,ptr in parts if 0<rva and a<=rva and 0<n<=a+span-rva and n<=a+size-rva]
        need(len(hits)==1);return hits[0]
    def name(rva,skip=0):
        at,end=locate(rva,skip+1);v,sep,_=raw[at+skip:min(end,at+skip+256)].partition(b"\0");need(sep and v);return v
    rva,size=read("<II",o+120);need(20<=size<=512*20)
    seen=0;matches=[];ended=False
    for i in range(size//20):
        at,_=locate(rva+20*i,20);fields=read("<IIIII",at)
        if not any(fields):ended=True;break
        original,timestamp,_,name_rva,iat=fields
        if name(name_rva).lower()!=DLL.encode():continue
        seen+=1;need(original and iat and timestamp==0,"exact unbound runtime import")
        for j in range(513):
            t,_=locate(original+8*j,8);value=read("<Q",t)[0];iat_t,_=locate(iat+8*j,8);need(read("<Q",iat_t)[0]==value,"PE unbound IAT differs from INT")
            if not value:break
            need(j<512 and value>>32==0)
            if name(value,2)==SYMBOL.encode():
                locate(iat+8*j,8);matches.append(iat+8*j)
    need(ended and seen==len(matches)==1)
    return {"preferredBase":base,"iatRva":matches[0],"module":DLL,"symbol":SYMBOL}
def observe(raw,guard,vc,dll_raw,log,expanded_sha):
    p=parse_map(raw);member=p["critical"]["nsh_cxx_guard"]["member"]
    need(meta(vc)=={"sha256":VC_SHA,"bytes":VC_SIZE},"held exact reviewed VC archive")
    fh=fh4_member(vc);g=guard_member(guard,member);pe=pe_fh4(dll_raw);need(p["critical"][IMPORT]["rvaPlusBase"]==pe["preferredBase"]+pe["iatRva"],"MAP FH4 import address differs from PE INT/IAT")
    # Never convert the actual zero Loaded rows into causal rows. The map
    # output is a separate, exact held origin/member proof limited to two
    # archives. All other origins remain unresolved in this lane.
    return {"schema":"windows-0111-current-map-member-v1","scope":"EXACT_HELD_GUARD_AND_FH4_MAP_MEMBERS","historicalFixtureSha256":TINY_SHA,**p,"guardArchive":meta(guard),"guardMember":g,"vcArchive":meta(vc),"fh4Member":fh,"rootDll":meta(dll_raw),"peInt":pe,"linkerDiagnostic":log,"expandedArgumentSha256":expanded_sha,"otherArchiveMemberOriginsUnresolved":p["uniqueArchiveMemberOrigins"]-2,"completeLinkedClosureVerified":False,"nativeLoadAuthorized":False,"rightsApproved":False}
def validate_projection(row):
    need(type(row) is dict and set(row)==set("schema scope historicalFixtureSha256 map addressRows unparsedRows archiveOriginRows otherRows uniqueArchiveMemberOrigins critical guardArchive guardMember vcArchive fh4Member rootDll peInt linkerDiagnostic expandedArgumentSha256 otherArchiveMemberOriginsUnresolved completeLinkedClosureVerified nativeLoadAuthorized rightsApproved".split()) and row["schema"]=="windows-0111-current-map-member-v1" and row["scope"]=="EXACT_HELD_GUARD_AND_FH4_MAP_MEMBERS" and row["historicalFixtureSha256"]==TINY_SHA and all(row[k] is False for k in ("completeLinkedClosureVerified","nativeLoadAuthorized","rightsApproved")))
    need(type(row["addressRows"]) is int and 0<row["addressRows"]<=1_000_000 and all(type(row[k]) is int and 0<=row[k]<=row["addressRows"] for k in ("unparsedRows","archiveOriginRows","otherRows","uniqueArchiveMemberOrigins","otherArchiveMemberOriginsUnresolved")) and row["unparsedRows"]+row["archiveOriginRows"]+row["otherRows"]==row["addressRows"] and row["otherArchiveMemberOriginsUnresolved"]==row["uniqueArchiveMemberOrigins"]-2 and row["uniqueArchiveMemberOrigins"]<=row["archiveOriginRows"])
    critical=row["critical"];need(set(critical)=={"nsh_cxx_guard",SYMBOL,IMPORT})
    for key,r in critical.items():
        need(type(r) is dict and set(r)=={"stem","member","rowSha256","rvaPlusBase"} and type(r["rowSha256"]) is str and HEX.fullmatch(r["rowSha256"]) and type(r["rvaPlusBase"]) is int and 0<r["rvaPlusBase"]<1<<64)
        need((r["stem"]==GUARD and re.fullmatch(r"[0-9a-f]{16}-cxx_guard\.o",r["member"])) if key=="nsh_cxx_guard" else (r["stem"]=="vcruntime" and r["member"].casefold()==DLL))
    need(len({v["rowSha256"] for v in critical.values()})==3)
    pe=row["peInt"];need(type(pe) is dict and set(pe)=={"preferredBase","iatRva","module","symbol"} and pe["module"]==DLL and pe["symbol"]==SYMBOL and type(pe["preferredBase"]) is int and 0<pe["preferredBase"]<1<<64 and type(pe["iatRva"]) is int and 0<pe["iatRva"]<1<<32 and critical[IMPORT]["rvaPlusBase"]==pe["preferredBase"]+pe["iatRva"])
    fh=row["fh4Member"];need(type(fh) is dict and set(fh)=={"sha256","bytes","memberOffset"} and type(fh["sha256"]) is str and HEX.fullmatch(fh["sha256"]) and type(fh["bytes"]) is int and 20<fh["bytes"]<=VC_SIZE and type(fh["memberOffset"]) is int and 8<=fh["memberOffset"]<=VC_SIZE-fh["bytes"]-60)
    for key,cap in (("map",MAX_MAP),("rootDll",128<<20),("linkerDiagnostic",MAX_MAP),("guardArchive",MAX_ARCHIVE),("guardMember",MAX_ARCHIVE),("vcArchive",MAX_ARCHIVE)):
        x=row[key];need(type(x) is dict and set(x)=={"sha256","bytes"} and type(x["sha256"]) is str and HEX.fullmatch(x["sha256"]) and type(x["bytes"]) is int and 0<x["bytes"]<=cap)
    need(row["vcArchive"]=={"sha256":VC_SHA,"bytes":VC_SIZE} and type(row["expandedArgumentSha256"]) is str and HEX.fullmatch(row["expandedArgumentSha256"]))
    return row
def bind(row,receipt,dump_raw,map_raw,dll_raw,vc_raw):
    validate_projection(row)
    direct=receipt["directRootLink"];tool=receipt["toolchainObservation"];guard=tool["guard"]
    replay=parse_map(map_raw);need(all(row[k]==v for k,v in replay.items()) and row["rootDll"]==meta(dll_raw) and row["peInt"]==pe_fh4(dll_raw),"actual raw MAP and PE replay differs")
    need(meta(vc_raw)=={"sha256":VC_SHA,"bytes":VC_SIZE} and row["fh4Member"]==fh4_member(vc_raw),"exact held VC member replay differs")
    need(row["map"]==direct["map"] and row["rootDll"]==direct["rootDll"] and row["linkerDiagnostic"]==direct["linkerDiagnostic"] and row["expandedArgumentSha256"]==direct["expandedArgumentSha256"])
    need(row["critical"]["nsh_cxx_guard"]["member"]==guard["archiveMemberName"] and row["guardArchive"]=={"sha256":guard["archive"]["sha256"],"bytes":guard["archive"]["size"]} and row["guardMember"]=={"sha256":guard["object"]["sha256"],"bytes":guard["object"]["size"]} and row["vcArchive"]=={"sha256":VC_SHA,"bytes":VC_SIZE})
    need(all(tool[k] is True for k in ("actualLinkerInvocationObserved","archiveMemberObserved","objectUndefinedFh4","archiveUndefinedFh4","finalDumpbinFh4","peIntFh4")))
    need(receipt["dllSha256"]==row["rootDll"]["sha256"] and receipt["runtimeObservation"]["module"].casefold()==DLL and SYMBOL in receipt["runtimeObservation"]["symbols"] and sha(dump_raw)==tool["dumpbinImportsSha256"])
    # Exact dumpbin import section, never token anywhere else in output.
    module=None;found=0
    for ln in dump_raw.splitlines():
        s=ln.strip()
        if re.fullmatch(rb"[A-Za-z0-9_.-]+\.dll",s,re.I):module=s.decode("ascii").casefold()
        if re.fullmatch(rb"[0-9A-Fa-f]+[ \t]+__CxxFrameHandler4",s):need(module==DLL);found+=1
    need(found==1,"FH4 exact dumpbin module/symbol absent")
    linked=receipt.get("linkedMaterialObservation",{}).get("receipt")
    need(type(linked) is dict and all(type(linked[k]) is int and linked[k]>=0 for k in ("loadedRows","unparsedLoadedRows")) and type(linked["truncated"]) is bool and type(tool["verboseCausalRows"]) is int and tool["verboseCausalRows"]>=0)
    return {"schema":1,"status":"CURRENT_HELD_MAP_MEMBERS_AND_PE_INT_DUMPBIN","recipeHead":receipt["recipeHeadSha"],"recipeTree":receipt["recipeTree"],"runId":receipt["runId"],"producerReceiptSha256":sha(canonical(receipt)),"directLinkSha256":sha(canonical(direct)),"linkedObservationSha256":sha(canonical(linked)),"legacyLoadedRows":linked["loadedRows"],"legacyUnparsedLoadedRows":linked["unparsedLoadedRows"],"legacyTruncated":linked["truncated"],"legacyVerboseCausalRows":tool["verboseCausalRows"],"mapMemberProof":row,"dumpbinImportsSha256":sha(dump_raw),"peIntModule":DLL,"peIntSymbol":SYMBOL,"completeLinkedClosureVerified":False,"nativeLoadAuthorized":False,"rightsApproved":False}

def resolved_blockers(common,evidence):
    # The actual parent raw validator above is the only producer of this
    # current proof. The child uses its held exact plan and exact same-run
    # canonical receipt/graph/direct-link identity. No product/rights claim.
    need(type(evidence) is dict and set(evidence)==set("schema status recipeHead recipeTree runId producerReceiptSha256 directLinkSha256 linkedObservationSha256 legacyLoadedRows legacyUnparsedLoadedRows legacyTruncated legacyVerboseCausalRows mapMemberProof dumpbinImportsSha256 peIntModule peIntSymbol completeLinkedClosureVerified nativeLoadAuthorized rightsApproved".split()) and type(evidence["schema"]) is int and evidence["schema"]==1 and evidence["status"]=="CURRENT_HELD_MAP_MEMBERS_AND_PE_INT_DUMPBIN")
    need(all(evidence[k]==common[k] for k in ("recipeHead","recipeTree","runId","producerReceiptSha256")) and evidence["directLinkSha256"]==common["proofDigests"]["directLink"] and evidence["linkedObservationSha256"]==common["proofDigests"]["linkedObservation"] and evidence["peIntModule"]==DLL and evidence["peIntSymbol"]==SYMBOL and all(evidence[k] is False for k in ("completeLinkedClosureVerified","nativeLoadAuthorized","rightsApproved")))
    need(all(type(evidence[k]) is str and HEX.fullmatch(evidence[k]) for k in ("producerReceiptSha256","directLinkSha256","linkedObservationSha256","dumpbinImportsSha256")))
    need(all(type(evidence[k]) is int and 0<=evidence[k]<=1_000_000 for k in ("legacyLoadedRows","legacyUnparsedLoadedRows","legacyVerboseCausalRows")) and evidence["legacyUnparsedLoadedRows"]<=evidence["legacyLoadedRows"] and type(evidence["legacyTruncated"]) is bool)
    row=validate_projection(evidence["mapMemberProof"]);need(row["rootDll"]==common["dll"])
    old=common["nativeAdmissionBlockers"];resolved=[]
    if "DIRECT_FH4_CAUSAL_PROOF" in old and evidence["legacyVerboseCausalRows"]==0:resolved.append("DIRECT_FH4_CAUSAL_PROOF")
    if "LINKED_MATERIAL_OBSERVATION" in old and evidence["legacyLoadedRows"]==evidence["legacyUnparsedLoadedRows"]==0 and evidence["legacyTruncated"] is False:resolved.append("LINKED_MATERIAL_OBSERVATION")
    return resolved

def bind_current_work(work,receipt,expected_link=None):
    # Same owned hosted run, used both before source-only fixtures and by
    # the subsequent foreign step. The original exact locator stdout is
    # retained locally; rederive the canonical toolset path and re-hold its
    # exact observed link executable without another tool invocation.
    here=Path(__file__).resolve().parent;F=runpy.run_path(str(here/"windows-0111-final-link-proof.py"));work=F["canonical"](work)
    api=F["api_scope"]();pre=receipt["toolchainPreflight"];version=pre["toolsetVersion"];need(re.fullmatch(r"[0-9]+(?:\.[0-9]+){2,3}",version))
    where=F["canonical"](work/"vswhere.txt")
    with ExitStack() as held:
        held.enter_context(F["held_parents"](api,[where]));w=held.enter_context(F["held_identity"](api,where,limit=1<<20))
        lines=b"".join(w["chunks"]()).decode("utf-8-sig").strip().splitlines();need(len(lines)==1)
        vs=F["canonical"](Path(lines[0]));link=F["canonical"](vs/"VC/Tools/MSVC"/version/"bin/Hostx64/x64/link.exe")
        need(expected_link is None or link==expected_link,"current linker locator replay differs")
        vc=F["canonical"](link.parents[3]/"lib/x64/vcruntime.lib")
        paths=(work/"final-link-proxy/map-member-proof.json",work/"final-dll-imports.txt",work/"desktop-link.map",work/"cargo"/"x86_64-pc-windows-msvc"/"release/nsh_platform_windows.dll",vc,link)
        held.enter_context(F["held_parents"](api,paths))
        data=[]
        for path,cap in zip(paths,(64<<10,8<<20,MAX_MAP,128<<20,MAX_ARCHIVE,64<<20)):
            h=held.enter_context(F["held_identity"](api,path,limit=cap))
            if path==link:
                need(h["meta"]=={"sha256":pre["tools"]["link.exe"]["sha256"],"bytes":pre["tools"]["link.exe"]["size"]},"exact current linker rehold differs")
            else:data.append(b"".join(h["chunks"]()))
        raw,dump,mapped,dll,vc_raw=data;doc=json.loads(raw);need(raw==canonical(doc),"current MAP proof canonical sidecar")
        return bind(doc,receipt,dump,mapped,dll,vc_raw)
