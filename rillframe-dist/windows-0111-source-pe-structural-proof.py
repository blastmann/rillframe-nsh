"""Bounded static unbound PE32+ import-thunk evidence only; no native loader."""
import hashlib,json,re,struct
MAX_PE=256<<20
MAX_DESCRIPTORS=512
MAX_THUNKS_PER_DESCRIPTOR=4096
MAX_THUNKS_TOTAL=32768
MAX_SYMBOL_BYTES=512
ALIASES={"kernel32.dll":{"KERNEL32.dll","kernel32.dll"},"advapi32.dll":{"ADVAPI32.dll","advapi32.dll"}}
CANDIDATES={"oleacc.dll","propsys.dll","api-ms-win-crt-locale-l1-1-0.dll"}
REASONS={"PE_BOUND","PE_HEADER","PE_SECTION","PE_RVA","DESCRIPTOR_COUNT","DESCRIPTOR_MISMATCH","DESCRIPTOR_TERMINATION","MODULE_NAME","BOUND_OR_FORWARDER","THUNK_POINTER","THUNK_INCOMPLETE","THUNK_DIFFER","THUNK_ORDINAL","THUNK_NAME","THUNK_CAP","THUNK_EMPTY","THUNK_RANGE","TABLE_OVERLAP","NAME_OVERLAP","ALIAS_GROUP","EVIDENCE_CAP","IAT_DIRECTORY","IAT_PADDING"}
def need(ok,why):
    if not ok:raise ValueError(why)
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")+b"\n"
def disjoint(spans,reason):
    # Check virtual and physical ranges independently; no table slot alias.
    for axis in (0,2):
        a=sorted(spans,key=lambda p:(p[axis],p[axis+1]))
        need(all(x[axis+1]<=y[axis] for x,y in zip(a,a[1:])),reason)
def observe(raw,diagnostic):
    report={"schema":1,"scope":"STATIC_SOURCE_TEST_PE_UNBOUND_THUNKS_ONLY","status":"NONPASS","failureReason":None,"descriptorCount":None,"totalThunks":None,"tablesDisjoint":False,"namesDisjointFromTables":False,"iatDirectory":None,"aliasGroups":[],"candidateNames":[],"rows":[],"duplicateAcceptanceAuthorized":False,"moduleTrustAuthorized":False,"nativeLoadAuthorized":False}
    try:_observe(raw,diagnostic,report)
    except (ValueError,TypeError,KeyError,UnicodeError,struct.error,OverflowError) as e:
        report["failureReason"]=e.args[0] if len(e.args)==1 and type(e.args[0]) is str and e.args[0] in REASONS else "UNCLASSIFIED_STRUCTURE"
    if len(canonical(report))>48<<10:
        rows=report["rows"];report["rows"]=[];report["status"]="NONPASS";report["failureReason"]="EVIDENCE_CAP";report["omittedRowCount"]=len(rows);report["omittedRowsSha256"]=sha(canonical(rows))
    return report
def _observe(raw,diag,report):
    need(type(raw) is bytes and 256<=len(raw)<=MAX_PE,"PE_BOUND")
    def rd(fmt,o,why="PE_BOUND"):
        need(type(o) is int and 0<=o<=len(raw)-struct.calcsize(fmt),why);return struct.unpack_from(fmt,raw,o)
    need(raw[:2]==b"MZ","PE_HEADER");pe=rd("<I",0x3c)[0];need(raw[pe:pe+4]==b"PE\0\0","PE_HEADER")
    machine,nsect,_,_,_,opt_size,flags=rd("<HHIIIHH",pe+4);opt=pe+24
    need(machine==0x8664 and not flags&0x2000 and 1<=nsect<=96 and opt_size>=112+14*8 and rd("<H",opt)[0]==0x20b and rd("<I",opt+108)[0]>=14,"PE_HEADER")
    sections=[]
    for i in range(nsect):
        vs,rva,ps,off=rd("<IIII",opt+opt_size+i*40+8)
        need(not ps or 0<off<=len(raw)-ps,"PE_SECTION");sections.append((rva,max(vs,ps),off,ps))
    def location(addr,n):
        need(type(addr) is int and type(n) is int and 0<addr and 0<n and addr+n<=2**32,"PE_RVA")
        hits=[off+addr-rva for rva,span,off,ps in sections if rva<=addr and addr+n<=rva+span and addr+n-rva<=ps]
        need(len(hits)==1 and 0<=hits[0]<=len(raw)-n,"PE_RVA");return hits[0]
    def span(addr,n):o=location(addr,n);return (addr,addr+n,o,o+n)
    def at(fmt,addr):return rd(fmt,location(addr,struct.calcsize(fmt)))
    irva,isize=rd("<II",opt+120);need(rd("<II",opt+112+13*8)==(0,0) and 20<=isize<=20*MAX_DESCRIPTORS,"DESCRIPTOR_COUNT")
    declared_rva,declared_size=rd("<II",opt+112+12*8)
    need(declared_rva>0 and declared_rva%8==0 and 8<=declared_size<=(MAX_THUNKS_TOTAL+MAX_DESCRIPTORS)*8 and declared_size%8==0,"IAT_DIRECTORY")
    declared=span(declared_rva,declared_size)
    rows=diag.get("rows") if type(diag) is dict else None
    need(type(rows) is list and 1<=len(rows)<MAX_DESCRIPTORS and diag.get("terminated") is True and 20*(len(rows)+1)<=isize,"DESCRIPTOR_COUNT")
    descriptor_span=span(irva,20*(len(rows)+1));tables=[descriptor_span];iat_spans=[];name_ranges=[];module_variants={};candidates=[];total=0
    def read_name(addr,cap,why):
        name=bytearray()
        for j in range(cap+1):
            b=raw[location(addr+j,1)]
            if b==0:break
            name.append(b)
        else:raise ValueError(why)
        need(0<len(name)<=cap,why)
        return bytes(name),span(addr,len(name)+1)
    for i,old in enumerate(rows):
        item=at("<IIIII",irva+i*20);lookup,stamp,forward,nrva,iat=item
        need(old["descriptorIndex"]==i and tuple(old[k] for k in ("lookupRva","timeDateStamp","forwarderChain","nameRva","addressRva"))==item,"DESCRIPTOR_MISMATCH")
        name,nspan=read_name(nrva,250,"MODULE_NAME");text=name.decode("ascii");norm=text.lower()
        need(re.fullmatch(r"[a-z0-9_.-]+\.dll",norm) and len(name)==old["nameBytes"] and sha(name)==old["nameSha256"],"MODULE_NAME")
        name_ranges.append(nspan);module_variants.setdefault(norm,[]).append((i,text,sha(name)))
        if text in CANDIDATES:candidates.append({"descriptorIndex":i,"publicName":text,"rawNameSha256":sha(name),"runtimeTrustAuthorized":False})
        need(stamp==forward==0,"BOUND_OR_FORWARDER");need(lookup>0 and iat>0 and lookup%8==iat%8==0 and lookup!=iat,"THUNK_POINTER")
        entries=[];symbols=[];ordinal_count=0
        for j in range(MAX_THUNKS_PER_DESCRIPTOR+1):
            lv=at("<Q",lookup+j*8)[0];iv=at("<Q",iat+j*8)[0]
            need(lv==iv,"THUNK_DIFFER")
            if lv==0:break
            need(j<MAX_THUNKS_PER_DESCRIPTOR and total<MAX_THUNKS_TOTAL,"THUNK_CAP");total+=1;entries.append(lv)
            if lv&(1<<63):
                ordinal=lv&0xffff;need(lv==((1<<63)|ordinal) and ordinal>0,"THUNK_ORDINAL");ordinal_count+=1;symbols.append({"ordinal":ordinal})
            else:
                need(0<lv<=0x7fffffff and lv%2==0,"THUNK_NAME")
                hint=at("<H",lv)[0];sym,srange=read_name(lv+2,MAX_SYMBOL_BYTES,"THUNK_NAME")
                need(all(32<=b<=126 for b in sym),"THUNK_NAME")
                name_ranges.append(span(lv,len(sym)+3));symbols.append({"hint":hint,"bytes":len(sym),"sha256":sha(sym)})
        else:raise ValueError("THUNK_INCOMPLETE")
        need(bool(entries),"THUNK_EMPTY");nbytes=(len(entries)+1)*8;ls=span(lookup,nbytes);hs=span(iat,nbytes);tables.extend((ls,hs));iat_spans.append(hs)
        lbytes=raw[ls[2]:ls[3]];hbytes=raw[hs[2]:hs[3]];need(lbytes==hbytes==b"".join(struct.pack("<Q",v) for v in entries+[0]),"THUNK_RANGE")
        report["rows"].append({"descriptorIndex":i,"nameSha256":sha(name),"numThunks":len(entries),"ordinalCount":ordinal_count,"namedCount":len(entries)-ordinal_count,"intRvaRange":list(ls[:2]),"iatRvaRange":list(hs[:2]),"intRawRange":list(ls[2:]),"iatRawRange":list(hs[2:]),"unboundTableSha256":sha(lbytes),"importSymbolProjectionSha256":sha(canonical(symbols))})
    need(at("<IIIII",irva+len(rows)*20)==(0,0,0,0,0),"DESCRIPTOR_TERMINATION")
    report["descriptorCount"]=len(rows);report["totalThunks"]=total
    disjoint(tables,"TABLE_OVERLAP");report["tablesDisjoint"]=True
    # IAT directory is declared by PE data directory #12. Each actual
    # IAT, including null terminal, must be contained in both address
    # spaces; no unclaimed nonzero slot or overlapping table accepted.
    cursor=declared[2];padding=0
    for hs in sorted(iat_spans,key=lambda h:h[2]):
        need(declared[0]<=hs[0]<hs[1]<=declared[1] and declared[2]<=hs[2]<hs[3]<=declared[3] and hs[0]-declared[0]==hs[2]-declared[2] and cursor<=hs[2],"IAT_DIRECTORY")
        gap=raw[cursor:hs[2]];need(not any(gap),"IAT_PADDING");padding+=len(gap);cursor=hs[3]
    gap=raw[cursor:declared[3]];need(not any(gap),"IAT_PADDING");padding+=len(gap)
    report["iatDirectory"]={"rvaRange":list(declared[:2]),"rawRange":list(declared[2:]),"zeroPaddingBytes":padding,"sha256":sha(raw[declared[2]:declared[3]]),"completeZeroOnlyGaps":True}
    # Exact repeated hint/name storage is harmless only as identical range;
    # partial overlaps and any overlapping INT/IAT/descriptor byte are refused.
    distinct_names=sorted(set(name_ranges));disjoint(tables+distinct_names,"NAME_OVERLAP");report["namesDisjointFromTables"]=True
    groups=[]
    for norm,spellings in sorted(module_variants.items()):
        if len(spellings)>1:
            need(norm in ALIASES and len(spellings)==2 and {s[1] for s in spellings}==ALIASES[norm],"ALIAS_GROUP")
            groups.append({"module":norm,"descriptors":[{"index":i,"rawNameSha256":h} for i,_,h in spellings]})
    need({g["module"] for g in groups}==set(ALIASES),"ALIAS_GROUP")
    report["aliasGroups"]=groups;report["candidateNames"]=sorted(candidates,key=lambda x:x["descriptorIndex"])
    report["status"]="STATIC_EXACT_CASE_ALIAS_THUNKS_REVIEW_REQUIRED"
