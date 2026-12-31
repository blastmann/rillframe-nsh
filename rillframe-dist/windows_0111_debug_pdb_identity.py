"""Bounded observation of exact fixture DLL/PDB identity, never product authority.

Format references:
https://learn.microsoft.com/en-us/windows/win32/debug/pe-format
https://llvm.org/docs/PDB/MsfFile.html
https://llvm.org/docs/PDB/PdbStream.html
"""
import hashlib
import struct

MAX_FIXTURE_BYTES = 16 * 1024 * 1024
PDB_BASENAME = b"nsh_platform_windows.pdb"
MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"

def require(ok, code):
    if not ok:
        raise ValueError(code)

def read(raw, fmt, off):
    count = struct.calcsize(fmt)
    require(type(off) is int and 0 <= off <= len(raw) - count, "TRUNCATED")
    return struct.unpack_from(fmt, raw, off)

def extent(raw, off, size):
    require(type(off) is int and type(size) is int and 0 <= off <= len(raw) and 0 <= size <= len(raw)-off, "EXTENT")
    return raw[off:off+size]

def digest(raw):
    return {"bytes":len(raw), "sha256":hashlib.sha256(raw).hexdigest()}

def pe_identity(raw):
    require(type(raw) is bytes and 256 <= len(raw) <= MAX_FIXTURE_BYTES and raw[:2]==b"MZ", "PE_HEADER")
    pe,=read(raw,"<I",0x3c)
    require(extent(raw,pe,4)==b"PE\0\0", "PE_SIGNATURE")
    machine,nsec,_,_,_,optlen,flags=read(raw,"<HHIIIHH",pe+4)
    opt=pe+24
    require(machine==0x8664 and flags&0x2000 and 1<=nsec<=96, "PE_ROLE")
    extent(raw,opt,optlen)
    require(optlen>=112+7*8 and read(raw,"<H",opt)[0]==0x20b,"PE_OPTION")
    ndir,=read(raw,"<I",opt+108)
    require(7<=ndir<=16 and 112+8*ndir<=optlen,"PE_DIRECTORY_EXTENT")
    table=opt+optlen
    extent(raw,table,nsec*40)
    header_size,=read(raw,"<I",opt+60)
    require(table+nsec*40<=header_size<=len(raw),"PE_HEADER_EXTENT")
    sections=[]
    for i in range(nsec):
        vs,rva,fs,ptr=read(raw,"<IIII",table+i*40+8)
        span=max(vs,fs)
        require(span>0 and rva>=header_size and rva+span<=2**32,"PE_SECTION_RVA_RANGE")
        if fs:
            require(ptr>=header_size,"PE_SECTION_HEADER_OVERLAP")
            extent(raw,ptr,fs)
        for prev_rva,prev_span,prev_fs,prev_ptr in sections:
            require(rva+span<=prev_rva or prev_rva+prev_span<=rva,"PE_SECTION_RVA_OVERLAP")
            require(not(fs and prev_fs) or ptr+fs<=prev_ptr or prev_ptr+prev_fs<=ptr,"PE_SECTION_PHYSICAL_OVERLAP")
        sections.append((rva,span,fs,ptr))
    def map_range(rva, size):
        found=[(base,fs,ptr) for base,span,fs,ptr in sections if base<=rva and rva+size<=base+span]
        require(rva>0 and size>0 and len(found)==1,"PE_RVA")
        base,fs,ptr=found[0]
        require(rva-base+size<=fs,"PE_RVA_FILE")
        return ptr+rva-base
    rva,size=read(raw,"<II",opt+112+6*8)
    require(size%28==0 and 1<=size//28<=32,"DEBUG_DIRECTORY")
    off=map_range(rva,size)
    codeview=[]; repro=[]
    for i in range(size//28):
        _,_,_,_,kind,payload_len,payload_rva,payload_ptr=read(raw,"<IIHHIIII",off+28*i)
        if kind not in (2,16):
            continue
        if not payload_len:
            require(kind==16 and payload_rva==0 and payload_ptr==0,"DEBUG_ZERO_PAYLOAD")
            payload=b""
        else:
            require(payload_ptr==map_range(payload_rva,payload_len),"DEBUG_POINTER")
            payload=extent(raw,payload_ptr,payload_len)
        if kind==2:
            require(len(payload)==24+len(PDB_BASENAME)+1 and payload[:4]==b"RSDS" and payload[24:]==PDB_BASENAME+b"\0","CODEVIEW_EXACT_BASENAME")
            guid=payload[4:20]; age,=read(payload,"<I",20)
            require(any(guid) and age>0,"CODEVIEW_ID")
            codeview.append((guid,age))
        else:
            require(len(payload)<=4096,"REPRO_BOUND")
            if payload:
                require(len(payload)>4 and read(payload,"<I",0)[0]==len(payload)-4,"REPRO_PAYLOAD_LENGTH")
            repro.append({"kind":"LENGTH_PREFIXED_BYTES" if payload else "EMPTY","payload":digest(payload)})
    require(len(codeview)==1 and len(repro)<=1,"DEBUG_DUPLICATE")
    return codeview[0],repro

def pdb_identity(raw):
    require(type(raw) is bytes and 56<=len(raw)<=MAX_FIXTURE_BYTES and raw[:32]==MAGIC,"MSF_HEADER")
    bs,fpm,n,ds,_,bm=read(raw,"<6I",32)
    require(bs in (512,1024,2048,4096) and fpm in (1,2) and n*bs==len(raw) and 4<=n and 12<=ds<=len(raw),"MSF_SIZE")
    def block_valid(b):
        return 0<b<n and b%bs not in (1,2)
    require(block_valid(bm),"MSF_BLOCK_MAP")
    dir_count=(ds+bs-1)//bs
    require(4*dir_count<=bs,"MSF_DIRECTORY_BOUND")
    blocks=list(read(raw,"<"+"I"*dir_count,bm*bs))
    require(len(set(blocks))==len(blocks) and bm not in blocks and all(block_valid(b) for b in blocks),"MSF_DIRECTORY_BLOCKS")
    directory=b"".join(extent(raw,b*bs,bs) for b in blocks)[:ds]
    count,=read(directory,"<I",0)
    require(2<=count<=256 and 4*(1+count)<=ds,"MSF_STREAM_COUNT")
    sizes=list(read(directory,"<"+"I"*count,4))
    cursor=4*(1+count)
    seen=set(blocks)|{bm}; info=None
    for i,length in enumerate(sizes):
        if length==0xffffffff:
            continue
        require(length<=len(raw),"MSF_STREAM_SIZE")
        need=(length+bs-1)//bs
        require(need<=(ds-cursor)//4,"MSF_STREAM_BLOCK_COUNT")
        locations=list(read(directory,"<"+"I"*need,cursor))
        cursor+=4*need
        require(len(set(locations))==len(locations) and not seen.intersection(locations) and all(block_valid(b) for b in locations),"MSF_STREAM_BLOCKS")
        seen.update(locations)
        if i==1:
            require(length>=28,"MSF_INFO_SIZE")
            info=extent(raw,locations[0]*bs,28)
    require(cursor==ds and info is not None,"MSF_DIRECTORY_COMPLETE")
    version,_,age=read(info,"<III",0)
    guid=info[12:28]
    require(version==20000404 and age>0 and any(guid),"PDB_INFO_ID")
    return guid,age

def observe_pair(dll,pdb):
    identity,repro=pe_identity(dll)
    require(identity==pdb_identity(pdb),"PDB_CODEVIEW_MISMATCH")
    guid,age=identity
    return {"dll":digest(dll),"pdb":digest(pdb),"codeview":{"basename":PDB_BASENAME.decode("ascii"),"guid":guid.hex(),"age":age},"repro":repro,"pdbMatchesCodeview":True}

def compare_pairs(first_dll,first_pdb,second_dll,second_pdb):
    a,b=observe_pair(first_dll,first_pdb),observe_pair(second_dll,second_pdb)
    return {"first":a,"second":b,"dllBytesEqual":first_dll==second_dll,"pdbBytesEqual":first_pdb==second_pdb,"identityEqual":a["codeview"]==b["codeview"],"reproEqual":a["repro"]==b["repro"],"publicationAllowed":False,"productReplayQualified":False}
