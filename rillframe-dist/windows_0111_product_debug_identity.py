"""Read-only, bounded PE/CodeView and MSF7 PDB stream-1 identity projection.

The caller owns and retains exact ordinary file handles and validates metadata,
physical identity, SHA256 and stable bytes separately. This module accepts only
size + read-at callbacks; it opens no path and grants no trust/replay authority.
"""
import hashlib
import struct

DLL_CAP=128<<20
PDB_CAP=512<<20
PE_HEADER_CAP=1<<20
MAX_STREAMS=65536
PDB_BASENAME=b"nsh_platform_windows.pdb"
MAGIC=b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"

def require(ok,code):
    if not ok:raise ValueError(code)

class Reader:
    def __init__(self,read_at,size,cap,minimum):
        require(callable(read_at) and type(size) is int and minimum<=size<=cap,"FILE_SIZE")
        self.read_at=read_at;self.size=size
    def read(self,off,count):
        require(type(off) is type(count) is int and 0<=off<=self.size and 0<=count<=self.size-off and count<=1<<20,"EXTENT")
        raw=self.read_at(off,count)
        require(type(raw) is bytes and len(raw)==count,"READ_AT")
        return raw
    def extent(self,off,count):
        require(type(off) is type(count) is int and 0<=off<=self.size and 0<=count<=self.size-off,"EXTENT")
    def unpack(self,fmt,off):
        return struct.unpack(fmt,self.read(off,struct.calcsize(fmt)))

def unpack(raw,fmt,off):
    size=struct.calcsize(fmt)
    require(type(off) is int and 0<=off<=len(raw)-size,"TRUNCATED")
    return struct.unpack_from(fmt,raw,off)

def digest(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}

def pe_identity(read_at,size):
    r=Reader(read_at,size,DLL_CAP,256)
    dos=r.read(0,64);require(dos[:2]==b"MZ","PE_HEADER")
    pe,=unpack(dos,"<I",0x3c)
    require(64<=pe<=PE_HEADER_CAP-24 and r.read(pe,4)==b"PE\0\0","PE_SIGNATURE")
    machine,nsec,_,_,_,optlen,flags=r.unpack("<HHIIIHH",pe+4)
    require(machine==0x8664 and flags&0x2000 and 1<=nsec<=96,"PE_ROLE")
    opt=pe+24;table=opt+optlen;table_end=table+nsec*40
    require(112+7*8<=optlen<=4096 and table_end<=PE_HEADER_CAP,"PE_OPTION")
    optional=r.read(opt,optlen)
    require(unpack(optional,"<H",0)[0]==0x20b,"PE_OPTION")
    ndir,=unpack(optional,"<I",108)
    require(7<=ndir<=16 and 112+8*ndir<=optlen,"PE_DIRECTORY_EXTENT")
    header_size,=unpack(optional,"<I",60)
    require(table_end<=header_size<=min(size,PE_HEADER_CAP),"PE_HEADER_EXTENT")
    sections=[];section_table=r.read(table,nsec*40)
    for i in range(nsec):
        vs,rva,fs,ptr=unpack(section_table,"<IIII",i*40+8)
        span=max(vs,fs)
        require(span>0 and rva>=header_size and rva+span<=2**32,"PE_SECTION_RVA_RANGE")
        if fs:
            require(ptr>=header_size,"PE_SECTION_HEADER_OVERLAP");r.extent(ptr,fs)
        for prev_rva,prev_span,prev_fs,prev_ptr in sections:
            require(rva+span<=prev_rva or prev_rva+prev_span<=rva,"PE_SECTION_RVA_OVERLAP")
            require(not(fs and prev_fs) or ptr+fs<=prev_ptr or prev_ptr+prev_fs<=ptr,"PE_SECTION_PHYSICAL_OVERLAP")
        sections.append((rva,span,fs,ptr))
    def map_range(rva,count):
        hits=[(base,fs,ptr) for base,span,fs,ptr in sections if base<=rva and rva+count<=base+span]
        require(rva>0 and count>0 and len(hits)==1,"PE_RVA")
        base,fs,ptr=hits[0];require(rva-base+count<=fs,"PE_RVA_FILE")
        return ptr+rva-base
    rva,count=unpack(optional,"<II",112+6*8)
    require(count%28==0 and 1<=count//28<=32,"DEBUG_DIRECTORY")
    off=map_range(rva,count);directory=r.read(off,count)
    codeview=[];repro=[]
    for i in range(count//28):
        _,_,_,_,kind,payload_len,payload_rva,payload_ptr=unpack(directory,"<IIHHIIII",28*i)
        if kind not in (2,16):continue
        if kind==2:require(payload_len==24+len(PDB_BASENAME)+1,"CODEVIEW_EXACT_BASENAME")
        else:require(payload_len<=4096,"REPRO_BOUND")
        if not payload_len:
            require(kind==16 and payload_rva==payload_ptr==0,"DEBUG_ZERO_PAYLOAD");payload=b""
        else:
            require(payload_ptr==map_range(payload_rva,payload_len),"DEBUG_POINTER")
            payload=r.read(payload_ptr,payload_len)
        if kind==2:
            require(payload[:4]==b"RSDS" and payload[24:]==PDB_BASENAME+b"\0","CODEVIEW_EXACT_BASENAME")
            guid=payload[4:20];age,=unpack(payload,"<I",20)
            require(any(guid) and age>0,"CODEVIEW_ID");codeview.append((guid,age))
        else:
            if payload:require(len(payload)>4 and unpack(payload,"<I",0)[0]==len(payload)-4,"REPRO_PAYLOAD_LENGTH")
            repro.append({"kind":"LENGTH_PREFIXED_BYTES" if payload else "EMPTY","payload":digest(payload)})
    require(len(codeview)==1 and len(repro)<=1,"DEBUG_DUPLICATE")
    return codeview[0],repro

def pdb_identity(read_at,size):
    r=Reader(read_at,size,PDB_CAP,56)
    header=r.read(0,56);require(header[:32]==MAGIC,"MSF_HEADER")
    bs,fpm,n,ds,_,bm=unpack(header,"<6I",32)
    require(bs in (512,1024,2048,4096) and fpm in (1,2) and n*bs==size and n>=4 and 12<=ds<=size,"MSF_SIZE")
    # MSF7 has one directory block-map block; reserved free-map blocks recur
    # at block-size intervals. The complete reference census uses one byte
    # per physical block (at most 1MiB), not a Python set per stream.
    used=bytearray(n)
    def claim(block,code):
        require(0<block<n and block%bs not in (1,2) and not used[block],code)
        used[block]=1
    claim(bm,"MSF_BLOCK_MAP")
    dir_count=(ds+bs-1)//bs
    require(4*dir_count<=bs,"MSF_DIRECTORY_BOUND")
    block_map=r.read(bm*bs,4*dir_count)
    directory=bytearray()
    for (block,) in struct.iter_unpack("<I",block_map):
        claim(block,"MSF_DIRECTORY_BLOCKS")
        directory.extend(r.read(block*bs,min(bs,ds-len(directory))))
    require(len(directory)==ds,"MSF_DIRECTORY_COMPLETE")
    count,=unpack(directory,"<I",0)
    require(2<=count<=MAX_STREAMS and 4*(1+count)<=ds,"MSF_STREAM_COUNT")
    cursor=4*(1+count);info=None
    for i in range(count):
        length,=unpack(directory,"<I",4+4*i)
        if length==0xffffffff:continue
        require(length<=size,"MSF_STREAM_SIZE")
        block_count=(length+bs-1)//bs
        require(block_count<=(ds-cursor)//4,"MSF_STREAM_BLOCK_COUNT")
        if i==1:require(length>=28,"MSF_INFO_SIZE")
        for j in range(block_count):
            block,=unpack(directory,"<I",cursor);cursor+=4
            claim(block,"MSF_STREAM_BLOCKS")
            if i==1 and j==0:info=r.read(block*bs,28)
    require(cursor==ds and info is not None,"MSF_DIRECTORY_COMPLETE")
    version,_,age=unpack(info,"<III",0);guid=info[12:28]
    require(version==20000404 and age>0 and any(guid),"PDB_INFO_ID")
    return guid,age

def observe_pair(dll_read_at,dll_size,pdb_read_at,pdb_size):
    identity,repro=pe_identity(dll_read_at,dll_size)
    require(identity==pdb_identity(pdb_read_at,pdb_size),"PDB_CODEVIEW_MISMATCH")
    guid,age=identity
    return {"codeview":{"basename":PDB_BASENAME.decode("ascii"),"guid":guid.hex(),"age":age},"repro":repro,"pdbMatchesCodeview":True}
