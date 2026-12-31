import struct,unittest
import windows_0111_product_debug_identity as D
import windows_0111_debug_pdb_identity as Tiny

GUID=bytes(range(1,17))
def dll(guid=GUID,age=1,basename=D.PDB_BASENAME):
    raw=bytearray(2048);raw[:2]=b"MZ"
    struct.pack_into("<I",raw,0x3c,0x80);raw[0x80:0x84]=b"PE\0\0"
    struct.pack_into("<HHIIIHH",raw,0x84,0x8664,1,0,0,0,240,0x2000)
    opt=0x98;struct.pack_into("<H",raw,opt,0x20b);struct.pack_into("<I",raw,opt+60,512);struct.pack_into("<I",raw,opt+108,16)
    struct.pack_into("<II",raw,opt+112+6*8,0x1000,56)
    struct.pack_into("<IIII",raw,opt+240+8,1024,0x1000,1024,512)
    cv=b"RSDS"+guid+struct.pack("<I",age)+basename+b"\0"
    struct.pack_into("<IIHHIIII",raw,512,0,0,0,0,2,len(cv),0x1080,640)
    struct.pack_into("<IIHHIIII",raw,540,0,0,0,0,16,8,0x1100,768)
    raw[640:640+len(cv)]=cv;struct.pack_into("<I4s",raw,768,4,b"hash")
    return bytes(raw)
def pdb(guid=GUID,age=1):
    bs=4096;raw=bytearray(bs*6);raw[:32]=D.MAGIC
    struct.pack_into("<6I",raw,32,bs,1,6,16,0,3)
    struct.pack_into("<I",raw,bs*3,4);struct.pack_into("<4I",raw,bs*4,2,0,28,5)
    struct.pack_into("<III",raw,bs*5,20000404,0,age);raw[bs*5+12:bs*5+28]=guid
    return bytes(raw)

def reader(raw):return lambda o,n:raw[o:o+n]
def edit(raw,offset,fmt,*values):
    v=bytearray(raw);struct.pack_into(fmt,v,offset,*values);return bytes(v)

class Sparse:
    def __init__(self,size,regions):
        self.size=size;self.regions=regions;self.calls=[]
    def read(self,off,count):
        assert 0<=off<=self.size and 0<count<=self.size-off
        self.calls.append((off,count));out=bytearray(count)
        for start,data in self.regions:
            lo=max(start,off);hi=min(start+len(data),off+count)
            if lo<hi:out[lo-off:hi-off]=data[lo-start:hi-start]
        return bytes(out)

def large_pdb(*,duplicate=False,reserved=False):
    bs=4096;n=(512<<20)//bs;opaque_count=20000
    opaque=[b for b in range(1000,1000+opaque_count+64) if b%bs not in (1,2)][:opaque_count]
    if duplicate:opaque[-1]=opaque[0]
    if reserved:opaque[-1]=bs+1
    directory=struct.pack("<4I",3,0,28,bs*opaque_count)+struct.pack("<I",40)+struct.pack("<"+"I"*opaque_count,*opaque)
    dir_blocks=list(range(4,4+(len(directory)+bs-1)//bs))
    hdr=D.MAGIC+struct.pack("<6I",bs,1,n,len(directory),0,3)
    blockmap=struct.pack("<"+"I"*len(dir_blocks),*dir_blocks)
    regions=[(0,hdr),(3*bs,blockmap),(40*bs,struct.pack("<III",20000404,0,1)+GUID)]
    regions.extend((b*bs,directory[i*bs:(i+1)*bs]) for i,b in enumerate(dir_blocks))
    return Sparse(n*bs,regions),set(dir_blocks)

class Cases(unittest.TestCase):
    def test_tiny_equivalence(self):
        a,b=dll(),pdb()
        self.assertEqual(D.pe_identity(reader(a),len(a)),Tiny.pe_identity(a))
        self.assertEqual(D.pdb_identity(reader(b),len(b)),Tiny.pdb_identity(b))
        obs=D.observe_pair(reader(a),len(a),reader(b),len(b))
        old=Tiny.observe_pair(a,b)
        self.assertEqual(obs,{k:old[k] for k in obs})
        self.assertEqual(set(obs),{"codeview","repro","pdbMatchesCodeview"})
    def test_sparse_large_dll(self):
        a=dll();tail=(128<<20)-1024
        headers=edit(a[:512],0x98+240+20,"<I",tail)
        body=edit(a[512:1536],24,"<I",tail+128)
        body=edit(body,28+24,"<I",tail+256)
        s=Sparse(128<<20,[(0,headers),(tail,body)])
        self.assertEqual(D.pe_identity(s.read,s.size),Tiny.pe_identity(a))
        self.assertLess(sum(n for _,n in s.calls),2048)
        self.assertTrue(any(o>=tail for o,_ in s.calls))
    def test_sparse_large_pdb_only_reference_blocks_read(self):
        s,dirs=large_pdb()
        self.assertEqual(D.pdb_identity(s.read,s.size),(GUID,1))
        self.assertEqual({o//4096 for o,_ in s.calls},{0,3,40}|dirs)
        self.assertLess(sum(n for _,n in s.calls),100000)
    def test_large_pdb_duplicate_or_reserved_reference(self):
        for kw in ({"duplicate":True},{"reserved":True}):
            s,_=large_pdb(**kw)
            with self.assertRaisesRegex(ValueError,"MSF_STREAM_BLOCKS"):D.pdb_identity(s.read,s.size)
    def test_malformed_pe_tiny_equivalence(self):
        a=dll();physical=bytearray(a);struct.pack_into("<H",physical,0x86,2);struct.pack_into("<IIII",physical,0x98+240+40+8,256,0x2000,256,512)
        virtual=bytearray(a);struct.pack_into("<H",virtual,0x86,2);struct.pack_into("<IIII",virtual,0x98+240+40+8,256,0x1000,256,1536)
        for bad in (a[:640],edit(a,0x98+108,"<I",17),edit(a,0x98+240+20,"<I",256),bytes(physical),bytes(virtual),edit(a,0x98+60,"<I",400),edit(a,512+24,"<I",641),edit(a,768,"<I",3),dll(basename=b"C:\\private\\nsh_platform_windows.pdb"),dll(age=0)):
            with self.subTest(size=len(bad)):
                with self.assertRaises(ValueError):Tiny.pe_identity(bad)
                with self.assertRaises(ValueError):D.pe_identity(reader(bad),len(bad))
    def test_malformed_pdb_tiny_equivalence(self):
        a=pdb()
        for bad in (a[:-1],edit(a,4096*4+12,"<I",4),edit(a,4096*4+12,"<I",6),edit(a,32+12,"<I",17),edit(a,4096*4+8,"<I",12),edit(a,4096*5,"<I",0)):
            with self.subTest(size=len(bad)):
                with self.assertRaises(ValueError):Tiny.pdb_identity(bad)
                with self.assertRaises(ValueError):D.pdb_identity(reader(bad),len(bad))
    def test_identity_mismatch(self):
        for b in (pdb(bytes(reversed(GUID))),pdb(age=2)):
            with self.assertRaisesRegex(ValueError,"PDB_CODEVIEW_MISMATCH"):D.observe_pair(reader(dll()),2048,reader(b),len(b))
    def test_size_and_read_contract(self):
        calls=[]
        def refuse(*a):calls.append(a);raise AssertionError("unexpected read")
        for f,size in ((D.pe_identity,True),(D.pe_identity,D.DLL_CAP+1),(D.pdb_identity,D.PDB_CAP+1)):
            with self.assertRaisesRegex(ValueError,"FILE_SIZE"):f(refuse,size)
        self.assertEqual(calls,[])
        for fn in (lambda _o,_n:b"",lambda _o,n:bytearray(n),lambda _o,n:bytes(n+1)):
            with self.assertRaisesRegex(ValueError,"READ_AT"):D.pe_identity(fn,256)
    def test_absurd_mapped_extents_refused_before_read(self):
        a=edit(dll(),512+16,"<I",0xffffffff);s=Sparse(len(a),[(0,a)])
        with self.assertRaisesRegex(ValueError,"CODEVIEW_EXACT_BASENAME"):D.pe_identity(s.read,s.size)
        self.assertLess(sum(n for _,n in s.calls),2048)
        a=edit(dll(),0x3c,"<I",D.PE_HEADER_CAP+1);s=Sparse(len(a),[(0,a)])
        with self.assertRaisesRegex(ValueError,"PE_SIGNATURE"):D.pe_identity(s.read,s.size)
        self.assertEqual(s.calls,[(0,64)])
if __name__=="__main__":unittest.main()
