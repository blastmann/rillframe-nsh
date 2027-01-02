"""Held-source COMCTL32 evidence collector. No loader call or execution grant.

CreateActCtxW reads an existing PE resource; it never loads the fixture.
Actual IAT evidence is collected only from an already owned live process.
This module doesn't launch a fixture, create a token or change workflow mode.
"""
import ctypes as C
from ctypes import wintypes as W
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import xml.etree.ElementTree as ET

MAX_PE=256<<20
MAX_MANIFEST=64<<10
D= W.DWORD
P=C.c_void_p
SIZE=C.c_size_t


def need(ok):
    if not ok:raise ValueError('EXACT_SOURCE_COMCTL_PROVENANCE_NONPASS')


def sha(b):return hashlib.sha256(b).hexdigest()
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()+b'\n'


def pe_layout(raw):
    need(type(raw) is bytes and 256<=len(raw)<=MAX_PE and raw[:2]==b'MZ')
    def rd(fmt,o):
        need(type(o) is int and 0<=o<=len(raw)-struct.calcsize(fmt));return struct.unpack_from(fmt,raw,o)
    pe=rd('<I',0x3c)[0];need(raw[pe:pe+4]==b'PE\0\0')
    machine,count,_,_,_,sz,flags=rd('<HHIIIHH',pe+4);opt=pe+24
    need(machine==0x8664 and not flags&0x2000 and 1<=count<=96 and sz>=112+14*8 and rd('<H',opt)[0]==0x20b and rd('<I',opt+108)[0]>=14)
    sections=[]
    for i in range(count):
        vs,va,ps,off=rd('<IIII',opt+sz+40*i+8);need(not ps or 0<off<=len(raw)-ps);sections.append((va,max(vs,ps),off,ps))
    def loc(rva,length):
        need(type(rva) is int and type(length) is int and 0<rva and 0<length and rva+length<=2**32)
        hits=[off+rva-va for va,span,off,ps in sections if va<=rva and rva+length<=va+span and rva+length-va<=ps]
        need(len(hits)==1 and 0<=hits[0]<=len(raw)-length);return hits[0]
    def directory(n):return rd('<II',opt+112+8*n)
    return rd,loc,directory


def embedded_manifest(raw,*,allow_absent=False):
    """Exact one RT_MANIFEST/CREATEPROCESS_MANIFEST_RESOURCE_ID/lang leaf.

    Never guess language selection; reject alternatives, aliases, overlap,
    unsupported image layouts, external sidecars (separate held-file check).
    """
    need(type(allow_absent) is bool)
    rd,loc,directory=pe_layout(raw);rva,size=directory(2)
    if allow_absent and rva==size==0:return None
    need(24<=size<=16<<20);base=loc(rva,size);spans=[]
    def resource_at(fmt,off):
        need(type(off) is int and 0<=off<=size-struct.calcsize(fmt));return rd(fmt,base+off)
    def entries(off):
        need(off%4==0);_,_,_,_,nn,ni=resource_at('<IIHHHH',off);n=nn+ni;need(0<n<=512)
        end=off+16+8*n;need(end<=size and not any(not(end<=a or off>=b) for a,b in spans));spans.append((off,end))
        rows=[resource_at('<II',off+16+i*8) for i in range(n)];need(len({x for x,_ in rows})==len(rows))
        # Named entries can coexist elsewhere, but exact manifest chain is numeric only.
        need(all(bool(x&0x80000000)==(i<nn) for i,(x,_) in enumerate(rows)))
        return rows
    root=entries(0);manifest=[v for k,v in root if k==24]
    if allow_absent and not manifest:return None
    need(len(manifest)==1 and manifest[0]&0x80000000)
    ids=entries(manifest[0]&0x7fffffff);need(len(ids)==1 and ids[0][0]==1 and ids[0][1]&0x80000000)
    langs=entries(ids[0][1]&0x7fffffff);need(len(langs)==1 and 0<=langs[0][0]<=0xffff and not langs[0][1]&0x80000000)
    off=langs[0][1];need(off%4==0 and not any(not(off+16<=a or off>=b) for a,b in spans))
    data_rva,n,codepage,reserved=resource_at('<IIII',off);need(0<n<=MAX_MANIFEST and reserved==0 and data_rva>=rva and data_rva+n<=rva+size)
    rawoff=loc(data_rva,n);relative=rawoff-base;need(relative==data_rva-rva and not any(not(relative+n<=a or relative>=b) for a,b in [*spans,(off,off+16)]))
    return raw[rawoff:rawoff+n],langs[0][0]


def manifest_xml(raw):
    need(type(raw) is bytes and 0<len(raw)<=MAX_MANIFEST)
    # Require UTF-8 XML; no entities, DTD, processing beyond XML declaration.
    text=raw.decode('utf-8-sig',errors='strict');clean=re.sub(r'<!--(?:(?!--)[\s\S])*?-->', '', text);need('\0' not in clean and '<!' not in clean and clean.count('<?')<=1 and ('<?' not in clean or clean.startswith('<?xml ')))
    root=ET.fromstring(text);ns='{urn:schemas-microsoft-com:asm.v1}';need(root.tag==ns+'assembly');return root,ns


def common_controls_manifest(raw):
    root,ns=manifest_xml(raw)
    dependencies=root.findall(ns+'dependency/'+ns+'dependentAssembly/'+ns+'assemblyIdentity');matched=[]
    for e in dependencies:
        if e.attrib.get('name','').casefold()=='microsoft.windows.common-controls':matched.append(e)
    need(len(matched)==1);a=matched[0].attrib
    need(set(a)=={'type','name','version','processorArchitecture','publicKeyToken','language'} and a['type']=='win32' and a['name']=='Microsoft.Windows.Common-Controls' and a['version']=='6.0.0.0' and a['processorArchitecture'] in ('amd64','*') and a['publicKeyToken']=='6595b64144ccf1df' and a['language']=='*')
    return {'manifestSha256':sha(raw),'identitySha256':sha(canon(a))}


STATIC_MANIFEST_CLASSES=frozenset(('absent','default-no-common-controls','v6','unsupported'))


def classify_manifest(raw):
    """Finite static PE classification only, no loader/context/launch authority."""
    try:
        entry=embedded_manifest(raw,allow_absent=True)
        if entry is None:return 'absent'
        manifest,_=entry;root,ns=manifest_xml(manifest)
        # Default means no declared dependency at all; unknown dependency or
        # malformed tree is unsupported, never a claimed v5 binding.
        if not list(root.iter(ns+'dependency')):return 'default-no-common-controls'
        common_controls_manifest(manifest);return 'v6'
    except (ValueError,UnicodeError,ET.ParseError,struct.error,TypeError,IndexError):
        return 'unsupported'


def comctl_slots(raw,diag,proof,expected_exe_sha):
    """Use the already exact reviewed structural import proof; no ad hoc scan."""
    need(sha(raw)==expected_exe_sha and diag['terminated'] is True and proof['status']=='STATIC_EXACT_CASE_ALIAS_THUNKS_REVIEW_REQUIRED')
    rows=[r for r in diag['rows'] if r['knownAllowedName']=='comctl32.dll'];need(len(rows)==1)
    r=rows[0];index=r['descriptorIndex'];p=proof['rows'][index];need(p['descriptorIndex']==index and r['nameSha256']==p['nameSha256'] and p['ordinalCount']==0 and p['numThunks']==p['namedCount'])
    lo,hi=p['iatRvaRange'];n=p['numThunks'];need(type(n) is int and 0<n<=4096 and type(lo) is int and type(hi) is int and lo>0 and lo%8==0 and hi-lo==8*(n+1))
    return tuple(lo+8*i for i in range(n))


class ACTCTX(C.Structure):
    _fields_=[('cbSize',W.ULONG),('flags',D),('source',W.LPCWSTR),('arch',W.USHORT),('lang',W.LANGID),('directory',W.LPCWSTR),('resource',P),('application',W.LPCWSTR),('module',W.HMODULE)]
class DETAIL(C.Structure):
    _fields_=[('flags',D),('format',D),('assemblyCount',D),('rootType',D),('rootLen',D),('cfgType',D),('cfgLen',D),('dirType',D),('dirLen',D),('root',P),('cfg',P),('dir',P)]
class ASSEMBLY(C.Structure):
    _fields_=[('flags',D),('identityLen',D),('manifestType',D),('manifestLen',D),('manifestTime',C.c_longlong),('policyType',D),('policyLen',D),('policyTime',C.c_longlong),('roster',D),('manifestMajor',D),('manifestMinor',D),('policyMajor',D),('policyMinor',D),('directoryLen',D),('identity',P),('manifest',P),('policy',P),('directory',P),('fileCount',D)]


def bind(k,name,result,args):
    f=getattr(k,name);f.restype=result;f.argtypes=args;return f


def application_context(path,root,config,directory,root_type,config_type,dir_type):
    """Exact ACTCTX DETAIL root and app directory; no unbound config."""
    need(isinstance(path,Path) and path.is_absolute() and type(root) is type(config) is type(directory) is str and root_type==2 and config_type==1 and dir_type==2)
    need(Path(root)==path and config=='' and Path(directory)==path.parent)
    return sha(canon([str(path).casefold(),str(path.parent).casefold(),'CONFIG_ABSENT']))


def sidecars_absent(path):
    need(isinstance(path,Path) and path.is_absolute())
    return not any(os.path.lexists(str(path)+suffix) for suffix in ('.manifest','.config'))


def query_context(path,*,resource_id,language):
    """Query current exact source recipe selection without running target.

    path already held by caller. Resource ID1 and selected language explicit.
    Returns private assembly name; never expose raw path in public receipt.
    Actual IAT backing must independently match resulting held candidate.
    """
    need(os.name=='nt' and isinstance(path,Path) and path.is_absolute() and type(resource_id) is int and resource_id==1 and type(language) is int and 0<=language<=0xffff)
    k=C.WinDLL('kernel32.dll',use_last_error=True,winmode=0x800)
    create=bind(k,'CreateActCtxW',W.HANDLE,[C.POINTER(ACTCTX)]);query=bind(k,'QueryActCtxW',W.BOOL,[D,W.HANDLE,P,W.ULONG,P,SIZE,C.POINTER(SIZE)]);release=bind(k,'ReleaseActCtx',None,[W.HANDLE])
    # ACTCTX_FLAG_RESOURCE_NAME_VALID | ACTCTX_FLAG_LANGID_VALID
    x=ACTCTX();x.cbSize=C.sizeof(x);x.flags=0x8|0x2;x.source=str(path);x.resource=resource_id;x.lang=language
    h=create(C.byref(x));need(h not in (None,P(-1).value))
    def get(kind,index,typ):
        i=D(index) if index is not None else None;v=C.byref(i) if i is not None else None;n=SIZE();C.set_last_error(0)
        need(not query(0,h,v,kind,None,0,C.byref(n)) and C.get_last_error()==122 and C.sizeof(typ)<=n.value<=65536)
        b=C.create_string_buffer(n.value);need(query(0,h,v,kind,b,len(b),C.byref(n)) and C.sizeof(typ)<=n.value<=len(b));return b,typ.from_buffer(b)
    def text(b,ptr,n):
        if not ptr:need(n==0);return ''
        begin=C.addressof(b);need(type(n) is int and n%2==0 and 0<=n<=32768 and begin<=ptr<=begin+len(b)-n-2 and C.wstring_at(ptr+n,1)=='\0');return C.wstring_at(ptr,n//2)
    try:
        b,d=get(2,None,DETAIL);need(1<=d.assemblyCount<=32)
        # DETAIL uses character counts (ASSEMBLY uses byte lengths). Bind the
        # exact executable and application directory, reject config completely.
        root=text(b,d.root,d.rootLen*2);config=text(b,d.cfg,d.cfgLen*2);directory=text(b,d.dir,d.dirLen*2)
        app_sha=application_context(path,root,config,directory,d.rootType,d.cfgType,d.dirType);matches=[]
        for i in range(1,d.assemblyCount+1):
            b,a=get(3,i,ASSEMBLY);identity=text(b,a.identity,a.identityLen)
            if identity.casefold().startswith('microsoft.windows.common-controls,'):
                directory=text(b,a.directory,a.directoryLen);manifest=text(b,a.manifest,a.manifestLen);policy=text(b,a.policy,a.policyLen)
                need(directory.isascii() and re.fullmatch(r'amd64_microsoft\.windows\.common-controls_6595b64144ccf1df_[0-9]+(?:\.[0-9]+){3}_none_[a-f0-9]{16}',directory,re.ASCII|re.IGNORECASE) is not None)
                need(manifest and a.manifestType!=0);matches.append((directory,manifest,policy,sha(canon([identity,directory,manifest,policy,app_sha]))))
        need(len(matches)==1);return matches[0]
    finally:release(h)


def read_comctl_iat(process,image_base,slots,mapped_path,expected_nt_path):
    """One whole live IAT sample; reject missing/unresolved/forwarded backing.

    `mapped_path` is the same K32GetMappedFileNameW API used for module
    snapshots. No raw addresses or path names leave this function. Caller
    verifies the exact root PID, birth, Job membership and held image both
    before/after and all 70 pins/other unknown mappings remain required.
    """
    need(type(image_base) is int and image_base>0 and type(slots) is tuple and 0<len(slots)<=4096 and all(type(x) is int and 0<x<2**32 for x in slots) and tuple(sorted(set(slots)))==slots and type(expected_nt_path) is str and expected_nt_path.isascii())
    k=C.WinDLL('kernel32.dll',use_last_error=True,winmode=0x800);read=bind(k,'ReadProcessMemory',W.BOOL,[W.HANDLE,P,P,SIZE,C.POINTER(SIZE)]);buf=C.create_unicode_buffer(32768)
    for rva in slots:
        value=C.c_uint64();n=SIZE();need(read(process,P(image_base+rva),C.byref(value),8,C.byref(n)) and n.value==8 and value.value>0 and value.value!=image_base+rva)
        length=mapped_path(process,P(value.value),buf,len(buf));need(0<length<len(buf)-1 and buf.value.isascii() and buf.value.casefold()==expected_nt_path.casefold())
    return {'scope':'COMCTL_IAT_MAPPING_PENDING_EXTERNAL_CALLER','slotCount':len(slots),'slotProjectionSha256':sha(canon(slots)),'allSlotsSameHeldBacking':True,'runtimeTrustAuthorized':False,'testExecutionAuthorized':False}


def held_context(api,stack,path,expected_sha):
    """Actual immutable source/resource context and selected assembly holds.

    External manifest and publisher policy are not admitted in this tranche.
    A future observed policy must be separately bound, not silently ignored.
    Host signature qualification remains separate and false.
    """
    need(isinstance(path,Path) and path.is_absolute() and path.resolve(strict=True)==path and sidecars_absent(path))
    h=stack.enter_context(api.held(path,False));need(h[2]==expected_sha)
    raw=path.read_bytes();need(sha(raw)==h[2] and len(raw)==api.file_identity(h[0],False)[3]);m,lang=embedded_manifest(raw);mproof=common_controls_manifest(m)
    selected=query_context(path,resource_id=1,language=lang);directory,manifest,policy,context_sha=selected
    system=api.system_root();root=system.parent
    need(system.name.casefold()=='system32' and not policy)
    manifest_path=root/'WinSxS'/'Manifests'/(directory+'.manifest');dll=root/'WinSxS'/directory/'comctl32.dll'
    need(Path(manifest)==manifest_path and dll.is_absolute())
    mh=stack.enter_context(api.held(manifest_path,False));dh=stack.enter_context(api.held(dll,False));size=api.file_identity(dh[0],False)[3]
    need(0<size<=32<<20 and query_context(path,resource_id=1,language=lang)==selected and sidecars_absent(path))
    k=C.create_unicode_buffer(32768);need(0<api.final(dh[0],k,len(k),2)<len(k)-1 and k.value.isascii())
    nt=k.value.casefold();file={'identitySha256':dh[1],'sha256':dh[2],'bytes':size}
    result={'scope':'COMCTL_HELD_CONTEXT_PENDING_MAPPING','sourceSha256':expected_sha,'manifestSha256':mproof['manifestSha256'],'dependencyIdentitySha256':mproof['identitySha256'],'language':lang,'contextSha256':context_sha,'assemblyDirectorySha256':sha(canon(directory.casefold())),'assemblyManifestSha256':mh[2],'file':file,'externalManifestAbsent':True,'applicationConfigAbsent':True,'applicationContextBound':True,'policyAbsent':True,'signatureTrustVerified':False,'runtimeTrustAuthorized':False,'testExecutionAuthorized':False}
    def recheck():
        need(sidecars_absent(path) and query_context(path,resource_id=1,language=lang)==selected and sha(path.read_bytes())==expected_sha)
    return result,nt,recheck
