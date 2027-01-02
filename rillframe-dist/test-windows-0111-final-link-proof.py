"""Source/parser tests only. No actual linker, Cargo, ACL or native execution."""
import ctypes as C
import hashlib,io,os,runpy,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
M=runpy.run_path(str(Path(__file__).with_name("windows-0111-final-link-proof.py")))

def sha(b):return hashlib.sha256(b).hexdigest()
class FakeChild:
    def __init__(self,data,code=0):self.stdout=io.BytesIO(data);self.code=code;self.done=False
    def __enter__(self):return self
    def __exit__(self,*_):return False
    def poll(self):return self.code if self.done else None
    def wait(self,timeout):self.done=True;return self.code
    def kill(self):self.done=True

class FakeHandles:
    """Fake only. Model share locks; no actual Windows API/ACL calls."""
    def __init__(self):self.active={};self.next=1;self.opens=[];self.denied=[]
    def open(self,path,access,share,*_):
        p=Path(path);h=self.next;self.next+=1;self.active[h]=[p,access,share,0];self.opens.append((p,access,share));return h
    def close(self,h):self.active.pop(h);return True
    def final(self,h,buf,n,flags):buf.value="\\\\?\\"+str(self.active[h][0]);return len(buf.value)
    def file_identity(self,h,directory):
        p=self.active[h][0];s=p.stat();return (s.st_dev,s.st_ino>>32,s.st_ino&0xffffffff,s.st_size,s.st_mtime_ns>>32,s.st_mtime_ns&0xffffffff)
    def seek(self,h,offset,*_):self.active[h][3]=offset;return True
    def read(self,h,buf,n,got,*_):
        p,_,_,offset=self.active[h];data=p.read_bytes()[offset:offset+n];C.memmove(buf,data,len(data));got._obj.value=len(data);self.active[h][3]+=len(data);return True
    def replace_restore(self,path):
        path=Path(path)
        if any((p==path or p in path.parents) and not share&4 for p,_,share,_ in self.active.values()):self.denied.append(path);raise PermissionError("fake no-delete lock")
        raise AssertionError("replacement was not protected")
    def write_restore(self,path):
        if any(p==path and not share&2 for p,_,share,_ in self.active.values()):self.denied.append(path);raise PermissionError("fake no-write lock")
        raise AssertionError("write was not protected")

class Tests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory(prefix="rf-root-link-fixture-");self.addCleanup(t.cleanup);self.root=Path(t.name).resolve(strict=True)
        self.target=self.root/"target";self.scratch=self.root/"scratch";self.scratch.mkdir()
        self.release=self.target/M["TARGET"]/"release";self.deps=self.release/"deps";self.deps.mkdir(parents=True)
        self.dll=self.deps/M["DLL"];self.map=self.root/"desktop-link.map"
        self.args=["/OUT:"+str(self.dll),"/MAP:"+str(self.map),"/VERBOSE:LIB","/NOLOGO"]
        self.api=FakeHandles()
        with M["held_identity"](self.api,self.root,True) as anchor:self.anchor=(self.root,anchor["identity"][:3],M["named_id"](self.root))
    def binding(self,args):return M["root_binding"](args,self.scratch,self.target,self.map)
    def test_direct_exact(self):
        actual,rows,digest=self.binding(self.args);self.assertEqual(actual,self.dll);self.assertEqual(rows,[]);self.assertEqual(digest,sha(M["OLD"]["body"](self.args)))
    def test_response_utf16_bom(self):
        path=self.scratch/"linker-arguments";raw=b"\xff\xfe"+("\n".join('"'+x+'"' for x in self.args)+"\n").encode("utf-16-le");path.write_bytes(raw)
        actual,rows,_=self.binding(["@"+str(path)]);self.assertEqual(actual,self.dll);self.assertEqual(rows,[(path,len(raw),sha(raw))])
    def test_missing_duplicate_foreign(self):
        for args in [self.args[:-2],self.args+[self.args[0]],self.args+["/VERBOSE"], ["/OUT:"+str(self.root/"other.dll"),*self.args[1:]],[self.args[0],"/MAP:"+str(self.root/"other.map"),*self.args[2:]]]:
            with self.subTest(args=args),self.assertRaises(ValueError):self.binding(args)
    def test_existing_output_and_alias(self):
        self.dll.write_bytes(b"prior")
        with self.assertRaises(ValueError):self.binding(self.args)
        self.dll.unlink();alias=self.deps/".."/"deps"/M["DLL"]
        with self.assertRaises(ValueError):self.binding(["/OUT:"+str(alias),*self.args[1:]])
    def test_response_outside_nested_and_ambiguous(self):
        other=self.root/"other.rsp";other.write_bytes(b"outside")
        with self.assertRaises(ValueError):self.binding(["@"+str(other)])
        p=self.scratch/"inner.rsp"
        for raw in (b"@nested.rsp\n",b'"first" "second"\n',b"\xfe\xffbad"):
            p.write_bytes(raw)
            with self.assertRaises(ValueError):self.binding(["@"+str(p)])
    def test_response_bound_before_read(self):
        p=self.scratch/"large.rsp";p.write_bytes(b"x"*32)
        with patch.dict(M["OLD"],{"CAP":16}),self.assertRaises(ValueError):self.binding(["@"+str(p)])
    def test_actual_direct_output_shape_projection(self):
        raw=(b"Searching C:\\VS\\lib\\vcruntime.lib:\r\n    Found __CxxFrameHandler4\r\n      Referenced in C:\\target\\guard.lib(cxx_guard.o)\r\n      Loaded C:\\VS\\lib\\vcruntime.lib(fh4.obj)\r\nSearching other.lib:\r\n  Loaded broken row\r\n")
        r=M["project_verbose"](raw);self.assertEqual((r["searchingRows"],r["loadedRows"],r["unparsedLoadedRows"],r["fh4AdjacentCausalCandidates"]),(2,2,1,1));self.assertFalse(r["completeLinkedClosureVerified"]);self.assertNotIn("VS",str(r))
    def test_searching_not_loaded_and_forged_neighborhood(self):
        raw=b"Searching vcruntime.lib:\nFound __CxxFrameHandler4\nReferenced in guard.lib(cxx_guard.o)\nSearching another.lib:\nLoaded another.lib(member.o)\n";r=M["project_verbose"](raw);self.assertEqual(r["fh4AdjacentCausalCandidates"],0);self.assertEqual(r["loadedRows"],1)
    def test_map_origin_rows_no_raw_names(self):
        raw=b" Address Publics by Value Rva+Base Lib:Object\r\n 0001:00000001  symbol 0000000140001000 f libsample.rlib:member.o\r\n 0001:00000002  __CxxFrameHandler4 0000000140001001 VCRUNTIME140_1.dll\r\n"
        r=M["project_map"](raw);self.assertEqual(r["archiveOriginNameHashes"],[[sha(b"libsample.rlib"),1]]);self.assertEqual(r["rowsWithoutArchiveOrigin"],1);self.assertNotIn("libsample",str(r));self.assertFalse(r["completeLinkedClosureVerified"])
    def test_map_no_public_data_refused(self):
        with self.assertRaises(ValueError):M["project_map"](b"not a map")
    def test_bounded_direct_child_mock(self):
        data=b"Loaded x.lib(y.o)\n";out=self.root/"direct.txt";calls=[]
        def fake(argv,**kw):calls.append((argv,kw));return FakeChild(data)
        r=M["bounded_link"](self.root/"link.exe",self.args,out,popen=fake);self.assertEqual(r,{"bytes":len(data),"sha256":sha(data)});self.assertEqual(out.read_bytes(),data);self.assertEqual(len(calls),1)
    def test_bounded_child_failures(self):
        with patch.dict(M["bounded_link"].__globals__,{"CAP":4}),self.assertRaises(ValueError):M["bounded_link"](self.root/"link.exe",self.args,self.root/"capped",popen=lambda *a,**k:FakeChild(b"longer"))
        with self.assertRaises(ValueError):M["bounded_link"](self.root/"link.exe",self.args,self.root/"failed",popen=lambda *a,**k:FakeChild(b"x",1))
    def stage(self,digest,apply,anchor=None):
        return M["stage_candidate"](self.root,self.dll,digest,{},stage_anchor=self.anchor if anchor is None else anchor,apis_factory=lambda:self.api,apply_acl=apply)
    def test_acl_stage_mock_exact_scope(self):
        self.dll.write_bytes(b"exact candidate");calls=[]
        def apply(api,directory,file):
            self.assertIs(api,self.api);d=api.active[directory];f=api.active[file];self.assertEqual(d[0],self.root/"restricted-candidate");self.assertEqual(f[0],d[0]/M["DLL"]);self.assertTrue(d[1]&0x40000 and f[1]&0x40000);self.assertEqual((d[2],f[2]),(3,1));calls.append((d[0],f[0]))
            for path in (d[0],f[0],self.root,self.dll):
                with self.assertRaises(PermissionError):api.replace_restore(path)
            with self.assertRaises(PermissionError):api.write_restore(self.dll)
        dst=self.stage(sha(b"exact candidate"),apply)
        self.assertEqual(dst,self.root/"restricted-candidate"/M["DLL"]);self.assertEqual(dst.read_bytes(),self.dll.read_bytes());self.assertEqual(calls,[(dst.parent,dst)]);self.assertFalse(self.api.active)
        self.assertIn("D:P",M["stage_sddl"]("S-1-5-21-1-2-3-4",True));self.assertIn(";;;OW)",M["stage_sddl"]("S-1-5-21-1-2-3-4",False))
        with self.assertRaises(ValueError):self.stage(sha(b"exact candidate"),apply)
    def test_staged_access_callback_while_source_and_stage_held(self):
        self.dll.write_bytes(b"exact candidate");calls=[]
        def observe(path):
            self.assertEqual(path,self.root/"restricted-candidate"/M["DLL"])
            self.assertTrue(any(p==self.dll and share==1 for p,_,share,_ in self.api.active.values()))
            self.assertTrue(any(p==path and share==1 for p,_,share,_ in self.api.active.values()))
            self.assertTrue(any(p==path.parent and not share&4 for p,_,share,_ in self.api.active.values()))
            calls.append(path);return {"status":"MOCK_ONLY"}
        result=M["stage_candidate"](self.root,self.dll,sha(b"exact candidate"),{},stage_anchor=self.anchor,apis_factory=lambda:self.api,apply_acl=lambda *a:None,observe=observe)
        self.assertEqual(result,(calls[0],{"status":"MOCK_ONLY"}));self.assertFalse(self.api.active)
    def test_acl_wrong_input_and_foreign_anchor(self):
        self.dll.write_bytes(b"exact")
        for digest,apply,anchor in [(sha(b"wrong"),lambda *a:None,None),(sha(b"exact"),None,None),(sha(b"exact"),lambda *a:None,(self.target,self.anchor[1],self.anchor[2]))]:
            with self.assertRaises(ValueError):self.stage(digest,apply,anchor)
        self.assertFalse((self.root/"restricted-candidate").exists())
    def test_acl_corrupt_after_apply(self):
        self.dll.write_bytes(b"exact")
        with self.assertRaises(ValueError):self.stage(sha(b"exact"),lambda api,d,f:api.active[f][0].write_bytes(b"changed"))
    def test_held_inputs_response_archive_replace_restore(self):
        response=self.scratch/"linker-arguments";response.write_bytes(b"args");archive=self.deps/"libfoo.rlib";archive.write_bytes(b"archive")
        observed=[(self.scratch,response,{"bytes":4,"sha256":sha(b"args")}),(self.target,archive,{"bytes":7,"sha256":sha(b"archive")})]
        with M["held_inputs"](self.api,observed,[self.dll,self.map]) as held:
            self.assertEqual(set(held),{response,archive});self.assertTrue(all(self.api.active[row["handle"]][2]==1 for row in held.values()))
            for p in (response,archive):
                with self.assertRaises(PermissionError):self.api.replace_restore(p)
                with self.assertRaises(PermissionError):self.api.write_restore(p)
        self.assertFalse(self.api.active)
        archive.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            with M["held_inputs"](self.api,observed):self.fail("wrong archive reached link")
    def test_direct_hardlink_spellings_both_held(self):
        archive=self.deps/"libfoo.rlib";archive.write_bytes(b"archive");alias=self.deps/"libalias.rlib";os.link(archive,alias)
        observed=[(self.target,archive,{"bytes":7,"sha256":sha(b"archive")})]
        result=M["bind_all_direct_spellings"]([str(archive),str(alias)],self.target,observed)
        self.assertEqual([p for _,p,_ in result],[archive,alias])
        with M["held_inputs"](self.api,result) as held:self.assertEqual(set(held),{archive,alias})
        foreign=self.deps/"new.lib";foreign.write_bytes(b"new")
        with self.assertRaises(ValueError):M["bind_all_direct_spellings"]([str(foreign)],self.target,observed)
    def test_pinned_compiler_no_path_lookup(self):
        compiler=self.root/"rustc.exe";compiler.write_bytes(b"compiler");linker=self.root/"link.exe";linker.write_bytes(b"linker")
        cmeta={"bytes":8,"sha256":sha(b"compiler")};lmeta={"size":6,"sha256":sha(b"linker"),"version":"14.52.37032.0","bannerSha256":sha(b"banner")};calls=[]
        def hash_exe(path):b=Path(path).read_bytes();return {"bytes":len(b),"sha256":sha(b)}
        def output(argv,**kwargs):self.assertEqual(argv,[str(compiler),"-vV"]);calls.append(argv);return b"rustc 1.99.1 (58cf8f9c3 2026-10-13)\ncommit-hash: 58cf8f9c35b355199727627d07ae34a4e2846d67\nhost: x86_64-pc-windows-msvc\n"
        def run(argv,**kwargs):self.assertEqual(argv[0],str(compiler));self.assertTrue(any(p==compiler and share==1 for p,_,share,_ in self.api.active.values()));calls.append(argv);Path(argv[-1]).write_bytes(b"proxy")
        with patch.dict(M["OLD"],{"hash_executable":hash_exe}),patch.object(M["subprocess"],"check_output",output),patch.object(M["subprocess"],"run",run),patch.object(M["sys"],"executable",str(compiler)):
            result=M["prepare"](self.root,self.root,self.target,{},linker,lmeta,compiler,cmeta,lambda:self.api)
        self.assertEqual(len(calls),2);self.assertEqual(result[-2],cmeta);self.assertFalse(self.api.active)
    def test_diagnostic_bootstrap_suppresses_raw_output(self):
        compiler=self.root/"rustc.exe";compiler.write_bytes(b"compiler");linker=self.root/"link.exe";linker.write_bytes(b"linker")
        cmeta={"bytes":8,"sha256":sha(b"compiler")};lmeta={"size":6,"sha256":sha(b"linker"),"version":"14.52.37032.0","bannerSha256":sha(b"banner")};calls=[]
        def hash_exe(path):b=Path(path).read_bytes();return {"bytes":len(b),"sha256":sha(b)}
        def output(argv,**kwargs):
            self.assertEqual(kwargs["stderr"],M["subprocess"].DEVNULL);calls.append("version")
            return b"rustc 1.99.1 (58cf8f9c3 2026-10-13)\ncommit-hash: 58cf8f9c35b355199727627d07ae34a4e2846d67\nhost: x86_64-pc-windows-msvc\n"
        def run(argv,**kwargs):
            self.assertEqual(kwargs["stdout"],M["subprocess"].DEVNULL);self.assertEqual(kwargs["stderr"],M["subprocess"].DEVNULL);calls.append("bootstrap");Path(argv[-1]).write_bytes(b"proxy")
        with patch.dict(M["OLD"],{"hash_executable":hash_exe}),patch.object(M["subprocess"],"check_output",output),patch.object(M["subprocess"],"run",run),patch.object(M["sys"],"executable",str(compiler)):
            with self.assertRaises(ValueError):M["prepare"](self.root,self.root,self.target,{},linker,lmeta,compiler,cmeta,lambda:self.api,quiet_diagnostic=True)
            e={"RF_PRODUCT_MANAGED_LINK_PROBE_0111":"product-argv","RF_PRODUCT_FULLPATH_REPLAY_0111":"false"}
            M["prepare"](self.root,self.root,self.target,e,linker,lmeta,compiler,cmeta,lambda:self.api,quiet_diagnostic=True)
        self.assertEqual(calls,["version","bootstrap"]);self.assertFalse(self.api.active)
    def test_compiled_proxy_held_across_root_call_and_finish_scope(self):
        runner=self.root/"final-link-proxy";runner.mkdir();proxy=runner/"link.exe";proxy.write_bytes(b"exact proxy")
        meta={"bytes":11,"sha256":sha(b"exact proxy")};calls=[]
        with M["held_compiled_proxy"](self.root,proxy,meta,self.anchor,lambda:self.api) as scope:
            self.assertTrue(scope.active);self.assertEqual(self.api.active[scope.handle][0],proxy);self.assertEqual(self.api.active[scope.handle][2],1)
            # Model both root Cargo child start and finish while held. The
            # real OS share semantics remain to be tested in the hosted job.
            for phase in ("cargo-root","finish"):
                calls.append(phase);scope.verify(self.root,meta)
                with self.assertRaises(PermissionError):self.api.replace_restore(proxy)
                with self.assertRaises(PermissionError):self.api.write_restore(proxy)
        self.assertEqual(calls,["cargo-root","finish"]);self.assertFalse(scope.active);self.assertFalse(self.api.active)
        with self.assertRaisesRegex(ValueError,"proxy-scope-required"):M["finish"](self.root,self.dll,self.map,{},meta,proxy_scope=scope)
        with self.assertRaisesRegex(ValueError,"proxy-scope-required"):M["finish"](self.root,self.dll,self.map,{},meta,proxy_scope={"active":True})
    def test_compiled_proxy_foreign_or_wrong_digest_refused(self):
        runner=self.root/"final-link-proxy";runner.mkdir();proxy=runner/"link.exe";proxy.write_bytes(b"exact proxy")
        foreign=self.root/"other.exe";foreign.write_bytes(b"exact proxy")
        meta={"bytes":11,"sha256":sha(b"exact proxy")};bad={"bytes":11,"sha256":sha(b"wrong")}
        for path,pin in ((foreign,meta),(proxy,bad)):
            with self.assertRaises(ValueError):
                with M["held_compiled_proxy"](self.root,path,pin,self.anchor,lambda:self.api):self.fail("unverified proxy launched")
        self.assertFalse(self.api.active)
    def test_parent_access_actual_shape_mock_one_writable(self):
        from contextlib import contextmanager
        self.dll.write_bytes(b"candidate");dst=self.stage(sha(b"candidate"),lambda *a:None)
        class Api:
            @contextmanager
            def held(self,path,isdir):
                assert isdir;yield path,sha(str(path).encode()),None
            def effective_access(self,handle,imp):
                mask=0x1200af if handle==dst.parent.parent else 0x1200a9
                return {"securityDescriptorSha256":sha(b"sd"),"accessCheckApiSuccess":True,"accessStatus":True,"maximumAllowedMappedAccess":mask,"readOnlyCandidate":mask==0x1200a9}
        r=M["observe_stage_parents"](dst,Api(),1,{"identitySha256":sha(b"imp")},lambda mask:mask==0x1200a9)
        self.assertFalse(r["allReadOnlyCandidate"]);self.assertFalse(r["nativeLoadAuthorized"]);self.assertEqual(r["candidateParentCount"],len(dst.parent.parents));self.assertEqual(r["rows"][0]["maximumAllowedMappedAccess"],0x1200af);self.assertNotIn(str(self.root),str(r))
    def test_direct_receipt_negative_authority_and_bad_archive(self):
        import copy
        a={"argumentCount":4,"argumentEncoding":"ordered-json-string-list-v1","argumentSha256":sha(b"args"),"responseFiles":[],"directArchiveInputs":[{"ordinal":1,"basename":"foo.rlib","bytes":8,"sha256":sha(b"foo")}],"unresolvedArchiveArguments":0,"unresolvedArchiveArgumentRows":[],"unparsedResponseFiles":0,"archiveListComplete":False,"librarySearchResolved":False};meta={"bytes":12,"sha256":sha(b"meta")}
        r={"schema":"windows-0111-direct-root-link-v1","arguments":a,"expandedArgumentSha256":sha(b"expanded"),"linkerExecutable":meta,"linkExitCode":0,"linkerDiagnostic":meta,"rootDll":meta,"map":meta,"rawArgumentsIncluded":False,"rawResponseIncluded":False,"rawNativeDiagnosticsIncluded":False,"completeProvenanceVerified":False,"nativeLoadAuthorized":False}
        M["validate_direct_receipt"](r,meta)
        for mode in range(4):
            bad=copy.deepcopy(r)
            if mode==0:bad["nativeLoadAuthorized"]=True
            elif mode==1:bad["arguments"]["directArchiveInputs"][0]["basename"]="outside/abc.rlib"
            elif mode==2:bad["arguments"]["unparsedResponseFiles"]=1
            else:bad["rootDll"]["bytes"]=True
            with self.assertRaises(ValueError):M["validate_direct_receipt"](bad,meta)
if __name__=="__main__":unittest.main()
