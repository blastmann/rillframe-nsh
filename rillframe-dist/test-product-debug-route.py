"""Synthetic full V2 route, exact source shape and fail-closed gates only.
No Win32, linker, Cargo, device or hosted mutation."""
import copy,json,os,pathlib,runpy,tempfile,time,unittest
from contextlib import contextmanager
from unittest.mock import patch
H=pathlib.Path(__file__).resolve().parent
D=runpy.run_path(str(H/"windows-0111-product-debug-plan.py"))
J=runpy.run_path(str(H/"windows-0111-product-debug-route.py"))
S=runpy.run_path(str(H/"windows-0111-product-fullpath-seam.py"))
O=runpy.run_path(str(H/"windows-0111-product-owned-link.py"))
R=runpy.run_path(str(H/"windows-0111-product-root-route.py"))
V=runpy.run_path(str(H/"windows-0111-product-debug-validation.py"))
T=runpy.run_path(str(H/"test-product-debug-identity.py"))
@contextmanager
def scope(*args):yield
class Cases(unittest.TestCase):
 def test_exact_v2_policy_selection_and_no_legacy_fallback(self):
    E=runpy.run_path(str(H/"windows-0111-product-evidence-transport.py"))
    env={"RF_PRODUCT_FULLPATH_REPLAY_0111":"true","RF_STANDARD_USER_NATIVE_0111":"true"}
    p=json.loads(E["workflow_policy"](env,"a"*40,"b"*40))
    self.assertEqual(p["schema"],2);self.assertEqual(p["debugPlanSha256"],J["DEBUG_PLAN_SHA"])
    raw=(H/E["MATERIAL_FILE"]).read_bytes()
    self.assertEqual(O["sha"](raw[:-1]),O["APPROVED_DEBUG_PRODUCT_JOB_SHA256"])
    self.assertEqual(O["sha"]((H/"windows-0111-product-job-material.json").read_bytes()[:-1]),O["APPROVED_PRODUCT_JOB_SHA256"])
    e={**env,"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_REF":"refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_RUN_ID":"42","GITHUB_SHA":"a"*40,"RF_EXPECTED_RECIPE_SHA":"a"*40,"RF_EXPECTED_RECIPE_TREE":"b"*40}
    self.assertEqual(O["policy_gate"](p,e),p)
    for bad in ({**p,"debugPlanSha256":"0"*64},{**p,"releaseAuthorized":True},{**p,"maxMembers":4}):
        with self.assertRaises(ValueError):O["policy_gate"](bad,e)
    with self.assertRaises(ValueError):O["policy_gate"](p,{**e,"RF_PRODUCT_MANAGED_LINK_PROBE_0111":"fixture"})
    old=E["_policy_from_tracked"]((H/"windows-0111-product-job-material.json").read_bytes(),"a"*40,"b"*40)
    with patch.dict(E["workflow_policy"].__globals__,{"ordinary":lambda *_:old.encode()+b"\n"}),self.assertRaises(ValueError):E["workflow_policy"](env,"a"*40,"b"*40)
    self.assertIn("no legacy fallback",__import__("inspect").getsource(R["admit_route"]))
 def run_synthetic(self,bad=None):
    with tempfile.TemporaryDirectory(prefix="rf-debug-route-unit-") as temp:
        # Normalize actual temp root only in test; production requires canonical.
        work=pathlib.Path(temp).resolve();target=work/"cargo";scratch=work/"final-link-scratch";proxy=work/"final-link-proxy"
        actual=target/"x86_64-pc-windows-msvc"/"release"/"deps"/"nsh_platform_windows.dll";mapped=work/"desktop-link.map";receipt=proxy/"receipt.json";rust=work/"rust";compiler=rust/"bin"/"rustc.exe"
        sdk=work/"sdk";linker=work/"msvc"/"link.exe";vclib=work/"vclib"
        for p in (actual.parent,scratch,proxy,compiler.parent,rust/"lib"/"rustlib"/"etc",sdk,linker.parent,vclib):p.mkdir(parents=True,exist_ok=True)
        def write(p,v):p.write_bytes(v);return p
        write(compiler,b"synthetic compiler");write(linker,b"synthetic linker")
        dbg=[write(rust/"lib"/"rustlib"/"etc"/n,n.encode()) for n in D["NATVIS"]]
        generated=actual.parent/"rustcABC123";generated.mkdir()
        dbg += [write(generated/f"nsh_platform_windows-{i}.natvis",f"dependency-{i}".encode()) for i in range(3)]
        definition=write(generated/"lib.def",b"definition");obj=write(generated/"symbols.o",b"object");archive=write(target/"root.rlib",b"archive");syslib=write(sdk/"ucrt.lib",b"system")
        crt=write(vclib/"msvcrt.lib",b"synthetic CRT");fake_crt=D["F"]["meta"](crt.read_bytes())
        base_roots={"target":str(target),"owned-root-scratch":str(scratch),"sdk-ucrt":str(sdk),"msvc-lib":str(vclib)}
        home=work/"registry-home";B=D["B"]
        registry_graph={"cargoLockSha256":B["LOCK"],"packages":[{"name":v[1],"version":v[2],"scope":"normal","sourceArchiveVerified":True,"sourceArchiveSha256":v[4],"source":"registry+https://github.com/rust-lang/crates.io-index"} for v in B["REGISTRY"]]}
        mats=B["expected_registry"](str(home),registry_graph);fake_specs=D["registry_specs"]()
        for role,m in mats.items():
            m["buildSource"]=str(pathlib.Path(m["root"]).parent/"build.rs")
            for key,meta in (("archive","archiveMeta"),("buildSource","buildMeta"),("library","libraryMeta")):
                q=pathlib.Path(m[key]);q.parent.mkdir(parents=True,exist_ok=True);write(q,(role+key).encode());m[meta]=D["F"]["meta"](q.read_bytes());fake_specs[role][meta]=m[meta]
        roots=D["registry_roots"](base_roots,mats);registry_libs=[m["library"] for m in mats.values()]
        if bad=="registry-extra":write(pathlib.Path(next(iter(mats.values()))["root"])/"alien.lib",b"alien")
        if bad=="registry-source-changed":write(pathlib.Path(next(iter(mats.values()))["buildSource"]),b"changed")
        real_registry=D["registry_materials"]
        def synthetic_registry(*a):
            result=real_registry(*a)
            for role,m in result.items():
                for k in ("archiveMeta","buildMeta","libraryMeta"):m[k]=mats[role][k]
            return result
        if bad=="default-collision":write(target/"msvcrt.lib",b"competing")
        env={"RUSTC":str(compiler),R["SOURCE_SHA_ENV"]:"a"*64}
        policy={"schema":2,"debugPlanSha256":J["DEBUG_PLAN_SHA"],"controlledAuxiliaryAllowed":True,"maxSeconds":120,"linker":D["F"]["LINKER"]}
        args=["/DLL","/VERBOSE:LIB","/DEBUG",D["PDBALT"][0],*("/NATVIS:"+str(n) for n in dbg),"/OUT:"+str(actual),"/MAP:"+str(mapped),"/IMPLIB:"+str(actual)+".lib","/DEF:"+str(definition),str(obj),str(archive),"ucrt.lib","/defaultlib:msvcrt",*("/LIBPATH:"+m["root"] for m in mats.values()),*registry_libs,D["PDBALT"][1],"/Brepro"]
        typed=[*("/NATVIS:"+str(n) for n in dbg),"/DEF:"+str(definition),str(obj),str(archive),str(syslib),"/DEFAULTLIB:"+str(crt),str(archive),*registry_libs]
        if bad=="registry-not-recovered":typed.remove(registry_libs[0])
        if bad=="default-absent":args.remove("/defaultlib:msvcrt")
        if bad=="default-not-recovered":typed.remove("/DEFAULTLIB:"+str(crt))
        if bad=="generated-exp":typed.append(str(actual)+".exp")
        records={};closed=[];active=set();counter=0
        @contextmanager
        def hold(api,p,directory=False,acl=False,limit=512<<20,*,read_at=False):
            nonlocal counter
            p=pathlib.Path(p);name=str(p)
            if name not in records:counter+=1;records[name]=counter
            raw=b"" if directory else p.read_bytes()
            identity=(1,0,records[name],len(raw),0,1)
            h={"path":p,"identity":identity,"meta":None if directory else D["F"]["meta"](raw),"chunks":lambda:iter((p.read_bytes(),))}
            if read_at:h["read_at"]=lambda o,n:p.read_bytes()[o:o+n]
            token=(name,counter,len(active));active.add(token)
            try:yield h
            finally:
                active.remove(token);closed.append(name)
                if not directory:self.assertEqual(p.read_bytes(),raw)
        def new(p):
            self.assertFalse(pathlib.Path(p).exists());self.assertTrue(pathlib.Path(p).parent.is_dir())
        def contained(root,p):
            q=pathlib.Path(p).resolve(strict=True);self.assertTrue(q.is_relative_to(pathlib.Path(root).resolve(strict=True)));return q
        F={"canonical":lambda p:pathlib.Path(p).resolve(strict=True),"held_parents":scope,"held_identity":hold,"exact_new_path":new,"W":{"held_path":contained}}
        @contextmanager
        def source(*args):yield {"proof":{"syntheticSourceFirstOnly":True},"graph":{"cargoLockSha256":D["DEBUG_SOURCE_LOCK"],"packages":[{"name":x[0],"version":x[1],"sourceArchiveSha256":x[2],"sourceArchiveVerified":True,"scope":"normal","source":"registry+https://github.com/rust-lang/crates.io-index"} for x in D["DEPENDENCY_VISUALIZERS"]]+registry_graph["packages"]}}
        Rfake={**R,"exact_product_paths":lambda *a:None,"held_source_first":source,"input_roots":lambda *a:base_roots,"exact_registry_home":lambda *a:str(home)}
        calls=[]
        def capture(policy,e,link,tag,original,responses,binding,scratch_arg,work_arg,target_arg,out,map_arg,cwd,roots_arg,dirs,context,direct,recovered,argument,deadline,debug):
            calls.append(tag);self.assertEqual(original,args);self.assertEqual(roots_arg,roots);self.assertIn(str(crt),direct);self.assertIn(str(crt),{x[0] for x in active});self.assertTrue(set(registry_libs)<=set(direct));self.assertTrue(set(debug["registryHeld"])=={m[k] for m in mats.values() for k in ("archive","buildSource")} and all(n in {x[0] for x in active} for n in debug["registryHeld"]))
            db=debug["debuggerHeld"];roles=D["debugger_candidates"](args,str(rust),str(actual));projection=D["debugger_holds"](str(rust),db,deadline=deadline,product_paths=roles)
            plan=D["debug_plan"](args,str(work),str(target),str(actual),str(mapped),e,str(rust),projection,product=True)
            raw_rsp=S["P"]["response_bytes"](typed)
            # Test double mints synthetic actual-file data and owner metadata.
            # Actual Win32 Job owner/controlled termination is NOT run.
            data={"dll":T["dll"](),"map":b"synthetic map","rsp":raw_rsp,"implib":b"!<arch>\nsynthetic","exp":b"exp"+tag.encode(),"pdb":T["pdb"]()}
            if tag=="second":
                self.assertTrue(recovered);self.assertTrue(argument);self.assertEqual(set(debug["firstOutputHandles"]),set(D["FILE_ROLES"]))
                self.assertTrue(all(str(h["path"]) in {x[0] for x in active} for h in recovered.values()))
                p=bytearray(data["pdb"]);p[-1]=1;data["pdb"]=bytes(p)
                if bad=="second-rsp":data["rsp"]=S["P"]["response_bytes"](typed[:-2]+[typed[-1],typed[-2]])
            for k,n in plan[tag+"Outputs"].items():
                if bad=="missing-pdb" and tag=="first" and k=="pdb":continue
                h=debug["outputStack"].enter_context(hold(None,write(pathlib.Path(n),data[k]),read_at=k in ("dll","pdb")));debug["outputHandles"][k]=h
            snaps=D["output_snapshot"](plan,tag,debug["outputHandles"],deadline=deadline)
            outputs={k:v["meta"] for k,v in snaps.items()}
            root_id=("2" if tag=="first" else "3")*64;aux_id=("4" if tag=="first" else "5")*64
            argv=[*args,plan["firstExtraOption"]] if tag=="first" else ["@"+plan["secondResponsePath"]]
            job={"scope":"EXACT_PRODUCT_ROOT_MANAGED_LINK_ONLY","argvSha256":S["sha"](S["body"](argv)),"executionContextSha256":context,"linker":policy["linker"],"rootIdentitySha256":root_id,"assignedBeforeResume":True,"rootExitCode":0,"jobTotal":3,"jobActive":0,"allLifetimeMembersObserved":True,"stdoutEof":True,"stderrEof":True,"stdout":D["F"]["meta"](b"stdout"),"stderr":D["F"]["meta"](b""),"naturalDrain":False,"forcedTermination":True,"controlledAuxiliaryDrain":True,"authority":False,"productControlledBasisSha256":S["controlled_leaf"]()["RECEIPT_SHA"],"controlledAuxiliaryProof":{"identitySha256":aux_id,"signalExitCode":0xe0000111,"preJobTotal":3,"preJobActive":1,"postJobTotal":3,"postJobActive":0,"terminationHandleRebound":True,"exitEventObserved":True,"zeroObserved":True,"preOutput":outputs,"postOutput":outputs}}
            return job,b"stdout",b"",[]
        # Exact actual input pins are independently tested; synthetic basis
        # only enables small deterministic files in this route unit.
        fake_basis={"debuggerInputs":{n.name:D["F"]["meta"](n.read_bytes()) for n in dbg}}
        fake_deps=tuple((*x[:4],len(n.read_bytes()),D["sha"](n.read_bytes())) for x,n in zip(D["DEPENDENCY_VISUALIZERS"],dbg[4:]))
        with patch.dict(D["debugger_holds"].__globals__,{"basis":lambda raw:fake_basis,"DEPENDENCY_VISUALIZERS":fake_deps,"DEFAULT_CRT_META":fake_crt,"default_basis":lambda:D["DEFAULT_CRT_ROLE"],"registry_specs":lambda:fake_specs}),patch.dict(D,{"registry_materials":synthetic_registry}):
            if bad:
                with self.assertRaises(ValueError):J["run"](Rfake,{**O,"capture_product_link":capture},S,F,D,policy,(H/S["TINY_FILE"]).read_bytes(),env,args,linker,scratch,target,actual,mapped,receipt,None,{})
                self.assertFalse(active)
                return calls
            log,raw=J["run"](Rfake,{**O,"capture_product_link":capture},S,F,D,policy,(H/S["TINY_FILE"]).read_bytes(),env,args,linker,scratch,target,actual,mapped,receipt,None,{})
        self.assertFalse(active);self.assertEqual(calls,["first","second"])
        side=json.loads(raw);self.assertEqual(side["schema"],2);self.assertEqual(side["debugObservation"]["rawByteEquality"],dict.fromkeys(D["FILE_ROLES"],True)|{"pdb":False,"exp":False})
        self.assertTrue(side["strictBinaryBytesEqual"]);self.assertFalse(side["firstImplicitPreheld"]);self.assertFalse(side["completeLinkedClosureVerified"]);self.assertFalse(side["rightsApproved"]);self.assertFalse(side["releaseAuthorized"])
        # Reuse exact helper projection; substitute only synthetic debugger
        # byte pins for this intentionally fake unit invocation.
        with patch.dict(V["validate_debug"].__globals__,{"DEBUG_META":{role:fake_basis["debuggerInputs"][n.name] for role,n in zip(D["PRODUCT_DEBUG_ROLES"],dbg)}}):
            self.assertTrue(V["validate_debug"](side,{**D,"DEFAULT_CRT_META":fake_crt,"registry_specs":lambda:fake_specs}))
        return calls
 def test_exact_new_output_parent_closure(self):
    with tempfile.TemporaryDirectory(prefix="rf-output-closure-unit-") as temp:
        p=pathlib.Path(temp).resolve();d=p/"deps";d.mkdir()
        prior=d/"prior.rlib";prior.write_bytes(b"prior")
        names={k:str(d/(k+".out")) for k in D["FILE_ROLES"]}
        before=O["debug_output_directory_snapshot"](names)
        for n in names.values():pathlib.Path(n).write_bytes(b"x")
        self.assertTrue(O["debug_output_directory_check"](names,before))
        extra=d/"unexpected.ilk";extra.write_bytes(b"x")
        with self.assertRaisesRegex(ValueError,"no extra directory entries"):O["debug_output_directory_check"](names,before)
        extra.unlink();prior.unlink()
        with self.assertRaises(ValueError):O["debug_output_directory_check"](names,before)
 def test_full_synthetic_route(self):self.assertEqual(self.run_synthetic(),["first","second"])
 def test_reject_generated_exp_and_missing_output(self):
    self.assertEqual(self.run_synthetic("generated-exp"),["first"])
    self.assertEqual(self.run_synthetic("missing-pdb"),["first"])
 def test_refuse_default_missing_competitor_or_not_recovered(self):
    self.assertEqual(self.run_synthetic("default-absent"),[])
    self.assertEqual(self.run_synthetic("default-collision"),[])
    self.assertEqual(self.run_synthetic("default-not-recovered"),["first"])
 def test_registry_changed_extra_or_missing_recovered_refused(self):
    self.assertEqual(self.run_synthetic("registry-extra"),[])
    self.assertEqual(self.run_synthetic("registry-source-changed"),[])
    self.assertEqual(self.run_synthetic("registry-not-recovered"),["first"])
 def test_reject_second_response_order(self):self.assertEqual(self.run_synthetic("second-rsp"),["first","second"])
if __name__=="__main__":unittest.main()
