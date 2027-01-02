"""Pure synthetic route regression. No native handle, tool, process or CI."""
import ast,inspect,json,os,pathlib,runpy,tempfile,time,unittest
from contextlib import contextmanager
from unittest.mock import patch
HERE=pathlib.Path(__file__).resolve().parent
R=runpy.run_path(str(HERE/"windows-0111-product-root-route.py"))
O=runpy.run_path(str(HERE/"windows-0111-product-owned-link.py"))
S=runpy.run_path(str(HERE/"windows-0111-product-fullpath-seam.py"));P=S["P"];F=P["F"]
T=runpy.run_path(str(HERE/"test-product-fullpath-seam.py"))
class Route(unittest.TestCase):
 def test_dormant_before_policy_or_native(self):
    loader=R["exact_source"]
    def parked(name,pin):
        actual=loader(name,pin)
        return {**actual,"APPROVED_PRODUCT_JOB_SHA256":None} if name=="windows-0111-product-owned-link.py" else actual
    with patch.dict(R["admit_route"].__globals__,{"exact_source":parked}):
        with self.assertRaisesRegex(ValueError,"PRODUCT_JOB_DORMANT"):R["admit_route"]({R["MODE"]:"true"})
        with self.assertRaisesRegex(ValueError,"PRODUCT_JOB_DORMANT"):R["run_product_root"]({R["MODE"]:"true"},*([None]*9))
    with self.assertRaisesRegex(ValueError,"not selected"):R["admit_route"]({})
    self.assertEqual(O["APPROVED_PRODUCT_JOB_SHA256"],O["sha"]((HERE/"windows-0111-product-controlled-material-proposal.json").read_bytes()[:-1]))
 def test_proposed_control_material_is_exact_but_live_gates_parked(self):
    import copy
    ctl=O["load_exact"]("windows-0111-product-controlled-evidence.py",O["CONTROLLED_LEAF_SHA"])
    raw=(HERE/"windows-0111-product-controlled-material-proposal.json").read_bytes();material=json.loads(raw)
    self.assertEqual(raw,ctl["canonical"](material));self.assertEqual(material["imagePins"],ctl["actual_basis"]());self.assertEqual((HERE/"windows-0111-product-job-material.json").read_bytes(),raw)
    T=runpy.run_path(str(HERE/"windows-0111-product-evidence-transport.py"));policy=json.loads(T["_policy_from_tracked"](raw,"a"*40,"b"*40))
    env={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_REF":"refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_RUN_ID":"42","GITHUB_SHA":"a"*40,"RF_EXPECTED_RECIPE_SHA":"a"*40,"RF_EXPECTED_RECIPE_TREE":"b"*40,"RF_PRODUCT_FULLPATH_REPLAY_0111":"true","RF_STANDARD_USER_NATIVE_0111":"true"}
    self.assertEqual(O["APPROVED_PRODUCT_JOB_SHA256"],O["sha"]((HERE/"windows-0111-product-controlled-material-proposal.json").read_bytes()[:-1]))
    self.assertEqual(O["policy_gate"](policy,env),policy)
    with patch.dict(O["policy_gate"].__globals__,{"APPROVED_PRODUCT_JOB_SHA256":None}),self.assertRaisesRegex(ValueError,"PRODUCT_JOB_DORMANT"):O["policy_gate"](policy,env)
    def maybe_admit(p,e=env):
        pin=O["sha"](O["body"]({k:v for k,v in p.items() if k not in ("recipe","tree")}))
        with patch.dict(O["policy_gate"].__globals__,{"APPROVED_PRODUCT_JOB_SHA256":pin}):return O["policy_gate"](p,e)
    self.assertEqual(maybe_admit(policy),policy)
    for k,v in (("controlledReceiptSha256","0"*64),("maxMembers",4),("systemConsole",{}),("releaseAuthorized",True),("imagePins",{"link.exe":material["imagePins"]["link.exe"]})):
        with self.assertRaises(ValueError):maybe_admit({**policy,k:v})
    for bad in ({**env,"GITHUB_RUN_ID":"52988818175"},{**env,"RF_PRODUCT_MANAGED_LINK_PROBE_0111":"fixture"}):
        with self.assertRaises(ValueError):maybe_admit(policy,bad)
    S["admit"]((HERE/S["TINY_FILE"]).read_bytes(),P["F"]["LINKER"])
    D=runpy.run_path(str(HERE/"windows-0111-source-compile-diagnostic.py"));D["require_source_first_pins"](D["source_first_policy"]())
    N=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"));self.assertEqual(N["SELF_FOREIGN_POLICY_SHA256"],N["sha"](N["G"]["canonical"](N["self_foreign_policy"]())))
 def test_pre_signal_product_output_projection_failclosed(self):
    Z=T["S"];map_module=runpy.run_path(str(HERE/"test-windows-0111-fullpath-rsp.py"))
    raw_map=map_module["map_bytes"]() if "map_bytes" in map_module else b" Address Publics by Value Rva+Base Lib:Object\n 0001:00000000 X 0000000180001000 f  foo:bar.obj\n"
    roots=T["ROOTS"];names=T["NAMES"];direct={n:F["meta"](T["DATA"][n]) for n in T["EXPLICIT"]}
    raw={"dll":b"synthetic PE","map":raw_map,"rsp":Z["rsp"](names)}
    pe={"inspect":lambda data,**kw:self.assertEqual(data,b"synthetic PE")}
    def verify(v,meta=None,recovered=None):
        if meta is None:meta={k:F["meta"](b) for k,b in v.items()}
        return O["verify_product_outputs"](v,meta,P,pe,roots,direct,T["EXPLICIT"],recovered)
    self.assertEqual(verify(raw),{k:F["meta"](b) for k,b in raw.items()})
    self.assertEqual(verify(raw,recovered=dict.fromkeys(names)),{k:F["meta"](b) for k,b in raw.items()})
    for bad in ({**raw,"rsp":b"unknown response"},{**raw,"map":b"unknown map"},{**raw,"implib":b"not archive"},{**raw,"unknown":b"x"}):
        with self.assertRaises(ValueError):verify(bad)
    with self.assertRaises(ValueError):verify(raw,recovered={})
    met={k:F["meta"](b) for k,b in raw.items()};met["dll"]["sha256"]="0"*64
    with self.assertRaises(ValueError):verify(raw,met)
 def test_existing_proxy_route_and_legacy_branch(self):
    tree=ast.parse((HERE/"windows-0111-final-link-proof.py").read_bytes());funcs={n.name:ast.unparse(n) for n in tree.body if isinstance(n,ast.FunctionDef)}
    self.assertLess(funcs["prepare"].index("admit_route"),funcs["prepare"].index("apis_factory()"))
    self.assertLess(funcs["invoke"].index("admit_route"),funcs["invoke"].index("api_scope()"))
    self.assertIn("if product_route is None:",funcs["invoke"]);self.assertIn("bounded_link(linker, args",funcs["invoke"]);self.assertIn("run_product_root",funcs["invoke"])
    self.assertIn("verify_local_receipt",funcs["finish"])
    self.assertIn("result['productReplay'] = {'bytes': len(product_proof), 'sha256': sha(product_proof)}",funcs["invoke"])
    self.assertLess(funcs["finish"].index("bounded_read(p, result['productReplay'])"),funcs["finish"].index("verify_local_receipt"))
    self.assertIn("product_env is not None",funcs["finish"])
 def test_policy_material_no_self_reference(self):
    g=O["policy_gate"].__globals__;policy={"schema":1,"scope":"EXACT_DORMANT_PRODUCT_LINK_JOB","recipe":"a"*40,"tree":"b"*40,"linker":{"bytes":1,"sha256":"a"*64},"gitExecutable":O["exact_host_git_pin"](),"imagePins":{"link.exe":{"bytes":1,"sha256":"a"*64,"signatureSha256":"b"*64}},"maxSeconds":10,"maxMembers":1,"controlledAuxiliaryAllowed":False,"releaseAuthorized":False}
    digest=O["sha"](O["body"]({k:v for k,v in policy.items() if k not in ("recipe","tree")}))
    env={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_REF":"refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":policy["recipe"],"RF_EXPECTED_RECIPE_SHA":policy["recipe"],"RF_EXPECTED_RECIPE_TREE":policy["tree"],"RF_PRODUCT_FULLPATH_REPLAY_0111":"true","RF_STANDARD_USER_NATIVE_0111":"true","RF_EXACT_SOURCE_FIRST_LAYOUT_0111":"false"}
    with patch.dict(g,{"APPROVED_PRODUCT_JOB_SHA256":digest}):
        self.assertEqual(O["policy_gate"](policy,env),policy)
        # Actual external F gate uses this same literal. Admit only the
        # external state (explicit false or absent), never a leaked child mode.
        F=runpy.run_path(str(HERE/"windows-0111-source-first-composite.py"))
        self.assertEqual(F["INTERNAL"],"RF_EXACT_SOURCE_FIRST_LAYOUT_0111")
        fenv={**env,"GITHUB_WORKFLOW_REF":runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))["WORKFLOW"],"GITHUB_RUN_ID":"42","RF_NATIVE_HOST_0111":"false","RF_NATIVE_0111":"false","RF_NATIVE_BASELINE_0111":"false","RF_STANDARD_USER_PREFLIGHT_0111":"false","RF_STANDARD_USER_CPWL_0111":"false"}
        fp=F["sha"](F["canonical"](F["policy"]()))
        with patch.dict(F["require"].__globals__,{"POLICY_SHA256":fp}):
            self.assertEqual(F["require"](fenv),F["policy"]())
            self.assertEqual(O["policy_gate"](policy,fenv),policy)
            absent={k:v for k,v in fenv.items() if k!=F["INTERNAL"]}
            self.assertEqual(F["require"](absent),F["policy"]())
            self.assertEqual(O["policy_gate"](policy,absent),policy)
            leaked={**fenv,F["INTERNAL"]:"true"}
            with self.assertRaises(ValueError):F["require"](leaked)
            with self.assertRaisesRegex(ValueError,"exclusive product role"):O["policy_gate"](policy,leaked)
            # The legitimate native child state remains valid only for F's
            # internal context; it can never pass the product external gate.
            internal={**leaked,F["LOCALE"]:"true"}
            self.assertEqual(F["require"](internal,internal=True),F["policy"]())
            with self.assertRaisesRegex(ValueError,"exclusive product role"):O["policy_gate"](policy,internal)
        with self.assertRaises(ValueError):O["policy_gate"]({**policy,"recipe":"c"*40},env)
        with self.assertRaises(ValueError):O["policy_gate"]({**policy,"maxSeconds":11},env)
        changed={**policy,"recipe":"c"*40,"tree":"d"*40};changed_env={**env,"GITHUB_SHA":"c"*40,"RF_EXPECTED_RECIPE_SHA":"c"*40,"RF_EXPECTED_RECIPE_TREE":"d"*40}
        self.assertEqual(O["policy_gate"](changed,changed_env),changed)
        with patch.dict(O["exact_recipe"].__globals__,{"exact_git":lambda *a:(lambda *a,**kw:policy["recipe"])}):
            with self.assertRaisesRegex(ValueError,"actual product recipe/tree"):O["exact_recipe"](changed,changed_env)
        with self.assertRaisesRegex(ValueError,"exclusive product role"):O["policy_gate"](policy,{**env,"RF_LINK_FORMAT_FIXTURE_0111":"true"})
 def synthetic(self,mode):
    with tempfile.TemporaryDirectory(prefix="rf-route-pure-") as tmp:
        top=pathlib.Path(tmp).resolve();work=top/"work";target=work/"cargo";scratch=work/"final-link-scratch";runner=work/"final-link-proxy";sdk=top/"sdk";actual=target/P["TARGET"]/"release"/"deps"/P["DLL"];mapped=work/"desktop-link.map";receipt=runner/"receipt.json";linker=top/"link.exe"
        for q in (scratch,runner,sdk,actual.parent):q.mkdir(parents=True)
        linker.write_bytes(b"fake linker never invoked");entry=scratch/"root.obj";entry.write_bytes(b"entry");lib=sdk/"ucrt.lib";lib.write_bytes(b"lib")
        args=["/NOLOGO","/DLL","/MACHINE:X64","/INCREMENTAL:NO","/VERBOSE:LIB","/OUT:"+str(actual),"/MAP:"+str(mapped),str(entry),"ucrt.lib","/LIBPATH:"+str(sdk)]
        roots={"target":str(target),"owned-root-scratch":str(scratch),"sdk-ucrt":str(sdk)};events=[];active=set();raw_rsp=T["S"]["rsp"]([str(entry),str(lib)])
        def canonical(q):q=pathlib.Path(q);assert q.exists();return q
        def fresh(q):q=pathlib.Path(q);assert q.parent.exists() and not q.exists();return q
        @contextmanager
        def parents(api,paths):yield
        @contextmanager
        def held(api,q,directory=False,limit=None):
            q=canonical(q);identity=(1,0,q.stat().st_ino,0 if directory else q.stat().st_size,0,1);meta=None if directory else F["meta"](q.read_bytes());key=(str(q),len(events));events.append(("hold",str(q)));active.add(key)
            try:yield {"path":q,"identity":identity,"meta":meta,"chunks":lambda:iter((q.read_bytes(),)),"handle":key}
            finally:
                if not directory:assert F["meta"](q.read_bytes())==meta
                active.remove(key);events.append(("close",str(q)))
        FF={"canonical":canonical,"exact_new_path":fresh,"held_identity":held,"held_parents":parents}
        def capture(policy,env,linker_path,role,original,responses,binding,scratch_path,work_path,target_path,out,mapfile,cwd,rootroles,dirs,context,direct,recovered,argument,deadline):
            events.append(("capture",role));assert all(h["handle"] in active for h in dirs.values()) and all(h["handle"] in active for h in direct.values());plan=P["plan"](original,work_path,target_path,out,mapfile,env)
            if role=="first":assert recovered is argument is None;q=plan["firstOutputs"];argv=original+[plan["firstExtraOption"]]
            else:
                assert all(h["handle"] in active for h in recovered.values()) and argument["handle"] in active;assert set(recovered)=={str(entry),str(lib)};q=[n for n in plan["secondOutputs"] if n!=plan["secondResponsePath"]];argv=["@"+plan["secondResponsePath"]]
            for n in q:
                path=pathlib.Path(n);path.write_bytes(raw_rsp if path.suffix==".rsp" else b"different" if mode=="DIFFER" and role=="second" and path.suffix==".dll" else b"same dll" if path.suffix==".dll" else b"map")
            if mode=="EXTRA" and role=="second":(work/"final-link-replay"/"unplanned.txt").write_bytes(b"x")
            j=T["job"](argv,"a" if role=="first" else "b");j["executionContextSha256"]=context
            return j,b"log",b"",[{"identitySha256":j["rootIdentitySha256"],"exitCode":0}]
        policy={"linker":T["LINKER"],"maxSeconds":60};owner={**O,"capture_product_link":capture};g=R["run_product_root"].__globals__;sg=S["second_candidate"].__globals__
        proof={"receiptSha256":"a"*64,"graphSha256":"b"*64,"layoutReceiptSha256":"c"*64,"layoutStepSha256":"d"*64,"recipeHead":"e"*40,"recipeTree":"f"*40,"runId":42,"runAttempt":1}
        env={R["SOURCE_SHA_ENV"]:proof["receiptSha256"],"RF_EXPECTED_RECIPE_SHA":proof["recipeHead"],"RF_EXPECTED_RECIPE_TREE":proof["recipeTree"],"GITHUB_RUN_ID":"42"}
        @contextmanager
        def source(F,e,w,api,expected):
            self.assertEqual(expected,proof["receiptSha256"]);events.append(("source", "open"))
            try:yield {"proof":proof}
            finally:events.append(("source","close"))
        with patch.dict(g,{"admit_route":lambda env:(owner,S,FF,policy,T["RAW"]),"input_roots":lambda *a:roots,"exact_product_paths":lambda *a:top,"held_source_first":source}),patch.dict(sg,{"admit":lambda *_:T["W"]}):
            result=R["run_product_root"](env,args,linker,scratch,target,actual,mapped,receipt,None,{})
        assert not active;return result,events,actual.read_bytes(),(runner/"linker-output.txt").read_bytes(),env
 def test_concrete_two_link_route_only(self):
    (log,raw),events,first,stdout,env=self.synthetic("PASS");r=json.loads(raw)
    self.assertEqual([x for x in events if x[0]=="capture"],[('capture','first'),('capture','second')]);self.assertEqual(first,b"same dll");self.assertEqual(stdout,b"log");self.assertTrue(r["strictBinaryBytesEqual"]);self.assertFalse(r["releaseAuthorized"]);self.assertFalse(r["actualProcessProofVerified"]);self.assertTrue(R["verify_local_receipt"](raw,r["firstDll"],r["firstMap"],log,env))
    self.assertEqual(events[0],("source","open"));self.assertEqual(events[-1],("source","close"))
    with self.assertRaisesRegex(ValueError,"source-first product receipt"):R["verify_local_receipt"](raw,r["firstDll"],r["firstMap"],log,{**env,R["SOURCE_SHA_ENV"]:"0"*64})
 def test_exact_owned_run_paths_and_direct_source_lease(self):
    cwd=str(HERE.parent);runner=pathlib.Path(r"C:\runner");work=runner/"nsh-0111-producer-42";target=work/"cargo";scratch=work/"final-link-scratch";receipt=work/"final-link-proxy"/"receipt.json";mapped=work/"desktop-link.map";env={"GITHUB_RUN_ID":"42","RUNNER_TEMP":str(runner),"CARGO_TARGET_DIR":str(target)};F={"canonical":lambda p:p}
    self.assertEqual(R["exact_product_paths"](F,env,work,target,scratch,receipt,mapped,cwd),HERE.parent)
    for wrong in (work.parent/"foreign",work/"nested"):
        with self.assertRaisesRegex(ValueError,"owned product paths"):R["exact_product_paths"](F,env,wrong,target,scratch,receipt,mapped,cwd)
    with self.assertRaisesRegex(ValueError,"owned product paths"):R["exact_product_paths"](F,env,work,target,scratch,receipt,mapped,str(work))
    held={"binding":{"a":1},"receipt":{"b":2},"proof":{"receiptSha256":R["sha"](R["body"]({"b":2})+b"\n")}}
    class Lease:
        def verify(self,*a):return None,held["receipt"],[]
    with patch.dict(R["parent_source_recheck"].__globals__,{"admit_route":lambda *_:None}):
        self.assertTrue(R["parent_source_recheck"](env,Lease(),HERE.parent,work,target,held))
        with self.assertRaisesRegex(ValueError,"live lease required"):R["parent_source_recheck"](env,None,HERE.parent,work,target,held)
        with self.assertRaisesRegex(ValueError,"receipt changed"):R["parent_source_recheck"](env,Lease(),HERE.parent,work,target,{**held,"proof":{"receiptSha256":"0"*64}})
 def test_held_source_graph_layout_and_recheck(self):
    identity={"recipeHeadSha":"e"*40,"recipeTree":"f"*40,"runId":42,"runAttempt":1};layout=b"layout";step={"id":7};graph={"sourceRevision":identity["recipeHeadSha"],"sourceTree":identity["recipeTree"],"cargoLockSha256":"d"*64};row={"schema":2};raw=R["body"](row)+b"\n";graph_raw=R["body"](graph)+b"\n";events=[]
    D={"require_source_first_admission":lambda e:(None,identity,layout,step),"canonical":lambda x:R["body"](x)+b"\n","sha":R["sha"],"O":{"MAX_JSON":4096,"exact_json":json.loads},"M":{"SOURCE":"c"*40,"TREE":"b"*40,"LOCK":graph["cargoLockSha256"],"verify_graph":lambda b,x:self.assertEqual(x["cargoReviewSha256"],R["sha"](b))},"validate_source_first_receipt":lambda r,p:events.append((r,p))}
    with tempfile.TemporaryDirectory(prefix="rf-route-source-pure-") as tmp:
        work=pathlib.Path(tmp);(work/"evidence").mkdir();rp=work/"standard-source-first.json";gp=work/"evidence"/"cargo-review.json";rp.write_bytes(raw);gp.write_bytes(graph_raw)
        @contextmanager
        def parents(api,paths):yield
        @contextmanager
        def hold(api,p,limit):yield {"meta":F["meta"](p.read_bytes()),"chunks":lambda:iter((p.read_bytes(),))}
        FF={"held_parents":parents,"held_identity":hold}
        with patch.object(R["runpy"],"run_path",return_value=D):
            with R["held_source_first"](FF,{},work,None,R["sha"](raw)) as current:self.assertEqual(current["proof"]["graphSha256"],R["sha"](graph_raw))
            self.assertEqual(len(events),2)
            with self.assertRaisesRegex(ValueError,"held current source/graph"):
                with R["held_source_first"](FF,{},work,None,"0"*64):self.fail("wrong parent digest admitted")
            with self.assertRaisesRegex(ValueError,"held current source/graph"):
                with R["held_source_first"](FF,{},work,None,R["sha"](raw)):gp.write_bytes(graph_raw+b"x")
 def test_second_mismatch_and_unplanned_output_fail(self):
    for mode in ("DIFFER","EXTRA"):
        with self.subTest(mode=mode),self.assertRaises(ValueError):self.synthetic(mode)
if __name__=="__main__":unittest.main()
