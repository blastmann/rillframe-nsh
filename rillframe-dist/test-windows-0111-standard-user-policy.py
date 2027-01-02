import copy,ctypes as C,hashlib,json,os,runpy,unittest
from pathlib import Path
from unittest.mock import patch
HERE=Path(__file__).resolve().parent
G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
P=runpy.run_path(str(HERE/"windows-0111-standard-user-admission.py"))
R=runpy.run_path(str(HERE/"windows-0111-standard-user-runtime.py"))
H=lambda x:hashlib.sha256(x.encode()).hexdigest()
class Policy(unittest.TestCase):
    def test_exact_policy_and_prior_nonpass(self):
        raw=(HERE/"windows-0111-standard-user-policy-proposal.json").read_bytes()
        doc=json.loads(raw);self.assertEqual(raw,G["canonical"](doc));self.assertEqual(hashlib.sha256(raw).hexdigest(),P["PROPOSAL_SHA256"])
        # Exact historical proposal remains immutable; new shared typed source
        # deliberately cannot be admitted by that old material projection.
        with self.assertRaises(ValueError):P["verify"](raw)
        L=runpy.run_path(str(HERE/"windows-0111-source-locale-loader-probe.py"));F=runpy.run_path(str(HERE/"windows-0111-source-first-composite.py"));current=P["project"]();self.assertEqual(current,{**doc,"sourcePins":{**doc["sourcePins"],**F["SHARED_PINS"]}})
        with patch.dict(L["material"].__globals__,{"require_admission":lambda env,**kw:None}):
            with self.assertRaises(ValueError):L["material"](raw,current,{})
        with patch.dict(F["material"].__globals__,{"require":lambda env,**kw:None}):
            self.assertEqual(F["material"](raw,current,{}),current)
            for bad in ({**current,"nativeLoadAuthorized":True},{**current,"sourcePins":{**current["sourcePins"],"windows-0111-standard-user-cpwl.py":"0"*64}}):
                with self.assertRaises(ValueError):F["material"](raw,bad,{})
        self.assertEqual(doc["restrictedBaseline"]["status"],"NOT_PASS");self.assertEqual(len(doc["modulePins"]),79)
        self.assertEqual(doc["privilegeRows"],[{"name":"SeChangeNotifyPrivilege","attributes":3},{"name":"SeIncreaseWorkingSetPrivilege","attributes":0}])
        self.assertEqual(doc["previousExactPrivilegeNonpass"]["status"],"NOT_PASS")
        self.assertEqual(doc["membershipProvisioning"],{"scope":"FRESH_OWNED_ACCOUNT_EXACT_BUILTIN_USERS_ADD_REMOVE","groupSid":"S-1-5-32-545","freshAccountOnly":True,"noOtherGroups":True,"requireActualEmpty":True})
        for k,v in (("scope","native"),("nativeLoadAuthorized",True),("modulePins",doc["modulePins"][:-1]),("sourcePins",{}),("privilegeRows",[{"name":"SeChangeNotifyPrivilege","attributes":2},{"name":"SeIncreaseWorkingSetPrivilege","attributes":0}]),("stdlibProvenance","upstream-approved")):
            altered=copy.deepcopy(doc);altered[k]=v
            with self.assertRaises(ValueError):P["verify"](G["canonical"](altered))
    def test_stdlib_subset_not_resealed_or_vacuous(self):
        rows=[{"relative":r,"sha256":H(r),"size":100} for r in sorted(R["REQUIRED_STARTUP"],key=str.casefold)]
        manifest={"schema":2,"stdlib":rows,"modules":R["historical_module_pins"](),"sources":[{"relative":n,"sha256":hashlib.sha256((HERE/n).read_bytes()).hexdigest(),"size":(HERE/n).stat().st_size} for n in R["source_inventory_names"]()],"provenance":"CURRENT_HOST_OWNED_READONLY_COPY_ONLY"}
        self.assertEqual(R["validate_manifest"](manifest),manifest)
        for item in ("Lib/site-packages/evil.py","Lib/../x.py","C:/x.py"):
            q=copy.deepcopy(manifest);q["stdlib"][0]["relative"]=item
            with self.assertRaises(ValueError):R["validate_manifest"](q)
        q=copy.deepcopy(manifest);q["modules"][0]["sha256"]=H("wrong")
        with self.assertRaises(ValueError):R["validate_manifest"](q)
        proof={"indexes":list(range(len(rows))),"count":len(rows),"sha256":H(G["canonical"](rows).decode("ascii"))}
        self.assertEqual(R["verify_subset"](rows,proof),proof)
        q={"indexes":[0],"count":1,"sha256":H(G["canonical"]([rows[0]]).decode("ascii"))}
        with self.assertRaises(ValueError):R["verify_subset"](rows,q)
    def test_actual_preflight_policy_only_and_inactive_caller_guard(self):
        e={"RF_STANDARD_USER_PREFLIGHT_0111":"true","RF_NATIVE_HOST_0111":"false","RF_NATIVE_0111":"false","RF_NATIVE_BASELINE_0111":"false","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":G["REPO"],"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_REF":G["REF"],"GITHUB_WORKFLOW_REF":G["WORKFLOW"],"RF_EXPECTED_RECIPE_SHA":"d"*40,"GITHUB_SHA":"d"*40,"RF_EXPECTED_RECIPE_TREE":"e"*40,"GITHUB_RUN_ID":"123"}
        with patch.dict(os.environ,e,clear=True),patch.object(C,"WinDLL",side_effect=AssertionError("actual API"),create=True) as w:
            self.assertIsNone(P["POLICY_SHA256"])
            with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):G["require_preflight_admission"](os.environ)
            caller=runpy.run_path(str(HERE/"windows-0111-standard-user-caller.py"))
            with patch.dict(os.environ,{"RF_STANDARD_USER_PREFLIGHT_0111":"false"}):
                with self.assertRaises(ValueError):caller["main"]()
            obs=runpy.run_path(str(HERE/"observe-windows-0111-producer.py"))
            with self.assertRaises(ValueError):obs["standard_preflight"]()
            with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):G["require_native_admission"](os.environ)
            with self.assertRaises(ValueError):obs["dispatch_options"](os.environ)
            w.assert_not_called()
    def test_membership_failure_receipt_privacy_cleanup(self):
        a=runpy.run_path(str(HERE/"windows-0111-standard-user-account.py"))
        c=runpy.run_path(str(HERE/"windows-0111-standard-user-caller.py"))
        diag=a["membership_report"]()
        for key,flags in (("direct",0),("includingIndirect",1)):
            diag[key]={"flags":flags,"netStatus":0,"entriesRead":0,"totalEntries":0,"bufferPresent":False,"bufferSizeStatus":None,"bufferBytes":None,"groups":[],"freed":True}
        diag["usersAliasLookup"]={"stage":"complete","win32Error":None,"sidUse":4,"matched":False}
        error=a["MembershipFailure"](diag)
        expected={"recipeHead":"a"*40,"recipeTree":"b"*40,"runId":123,"nonce":"c"*32,"policySha256":"d"*64}
        row=c["failure"](expected,error)
        self.assertEqual(row["schema"],9);self.assertEqual(row["failureBoundary"],"account-membership")
        self.assertIs(row["accountCleanupVerified"],False);self.assertEqual(row["membershipDiagnostic"],diag)
        error.accountCleanupVerified=True;error.cleanupStage="EXACT_SID_DELETED_ABSENT"
        row=c["failure"](expected,error);self.assertTrue(row["accountCleanupVerified"])
        q=c["failure"](expected,ValueError("private user name or path"))
        self.assertEqual(q["failureBoundary"],"UNVERIFIED");self.assertIsNone(q["membershipDiagnostic"])
    def test_token_failure_diagnostic_safe(self):
        a=runpy.run_path(str(HERE/"windows-0111-standard-user-account.py"))
        c=runpy.run_path(str(HERE/"windows-0111-standard-user-caller.py"))
        diag=a["token_diagnostic"](2,tuple(sorted(a["PRIVILEGE_NAMES"])))
        diag.update(stage="user",win32Error=5)
        error=a["TokenDiagnosticFailure"](diag)
        scope={"recipeHead":"a"*40,"recipeTree":"b"*40,"runId":123,"nonce":"c"*32,"policySha256":"d"*64}
        row=c["failure"](scope,error)
        self.assertEqual(row["failureBoundary"],"token");self.assertEqual(row["tokenDiagnostic"],diag)
        self.assertIsNone(row["membershipDiagnostic"])
    def test_material_failure_receipt_exact_private_row(self):
        a=runpy.run_path(str(HERE/"windows-0111-standard-user-account.py"));c=runpy.run_path(str(HERE/"windows-0111-standard-user-caller.py"))
        old=json.loads((HERE/"producer-evidence-history/52732697299/standard-user-preflight.json").read_bytes())
        self.assertEqual(old["failureBoundary"],"STANDARD_USER_HOST_MATERIAL_NONPASS");self.assertEqual(old["status"],"STANDARD_USER_PREFLIGHT_NONPASS")
        trace=R["material_trace"]("module-access",4);trace["access"]={"accessCheckApiSuccess":True,"accessStatus":True,"maximumAllowedMappedAccess":0x1f01ff}
        err=a["ProvisioningFailure"](R["MaterialDiagnosticFailure"](trace),old["membershipProvisioning"])
        scope={k:old[k] for k in ("recipeHead","recipeTree","runId","nonce","policySha256")}
        row=c["failure"](scope,err);self.assertEqual(row["schema"],9);self.assertEqual(row["materialDiagnostic"],trace);self.assertTrue(row["accountCleanupVerified"]);self.assertEqual(row["failureBoundary"],"STANDARD_USER_HOST_MATERIAL_NONPASS")
        for k,v in (("stage","private-path"),("rowIndex",78),("reportedError",5),("openDenied",True),("observedSha256","b"*64)):
            q=copy.deepcopy(trace);q[k]=v
            with self.assertRaises(ValueError):R["validate_material_diagnostic"](q)
    def test_material_path_scope_failure_no_real_api(self):
        # Simulates only exact admission and an initial path check failure.
        # The diagnostic must precede API setup and remain finite.
        g=R["held_runtime"].__wrapped__.__globals__
        with patch.dict(g,{"path_scope":lambda *_:(_ for _ in ()).throw(ValueError("private-path"))}),patch.dict(g["G"],{"require_preflight_admission":lambda _:None}),patch.object(C,"WinDLL",side_effect=AssertionError("actual API"),create=True) as api:
            with self.assertRaises(R["MaterialDiagnosticFailure"]) as e:
                with R["held_runtime"](None,None,{},HERE,HERE):self.fail()
            self.assertEqual(e.exception.materialDiagnostic,R["material_trace"]("path-scope"));api.assert_not_called()
    def test_material_exact_module_hash_and_staged_access(self):
        from contextlib import contextmanager
        from types import SimpleNamespace
        g=R["held_runtime"].__wrapped__.__globals__;projection={"safe":True};sigsha=H(G["canonical"](projection).decode("ascii"))
        pin={"base":"python","relative":"python.exe","sha256":"a"*64,"size":17,"signatureSha256":sigsha}
        for actual,mask,stage in (("b"*64,0x120089,"module-hash"),("a"*64,0x1f01ff,"module-access"),("a"*64,0x120089,"stdlib-inventory")):
            events=[]
            class Fake:
                def duplicate(self,*args):
                    C.cast(args[-1],C.POINTER(C.c_void_p))[0]=123;events.append("duplicate");return True
                def close(self,h):events.append("close-token");return True
                @contextmanager
                def held(self,p,directory):
                    if not directory:events.append("hold")
                    yield (123,None,actual)
                    if not directory:events.append("close-file")
                def file_identity(self,h,directory):return (None,None,None,17)
                def effective_access(self,h,imp):
                    self_test.assertEqual(h,456);events.append("staged-access")
                    return {"accessCheckApiSuccess":True,"accessStatus":True,"maximumAllowedMappedAccess":mask}
            self_test=self
            T=runpy.run_path(str(HERE/"windows-0111-held-signature-observation.py"))
            def lookup(path):
                if "signature-observation" in path:return {**T,"APIs":lambda:SimpleNamespace(verify=lambda *args:{"winVerifyTrustStatus":0})}
                if "native-host-preflight" in path:return {"signature_projection":lambda _:projection,"coherent_signature":lambda _:True,"canonical":G["canonical"]}
                return {}
            def copy_stage(kind,name,source,size,digest):
                self.assertEqual((kind,name,source,size,digest),("python","python.exe",123,17,"a"*64));events.append("copy")
                return HERE/"staged"/"python.exe",(456,None,digest)
            fake_stage=SimpleNamespace(copy=copy_stage)
            def stop_import(*_):raise ValueError("unobserved source")
            with patch.dict(g,{"path_scope":lambda *_:None,"sys":SimpleNamespace(path=[],executable=str(HERE/"python.exe"),modules={}),"runpy":SimpleNamespace(run_path=lookup),"imported_stdlib":stop_import}),patch.dict(g["G"],{"require_preflight_admission":lambda _:None}),patch.dict(g["U"],{"canonical":lambda p:p}),patch.object(C,"WinDLL",side_effect=AssertionError("actual API"),create=True) as api:
                with self.assertRaises(R["MaterialDiagnosticFailure"]) as e:
                    with R["held_runtime"](Fake(),None,{"modulePins":[pin]},HERE,HERE,fake_stage):self.fail()
                self.assertEqual(e.exception.materialDiagnostic["stage"],stage)
                if stage=="module-hash":self.assertEqual(e.exception.materialDiagnostic["observedSha256"],actual)
                elif stage=="module-access":self.assertEqual(e.exception.materialDiagnostic["access"]["maximumAllowedMappedAccess"],mask)
                self.assertEqual(events,["duplicate","hold"]+(["copy","staged-access"] if stage!="module-hash" else [])+["close-file","close-token"]);api.assert_not_called()
    def test_owned_stage_path_and_explicit_dacl(self):
        st=runpy.run_path(str(HERE/"windows-0111-standard-user-stage.py"))
        a="S-1-5-21-1-2-3-4";b="S-1-5-21-1-2-3-5"
        self.assertEqual(st["relative"]("python","dlls/_bz2.pyd"),Path("python/DLLs/_bz2.pyd"))
        self.assertEqual(st["dacl"](a,b,False),f"O:{a}D:P(A;;FA;;;{a})(A;;0x1200a9;;;{b})")
        self.assertEqual(st["dacl"](a,b,True),f"O:{a}D:P(A;OICI;FA;;;{a})(A;OICI;0x1200a9;;;{b})")
        for p in ("../x","C:/x","foo\\x","NUL.txt","a./x","a//b","/abs","a:stream"):
            with self.subTest(p=p),self.assertRaises(ValueError):st["relative"]("source",p)
        with self.assertRaises(ValueError):st["dacl"](a,a,False)
        pins=P["project"]();self.assertEqual(pins["ownedStage"]["pythonModuleCount"],11)
        self.assertEqual(len([p for p in pins["modulePins"] if p["base"]=="python"]),11)
        self.assertEqual(pins["previousToolcacheAccessNonpass"]["mappedAccess"],0x1301bf)
        self.assertFalse(pins["ownedStage"]["system32Copied"]);self.assertFalse(pins["ownedStage"]["originalAclChanged"])
    def test_owned_copy_uses_exact_held_bytes_and_no_unowned_cleanup(self):
        from contextlib import contextmanager,ExitStack
        st=runpy.run_path(str(HERE/"windows-0111-standard-user-stage.py"));g=st["RuntimeStage"].copy.__globals__
        raw=b"exact-reviewed-bytes";digest=hashlib.sha256(raw).hexdigest()
        for expected,good in ((digest,True),("9"*64,False)):
            written=bytearray();events=[]
            class Fake:
                def open(self,p,mask,share,sa,creation,flags,template):
                    self_test.assertEqual((mask,share,creation),(0xc0020000,1,1));events.append("new");return 11
                def close(self,h):events.append("close");return True
                def seek(self,h,*args):self_test.assertEqual(h,7);return True
                def read(self,h,b,n,got,*args):
                    self_test.assertEqual(h,7);C.memmove(b,raw,n);C.cast(got,C.POINTER(st["D"]))[0]=n;return True
                def file_hash(self,h,size):return hashlib.sha256(written).hexdigest()
                @contextmanager
                def held(self,p,directory):events.append("hold");yield (12,None,digest);events.append("unhold")
            self_test=self;obj=object.__new__(st["RuntimeStage"])
            obj.a=Fake();obj.trace=None;obj.root=HERE/"not-created";obj.owned=[];obj.names=set();obj.bytes=0;obj.files=0;obj.directories=lambda p:None
            @contextmanager
            def descriptor(directory):yield st["S"]["SA"](),b"exact"
            obj.descriptor=descriptor
            def identity(h,p,directory,acl):return (1,2,3,len(written),0,0 if h==11 else 1)
            obj.identity=identity
            def write(h,b,n,got,*_):
                self.assertEqual(h,11);written.extend(C.string_at(b,n));C.cast(got,C.POINTER(st["D"]))[0]=n;return True
            obj.write=write;obj.flush=lambda h:True
            with ExitStack() as holds,patch.dict(g["U"],{"canonical":lambda p:p}):
                obj.holds=holds
                if good:
                    dest,held=obj.copy("python","python.exe",7,len(raw),expected);self.assertEqual(dest,obj.root/"python"/"python.exe");self.assertEqual(held[2],digest)
                    self.assertEqual(obj.owned[0][2],(1,2,3,len(raw),0,1));self.assertEqual(obj.files,1)
                    with self.assertRaises(ValueError):obj.copy("python","PYTHON.EXE",7,len(raw),expected)
                else:
                    with self.assertRaises(ValueError):obj.copy("python","python.exe",7,len(raw),expected)
                    self.assertEqual(obj.owned,[]);self.assertEqual(obj.files,0)
            self.assertEqual(bytes(written),raw);self.assertEqual(events,["new","close"]+(["hold","unhold"] if good else []))
    def test_owned_stage_cleanup_only_after_known_job_drain(self):
        st=runpy.run_path(str(HERE/"windows-0111-standard-user-stage.py"));g=st["runtime_stage"].__wrapped__.__globals__
        for drained in (True,False):
            events=[]
            class Resources:
                def no_launch_if_fresh(self):events.append("close-if-fresh")
                def child_closed(self):
                    events.append("drain")
                    if not drained:raise ValueError("unverified")
            class FakeStage:
                def __init__(self,api,probe,root,parent,user,holds,trace):self.root=root;holds.callback(events.append,"release")
                def directories(self,root):events.append("new-dir")
                def clean(self):events.append("remove-exact")
            with patch.dict(g,{"RuntimeStage":FakeStage}),patch.dict(g["G"],{"require_preflight_admission":lambda _:None}),patch.dict(g["U"],{"canonical":lambda p:p}),patch.object(C,"WinDLL",side_effect=AssertionError("actual API"),create=True) as api:
                if drained:
                    with st["runtime_stage"](None,None,Resources(),HERE/"nonexistent-work",None,None):events.append("child")
                else:
                    with self.assertRaises(ValueError):
                        with st["runtime_stage"](None,None,Resources(),HERE/"nonexistent-work",None,None):events.append("child")
                self.assertEqual(events,["new-dir","child","close-if-fresh","drain","release"]+(["remove-exact"] if drained else []));api.assert_not_called()
    def test_staged_source_inventory_rejects_missing_or_resealed(self):
        rows=[{"relative":n,"sha256":hashlib.sha256((HERE/n).read_bytes()).hexdigest(),"size":(HERE/n).stat().st_size} for n in R["source_inventory_names"]()]
        self.assertEqual(R["validate_source_rows"](rows),rows)
        self.assertIn("windows-0111-standard-user-stage.py",[r["relative"] for r in rows]);self.assertIn("producer-evidence-history/52733792358/standard-user-preflight.json",[r["relative"] for r in rows])
        q=copy.deepcopy(rows);q[0]["sha256"]="a"*64
        for bad in (rows[:-1],q,rows+[rows[0]]):
            with self.assertRaises(ValueError):R["validate_source_rows"](bad)
    def test_owner_lifecycle_preserves_primary_and_cleanup_refusal(self):
        from types import SimpleNamespace
        st=runpy.run_path(str(HERE/"windows-0111-standard-user-stage.py"));caller=runpy.run_path(str(HERE/"windows-0111-standard-user-caller.py"));account=runpy.run_path(str(HERE/"windows-0111-standard-user-account.py"))
        history=json.loads((HERE/"producer-evidence-history/52735640681/standard-user-preflight.json").read_bytes());self.assertFalse(history["accountCleanupVerified"])
        trace=st["LifecycleTrace"]();trace.accountReady=True;trace.knownWork=2;trace.knownDirectories=1
        trace.begin("runtime-file-copy",0);trace.api_error(5)
        primary=R["MaterialDiagnosticFailure"](R["material_trace"]("module-copy",0));trace.capture(primary)
        trace.begin("work-remove",0);trace.capture(ValueError("private path"),cleanup=True)
        trace.begin("account-dependent-close");trace.capture(ValueError("masked"),cleanup=True)
        report=trace.report(SimpleNamespace(_complete=False,_ledger=SimpleNamespace(_state="closed")))
        self.assertEqual(report["firstFailure"],{"phase":"runtime-file-copy","role":"file","index":0,"reportedError":5,"hold":None})
        self.assertEqual(report["cleanupFailure"]["phase"],"work-remove");self.assertEqual(report["materialBeforeCleanup"],primary.materialDiagnostic)
        err=account["ProvisioningFailure"](ValueError("STANDARD_USER_PREFLIGHT_OWNER_NONPASS"),history["membershipProvisioning"]);err.ownerDiagnostic=report
        scope={k:history[k] for k in ("recipeHead","recipeTree","runId","nonce","policySha256")}
        raw=caller["failure"](scope,err);self.assertEqual(raw["ownerDiagnostic"],report);self.assertFalse(raw["accountCleanupVerified"]);self.assertIsNone(raw["materialDiagnostic"])
        for k,v in (("knownFiles",652),("removedWork",3),("accountReady",False),("ledger","fake")):
            q=copy.deepcopy(report);q[k]=v
            with self.assertRaises(ValueError):st["validate_lifecycle"](q)
        q=copy.deepcopy(report);q["firstFailure"]["phase"]="private/path"
        with self.assertRaises(ValueError):st["validate_lifecycle"](q)
    def test_owner_lifecycle_cleanup_only_not_turned_into_primary(self):
        from types import SimpleNamespace
        st=runpy.run_path(str(HERE/"windows-0111-standard-user-stage.py"));trace=st["LifecycleTrace"]();trace.accountReady=True
        trace.begin("runtime-release");trace.capture(ValueError("failed"),cleanup=True)
        trace.begin("account-dependent-close");trace.capture(ValueError("generic wrapper"))
        report=trace.report(SimpleNamespace(_complete=False,_ledger=SimpleNamespace(_state="closed")))
        self.assertIsNone(report["firstFailure"]);self.assertEqual(report["cleanupFailure"]["phase"],"runtime-release")
        bad=copy.deepcopy(report);bad["firstFailure"]=bad["cleanupFailure"]
        with self.assertRaises(ValueError):st["validate_lifecycle"](bad)
    def test_bound_native_record_exact_cross_namespace_callback(self):
        from ctypes import wintypes as W
        st=runpy.run_path(str(HERE/"windows-0111-standard-user-stage.py"))
        a=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"));b=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"));ref=a["FILE_ID"];foreign=b["FILE_ID"]
        self.assertIsNot(ref,foreign);self.assertEqual((C.sizeof(ref),C.alignment(ref)),(52,4))
        called=[];fn=C.CFUNCTYPE(W.BOOL,W.HANDLE,C.POINTER(ref))(lambda h,p:called.append(True) or 1)
        with self.assertRaises(C.ArgumentError):fn(1,C.byref(foreign()))
        self.assertEqual(called,[])
        actual=st["bound_file_id"](fn);self.assertIs(type(actual),ref);self.assertTrue(fn(1,C.byref(actual)));self.assertEqual(called,[True])
        class Wrong(C.Structure):_fields_=[("attributes",W.DWORD)]
        wrong=C.CFUNCTYPE(W.BOOL,W.HANDLE,C.POINTER(Wrong))(lambda h,p:1)
        with self.assertRaises(ValueError):st["bound_file_id"](wrong)
    def test_exact_hold_subpredicate_no_relaxation(self):
        from ctypes import wintypes as W
        from contextlib import contextmanager
        from types import SimpleNamespace
        st=runpy.run_path(str(HERE/"windows-0111-standard-user-stage.py"));ns=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"))
        record=ns["FILE_ID"];raw=b"\x02\x00\x0c\x00\x02\x00\x00\x00ABCD";acl=C.create_string_buffer(raw)
        for fail,part in ((None,"physical-identity"),("canonical","canonical-path"),("owner","owner"),("dacl","dacl-bytes"),("type","file-shape")):
            trace=st["LifecycleTrace"]();trace.accountReady=True;trace.begin("runtime-dir-hold",0)
            obj=object.__new__(st["RuntimeStage"]);obj.trace=trace;obj.parent="S-1-5-21-1-2-3-4"
            def id_callback(handle,ptr):
                ptr.contents.attributes=0 if fail=="type" else 0x10;ptr.contents.links=1;return 1
            class Api:
                ident=C.CFUNCTYPE(W.BOOL,W.HANDLE,C.POINTER(record))(id_callback)
                def final(self,h,buf,n,flags):
                    buf.value=(chr(92)*2+"?"+chr(92)+str(HERE)) if fail!="canonical" else "wrong";return len(buf.value)
                def security(self,h,otype,flags,owner,*args):
                    C.cast(owner,C.POINTER(C.c_void_p))[0]=1;C.cast(args[-1],C.POINTER(C.c_void_p))[0]=3;return 0
                @contextmanager
                def known_sid(self,_):yield C.c_void_p(2)
                def sid_hash(self,p):return str(p.value) if fail=="owner" else "same"
                def free(self,p):return None
                def file_identity(self,h,directory):return (1,2,3,0,0,0)
            def sd_control(sd,control,revision):
                C.cast(control,C.POINTER(W.WORD))[0]=0x1000;return True
            def sd_dacl(sd,present,pointer,defaulted):
                C.cast(present,C.POINTER(W.BOOL))[0]=1;C.cast(pointer,C.POINTER(C.c_void_p))[0]=C.addressof(acl);C.cast(defaulted,C.POINTER(W.BOOL))[0]=0;return True
            obj.a=Api();obj.probe=SimpleNamespace(sd_control=sd_control,sd_dacl=sd_dacl)
            expected=b"other" if fail=="dacl" else raw
            if fail is None:self.assertEqual(obj.identity(1,HERE,True,expected),(1,2,3,0,0,0))
            else:
                with self.assertRaises(ValueError) as e:obj.identity(1,HERE,True,expected)
                trace.capture(e.exception)
                report=trace.report(SimpleNamespace(_complete=False,_ledger=SimpleNamespace(_state="closed")))
                detail=report["firstFailure"]["hold"];self.assertEqual(detail["part"],part);self.assertTrue(detail["boundRecord"])
                bad=copy.deepcopy(report);bad["firstFailure"]["hold"]["path"]="private"
                with self.assertRaises(ValueError):st["validate_lifecycle"](bad)
    def test_propagated_primary_not_cleanup_after_successful_release(self):
        from types import SimpleNamespace
        st=runpy.run_path(str(HERE/"windows-0111-standard-user-stage.py"));g=st["runtime_stage"].__wrapped__.__globals__
        trace=st["LifecycleTrace"]();trace.accountReady=True;events=[]
        class Resources:
            def no_launch_if_fresh(self):pass
            def child_closed(self):pass
        class FakeStage:
            def __init__(self,api,probe,root,parent,user,holds,trace):holds.callback(events.append,"released")
            def directories(self,root):pass
            def clean(self):events.append("cleaned")
        primary=ValueError("private")
        with patch.dict(g,{"RuntimeStage":FakeStage}),patch.dict(g["G"],{"require_preflight_admission":lambda _:None}),patch.dict(g["U"],{"canonical":lambda p:p}):
            try:
                with st["runtime_stage"](None,None,Resources(),HERE/"nonexistent-work",None,None,trace):
                    trace.begin("runtime-dir-hold",0);raise primary
            except ValueError as e:
                self.assertIs(e,primary);trace.capture(e)
        self.assertEqual(events,["released","cleaned"])
        report=trace.report(SimpleNamespace(_complete=False,_ledger=SimpleNamespace(_state="closed")))
        self.assertEqual(report["firstFailure"]["phase"],"runtime-dir-hold");self.assertIsNone(report["cleanupFailure"])
        # A same object presented with a later cleanup phase must not invent a failure.
        trace.begin("runtime-release");trace.capture(primary);self.assertIsNone(trace.cleanup)
    def test_exact_empty_stdlib_held_read_eof_and_no_other_empty(self):
        from ctypes import wintypes as W
        st=runpy.run_path(str(HERE/"windows-0111-standard-user-stage.py"));g=st["held_stdlib"].__wrapped__.__globals__
        marker=st["EMPTY_STDLIB"];empty_sha=hashlib.sha256(b"").hexdigest();self.assertEqual(st["EMPTY_SHA"],empty_sha)
        self.assertEqual(P["project"]()["exactEmptyStdlibMarker"],{"relative":marker,"size":0,"sha256":empty_sha,"upstreamGitBlob":"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391","requiredActualEof":True})
        with self.assertRaises(ValueError):st["empty_file_hash"](None,None,"Lib/other/__init__.py")
        for name,size,eof,allowed in ((marker,0,0,True),(marker,0,1,False),(marker,1,0,False),("Lib/other/__init__.py",0,0,False)):
            p=HERE/Path(name);events=[];observed=[]
            class Api:
                def open(self,path,mask,share,*args):
                    self_test.assertEqual((path,mask,share),(str(p),0x80020000,1));events.append("open");return 1
                def close(self,h):events.append("close");return True
                def final(self,h,buf,*args):buf.value=chr(92)*2+"?"+chr(92)+str(p);return len(buf.value)
                def file_identity(self,h,directory):return (1,2,3,size,0,0)
                def seek(self,h,*args):return True
                def read(self,h,b,n,got,*args):
                    self_test.assertEqual(n,1);C.cast(got,C.POINTER(W.DWORD))[0]=eof;events.append("read-eof");return True
                def file_hash(self,*args):raise AssertionError("generic empty hash")
            self_test=self
            with patch.dict(g["U"],{"canonical":lambda p:p}):
                if allowed:
                    with st["held_stdlib"](Api(),p,HERE,name,lambda *args:observed.append(args)) as h:self.assertEqual(h[2],empty_sha)
                    self.assertEqual(events,["open","read-eof","read-eof","close"])
                else:
                    with self.assertRaises(ValueError):
                        with st["held_stdlib"](Api(),p,HERE,name,lambda *args:observed.append(args)):self.fail()
                    self.assertEqual(events[-1],"close")
                self.assertIn(("hash",size,None),observed)
        # Exact marker shape, actual held native size and relative digest.
        rows=[{"relative":r,"sha256":H(r),"size":100} for r in R["REQUIRED_STARTUP"]]+[{"relative":marker,"sha256":empty_sha,"size":0}]
        rows.sort(key=lambda r:r["relative"].casefold());self.assertEqual(R["validate_rows"](rows),rows)
        for name,digest,size in ((marker,H("wrong"),0),(marker,empty_sha,1),("Lib/other/__init__.py",empty_sha,0)):
            bad=copy.deepcopy(rows);bad=[r for r in bad if r["relative"]!=marker]+[{"relative":name,"sha256":digest,"size":size}];bad.sort(key=lambda r:r["relative"].casefold())
            with self.assertRaises(ValueError):R["validate_rows"](bad)
        trace=R["material_trace"]("stdlib-hold",129);trace.update(relativeSha256=H(marker),stdlibHoldStage="hash",observedSize=0)
        self.assertEqual(R["validate_material_diagnostic"](trace),trace)
        for k,v in (("relativeSha256",None),("relativeSha256","raw/path"),("stdlibHoldStage","unknown"),("observedSize",-1)):
            bad=copy.deepcopy(trace);bad[k]=v
            with self.assertRaises(ValueError):R["validate_material_diagnostic"](bad)
    def test_owned_empty_marker_copy_and_exact_cleanup_no_write(self):
        from contextlib import contextmanager,ExitStack
        st=runpy.run_path(str(HERE/"windows-0111-standard-user-stage.py"));g=st["RuntimeStage"].copy.__globals__;marker=st["EMPTY_STDLIB"];digest=st["EMPTY_SHA"];events=[]
        class Fake:
            def open(self,p,mask,share,sa,creation,flags,template):events.append(("open",creation));return 11
            def close(self,h):events.append(("close",h));return True
            def seek(self,h,*args):return True
            def read(self,h,b,n,got,*args):C.cast(got,C.POINTER(st["D"]))[0]=0;events.append(("eof",h));return True
            def file_identity(self,h,directory):return (1,2,3,0,0,0)
            def file_hash(self,*args):raise AssertionError("generic hash")
        obj=object.__new__(st["RuntimeStage"]);obj.a=Fake();obj.trace=None;obj.root=HERE/"not-created";obj.owned=[];obj.names=set();obj.bytes=0;obj.files=0;obj.dirs=set();obj.directories=lambda p:None
        @contextmanager
        def descriptor(directory):yield st["S"]["SA"](),b"exact"
        obj.descriptor=descriptor;obj.identity=lambda *args:(1,2,3,0,0,0)
        obj.write=lambda *args:self.fail("empty marker must not write bytes");obj.flush=lambda h:True;obj.disposition=lambda *args:events.append(("remove",11)) or True
        @contextmanager
        def hold(api,p,root,name):
            self.assertEqual((root,name),(obj.root/"python",marker));yield 12,None,digest
        with ExitStack() as held,patch.dict(g["U"],{"canonical":lambda p:p}),patch.dict(g,{"held_stdlib":hold}):
            obj.holds=held;dest,actual=obj.copy("python",marker,7,0,digest);self.assertEqual(dest,obj.root/"python"/Path(marker));self.assertEqual(actual[2],digest);self.assertEqual(obj.files,1)
            with self.assertRaises(ValueError):obj.copy("python","Lib/other/__init__.py",7,0,digest)
            with self.assertRaises(ValueError):obj.copy("source",marker,7,0,digest)
        with patch.dict(g["U"],{"canonical":lambda p:p}):obj.clean()
        self.assertEqual(events,[("open",1),("eof",7),("eof",11),("close",11),("open",3),("eof",11),("remove",11),("close",11)])
    def test_actual_child_stdlib_marker_subset_still_exact(self):
        from contextlib import contextmanager
        st=R["STAGE"];marker=st["EMPTY_STDLIB"];rows=[{"relative":n,"sha256":H(n),"size":100} for n in R["REQUIRED_STARTUP"]]+[{"relative":marker,"sha256":st["EMPTY_SHA"],"size":0}]
        rows.sort(key=lambda r:r["relative"].casefold());by={r["relative"]:r for r in rows};seen=[];g=R["actual_child_stdlib"].__globals__
        @contextmanager
        def held(api,p,root,rel):
            self.assertEqual(p,root/Path(rel));seen.append(rel);yield rel,None,by[rel]["sha256"]
        class Api:
            def file_identity(self,h,directory):return (1,2,3,by[h]["size"],0,0)
        with patch.dict(g["STAGE"],{"held_stdlib":held}),patch.dict(g["U"],{"canonical":lambda p:p}),patch.dict(g,{"imported_stdlib":lambda *_:list(by)}):
            proof=R["actual_child_stdlib"](HERE,Api(),rows,{})
        self.assertEqual(seen,list(by));self.assertEqual(proof["count"],len(rows));self.assertEqual(R["verify_subset"](rows,proof),proof)
        self.assertIn(marker,seen)
    def test_profile_diagnostic_survives_outer_account_refusal(self):
        scope=runpy.run_path(str(HERE/"windows-0111-standard-user-scope.py"));account=runpy.run_path(str(HERE/"windows-0111-standard-user-account.py"));caller=runpy.run_path(str(HERE/"windows-0111-standard-user-caller.py"))
        old=json.loads((HERE/"producer-evidence-history/52740095977/standard-user-preflight.json").read_bytes());self.assertFalse(old["accountCleanupVerified"])
        actual=json.loads((HERE/"producer-evidence-history/52742091125/standard-user-preflight.json").read_bytes())
        self.assertEqual(scope["validate_profile_diagnostic"](actual["profileDiagnostic"]),actual["profileDiagnostic"])
        self.assertTrue(actual["profileDiagnostic"]["loadSucceeded"]);self.assertTrue(actual["profileDiagnostic"]["unloadSucceeded"]);self.assertFalse(actual["accountCleanupVerified"])
        self.assertEqual(P["project"]()["profileRegistryMapping"],{"allowedForms":["ABSOLUTE_LITERAL","SYSTEM_DRIVE","SYSTEM_ROOT"],"ambientExpansion":False,"requireExactExpectedPath":True,"requireFreshSidRegistry":True,"requirePhysicalIdentity":True})
        self.assertEqual(P["project"]()["profileCallerRequirements"],{"requiredPrivileges":["SeBackupPrivilege","SeRestorePrivilege"],"administratorOrLocalSystem":True,"readOnlyObservation":True,"enablePrivileges":False})
        trace=scope["ProfileTrace"]();trace.row.update(rootObserved=True,rootFacts={"absolute":True,"canonical":True,"directory":True,"nonreparse":True},initialAbsent=True,initialFacts={"pathAbsent":True,"registryPathAbsent":True,"hiveAbsent":True},caller={"adminEnabled":True,"localSystem":False,"privileges":[{"name":"SeBackupPrivilege","attributes":0},{"name":"SeRestorePrivilege","attributes":None}]})
        trace.begin("caller-requirements");trace.capture(scope["ScopeError"]("profile-load"));trace.row["afterFailure"]={"expectedPathAbsent":True,"registryPathAbsent":True,"hiveAbsent":True}
        err=account["ProvisioningFailure"](ValueError("STANDARD_USER_PREFLIGHT_OWNER_NONPASS"),old["membershipProvisioning"]);err.profileDiagnostic=trace.report()
        observed=caller["failure"]({k:old[k] for k in ("recipeHead","recipeTree","runId","nonce","policySha256")},err)
        self.assertEqual(observed["schema"],9);self.assertEqual(observed["profileDiagnostic"],trace.report());self.assertFalse(observed["accountCleanupVerified"]);self.assertFalse(observed["profileDiagnostic"]["loadAttempted"])
    def test_ui_diagnostic_survives_outer_account_refusal(self):
        import ctypes
        scope=runpy.run_path(str(HERE/"windows-0111-standard-user-scope.py"));account=runpy.run_path(str(HERE/"windows-0111-standard-user-account.py"));caller=runpy.run_path(str(HERE/"windows-0111-standard-user-caller.py"))
        old=json.loads((HERE/"producer-evidence-history/52743118584/standard-user-preflight.json").read_bytes());self.assertFalse(old["accountCleanupVerified"]);self.assertEqual(old["ownerDiagnostic"]["firstFailure"]["phase"],"ui")
        trace=scope["UITrace"]();trace.begin("station-attributes");trace.capture(ctypes.ArgumentError("private"));trace.row["originalRestored"]=True
        err=account["ProvisioningFailure"](ValueError("STANDARD_USER_PREFLIGHT_OWNER_NONPASS"),old["membershipProvisioning"]);err.uiDiagnostic=trace.report()
        observed=caller["failure"]({k:old[k] for k in ("recipeHead","recipeTree","runId","nonce","policySha256")},err)
        self.assertEqual(observed["schema"],9);self.assertEqual(observed["uiDiagnostic"],trace.report());self.assertFalse(observed["accountCleanupVerified"]);self.assertNotIn("private",str(observed))
    def test_job_diagnostic_survives_outer_account_refusal(self):
        job=runpy.run_path(str(HERE/"windows-0111-standard-user-job.py"));account=runpy.run_path(str(HERE/"windows-0111-standard-user-account.py"));caller=runpy.run_path(str(HERE/"windows-0111-standard-user-caller.py"))
        old=json.loads((HERE/"producer-evidence-history/52744251066/standard-user-preflight.json").read_bytes());self.assertFalse(old["accountCleanupVerified"]);self.assertEqual(old["ownerDiagnostic"]["firstFailure"]["phase"],"job-call")
        trace=job["JobTrace"]();trace.begin("policy");trace.capture(job["JobError"]("inputs"))
        err=account["ProvisioningFailure"](ValueError("STANDARD_USER_PREFLIGHT_OWNER_NONPASS"),old["membershipProvisioning"]);err.jobDiagnostic=trace.report()
        observed=caller["failure"]({k:old[k] for k in ("recipeHead","recipeTree","runId","nonce","policySha256")},err)
        self.assertEqual(observed["schema"],9);self.assertEqual(observed["jobDiagnostic"],trace.report());self.assertFalse(observed["accountCleanupVerified"]);self.assertFalse(observed["jobDiagnostic"]["processCreated"])
    def test_workflow_separate_no_compiler_setup(self):
        raw=(HERE.parent/".github/workflows/rillframe-windows-desktop-release-r2.yml").read_text()
        self.assertIn("observe_0111_standard_user_cpwl:\n        description:",raw)
        self.assertIn("Old CreateProcessAsUser preflight retired",raw)
        self.assertIn("Separate CPWL only",raw)
        self.assertIn("test-windows-0111-standard-user-cpwl.py",raw)
        self.assertIn("run: python -I -S -B rillframe-dist/windows-0111-standard-user-cpwl-caller.py",raw)
        self.assertIn("name: Use exact compiler\n        if: ${{ !inputs.observe_0111_standard_user_preflight && !inputs.observe_0111_standard_user_cpwl && !inputs.observe_0111_link_format_fixture && !inputs.observe_0111_locale_loader_probe && !inputs.observe_0111_composite_layout_probe && (inputs.observe_0111_managed_probe == 'off' || inputs.observe_0111_managed_probe == 'linker-env' || inputs.observe_0111_managed_probe == 'debug-pdb' || inputs.observe_0111_managed_probe == 'product-argv' || inputs.observe_0111_managed_probe == 'libtest-manifest' || inputs.observe_0111_managed_probe == 'libtest-manifest-marker-observation') }}",raw)
        self.assertIn("if: ${{ !inputs.observe_0111_native_host && !inputs.observe_0111_standard_user_preflight && !inputs.observe_0111_standard_user_cpwl && !inputs.observe_0111_link_format_fixture && !inputs.observe_0111_source_compile_diagnostic && !inputs.observe_0111_locale_loader_probe && !inputs.observe_0111_composite_layout_probe && inputs.observe_0111_managed_probe == 'off' }}",raw)
if __name__=="__main__":unittest.main()
