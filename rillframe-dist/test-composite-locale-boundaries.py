import pathlib,runpy,unittest,json,hashlib,os,ctypes
from unittest.mock import patch
from contextlib import contextmanager
H=pathlib.Path(__file__).parent
M=runpy.run_path(str(H/"windows-0111-composite-locale-boundaries.py"))
C=M["canonical"];sha=M["sha"]
class ProbeFailure(ValueError):pass
class Fixtures:
 def __init__(self,mode):
    self.mode=mode;self.meta_calls=0;self.pins=[{"id":i} for i in range(78)];self.pins[48]=M["ALLOWED_ADDITION_PIN"].copy();self.base=self.subset([0,1]);self.obs=self.subset([0,2]) if mode=="initial-inventory-mismatch" else self.subset([0,1,48]) if mode=="known-addition" else self.base
    self.claim={"nonce":"nonce","token":{"userSidSha256":"sid"}}
    self.baseline={**self.claim,"moduleSubset":self.base}
    def need(x):
        if not x:raise ValueError("old predicate")
    G={"nonce":lambda _:self.fail("claim") or True,"validate_token":lambda *_:None,"digest":lambda _:True,"canonical":C,"exact":lambda o,k:type(o) is dict and set(o)==set(k.split())}
    self.N={"G":G,"U":{"canonical":lambda p:p},"layout_pins":lambda:self.fail("layout-pin") or self.pins,"selected_rows":self.selected,"runtime":lambda:self.fail("runtime-bind") or {"module_subset":lambda *a,**k:self.fail("initial-inventory-observe") or self.obs}}
    class Win:
        def __init__(self2,*_):self.fail("win-bind")
        def get(self2,*_):return self.fail("host-handle") or 1
    class Row(dict):
        def update(self2,**kw):self.fail("result-assembly");super().update(kw)
    def observed(*_):
        if self.mode=="existing-probe":raise ProbeFailure("old")
        self.fail("loader-envelope");_[4]();return Row()
    self.L={"N":self.N,"G":G,"need":need,"require_admission":lambda *a,**k:self.fail("admission"),"policy":lambda:{"expectedExistingSystemHost":self.pins[0]},"HOST":"ucrtbase.dll","Win":Win,"exact_inventory":lambda a,b:need(a==b) or b,"current_token_matches":lambda *_:True,"observe_exact":observed,"sha":sha,"canonical":C,"validate_result":lambda r,*_:self.fail("result-validation") or r,"ProbeFailure":ProbeFailure}
    self.pins[0].update(sha256="a"*64,size=10)
    self.base=self.subset([0,1]);self.obs=self.subset([0,2]) if mode=="initial-inventory-mismatch" else self.subset([0,1,48]) if mode=="known-addition" else self.base;self.baseline["moduleSubset"]=self.base
 def fail(self,name):
    if self.mode==name:raise ValueError("synthetic injection")
 def subset(self,ix):return {"indexes":ix,"count":len(ix),"sha256":sha(C([self.pins[i] for i in ix]))}
 def selected(self,pins,row):
    if row!=self.subset(row["indexes"]):raise ValueError("unknown inventory")
    return [pins[i] for i in row["indexes"]]
 def system_root(self):return self.fail("system-path") or pathlib.Path("C:/Windows/System32")
 @contextmanager
 def held(self,*_):
    self.fail("held-open")
    try:yield 1,"b"*64,"a"*64
    finally:self.fail("held-close")
 def file_identity(self,*_):
    self.meta_calls+=1;self.fail("held-pre-meta" if self.meta_calls==1 else "held-post-meta");return (0,0,0,10)
class Tests(unittest.TestCase):
 def run_mode(self,mode):
    f=Fixtures(mode)
    with patch.dict(M["actual_child"].__globals__,{"admit":lambda:None,"require_composite":lambda:None}):
        return M["actual_child"](f.L,f,f.claim,f.baseline)
 def test_dormant_and_unique_codes(self):
    self.assertEqual(M["APPROVED_COMPOSITE_BOUNDARY_SHA256"],M["sha"](M["canonical"](M["policy"]())))
    with patch.dict(M["actual_child"].__globals__,{"APPROVED_COMPOSITE_BOUNDARY_SHA256":None}):
        with self.assertRaises(ValueError):M["actual_child"](None,None,None,None)
    self.assertEqual(len(set(M["CODES"].values())),len(M["PHASES"]))
    for phase,code in M["CODES"].items():self.assertEqual(M["decode"](code),phase)
    for code in (False,0,139,143,154,157,174,16000):self.assertIsNone(M["decode"](code))
 def test_own_future_pin_not_composite_authority(self):
    g=M["actual_child"].__globals__;real=runpy.run_path(str(H/"windows-0111-source-first-composite.py"));G=runpy.run_path(str(H/"windows-0111-standard-user-contract.py"))
    pin=M["sha"](M["canonical"](M["policy"]()))
    env={"RF_EXACT_SOURCE_FIRST_LAYOUT_0111":"true","RF_STANDARD_USER_NATIVE_0111":"true","RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111":"true",**{k:"false" for k in real["OTHERS"]},"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":G["REPO"],"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_REF":G["REF"],"GITHUB_WORKFLOW_REF":G["WORKFLOW"],"GITHUB_SHA":"a"*40,"RF_EXPECTED_RECIPE_SHA":"a"*40,"RF_EXPECTED_RECIPE_TREE":"b"*40,"GITHUB_RUN_ID":"12"}
    original=runpy.run_path
    def load(path,*args,**kwargs):
        return real if pathlib.Path(path).name=="windows-0111-source-first-composite.py" else original(path,*args,**kwargs)
    self.assertEqual(real["POLICY_SHA256"],real["sha"](real["canonical"](real["policy"]())));self.assertIsNone(real["PROBE_POLICY_SHA256"])
    ordinary=real["sha"](real["canonical"](real["policy"]()));probe=real["sha"](real["canonical"](real["probe_policy"]()))
    with patch.dict(g,{"APPROVED_COMPOSITE_BOUNDARY_SHA256":pin}),patch.object(ctypes,"WinDLL",side_effect=AssertionError("no Win32")) as native:
        for changed in ({**env,"RF_EXACT_SOURCE_FIRST_LAYOUT_0111":"false"},{**env,"RF_STANDARD_USER_NATIVE_0111":"false"},{**env,"RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111":"false"},{**env,"RF_COMPOSITE_LAYOUT_PROBE_0111":"invalid"}):
            with patch.dict(os.environ,changed,clear=True),patch.object(runpy,"run_path",side_effect=AssertionError("noncomposite may not read F")):
                with self.assertRaises(ValueError):M["require_composite"]()
        # Own helper admission alone cannot authorize either exact role.
        for mode in (env,{**env,"RF_COMPOSITE_LAYOUT_PROBE_0111":"false"},{**env,"RF_COMPOSITE_LAYOUT_PROBE_0111":"true"}):
            with patch.dict(real["require"].__globals__,{"POLICY_SHA256":None,"PROBE_POLICY_SHA256":None}),patch.dict(os.environ,mode,clear=True),patch.object(runpy,"run_path",side_effect=load):
                with self.assertRaises(ValueError):M["require_composite"]()
        # Actual union admits ordinary only; explicit probe remains parked.
        for mode in (env,{**env,"RF_COMPOSITE_LAYOUT_PROBE_0111":"false"},{**env,"RF_COMPOSITE_LAYOUT_PROBE_0111":"true"}):
            with patch.dict(os.environ,mode,clear=True):
                if mode.get("RF_COMPOSITE_LAYOUT_PROBE_0111","false")=="true":
                    with self.assertRaises(ValueError):M["require_composite"]()
                else:M["require_composite"]()
        # Synthetic exact F admission per role, including absent→ordinary.
        for mode in (env,{**env,"RF_COMPOSITE_LAYOUT_PROBE_0111":"false"},{**env,"RF_COMPOSITE_LAYOUT_PROBE_0111":"true"}):
            isprobe=mode.get("RF_COMPOSITE_LAYOUT_PROBE_0111","false")=="true"
            pins={"POLICY_SHA256":None if isprobe else ordinary,"PROBE_POLICY_SHA256":probe if isprobe else None}
            with patch.dict(real["require"].__globals__,pins),patch.dict(os.environ,mode,clear=True),patch.object(runpy,"run_path",side_effect=load):
                M["require_composite"]()
                for key in real["OTHERS"]:
                    with patch.dict(os.environ,{key:"true"}):
                        with self.assertRaises(ValueError):M["require_composite"]()
            wrong={"POLICY_SHA256":ordinary if isprobe else None,"PROBE_POLICY_SHA256":None if isprobe else probe}
            with patch.dict(real["require"].__globals__,wrong),patch.dict(os.environ,mode,clear=True),patch.object(runpy,"run_path",side_effect=load):
                with self.assertRaises(ValueError):M["require_composite"]()
        native.assert_not_called()
 def test_each_boundary_and_old_failure(self):
    for phase in M["PHASES"]:
        with self.subTest(phase=phase),self.assertRaises(M["BoundaryFailure"]) as e:self.run_mode(phase)
        self.assertEqual(e.exception.code,M["CODES"][phase]);self.assertEqual(e.exception.phase,phase)
        self.assertEqual(e.exception.delta is not None,phase=="initial-inventory-mismatch")
    with self.assertRaises(ProbeFailure):self.run_mode("existing-probe")
    self.assertIn("hostIdentitySha256",self.run_mode("success")[0]);self.assertIsNone(self.run_mode("success")[1]);self.assertEqual(self.run_mode("known-addition")[1],48)
 def test_inventory_delta_and_payload(self):
    f=Fixtures("initial-inventory-mismatch")
    d=M["subset_delta"](f.N,f.pins,f.base,f.obs)
    self.assertEqual(d["added"]["count"],1);self.assertEqual(d["removed"]["count"],1)
    self.assertEqual(M["validate_delta"](f.N,f.pins,d),d)
    for bad in ({**d,"added":{"count":0,"sha256":"0"*64}},{**d,"observed":{**f.obs,"sha256":"0"*64}}):
        with self.assertRaises(ValueError):M["validate_delta"](f.N,f.pins,bad)
    p=M["BoundaryFailure"]("initial-inventory-mismatch",d);b={"rootIdentitySha256":"r"*64}
    raw=[];code=M["emit_failure"](p,lambda:b,raw.append,f.N,f.pins)
    self.assertEqual(code,p.code);self.assertEqual(len(raw),1);self.assertLessEqual(len(raw[0]),4096)
    self.assertEqual(M["emit_failure"](p,lambda:b,lambda _: (_ for _ in ()).throw(ValueError()),f.N,f.pins),code)
 def test_parent_exact_fallback_and_optional_raw(self):
    f=Fixtures("initial-inventory-mismatch");f.N["G"]["digest"]=lambda x:type(x) is str and len(x)==64
    binding={"rootIdentitySha256":"a"*64};code=M["CODES"]["initial-inventory-mismatch"]
    envelope={"schema":1,"claim":{"harmlessClaim":{},"directClaim":{}},"claimIdentitySha256":"b"*64,"resultIdentitySha256":"c"*64};claim=C(envelope)
    job={"rootSignaled":True,"assigned":True,"resumed":True,"rootExit":code,"totalProcesses":2,"activeProcesses":0}
    member={"members":[{"role":"ROOT","identitySha256":"a"*64},{"role":"SYSTEM32_CONHOST"}]}
    F={"read_binding":lambda *_:binding}
    def drain(m,c):
        if m!=member or c!=code:raise ValueError("drain")
    D={"exact_two_drained":drain}
    problem=M["BoundaryFailure"]("initial-inventory-mismatch",M["subset_delta"](f.N,f.pins,f.base,f.obs))
    raw=C(M["failure_payload"](problem,binding,f.N,f.pins))
    def check(raw0=raw,held=claim,j=job,mem=member,c=code):
        return M["parent_capture"](c,raw0,held,claim,binding,j,mem,F,D,f.N,f.pins)
    self.assertFalse(check()["authority"]);self.assertIsNone(check(None)["ownedResult"])
    for kw in ({"raw0":raw+b" "},{"held":claim+b" "},{"j":{**job,"activeProcesses":1}},{"mem":{"members":[]}},{"c":157}):
        with self.subTest(kw=kw),self.assertRaises(ValueError):check(**kw)
if __name__=="__main__":unittest.main()
