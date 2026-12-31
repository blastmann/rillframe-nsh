"""Source-only managed-probe tests; never invoke Win32 or actual linker."""
import ast,hashlib,inspect,pathlib,runpy,struct,unittest,unittest.mock
HERE=pathlib.Path(__file__).resolve().parent
O=runpy.run_path(str(HERE/"windows-0111-product-owned-link.py"))
P=runpy.run_path(str(HERE/"windows-0111-product-managed-probe.py"))
class ManagedProbe(unittest.TestCase):
 def test_closed_probe_gates_and_no_raw_launcher(self):
    self.assertIsNone(P["METADATA_POLICY_SHA256"]);self.assertIsNone(P["FIXTURE_POLICY_SHA256"]);self.assertIsNone(P["METADATA_MATERIAL"]);self.assertIsNone(P["FIXTURE_MATERIAL"])
    self.assertIsNone(O["APPROVED_PRODUCT_JOB_SHA256"])
    self.assertNotIn("capture_owned",O);self.assertNotIn("_capture_owned",O)
    with unittest.mock.patch.object(O["C"],"WinDLL") as native:
        with self.assertRaisesRegex(ValueError,"DORMANT"):O["capture_probe_fixture"]({})
        with self.assertRaisesRegex(ValueError,"DORMANT"):P["observe_metadata"](O,{})
        with self.assertRaisesRegex(ValueError,"DORMANT"):P["run_fixture"](O,{},capture_owned=lambda *_:self.fail("actual capture"))
        native.assert_not_called()
 def test_direct_product_owner_rejects_any_mixed_probe_even_with_hypothetical_pin(self):
    policy={"schema":1,"scope":"EXACT_DORMANT_PRODUCT_LINK_JOB","recipe":"a"*40,"tree":"b"*40,"linker":{"bytes":1,"sha256":"a"*64},"gitExecutable":O["exact_host_git_pin"](),"imagePins":{"link.exe":{"bytes":1,"sha256":"a"*64,"signatureSha256":"b"*64}},"maxSeconds":10,"maxMembers":1,"controlledAuxiliaryAllowed":False,"releaseAuthorized":False}
    pin=O["sha"](O["body"]({k:v for k,v in policy.items() if k not in ("recipe","tree")}))
    env={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_REF":"refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":policy["recipe"],"RF_EXPECTED_RECIPE_SHA":policy["recipe"],"RF_EXPECTED_RECIPE_TREE":policy["tree"],"RF_PRODUCT_FULLPATH_REPLAY_0111":"true","RF_STANDARD_USER_NATIVE_0111":"true"}
    with unittest.mock.patch.dict(O["policy_gate"].__globals__,{"APPROVED_PRODUCT_JOB_SHA256":pin}),unittest.mock.patch.object(O["C"],"WinDLL") as native:
        self.assertEqual(O["policy_gate"](policy,env),policy)
        self.assertEqual(O["policy_gate"](policy,{**env,P["MODE"]:"off"}),policy)
        for mode in ("metadata","fixture","true","invalid"):
            mixed={**env,P["MODE"]:mode}
            with self.assertRaisesRegex(ValueError,"exclusive product role"):O["policy_gate"](policy,mixed)
            with self.assertRaisesRegex(ValueError,"exclusive product role"):O["capture_product_link"](*([policy,mixed,None,"bad"]+[None]*16))
        native.assert_not_called()
 def test_same_nested_job_body_no_natural_gate_weakened(self):
    dispatcher=ast.parse(inspect.getsource(O["_managed_entry"]));inner=next(n for n in ast.walk(dispatcher) if isinstance(n,ast.FunctionDef) and n.name=="capture_owned")
    actual=hashlib.sha256(ast.dump(ast.Module(inner.body,[]),include_attributes=False).encode()).hexdigest()
    self.assertEqual(actual,"0f4b7ee49a867a527725009a993811d3bd4a615af6af1a40e42d40f8d4c4e751")
    src=inspect.getsource(O["_managed_entry"]);self.assertIn('return _capture_product_link(*args,capture_owned=capture_owned)',src);self.assertIn('return P["run_fixture"](globals(),*args,capture_owned=capture_owned)',src)
    self.assertNotIn("terminate_exact",src);self.assertNotIn("controlled_cleanup",src)
 def test_fixed_no_entry_fixture_and_map_contract(self):
    raw=P["fixture_object"]();self.assertEqual(raw,P["fixture_object"]())
    machine,sections,stamp,symbol_at,num_syms,opt,flags=struct.unpack_from("<HHIIIHH",raw)
    self.assertEqual((machine,sections,stamp,num_syms,opt,flags),(0x8664,1,0,1,0,0))
    self.assertEqual(symbol_at,76);self.assertEqual(raw[60],0xc3);self.assertEqual(raw[94+4:],b"rf_fixture_entry\x00")
    args=P["fixture_args"](pathlib.Path("synthetic"))
    self.assertEqual(args[:7],["/DLL","/NOENTRY","/NODEFAULTLIB","/MACHINE:X64","/INCREMENTAL:NO","/EXPORT:rf_fixture_entry","/VERBOSE:LIB"])
    self.assertTrue(args[-1].endswith("fixture_entry.obj"))
    hist=P["tiny_reference"]();self.assertEqual(hist["linker"]["sha256"],"5aaf9365fabd86eb2a7f3fccd85c835e1453c462a93d44270058ba583414c276")
    pins=P["historical_image_pins"]();self.assertEqual(pins["link.exe"]["signatureSha256"],"bbcdb87d89ee70d405a1d27651f4e37ee3429412e65423d585d048d4e071a09c");self.assertEqual(pins["vctip.exe"]["signatureSha256"],"6924ceb7bf428a0c0a6eb018c13f5e6010ecbfa72fa59deb9a5d7ebf9c6ac895")
 def test_root_only_is_not_vctip_observation_and_publish_guard_is_durable(self):
    pins=P["historical_image_pins"]()
    def member(role,name,token):
        x=pins[name];return {"role":role,"identitySha256":token*64,"imageSha256":x["sha256"],"size":x["bytes"],"signatureSha256":x["signatureSha256"],"exitCode":0,"newObserved":True}
    root=member("ROOT","link.exe","1");vctip=member("TOOLSET_SIBLING","vctip.exe","2")
    only=P["natural_member_scope"]({"jobTotal":1,"rootIdentitySha256":"1"*64},[root],pins)
    self.assertFalse(only["vctipObserved"]);self.assertEqual(only["scope"],"NATURAL_TINY_ROOT_ONLY_NO_SIBLING_OBSERVED")
    both=P["natural_member_scope"]({"jobTotal":2,"rootIdentitySha256":"1"*64},[root,vctip],pins)
    self.assertTrue(both["vctipObserved"]);self.assertFalse(both["actualProductLifecycleVerified"])
    with self.assertRaises(ValueError):P["natural_member_scope"]({"jobTotal":2,"rootIdentitySha256":"1"*64},[root,{**vctip,"imageSha256":"0"*64}],pins)
    src=inspect.getsource(P["publish"]);self.assertLess(src.index('F["canonical"](Path(env["GITHUB_OUTPUT"]))'),src.index('C["save"]'))
    self.assertLess(src.index('C["save"]'),src.index('C["workflow_output"]'));self.assertIn('path.read_bytes()==raw',src)
    self.assertIn("GITHUB_WORKFLOW_REF",inspect.getsource(P["require"]))
 def test_finite_unknown_and_residual_diagnostics_and_cheap_workflow(self):
    self.assertEqual(P["failure_class"](ValueError("product root deadline")),"NATURAL_DRAIN_DEADLINE")
    self.assertEqual(P["failure_class"](ValueError("unknown product member image")),"UNKNOWN_MEMBER_IMAGE")
    self.assertEqual(P["failure_class"](ValueError("private arbitrary details")),"EXACT_PROBE_STAGE_NONPASS")
    w=(HERE.parent/".github/workflows/rillframe-windows-desktop-release-r2.yml").read_text()
    self.assertIn("observe_0111_managed_probe:",w)
    self.assertIn("default: 'off'",w)
    self.assertEqual(w.count("&& inputs.observe_0111_managed_probe == 'off'"),3)
    step=w.split("- name: Separate exact cheap product managed linker probe",1)[1].split("- name: Upload only sanitized cheap managed linker probe",1)[0]
    self.assertIn("run: python -I -S -B rillframe-dist/windows-0111-product-managed-probe.py",step)
    self.assertNotIn("cargo",step.lower())
    artifact=w.split("- name: Upload only sanitized cheap managed linker probe",1)[1].split("      - uses:",1)[0]
    self.assertIn("/probe.json",artifact);self.assertIn("steps.managed_probe.outputs.managed_probe_ready == 'true'",artifact)
    self.assertNotIn("fixture.dll",artifact);self.assertNotIn("fixture.map",artifact)
 def test_independently_reviewed_metadata_prior_binding(self):
    row={"schema":1,"scope":"EXACT_LINK_VCTIP_IMAGE_METADATA_ONLY","recipeHead":"a"*40,"recipeTree":"b"*40,"runId":77,"runAttempt":1,"status":"OBSERVED_REVIEW_REQUIRED","images":{"link.exe":{},"vctip.exe":{}},"toolsetVersion":"synthetic","linker":{},"matchesHistorical":True,"toolsetLocatorExecuted":True,"linkerExecuted":False,**dict.fromkeys(P["NEGATIVE"],False)}
    raw=P["canonical"](row);material={"basisSha256":P["sha"](raw),"imagePins":row["images"],"toolsetVersion":row["toolsetVersion"],"linker":row["linker"]}
    self.assertEqual(P["validate_prior_metadata"](raw,material,88),row)
    with self.assertRaises(ValueError):P["validate_prior_metadata"](raw,material,77)
    with self.assertRaises(ValueError):P["validate_prior_metadata"](raw+b"\n",material,88)
    bad=dict(row,rightsApproved=True);badraw=P["canonical"](bad)
    with self.assertRaises(ValueError):P["validate_prior_metadata"](badraw,{**material,"basisSha256":P["sha"](badraw)},88)
if __name__=="__main__":unittest.main()
