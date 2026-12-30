"""Source/mock tests only. Historical v5 is not a current v6 proof."""
import copy,hashlib,json,runpy,struct,tempfile,unittest
from pathlib import Path
HERE=Path(__file__).resolve().parent
M=runpy.run_path(str(HERE/"windows-0111-same-run-native.py"))
V6=runpy.run_path(str(HERE/"test-windows-0111-v6-validation.py"))
HIST=HERE/"producer-evidence-history/52686722349"
GRAPH=(HIST/"cargo-review.json").read_bytes()

class SameRunTests(unittest.TestCase):
    def synthetic(self):
        r=V6["synthetic_v6"]();r["schema"]="nsh-windows-0111-producer-observation-v6"
        access=r["restrictedAccessObservation"]["receipt"]
        r["restrictedAccessObservation"]["receipt"]={"access":access,"stageParents":V6["synthetic_parents"](access)}
        return r
    def test_historical_graph_synthetic_v6_stays_blocked(self):
        r=self.synthetic();plan=M["build_same_run_plan"](r,GRAPH)
        self.assertEqual(plan["status"],"PLAN_ONLY_NOT_ADMITTED")
        self.assertEqual(plan["graph"]["registryArchiveCount"],431);self.assertEqual(plan["graph"]["workspaceCount"],10)
        self.assertFalse(plan["nativeLoadAuthorized"]);self.assertFalse(plan["releaseAuthorized"]);self.assertFalse(plan["retentionAuthorized"])
        self.assertEqual(plan["sourceTestCount"],27);self.assertEqual(plan["d3dFixtureCount"],1);self.assertEqual(plan["foreignCount"],3)
        self.assertIn("DIRECT_FH4_CAUSAL_PROOF",plan["nativeAdmissionBlockers"])
        self.assertIn("LINKED_MATERIAL_OBSERVATION",plan["nativeAdmissionBlockers"])
        self.assertIn("SAME_RUN_READONLY_STAGE",plan["nativeAdmissionBlockers"])
        self.assertEqual(plan["dll"]["sha256"],r["dllSha256"])
    def test_same_run_crossproof_negatives(self):
        for mut in (lambda r:r.update(dllSha256="0"*64),lambda r:r["stagedCandidate"].update(sha256="0"*64),lambda r:r["cli"].update(version="nsh 0.11.1 (0000000)"),lambda r:r["foreignAbi"].update({"test-desktop-embed.py":"PASS"}),lambda r:r.update(releaseAuthorized=True),lambda r:r.update(cargoReviewSha256="0"*64),lambda r:r["fixtureBundles"].pop("d3d11")):
            r=self.synthetic();mut(r)
            with self.assertRaises((ValueError,KeyError)):M["build_same_run_plan"](r,GRAPH)
        with self.assertRaises(ValueError):M["build_same_run_plan"](self.synthetic(),GRAPH+b" ")
    def test_actual_signer_chain_is_exact_policy_observation_not_approval(self):
        r=self.synthetic();h=r["heldSignatureObservation"]["receipt"];s=h["signature"]
        trust={"runtimeSha256":h["runtimeSha256"],"runtimeSize":h["runtimeSize"],"signerDerSha256":[x["derSha256"] for x in s["signer"]["certs"]],"timestampDerSha256":[[x["derSha256"] for x in y["certs"]] for y in s["counterSigners"]],"subjectMode":s["subjectMode"]}
        self.assertEqual(M["validate_runtime_owner_policy"]({"runtimeTrust":trust},r),trust)
        bad=copy.deepcopy(trust);bad["signerDerSha256"][-1]="0"*64
        with self.assertRaises(ValueError):M["validate_runtime_owner_policy"]({"runtimeTrust":bad},r)
        bad=copy.deepcopy(r);bad["heldSignatureObservation"]["receipt"]["signature"]["signer"]["policyError"]=1
        with self.assertRaises(ValueError):M["validate_runtime_owner_policy"]({"runtimeTrust":trust},bad)
    def artifact(self,root,target):
        exe=target/M["TARGET"]/"release/deps/nsh_platform_windows-0123456789abcdef.exe"
        row={"reason":"compiler-artifact","manifest_path":str(root/"crates/nsh-platform-windows/Cargo.toml"),"executable":str(exe),"package_id":"path+"+(root/"crates/nsh-platform-windows").as_uri()+"#nsh-platform-windows@0.11.1","target":{"name":"nsh_platform_windows","kind":["lib"],"src_path":str(root/"crates/nsh-platform-windows/src/lib.rs")},"profile":{"test":True}}
        return row,exe
    def test_compile_artifact_only_exact_unique_source_exe(self):
        root=Path(r"C:\source");target=Path(r"C:\work\cargo");row,exe=self.artifact(root,target);end={"reason":"build-finished","success":True}
        raw=lambda rows:b"".join(M["canonical"](r) for r in rows)
        self.assertEqual(M["parse_cargo_test_artifact"](raw([row,end]),root,target),exe)
        short={**row,"package_id":"path+"+(root/"crates/nsh-platform-windows").as_uri()+"#0.11.1"}
        self.assertEqual(M["parse_cargo_test_artifact"](raw([short,end]),root,target),exe)
        for bad in ("path+file:///foreign#nsh-platform-windows@0.11.1",short["package_id"].replace("#0.11.1","#0.11.2"),short["package_id"].replace("#0.11.1","#other@0.11.1")):
            with self.assertRaises(ValueError):M["parse_cargo_test_artifact"](raw([{**row,"package_id":bad},end]),root,target)
        for rows in ([row,row,end],[row,dict(end,success=False)],[dict(row,executable=r"C:\outside.exe"),end],[dict(row,profile={"test":False}),end],[row]):
            with self.assertRaises(ValueError):M["parse_cargo_test_artifact"](raw(rows),root,target)
    def test_source_exe_import_not_candidate(self):
        def make(name,delay=False,dll=False):
            raw=bytearray(1024);raw[:2]=b"MZ";struct.pack_into("<I",raw,0x3c,0x80);raw[0x80:0x84]=b"PE\0\0"
            struct.pack_into("<HHIIIHH",raw,0x84,0x8664,1,0,0,0,240,0x2000 if dll else 2)
            opt=0x98;struct.pack_into("<H",raw,opt,0x20b);struct.pack_into("<I",raw,opt+108,16);struct.pack_into("<II",raw,opt+120,0x1000,40)
            if delay:struct.pack_into("<II",raw,opt+112+13*8,0x1000,32)
            struct.pack_into("<IIII",raw,opt+240+8,0x200,0x1000,0x200,0x200)
            struct.pack_into("<IIIII",raw,0x200,0,0,0,0x1080,0)
            raw[0x280:0x280+len(name)+1]=name+b"\0";return bytes(raw)
        self.assertEqual(M["source_exe_imports"](make(b"KERNEL32.dll")),["kernel32.dll"])
        for b in (make(b"nsh_platform_windows.dll"),make(b"kernel32.dll",delay=True),make(b"kernel32.dll",dll=True)):
            with self.assertRaises(ValueError):M["source_exe_imports"](b)
    def test_exact_source_and_job_result(self):
        cases=M["CASES"];text="\n".join(f"test {n} ... ok" for n in cases)+"\ntest result: ok. 27 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 1.00s\n"
        self.assertEqual(M["verify_source_results"](text,cases)["passed"],27)
        with self.assertRaises(ValueError):M["verify_source_results"](text.replace("27 passed","26 passed"),cases)
        with self.assertRaises(ValueError):M["verify_source_results"](text+"test unexpected ... ok\n",cases)
        obs={"stdout":text,"stdoutSha256":M["sha"](text.encode()),"stdoutBytes":len(text.encode()),"stderrSha256":M["sha"](b""),"stderrBytes":0,"rootPid":123,"rootCreation":"123456","rootExitCode":0,"jobTotalProcesses":1,"jobActiveProcesses":0,"stdoutEof":True,"stderrEof":True,"naturalDrain":True,"forcedTermination":False}
        self.assertNotIn("stdout",M["validate_owned_capture"](obs,single=True))
        for k,v in (("jobTotalProcesses",2),("jobActiveProcesses",1),("stderrBytes",1),("forcedTermination",True),("rootExitCode",1)):
            with self.assertRaises(ValueError):M["validate_owned_capture"](dict(obs,**{k:v}),single=True)
    def test_all_actual_entries_hardblocked_before_input_callbacks(self):
        with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):M["require_native_admission"](None,None)
        with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):M["require_retention_admission"](None,None)
        with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):M["compile_source_child"](*(None,)*6)
        with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):M["hosted_d3d_capability_child"](None,None)
        with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):M["make_foreign_stage"](None,None,None)
        with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):M["run_same_run_native"](None,None,None,root=None,work=None,target=None,dll=None,staged=None,cli=None,bundles=None,env=None,tool_paths=None)
if __name__=="__main__":unittest.main()
