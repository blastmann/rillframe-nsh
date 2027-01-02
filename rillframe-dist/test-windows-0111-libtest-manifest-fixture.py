"""Pure source contract for the exact hosted tiny static manifest route."""
import pathlib,runpy,unittest
HERE=pathlib.Path(__file__).resolve().parent
M=runpy.run_path(str(HERE/"windows-0111-libtest-manifest-fixture.py"))
def env():
    return {"RF_PRODUCT_MANAGED_LINK_PROBE_0111":"libtest-manifest",**dict.fromkeys(M["FALSE_ROLES"],"false"),"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_REF":"refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_WORKFLOW_REF":"blastmann/rillframe-nsh/.github/workflows/rillframe-windows-desktop-release-r2.yml@refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_RUN_ID":"123456","GITHUB_SHA":"1"*40,"RF_EXPECTED_RECIPE_SHA":"1"*40,"RF_EXPECTED_RECIPE_TREE":"2"*40}
class Contract(unittest.TestCase):
    def test_mode_exclusive(self):
        M["require_mode"](env())
        for k in M["FALSE_ROLES"]:
            with self.subTest(k=k),self.assertRaises(ValueError):M["require_mode"]({**env(),k:"true"})
        for v in ("off","metadata","fixture","linker-env","debug-pdb","product-argv",""):
            with self.subTest(v=v),self.assertRaises(ValueError):M["require_mode"]({**env(),M["MODE"]:v})
        for k,v in (("GITHUB_RUN_ATTEMPT","2"),("RUNNER_ENVIRONMENT","self-hosted"),("GITHUB_SHA","3"*40),("GITHUB_REF","refs/heads/main"),(M["MARKER"],""),("RF_PRODUCT_LINK_JOB_POLICY_JSON","{}")):
            with self.subTest(k=k),self.assertRaises(ValueError):M["require_mode"]({**env(),k:v})
    def test_source_fixture_exact(self):
        rows={k:M["row"](v.encode("ascii")) for k,v in M["FIXTURE_TEXT"].items()}
        rows[M["MANIFEST_PATH"]]=M["row"]((HERE.parent/M["MANIFEST_PATH"]).read_bytes())
        self.assertEqual(rows,M["FIXTURE_ROWS"]);self.assertEqual(len(rows),5)
        a=M["ARGS"];self.assertEqual(a[0],"test");self.assertEqual(a[-2:],["--no-run","--message-format=json"])
        self.assertIn("--lib",a);self.assertIn("--offline",a);self.assertIn("--locked",a)
        self.assertNotIn("--test",a);self.assertNotIn("--all-targets",a)
    def test_environment_marker_and_fresh_targets(self):
        P=pathlib.Path;c=P("tool/bin/cargo.exe");r=c.with_name("rustc.exe");l=P("msvc/bin/link.exe")
        b=M["role_environment"](P("baseline"),"baseline",c,r,l,P("vc/lib"),P("sdk"),P("system"))
        m=M["role_environment"](P("marker"),"marker",c,r,l,P("vc/lib"),P("sdk"),P("system"))
        self.assertNotIn(M["MARKER"],b);self.assertEqual(m[M["MARKER"]],M["VALUE"])
        for k in ("CARGO_HOME","CARGO_TARGET_DIR","USERPROFILE"):self.assertNotEqual(b[k],m[k])
        self.assertEqual(b["CARGO_NET_OFFLINE"],"true");self.assertEqual(m["CARGO_NET_OFFLINE"],"true")
        with self.assertRaises(ValueError):M["role_environment"](P("unknown"),"other",c,r,l,P("vc/lib"),P("sdk"),P("system"))
    def test_capture_and_output_contract(self):
        stdout=b"fixture";stderr=b""
        q={"jobAssigned":True,"naturalDrain":True,"stdoutEof":True,"stderrEof":True,"forcedTermination":False,"rootExitCode":0,"jobActiveProcesses":0,"jobTotalProcesses":3,"failedStage":None,"rootIdentitySha256":"a"*64,"stdoutBytes":len(stdout),"stdoutSha256":M["sha"](stdout),"stderrBytes":0,"stderrSha256":M["sha"](stderr)}
        M["qualify_job"](q,stdout,stderr)
        for k,v in (("rootExitCode",False),("jobActiveProcesses",False),("jobTotalProcesses",True),("naturalDrain",False),("stdoutEof",1),("stderrEof",False),("forcedTermination",True),("stdoutBytes",True),("stdoutSha256","b"*64),("failedStage","deadline")):
            with self.subTest(k=k),self.assertRaises(ValueError):M["qualify_job"]({**q,k:v},stdout,stderr)
        parser=M["static_parser"]();self.assertEqual(parser["classify_manifest"](b"not a PE"),"unsupported")
        with self.assertRaises(ValueError):M["qualify_pe"]("baseline",parser,b"not a PE",None)
    def test_python_identity(self):
        P=pathlib.Path;exe=P.cwd()/"python.exe";other=P.cwd()/"different.exe"
        meta={"bytes":104952,"sha256":"4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a"}
        signer="5b2cc9e30bac1af084ab22b0cf644f01520ec14b9a6ecf64667c305d041cfdde"
        policy={"size":meta["bytes"],"sha256":meta["sha256"],"signatureSha256":signer}
        self.assertEqual(M["require_python_identity"](exe,exe,meta,signer,policy),{**meta,"signatureSha256":signer,"actualImageMatched":True})
        for args in ((exe,other,meta,signer,policy),(P("python.exe"),P("python.exe"),meta,signer,policy),(exe,exe,{**meta,"bytes":True},signer,policy),(exe,exe,{**meta,"bytes":104951},signer,policy),(exe,exe,{**meta,"sha256":"a"*64},signer,policy),(exe,exe,meta,"a"*64,policy),(exe,exe,meta,signer,{**policy,"signatureSha256":"a"*64}),(exe,exe,meta,signer,{**policy,"size":104952.0})):
            with self.subTest(args=args),self.assertRaises(ValueError):M["require_python_identity"](*args)
    def test_preceding_lineage_step(self):
        e=env();head=e["RF_EXPECTED_RECIPE_SHA"];tree=e["RF_EXPECTED_RECIPE_TREE"]
        with self.assertRaises(ValueError):M["require_lineage"](e,head,tree)
        e.update(RF_LIBTEST_LINEAGE_READY="true",RF_LIBTEST_LINEAGE_HEAD=head,RF_LIBTEST_LINEAGE_TREE=tree,RF_LIBTEST_LINEAGE_RUN_ID=e["GITHUB_RUN_ID"])
        self.assertEqual(M["require_lineage"](e,head,tree),{"head":head,"tree":tree,"runId":int(e["GITHUB_RUN_ID"]),"reviewedRecipeStep":True})
        for k in ("RF_LIBTEST_LINEAGE_READY","RF_LIBTEST_LINEAGE_HEAD","RF_LIBTEST_LINEAGE_TREE","RF_LIBTEST_LINEAGE_RUN_ID"):
            with self.subTest(k=k),self.assertRaises(ValueError):M["require_lineage"]({**e,k:"other"},head,tree)
    def test_workflow_scope(self):
        w=(HERE.parent/".github/workflows/rillframe-windows-desktop-release-r2.yml").read_text()
        self.assertIn("          - libtest-manifest\n        default: 'off'",w)
        self.assertEqual(w.count("inputs.observe_0111_managed_probe == 'libtest-manifest'"),4)
        self.assertIn("inputs.observe_0111_managed_probe == 'off' }}\n",w)
        self.assertEqual(w.count("/nsh-0111-libtest-manifest-${{ github.run_id }}/libtest-manifest.json"),1)
        self.assertNotIn("/nsh-0111-libtest-manifest-/**",w)
        self.assertIn("steps.libtest_manifest_fixture.outputs.run_id == github.run_id",w)
        self.assertNotIn("contents: write",w)
        self.assertLess(w.index("o[\'attest_source_paths\']()"),w.index("libtest_lineage_ready=true"))
        self.assertIn("RF_LIBTEST_LINEAGE_HEAD: ${{ steps.reviewed_recipe.outputs.libtest_lineage_head }}",w)
        helper=(HERE/"windows-0111-libtest-manifest-fixture.py").read_text()
        self.assertNotIn("attest_source_paths",helper)
        self.assertLess(helper.index("result[\"pythonIdentity\"]"),helper.index("T[\"discover\"]"))
if __name__=="__main__":unittest.main()
