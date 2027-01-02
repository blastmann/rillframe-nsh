"""Pure park-only source-first Git core observation tests; no Win32 or Git."""
import inspect,os,pathlib,runpy,tempfile,unittest,re
from contextlib import contextmanager
from unittest.mock import patch
H=pathlib.Path(__file__).resolve().parent;M=runpy.run_path(str(H/"windows-0111-source-first-git-core.py"))
class Tests(unittest.TestCase):
 def env(self):
    return {"RF_STANDARD_USER_NATIVE_0111":"true","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_REF":"refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":"a"*40,"RF_EXPECTED_RECIPE_SHA":"a"*40,"RF_EXPECTED_RECIPE_TREE":"b"*40,"GITHUB_RUN_ID":"12"}
 def test_dormant_and_exclusive_before_sources(self):
    g=M["observe"].__globals__;env=self.env();pin=M["sha"](M["canonical"](M["policy"]()))
    with patch.dict(g,{"load":lambda *_:self.fail("source/API before gate")}):
        with self.assertRaises(ValueError):M["observe"](env,None,None,None,None)
        with patch.dict(g,{"APPROVED_GIT_CORE_OBSERVATION_SHA256":pin}):
            M["admit"](env)
            for key in ("RF_PRODUCT_FULLPATH_REPLAY_0111","RF_COMPOSITE_LAYOUT_PROBE_0111","RF_NATIVE_0111","RF_SOURCE_COMPILE_DIAGNOSTIC_0111"):
                with self.assertRaises(ValueError):M["observe"]({**env,key:"true"},None,None,None,None)
            with self.assertRaises(ValueError):M["observe"]({**env,"GITHUB_RUN_ATTEMPT":"2"},None,None,None,None)
 def fixture(self,mode):
    g=M["observe"].__globals__;pin=M["sha"](M["canonical"](M["policy"]()));env=self.env();events=[]
    with tempfile.TemporaryDirectory(prefix="rf-pure-git-role-") as tmp:
        root=pathlib.Path(tmp).resolve();prog=root/"Program Files";p=prog/"Git"/"mingw64"/"bin"/"git.exe";p.parent.mkdir(parents=True);p.write_bytes(b"mock bytes")
        env.update(RUNNER_TEMP=str(root),ProgramFiles=str(prog));work=root/"nsh-0111-producer-12";target=work/"cargo";target.mkdir(parents=True)
        layout=b"held layout";step={"receiptSha256":M["sha"](layout)};receipt={"sameCurrent":True}
        proof={"recipeHead":"a"*40,"recipeTree":"b"*40,"runId":12,"runAttempt":1,"layoutReceiptSha256":M["sha"](layout),"layoutStepSha256":M["sha"](M["canonical"](step)),"graphSha256":"c"*64,"receiptSha256":M["sha"](M["canonical"](receipt))}
        D={"require_source_first_admission":lambda *_:({},{"runId":12},layout,step),"canonical":M["canonical"]}
        ident=(1,2,3,10,4,5);meta={"bytes":10,"sha256":M["sha"](b"mock bytes")}
        class API:
            def file_identity(self,*_):events.append("identity");return (1,2,999,10,4,5) if mode=="identity" else ident
        @contextmanager
        def parents(a,paths):
            self.assertEqual(paths,[p]);events.append("parents-enter")
            try:yield
            finally:events.append("parents-exit")
        @contextmanager
        def held(a,path,limit):
            self.assertEqual((path,limit),(p,M["MAX_BYTES"]));events.append("file-enter")
            try:yield {"identity":ident,"meta":meta,"path":p,"handle":99}
            finally:
                events.append("file-exit")
                if mode=="late-change":raise ValueError("held-identity-changed")
        @contextmanager
        def source(*_):
            events.append("source-enter")
            try:yield {"binding":{"exact":True},"receipt":receipt,"proof":proof}
            finally:
                events.append("source-exit")
                if mode=="late-source":raise ValueError("source changed")
        class HeldSourceFirst:
            def verify(self,*_):events.append("verify");return p,({"wrong":True} if mode=="source" else receipt),[]
        F={"api_scope":lambda:API(),"canonical":lambda p:p.resolve(strict=True),"held_parents":parents,"held_identity":held}
        R={"held_source_first":source};loads={"windows-0111-final-link-proof.py":F,"windows-0111-product-root-route.py":R,"windows-0111-source-compile-diagnostic.py":D}
        with patch.dict(g,{"APPROVED_GIT_CORE_OBSERVATION_SHA256":pin,"load":lambda n:loads[n]}),patch.dict(os.environ,{"ProgramFiles":str(prog)}):
            row=M["observe"](env,HeldSourceFirst(),H.parent,work,target)
        return row,proof,events
 def test_exact_held_source_and_git_meta_only(self):
    row,proof,events=self.fixture("pass");self.assertEqual(M["validate"](row,proof),row);self.assertEqual(row["gitExecutable"]["bytes"],10);self.assertEqual(events.count("verify"),3)
    self.assertEqual(events[-3:],["parents-exit","verify","source-exit"]);self.assertFalse(row["gitExecuted"]);self.assertFalse(row["productBuildAuthorized"]);self.assertFalse(row["releaseAuthorized"]);self.assertNotIn(b"Program Files",M["canonical"](row))
    for bad in ({**row,"gitExecuted":True},{**row,"releaseAuthorized":True},{**row,"recipeTree":"f"*40},{**row,"sourceFirstReceiptSha256":"0"*64},{**row,"gitExecutable":{"bytes":10,"sha256":"0"*64,"path":"x"}}):
        with self.assertRaises(ValueError):M["validate"](bad,proof)
 def test_changed_source_or_identity_before_or_after_fails(self):
    for mode in ("identity","source","late-change","late-source"):
        with self.subTest(mode=mode),self.assertRaises(ValueError):self.fixture(mode)
 def test_route_park_and_upload_selector(self):
    o=runpy.run_path(str(H/"observe-windows-0111-producer.py"));s=inspect.getsource(o["producer_main"]);main=inspect.getsource(o["main"])
    self.assertLess(s.index('git_core_observation["observe"]'),s.index('stage = "same-source-cli"'));self.assertIn('return git_core_observation["observe"]',s);self.assertIn("source_first_nonpass=True # any observation failure parks too",s)
    self.assertLess(main.index("with ExitStack"),main.index('path.open("xb")'));self.assertLess(main.index("path.read_bytes()==raw"),main.index("git_core_observation_ready=true"));self.assertIn("product Cargo NOT_RUN",main)
    w=(H.parent/".github/workflows/rillframe-windows-desktop-release-r2.yml").read_text();self.assertIn("steps.observe.outputs.git_core_observation_ready == 'true' && format",w)
    self.assertIsNone(M["APPROVED_GIT_CORE_OBSERVATION_SHA256"])
 def test_every_source_guard_test_has_its_own_exit_check(self):
    w=(H.parent/".github/workflows/rillframe-windows-desktop-release-r2.yml").read_text()
    start=w.index("      - name: Require exact independently reviewed non-main recipe");end=w.index("\n      - name:",start+1);lines=w[start:end].splitlines()
    calls=[i for i,line in enumerate(lines) if re.fullmatch(r"          python -B rillframe-dist/test-[a-z0-9-]+\.py",line)]
    self.assertEqual(len(calls),42)
    self.assertTrue(any("test-product-argv-diagnostic.py" in lines[i] for i in calls))
    original=['test-windows-0111-held-signature-observation.py', 'test-windows-0111-restricted-access-observation.py', 'test-windows-0111-trust-observation-helper.py', 'test-windows-0111-evidence-trust-wrapper.py', 'test-windows-0111-linked-material-observation.py', 'test-windows-0111-runtime-trust-candidate-policy.py', 'test-windows-0111-toolchain-observation.py', 'test-windows-0111-producer-observation.py', 'test-windows-0111-final-link-proof.py', 'test-windows-0111-v6-validation.py', 'test-windows-0111-restricted-native-candidate.py', 'test-windows-0111-source-compile-diagnostic.py', 'test-source-first-git-core.py', 'test-host-git-core-observation.py', 'test-windows-0111-same-run-native.py', 'test-windows-0111-native-host-preflight.py', 'test-windows-0111-native-host-policy-candidate.py', 'test-windows-0111-native-evidence.py', 'test-windows-0111-baseline-owner-admission.py', 'test-windows-0111-standard-user-contract.py', 'test-windows-0111-standard-user-account.py', 'test-windows-0111-standard-user-scope.py', 'test-windows-0111-standard-user-job.py', 'test-windows-0111-standard-user-policy.py', 'test-windows-0111-standard-user-cpwl.py', 'test-windows-0111-standard-user-native-plan.py', 'test-windows-0111-standard-user-native-runtime.py', 'test-windows-0111-libtest-manifest-fixture.py', 'test-windows-0111-link-format-fixture.py', 'test-windows-0111-fullpath-rsp.py', 'test-windows-0111-tiny-fullpath-probe.py']
    added=["test-product-evidence-transport.py","test-product-replay-validation.py","test-product-managed-probe.py","test-product-owned-link.py","test-root-linker-env-probe.py","test-debug-pdb-fixture.py","test-product-debug-plan.py","test-product-debug-identity.py","test-product-debug-validation.py","test-product-debug-route.py","test-product-argv-diagnostic.py"]
    pos=original.index("test-windows-0111-v6-validation.py")+1
    expected=original[:pos]+added+original[pos:]
    self.assertEqual([lines[i].split("/")[-1] for i in calls],expected)
    for i in calls:
        with self.subTest(test=lines[i]):self.assertEqual(lines[i+1],"          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }")

if __name__=="__main__":unittest.main()
