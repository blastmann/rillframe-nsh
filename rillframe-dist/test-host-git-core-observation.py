"""Pure synthetic host Git identity tests; no real Win32 or Cargo."""
import inspect,os,pathlib,runpy,tempfile,unittest
from contextlib import contextmanager
from unittest.mock import patch
H=pathlib.Path(__file__).resolve().parent;M=runpy.run_path(str(H/"windows-0111-host-git-core-observation.py"))
class Cases(unittest.TestCase):
 def env(self):
    return {"RF_STANDARD_USER_NATIVE_0111":"true","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_REF":"refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":"a"*40,"RF_EXPECTED_RECIPE_SHA":"a"*40,"RF_EXPECTED_RECIPE_TREE":"b"*40,"GITHUB_RUN_ID":"12"}
 def parked(self):
    return {"windows-0111-source-import-exact-acceptance.py":{"POLICY_SHA256":None},"windows-0111-source-compile-diagnostic.py":{"SOURCE_FIRST_POLICY_SHA256":None},"windows-0111-source-first-git-core.py":{"APPROVED_GIT_CORE_OBSERVATION_SHA256":None}}
 def test_dormant_and_exclusive_before_source(self):
    g=M["admit"].__globals__;env=self.env();pin=M["sha"](M["canonical"](M["policy"]()))
    with patch.dict(g,{"APPROVED_HOST_GIT_CORE_OBSERVATION_SHA256":None,"load":lambda *_:self.fail("pre-admission load")}):
        with self.assertRaises(ValueError):M["admit"](env)
        with patch.dict(g,{"APPROVED_HOST_GIT_CORE_OBSERVATION_SHA256":pin}):
            for key in ("RF_PRODUCT_FULLPATH_REPLAY_0111","RF_COMPOSITE_LAYOUT_PROBE_0111","RF_NATIVE_0111","RF_SOURCE_COMPILE_DIAGNOSTIC_0111","RF_EXACT_SOURCE_FIRST_LAYOUT_0111"):
                with self.assertRaises(ValueError):M["admit"]({**env,key:"true"})
    parked=self.parked()
    with patch.dict(g,{"APPROVED_HOST_GIT_CORE_OBSERVATION_SHA256":pin,"load":lambda n:parked[n]}):
        M["admit"](env)
        for name,values in parked.items():
            key=next(iter(values));values[key]="unexpected"
            with self.assertRaises(ValueError):M["admit"](env)
            values[key]=None
 def fixture(self,mode,role="ucrt64/bin/git.exe"):
    g=M["observe_and_publish"].__globals__;pin=M["sha"](M["canonical"](M["policy"]()));env=self.env();events=[]
    with tempfile.TemporaryDirectory(prefix="rf-pure-host-git-") as tmp:
        runner=pathlib.Path(tmp).resolve();program=runner/"Program Files";p=(program/"Git").joinpath(*role.split("/"));p.parent.mkdir(parents=True);p.write_bytes(b"synthetic git bytes")
        if mode=="ambiguous":
            other=program/"Git"/"mingw64"/"bin"/"git.exe";other.parent.mkdir(parents=True);other.write_bytes(b"ambiguous")
        if mode=="missing":p.unlink()
        if mode=="wrapper":
            p.unlink();wrapper=program/"Git"/"bin"/"git.exe";wrapper.parent.mkdir();wrapper.write_bytes(b"not core")
        env.update(RUNNER_TEMP=str(runner),ProgramFiles=str(program))
        base={"recipeHead":"a"*40,"recipeTree":"b"*40,"runId":12};layout=b"synthetic layout";step={**base,"runAttempt":1,"jobName":"observe-windows-0111-producer","stepName":"Separate current CPWL native-layout preflight","outcome":"success","receiptSha256":M["sha"](layout)}
        lp=runner/"nsh-0111-standard-native-layout-12"/"native-layout.json";lp.parent.mkdir();lp.write_bytes(layout)
        dest=runner/"nsh-0111-git-core-host-12";path=dest/"host-git-core-observation.json"
        def check(*_):
            events.append("layout")
            return (b"changed",step) if mode=="layout" else (layout,step)
        def save(path,row):
            self.assertEqual(events[-1],"layout");self.assertIn("parents-exit",events);events.append("save");path.write_bytes(M["canonical"](row));return M["sha"](path.read_bytes())
        def out(*_):events.append("output")
        @contextmanager
        def parents(a,paths):
            self.assertEqual(paths,[lp,p]);events.append("parents-enter")
            try:yield
            finally:events.append("parents-exit")
        ident=(1,2,3,len(b"synthetic git bytes"),4,5)
        class API:
            def file_identity(self,*_):return (1,2,999,p.stat().st_size,4,5) if mode=="identity" else ident
        @contextmanager
        def held(a,q,limit):
            self.assertEqual(limit,(128<<10) if q==lp else M["MAX_BYTES"]);events.append("hold-"+q.name)
            b=q.read_bytes();meta={"bytes":len(b),"sha256":M["sha"](b)}
            try:yield {"identity":ident,"meta":meta,"path":q,"handle":99,"chunks":lambda:iter((b,))}
            finally:
                events.append("close-"+q.name)
                if mode=="late" and q==p:raise ValueError("changed")
        F={"canonical":lambda p:p.resolve(strict=True),"api_scope":lambda:API(),"held_parents":parents,"held_identity":held,"exact_new_path":lambda p:p}
        sig={"status":"OBSERVED","winVerifyTrustStatus":0,"subjectMode":"embedded","wholeChainRevocationRequested":True,"noUI":True,"signer":{"derSha256":["d"*64],"trustedRoot":True,"chainErrorStatus":0,"policyError":0,"providerError":0,"policyApiSuccess":True,"elementErrors":[[0,0,0]]},"timestamps":[],"catalog":None}
        def sign(*_):
            if mode=="signature":raise ValueError("signature failed")
            return sig
        loads={"windows-0111-held-signature-observation.py":{},"windows-0111-native-host-preflight.py":{},**self.parked(),"windows-0111-standard-user-native-caller.py":{"layout_step":check,"save":save,"workflow_output":out},"windows-0111-final-link-proof.py":F}
        with patch.dict(g,{"APPROVED_HOST_GIT_CORE_OBSERVATION_SHA256":pin,"load":lambda n:loads[n],"observe_signature":sign}),patch.dict(os.environ,{"ProgramFiles":str(program)}):
            if mode!="pass":
                with self.assertRaises(ValueError):M["observe_and_publish"](env,base,runner,layout,step)
                self.assertFalse(path.exists());self.assertNotIn("output",events);return
            row=M["observe_and_publish"](env,base,runner,layout,step)
        self.assertEqual(events[-2:],["save","output"]);self.assertEqual(events.count("layout"),3);self.assertEqual(M["validate"](row,base,layout,step),row)
        self.assertEqual(row["gitExecutable"]["role"],role);self.assertEqual(row["gitExecutable"]["signatureSha256"],M["sha"](M["canonical"](sig)))
        for bad in ({**row["gitExecutable"],"role":"bin/git.exe"},{**row["gitExecutable"],"signatureSha256":"0"*64},{**row["gitExecutable"],"signature":{**sig,"catalog":"absolute path"}}):
            with self.assertRaises(ValueError):M["validate"]({**row,"gitExecutable":bad},base,layout,step)
        self.assertNotIn(b"Program Files",path.read_bytes());self.assertFalse((runner/"nsh-desktop-cargo").exists())
        for key in M["NEGATIVE"]:
            with self.assertRaises(ValueError):M["validate"]({**row,key:True},base,layout,step)
        with self.assertRaises(ValueError):M["validate"]({**row,"layoutStepSha256":"0"*64},base,layout,step)
 def test_held_current_metadata_only(self):
    self.fixture("pass");self.fixture("pass","mingw64/bin/git.exe")
 def test_mutations_never_publish(self):
    for mode in ("layout","identity","late","ambiguous","missing","wrapper","signature"):
        with self.subTest(mode=mode):self.fixture(mode)
 def test_park_before_cargo_and_separate_upload(self):
    o=runpy.run_path(str(H/"observe-windows-0111-producer.py"));s=inspect.getsource(o["producer_main"])
    self.assertLess(s.index('standard_caller["layout_step"]'),s.index('host_git_observation["observe_and_publish"]'))
    self.assertLess(s.index('host_git_observation["observe_and_publish"]'),s.index('source_first["require_source_first_admission"]'))
    self.assertLess(s.index("host Git core observation only"),s.index("work.mkdir()"))
    self.assertIn("raise ValueError",s[s.index('host_git_observation["observe_and_publish"]'):s.index('source_first["require_source_first_admission"]')])
    w=(H.parent/".github/workflows/rillframe-windows-desktop-release-r2.yml").read_text()
    self.assertIn("steps.observe.outcome == 'failure' && steps.observe.outputs.host_git_core_observation_ready == 'true' && steps.observe.outputs.run_id == github.run_id",w)
    self.assertIn("/nsh-0111-git-core-host-${{ github.run_id }}/host-git-core-observation.json",w)
    self.assertEqual(M["APPROVED_HOST_GIT_CORE_OBSERVATION_SHA256"],M["sha"](M["canonical"](M["policy"]())))
    # Actual reviewed host source gates, no native or Cargo operation. Source
    # compile admission and old observation remain parked for this exact role.
    M["admit"](self.env())
    D=runpy.run_path(str(H/"windows-0111-source-compile-diagnostic.py"))
    with self.assertRaises(ValueError):D["require_source_first_admission"](self.env())
    G=runpy.run_path(str(H/"windows-0111-source-first-git-core.py"))
    self.assertFalse(G["selected"](self.env()))
if __name__=="__main__":unittest.main()
