"""Offline synthetic candidate-lane gates; no network, native build or upload."""
import copy
import io
import json
import os
from pathlib import Path
import runpy
import stat
import unittest
from unittest.mock import patch
import zipfile
HERE=Path(__file__).parent
M=runpy.run_path(str(HERE/"windows-desktop-candidate-quarantine-lane.py"))
H="1"*64

def meta(pin):
    repo=dict(id=M["REPO_ID"],full_name=M["REPO"])
    run=dict(id=pin["run"],head_sha=pin["head"],head_branch=pin["branch"],event=pin["event"],path=pin["workflow"],status="completed",conclusion="success",run_attempt=1,repository=repo,head_repository=repo)
    asset=dict(id=pin["artifact"],name=pin["name"],expired=False,size_in_bytes=pin["zipBytes"],digest="sha256:"+pin["zipSha"],expires_at=pin["expires"],workflow_run=dict(id=pin["run"],head_sha=pin["head"],head_branch=pin["branch"],repository_id=M["REPO_ID"],head_repository_id=M["REPO_ID"]))
    return run,asset

def zipper(name,raw,*,extra=False,symlink=False):
    out=io.BytesIO()
    with zipfile.ZipFile(out,"w") as z:
        i=zipfile.ZipInfo(name);i.create_system=3;i.external_attr=(stat.S_IFLNK|0o777 if symlink else stat.S_IFREG|0o644)<<16
        z.writestr(i,raw)
        if extra:z.writestr("extra",b"ignored")
    return out.getvalue()
def synthetic_pin(pin,raw,archive):return {**pin,"zipBytes":len(archive),"zipSha":M["sha"](archive),"innerBytes":len(raw),"innerSha":M["sha"](raw)}

def native():
    identity=dict(repository=M["REPO"],workflowPath=M["WORKFLOW"],sourceRef="refs/heads/main",sourceRevision="1"*40,sourceTree="2"*40,cargoLockSha256=H,runId=321,runAttempt=1,recipeHeadSha="3"*40)
    dll=b"synthetic DLL";proof=f'\nrunning 1 test\ntest {M["D3D_TEST"]} ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 540 filtered out; finished in 0.10s\n'
    gate=M["observed_native_gate"](identity,dll,0,proof)
    return identity,dll,proof,gate

class CandidateLane(unittest.TestCase):
    def test_mode_combinations(self):
        fn=M["validate_mode"];hosted={"runAttempt":1};fn(True,hosted,True,True,None,False,False)
        for x in [(None,True,True,None,False,False),({"runAttempt":True},True,True,None,False,False),({"runAttempt":2},True,True,None,False,False),
                  (hosted,False,True,None,False,False),(hosted,True,False,None,False,False),(hosted,True,True,Path("reviewed"),False,False),
                  (hosted,True,True,None,True,False),(hosted,True,True,None,False,True)]:
            with self.assertRaises(ValueError):fn(True,*x)
        fn(False,None,False,False,None,True,True) # normal lane unchanged
    def test_exact_prior_identity_and_negative(self):
        for pin in M["PINS"]:
            run,asset=meta(pin);M["verify_prior"](pin,run,asset)
            for alter in (lambda r,a:r.update(run_attempt=2),lambda r,a:r.update(conclusion="failure"),lambda r,a:r.update(head_sha="0"*40),
                          lambda r,a:r["head_repository"].update(id=2),lambda r,a:a.update(expired=True),lambda r,a:a.update(digest="sha256:"+H),lambda r,a:a["workflow_run"].update(head_branch="mainX")):
                r,a=meta(pin);alter(r,a)
                with self.assertRaises(ValueError):M["verify_prior"](pin,r,a)
    def test_zip_exact_single_ordinary_member(self):
        pin=M["PINS"][0];raw=b'{"review":false}';good=zipper(pin["member"],raw);p=synthetic_pin(pin,raw,good)
        self.assertEqual(M["unpack_prior"](p,good),raw)
        for archive in (zipper(pin["member"],raw,extra=True),zipper(pin["member"],raw,symlink=True),zipper("wrong.json",raw)):
            with self.assertRaises(ValueError):M["unpack_prior"](synthetic_pin(pin,raw,archive),archive)
        with self.assertRaises(ValueError):M["unpack_prior"](p,good+b"x")
    def test_three_fixed_inputs_only_and_regeneration(self):
        pins=[];responses={};raws=[]
        for pin in M["PINS"]:
            raw=M["canonical"]({"role":pin["role"]});raws.append(raw);zipraw=zipper(pin["member"],raw);p=synthetic_pin(pin,raw,zipraw);pins.append(p)
            run,asset=meta(p);prefix=f'repos/{M["REPO"]}/actions';responses[f'{prefix}/runs/{p["run"]}']=M["canonical"](run);responses[f'{prefix}/artifacts/{p["artifact"]}']=M["canonical"](asset);responses[f'{prefix}/artifacts/{p["artifact"]}/zip']=zipraw
        called=[]
        def gh(path,limit):called.append(path);raw=responses[path];self.assertLessEqual(len(raw),limit);return raw
        plan={"review":False};encoded=M["canonical"](plan);fn=M["acquire_plan"]
        def planner(*a):self.assertEqual(list(a),raws);return plan
        with patch.dict(fn.__globals__,{"PINS":pins,"PLAN_SIZE":len(encoded),"PLAN_SHA":M["sha"](encoded)}):
            self.assertEqual(fn(gh,planner),encoded);self.assertEqual(set(called),set(responses));self.assertEqual(len(called),9)
            with self.assertRaises(ValueError):fn(gh,lambda *a:{"review":True})
    @unittest.skipUnless(os.name=="nt","Windows owned Job Object fixture")
    def test_native_capture_real_bounded_child(self):
        import sys,os
        capture=M["capture_native_proof"]
        self.assertEqual(capture([sys.executable,"-c","print('synthetic fixture')"],HERE,dict(os.environ)).strip(),"synthetic fixture")
        for script in ("print('x'*65537)","raise SystemExit(3)"):
            with self.assertRaises(ValueError):capture([sys.executable,"-c",script],HERE,dict(os.environ))

    @unittest.skipUnless(os.name=="nt","Windows owned Job Object fixture")
    def test_native_capture_descendant_holds_stdout_deadline_drains_job(self):
        import _winapi,sys,tempfile,time
        capture=M["capture_native_proof"]
        with tempfile.TemporaryDirectory(prefix="nsh-owned-job-fixture-") as d:
            pidfile=Path(d)/"owned-child.pid"
            # The root exits zero while its child still sleeps and holds the
            # inherited stdout. A root-only kill/Future would hang here.
            script="import pathlib,subprocess,sys; p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']); pathlib.Path(sys.argv[1]).write_text(str(p.pid)); print('root exited',flush=True)"
            start=time.monotonic()
            with self.assertRaisesRegex(ValueError,"deadline|full owned job and pipe drain"):
                capture([sys.executable,"-c",script,str(pidfile)],HERE,dict(os.environ),timeout=1.5)
            self.assertLess(time.monotonic()-start,7)
            self.assertTrue(pidfile.is_file(),"synthetic descendant was launched")
            pid=int(pidfile.read_text())
            try:handle=_winapi.OpenProcess(0x100000,False,pid) # SYNCHRONIZE only; never terminate by pid
            except OSError as exc:
                self.assertEqual(exc.winerror,87) # PID exited
            else:
                try:self.assertEqual(_winapi.WaitForSingleObject(handle,2000),_winapi.WAIT_OBJECT_0)
                finally:_winapi.CloseHandle(handle)

    def test_native_exact_test_and_receipt_scope(self):
        identity,dll,proof,gate=native();self.assertEqual(M["verify_native_gate"](gate,identity,dll),gate)
        for altered,code in ((proof.replace("... ok","... FAILED"),0),(proof+proof,0),(proof.replace("1 passed","2 passed"),0),(proof,1),(proof,True),(proof+"test other ... ok\n",0)):
            with self.assertRaises(ValueError):M["observed_native_gate"](identity,dll,code,altered)
        workspace=dict(schemaVersion=1,readMode="post-build-worktree-raw-bytes",trackedFileCount=3906,
            trackedPayloadBytes=81574825,inventoryBytes=1024,inventorySha256=H,sourceArchiveIncluded=False,
            sourceCorrespondenceVerified=False,completeSourceVerified=False)
        archive=dict(schemaVersion=1,format="deterministic-gzip-ustar-v1",sourceArchiveStaged=True,plainBytes=84602880,inventorySha256=H,rawArchiveUploaded=False,compressedBytes=100,compressedSha256=H,plainSha256=H)
        receipt=dict(workspaceTrackedContent=workspace,workspaceSourceArchive=archive,schemaVersion=2,purpose="ephemeral-quarantine-receipt-no-upload",**identity,candidateDllSha256=M["sha"](dll),nativeRegressionWitnessSha256=M["sha"](M["canonical"](gate)),graphPackageCount=443,registryArchiveCount=433,noticeFileCount=844,workspaceManifestCount=10,rawPayloadUploadAuthorized=False,distributionRightsReviewed=False,materialManifestSha256=H,materialBytes=1234,**{k:False for k in M["NEGATIVE"]})
        actual=M["parse"](M["sanitized_receipt"](receipt,identity,gate));self.assertFalse(actual["rawPayloadIncluded"]);self.assertFalse(actual["promotionAuthorized"]);self.assertEqual(actual["nativeRegressionWitness"],gate)
        self.assertTrue(actual["workspaceSourceArchive"]["sourceArchiveStaged"]);self.assertFalse(actual["fullWorkspaceSourceArchiveIncluded"])
        for alteration in ({"sourceArchiveStaged":False},{"rawArchiveUploaded":True},{"compressedBytes":True},{"compressedBytes":1234},{"plainBytes":84602881},{"inventorySha256":"2"*64},{"rawPath":"source"}):
            with self.assertRaises(ValueError):M["sanitized_receipt"](dict(receipt,workspaceSourceArchive=dict(archive,**alteration)),identity,gate)
        for alter in ({"rawPayload":"data"},{"promotionAuthorized":True},{"rawPayloadUploadAuthorized":True},{"candidateDllSha256":"2"*64},{"registryArchiveCount":432}):
            with self.assertRaises(ValueError):M["sanitized_receipt"](dict(receipt,**alter),identity,gate)
        for alteration in ({"sourceArchiveIncluded":True},{"sourceCorrespondenceVerified":True},{"trackedFileCount":3905},{"inventoryBytes":True},{"inventorySha256":"bad"},{"rawPaths":["data"]}):
            with self.assertRaises(ValueError):M["sanitized_receipt"](dict(receipt,workspaceTrackedContent=dict(workspace,**alteration)),identity,gate)
        absent=dict(receipt);absent.pop("workspaceTrackedContent")
        with self.assertRaises(ValueError):M["sanitized_receipt"](absent,identity,gate)
        forged=dict(gate,rawOutput="data");receipt2=dict(receipt,nativeRegressionWitnessSha256=M["sha"](M["canonical"](forged)))
        with self.assertRaises(ValueError):M["sanitized_receipt"](receipt2,identity,forged)
    def test_workflow_literal_artifact_paths_and_separate_mode(self):
        workflow=(HERE.parent/M["WORKFLOW"]).read_text(encoding="utf8")
        self.assertIn("review_candidate_quarantine:\n",workflow)
        self.assertIn("review_candidate_quarantine:\n        description:",workflow)
        self.assertIn("default: false\npermissions:",workflow)
        self.assertIn("if: inputs.review_candidate_quarantine && success()",workflow)
        metadata, ordinary=workflow.split("      - name: Upload only reviewed engine package candidate",1)
        paths=[l.strip() for l in metadata.splitlines() if l.strip().startswith("path:")]
        self.assertEqual(paths,["path: ${{ runner.temp }}/nsh-windows-stable-work/link-review-only.json","path: ${{ runner.temp }}/nsh-windows-stable-work/candidate-quarantine-review-only.json"])
        candidate, attest=ordinary.split("  attest-reviewed-package:",1)
        self.assertIn("if: inputs.package_reviewed_desktop && success()",candidate)
        paths=[l.strip() for l in candidate.splitlines() if "/release-input/" in l]
        root="${{ runner.temp }}/nsh-windows-stable-work/release-input/"
        self.assertEqual(paths,[root+n for n in ("nsh-windows-x64-desktop-v1-d3d11.zip",
            "nsh-windows-x64-desktop-v1-d3d11.zip.sha256","release-bom.json","release-receipt.json")])
        self.assertNotIn("id-token: write",metadata+candidate)
        self.assertNotIn("attestations: write",metadata+candidate)
        self.assertIn("if: inputs.package_reviewed_desktop && needs.windows-desktop-release-build.result == 'success'",attest)
        self.assertIn("name: nsh-windows-desktop-v1-r1-package-candidate",attest)
        self.assertIn("subject-checksums:",attest)
        self.assertEqual(workflow.count("GH_TOKEN:"),1);self.assertNotIn("contents: write",workflow);self.assertNotIn("actions: write",workflow)
        source=(HERE/"build-windows-desktop-release.py").read_text(encoding="utf8")
        self.assertLess(source.index('candidate_lane["validate_mode"]'),source.index('work.mkdir(exist_ok=False'))
        self.assertLess(source.index('test_command ='),source.index('quarantine["assemble"]'))
        self.assertLess(source.index('quarantine["assemble"]'),source.index('if not args.reviewed:'))

if __name__=="__main__":unittest.main()
