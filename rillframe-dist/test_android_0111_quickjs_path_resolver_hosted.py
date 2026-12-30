"""No real Cargo, Git, SDK, or hosted operation in these source tests."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import android_0111_quickjs_path_resolver_hosted as H

class HostedTests(unittest.TestCase):
    def gate_fixture(self,t):
        base=Path(t).resolve();ws=base/"repo";ws.mkdir();root=ws/"upstream";root.mkdir()
        work=base/"nsh-quickjs-path-resolver.abcdefgh";work.mkdir()
        event=base/"event.json";head="a"*40;tree="b"*40
        inputs={k:"false" for k in H.MODES};inputs.update(resolve_quickjs_path_lock_only="true",expected_head=head,expected_tree=tree)
        event.write_text(json.dumps({"inputs":inputs}),encoding="utf8")
        env={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REF":"refs/heads/dot/android-0111-release-graph","GITHUB_RUN_ATTEMPT":"1","QUICKJS_PATH_RESOLVER_ONLY":"true","GITHUB_EVENT_PATH":str(event),"EXPECTED_HEAD":head,"EXPECTED_TREE":tree,"GITHUB_SHA":head,"GITHUB_RUN_ID":"123","GITHUB_WORKSPACE":str(ws),"RUNNER_TEMP":str(base),"CARGO_HOME":str(work/"cargo"),"CARGO_TARGET_DIR":str(work/"no-build-target")}
        return root,work,event,inputs,env
    def test_exact_gate_and_wrong_mode(self):
        with tempfile.TemporaryDirectory() as t:
            root,work,event,inputs,env=self.gate_fixture(t)
            with patch.object(H,"git",side_effect=lambda path,*args:(H.R.SOURCE+":"+H.R.TREE if path==root else env["EXPECTED_HEAD"]+":"+env["EXPECTED_TREE"]).encode()):
                H.gate(root,work,env)
                inputs["candidate"]="true";event.write_text(json.dumps({"inputs":inputs}))
                with self.assertRaisesRegex(ValueError,"EXCLUSIVE_RESOLVER_MODE"):H.gate(root,work,env)
    def test_unknown_input_and_wrong_attempt_early(self):
        with tempfile.TemporaryDirectory() as t:
            root,work,event,inputs,env=self.gate_fixture(t)
            with patch.object(H,"git",side_effect=AssertionError("must not call Git")):
                inputs["unknown"]="false";event.write_text(json.dumps({"inputs":inputs}))
                with self.assertRaisesRegex(ValueError,"EXCLUSIVE_RESOLVER_MODE"):H.gate(root,work,env)
                with self.assertRaisesRegex(ValueError,"RESOLVER_HOST_SCOPE"):H.gate(root,work,dict(env,GITHUB_RUN_ATTEMPT="2"))
    def test_fresh_output_and_exact_replacement(self):
        with tempfile.TemporaryDirectory() as t:
            d=Path(t);p=d/"file";H.write_new(p,b"original")
            with self.assertRaises(FileExistsError):H.write_new(p,b"other")
            with self.assertRaises(ValueError):H.replace(p,b"wrong",b"other")
            self.assertEqual(p.read_bytes(),b"original")
            H.replace(p,b"original",b"new");self.assertEqual(p.read_bytes(),b"new")
    def test_exact_projected_inventory_and_foreign_file(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve();base=root/H.Q.RELATIVE_PATH;base.mkdir(parents=True)
            (base/"src").mkdir();(base/"src"/"x").write_bytes(b"x");(base/"Cargo.toml").write_bytes(b"macro")
            (root/"Cargo.toml").write_bytes(b"root")
            files={"src/x":b"x","Cargo.toml":b"macro"};expected={" M Cargo.toml"," M Cargo.lock"}|{"?? "+H.Q.RELATIVE_PATH+"/"+n for n in files}
            with patch.object(H,"source_inputs",return_value=(b"proof",b"root",files,b"old")),patch.object(H,"status",return_value=expected):
                self.assertEqual(H.verify_staged(root,root),b"proof")
                (base/"foreign").write_bytes(b"foreign")
                with self.assertRaisesRegex(ValueError,"EXACT_PROJECTED_FILE"):H.verify_staged(root,root)
    def test_workflow_only_one_unlocked_metadata_and_exact_artifact(self):
        root=Path(__file__).resolve().parents[1]
        wf=(root/".github/workflows/rillframe-promote.yml").read_text()
        self.assertEqual(wf,(root/"rillframe-dist/android-0111-material-observation.yml.in").read_text())
        old,job=wf.split("\n  resolve_quickjs_path_lock:\n",1)
        self.assertEqual(old.count("inputs.resolve_quickjs_path_lock_only == false"),8)
        self.assertIn("inputs.resolve_quickjs_path_lock_only == true",job)
        self.assertEqual(job.count("cargo metadata --offline --format-version"),1)
        self.assertEqual(job.count("cargo metadata --locked --offline"),2)
        self.assertEqual(job.count("cargo fetch --locked"),1)
        self.assertLess(job.index("stage --source"),job.index("cargo metadata --offline"))
        self.assertLess(job.index("check-lock --source"),job.index("metadata/new-"))
        for forbidden in ("cargo build","cargo update","cargo generate-lockfile","candidate/android.py","candidate/cli.py","sdkmanager","contents: write","id-token: write","attestations: write","path: out/"):
            self.assertNotIn(forbidden,job)
        self.assertIn("path: quickjs-path-resolver-evidence/",job)
if __name__=="__main__":unittest.main()
