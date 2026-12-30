import copy,json,os,tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

import android_0111_root_link_witness as witness
import android_0111_root_scope_preflight as preflight
import android_0111_root_driver_pins as sdk

class DiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.source=Path.cwd()/"fixture"
        self.out=witness.expected_outdir(self.source,preflight.TARGET)
        self.names=["nsh.0qvebi35yymqbpqeq4v9cio9d.rcgu.o",
                    "nsh.nsh.2f78ad6ce9faaf22-cgu.0.rcgu.o"]
    def row(self,p,i=1):
        return witness.scope_observation(p,self.source,self.out,preflight.TARGET,i)
    def test_exact_prior_actual_names_match_unmodified_scope(self):
        for n in self.names:
            x=self.row(self.out/n)
            self.assertEqual(x["parentRelation"],"EXPECTED_DEPS_DIRECT")
            self.assertTrue(x["parentMatches"]);self.assertTrue(x["nameGrammarMatches"])
            self.assertEqual(x["basename"],n)
    def test_exact_pinned_rust_cgu_hash_minimum_width(self):
        # Pinned rustc 58cf8f9c3 CodegenUnitNameBuilder uses {:08x} of u64:
        # min width 8, no leading zero for larger widths. Actual diagnostic
        # run52729312232 captured the 15-hex-digit case.
        for token in ("00000000","00000001","12345678","100000000",
                      "7608eb93fdf002d","2f78ad6ce9faaf22","ffffffffffffffff"):
            name="nsh.nsh."+token+"-cgu.0.rcgu.o"
            with self.subTest(name=name):
                self.assertIsNotNone(witness.RNAME.fullmatch(name))
                row=self.row(self.out/name)
                self.assertTrue(row["parentMatches"]);self.assertTrue(row["nameGrammarMatches"])
        for token in ("1234567","012345678","07608eb93fdf002d","10000000000000000",
                      "7608EB93FDF002D","7608gb93fdf002d"):
            self.assertIsNone(witness.RNAME.fullmatch("nsh.nsh."+token+"-cgu.0.rcgu.o"))
        for name in ("foreign.nsh.7608eb93fdf002d-cgu.0.rcgu.o",
                     "../nsh.nsh.7608eb93fdf002d-cgu.0.rcgu.o",
                     "nsh.nsh.7608eb93fdf002d-cgu.0.rcgu.o.extra",
                     "nsh-1234567890abcde.nsh.7608eb93fdf002d-cgu.0.rcgu.o"):
            self.assertIsNone(witness.RNAME.fullmatch(name))
        # Outer Cargo filename suffix and separate rustc base36 name unchanged.
        self.assertIsNotNone(witness.RNAME.fullmatch("nsh-0123456789abcdef.nsh.7608eb93fdf002d-cgu.0.rcgu.o"))
        self.assertIsNotNone(witness.RNAME.fullmatch("nsh.0qvebi35yymqbpqeq4v9cio9d.rcgu.o"))
        actual="nsh.nsh.7608eb93fdf002d-cgu.0.rcgu.o"
        self.assertEqual(witness.sha(actual.encode()),"9ad0183b649a862041e1fd80b435586018f11e3a215a1c95f0152521278a91b6")
        self.assertEqual(witness.sha(("/home/runner/work/rillframe-nsh/rillframe-nsh/upstream/target/aarch64-linux-android/release/deps/"+actual).encode()),"9c24ab3498538b4a543a7878c46c394a41299d8756055530d6d59a34a17f31de")
    def test_new_name_distinguished_without_accepting(self):
        x=self.row(self.out/"unexpected-name.rcgu.o")
        self.assertTrue(x["parentMatches"]);self.assertFalse(x["nameGrammarMatches"])
        self.assertEqual(x["basename"],"unexpected-name.rcgu.o")
    def test_rustc_temp_parent_distinguished_without_accepting(self):
        x=self.row(self.out/"rustc2tc1k3"/self.names[0])
        self.assertEqual(x["parentRelation"],"EXPECTED_DEPS_RUSTC_TEMP_CHILD")
        self.assertFalse(x["parentMatches"]);self.assertTrue(x["nameGrammarMatches"])
        self.assertEqual(x["basename"],self.names[0])
    def test_external_path_and_basename_never_exported(self):
        outside=self.source.parent/"secret-directory"/"secret-filename.rcgu.o"
        x=self.row(outside);raw=json.dumps(x)
        self.assertEqual(x["parentRelation"],"OUTSIDE_OWNED_SOURCE")
        self.assertNotIn("basename",x);self.assertNotIn("secret",raw)
        self.assertNotIn(str(outside),raw)
    def test_other_owned_name_not_exported(self):
        x=self.row(self.source/"other"/"secret.rcgu.o")
        self.assertEqual(x["parentRelation"],"OTHER_OWNED_SOURCE")
        self.assertNotIn("basename",x)
    def test_fixture_receipt_exact_shape_and_sentinel(self):
        row={"schema":1,"scope":"SYNTHETIC_ROOT_SCOPE_PREFLIGHT_NOT_PRODUCT","target":preflight.TARGET,
             "driver":sdk.PINS[preflight.TARGET],"argumentCount":20,"argvSha256":"a"*64,
             "objectObservations":[self.row(self.out/n,i) for i,n in enumerate(self.names,1)],
             "sentinelExit":86,"realLinkerInvoked":False,"productBuilt":False,
             "objectBytesRetained":False,"releaseAuthorized":False}
        self.assertEqual(preflight.validate_receipt(row,sdk.PINS[preflight.TARGET]),row)
        for k,v in (("realLinkerInvoked",True),("productBuilt",True),("releaseAuthorized",True),("sentinelExit",0)):
            with self.assertRaisesRegex(ValueError,"PREFLIGHT_RECEIPT_SCOPE"):
                preflight.validate_receipt({**row,k:v},sdk.PINS[preflight.TARGET])
        bad=copy.deepcopy(row);bad["objectObservations"][1]["pathTokenSha256"]=bad["objectObservations"][0]["pathTokenSha256"]
        with self.assertRaisesRegex(ValueError,"PREFLIGHT_OBJECT_ROW"):
            preflight.validate_receipt(bad,sdk.PINS[preflight.TARGET])
        bad=copy.deepcopy(row);bad["objectObservations"][0]["basename"]="wrong.rcgu.o"
        with self.assertRaisesRegex(ValueError,"PREFLIGHT_BASENAME"):
            preflight.validate_receipt(bad,sdk.PINS[preflight.TARGET])

class PreflightGateTests(unittest.TestCase):
    def test_local_entry_rejected_before_process(self):
        with patch.dict(os.environ,{},clear=True),patch.object(preflight.subprocess,"run") as run:
            with self.assertRaisesRegex(ValueError,"PREFLIGHT_HOSTED_GATE"):preflight.main()
            run.assert_not_called()
    def test_actual_proxy_environment_driver_string_reaches_sentinel_receipt(self):
        with tempfile.TemporaryDirectory() as folder:
            runner=Path(folder).resolve()
            source=runner/"nsh-root-scope-preflight-fixture"
            audit=runner/"nsh-root-scope-preflight-audit"
            out=witness.expected_outdir(source,preflight.TARGET)
            out.mkdir(parents=True);audit.mkdir()
            driver=runner/"aarch64-linux-android28-clang";driver.write_bytes(b"fixture")
            m=audit/(preflight.TARGET+".map")
            argv=["-Wl,-Map,"+str(m),"-o",str(out/"libnsh.so"),
                  str(out/"nsh.nsh.2f78ad6ce9faaf22-cgu.0.rcgu.o")]
            env={"RUNNER_TEMP":str(runner),"NSH_ROOT_SCOPE_PREFLIGHT":"1","NSH_ROOT_SCOPE_PREFLIGHT_ONLY":"true",
                 "GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REF":"refs/heads/dot/android-0111-release-graph",
                 "GITHUB_RUN_ATTEMPT":"1","NSH_WITNESS_DRIVER":str(driver)}
            pin=sdk.PINS[preflight.TARGET]
            with patch.object(witness,"Held") as held,patch.object(witness,"actual_driver_pin",return_value=pin) as identity,patch.object(witness,"flatten",return_value=(argv,[])):
                receipt=witness.preflight_scope(argv,source,out,audit,preflight.TARGET,m,env["NSH_WITNESS_DRIVER"],pin,env)
                self.assertEqual(held.call_args.args[1],driver.resolve(strict=True))
                self.assertEqual(identity.call_args.args[0],driver)
                held.return_value.recheck.assert_called_once()
            self.assertEqual(receipt["sentinelExit"],86)
            self.assertFalse(receipt["realLinkerInvoked"])
            self.assertEqual(receipt["objectObservations"][0]["parentRelation"],"EXPECTED_DEPS_DIRECT")
            self.assertEqual(preflight.validate_receipt(receipt,pin),receipt)
    def test_proxy_not_usable_on_actual_source(self):
        with tempfile.TemporaryDirectory() as folder:
            runner=Path(folder).resolve();source=runner/"upstream";source.mkdir()
            audit=runner/"nsh-root-scope-preflight-audit";audit.mkdir()
            env={"RUNNER_TEMP":str(runner),"NSH_ROOT_SCOPE_PREFLIGHT":"1","NSH_ROOT_SCOPE_PREFLIGHT_ONLY":"true",
                 "GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REF":"refs/heads/dot/android-0111-release-graph","GITHUB_RUN_ATTEMPT":"1"}
            with patch.object(witness,"Held") as held:
                with self.assertRaisesRegex(ValueError,"PREFLIGHT_SCOPE"):
                    witness.preflight_scope([],source,source,audit,preflight.TARGET,audit/"map",source/"driver",sdk.PINS[preflight.TARGET],env)
                held.assert_not_called()

class WorkflowTests(unittest.TestCase):
    def test_default_off_exclusive_synthetic_job(self):
        root=Path(__file__).resolve().parents[1]
        w=root/".github/workflows/rillframe-promote.yml"
        t=root/"rillframe-dist/android-0111-material-observation.yml.in"
        self.assertEqual(w.read_bytes(),t.read_bytes());text=w.read_text()
        self.assertIn("root_scope_preflight_only:\n        description: Tiny synthetic root object grammar probe, stop before real link\n        type: boolean\n        default: false",text)
        old,job=text.split("  root_scope_preflight:\n",1)
        job=job.split("\n  linux_driver_discovery:\n",1)[0]
        self.assertEqual(old.count("inputs.root_scope_preflight_only == false"),2)
        self.assertIn("inputs.root_scope_preflight_only == true",job)
        for name in ("candidate","android_only","root_codegen_witness","resolve_reviewed_candidate_locks_only","use_frozen_four_patch_lock"):
            self.assertIn("inputs."+name+" == false",job)
        self.assertNotIn("candidate/android.py",job)
        self.assertNotIn("apt-get",job);self.assertNotIn("sdkmanager",job)
        self.assertNotIn("attest-build-provenance",job)
        self.assertIn("path: evidence/root-scope-preflight.json",job)

if __name__=="__main__":unittest.main()
