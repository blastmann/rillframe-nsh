import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import android_0111_four_patch_resolver as resolver
import android_0111_frozen_four_patch_lock as frozen
import linux_0111_frozen_cli as linux

def fixture():
    path="/usr/bin/reviewed-fixture-driver"
    return {"path":path,"pin":{"name":"reviewed-fixture-driver","bytes":13,"sha256":"a"*64,
            "pathTokenSha256":hashlib.sha256(path.encode()).hexdigest(),
            "resolvedPathTokenSha256":"b"*64},"observationReceiptSha256":"c"*64}

class DriverGateTests(unittest.TestCase):
    def test_missing_driver_blocks_before_probe_or_build(self):
        with patch.object(linux,"REVIEWED_LINUX_DRIVER",None),patch.object(linux,"hosted_stage_gate") as hosted,patch.object(linux,"Held") as held:
            with self.assertRaisesRegex(ValueError,"LINUX_DRIVER_PIN_NOT_REVIEWED"):
                linux.require_reviewed_linux_driver(Path("."),{"NSH_AUDIT_ROOT_WITNESS":"1"})
            hosted.assert_not_called();held.assert_not_called()
    def test_actual_driver_observation_exact_but_effective_linker_blocked(self):
        spec=linux.reviewed_spec();row=linux.reviewed_observation(spec)
        self.assertEqual(spec["path"],"/usr/bin/cc")
        self.assertEqual(spec["pin"]["sha256"],"1b99826121ae6682a634e5efe09bd3e3df58ce58e0b28f849114ab5b89139c26")
        self.assertFalse(row["linkerDiscovery"]["effectiveLinkerProven"])
        self.assertEqual(row["rustcObservation"],{"status":"NOT_OBSERVED"})
        self.assertEqual(linux.REVIEWED_EFFECTIVE_LINKER_AUDIT,"558061caf11fe1afaf0f940bed9a0989743bdcbe86444d962c1d0bf49d9b9716")
        env={"NSH_AUDIT_ROOT_WITNESS":"1","NSH_AUDIT_ROOT_DRIVER_PINS":json.dumps({linux.TARGET:spec["pin"]}),"ImageOS":row["image"],"ImageVersion":row["imageVersion"]}
        with patch.object(linux.sys,"platform","linux"),patch.object(linux.platform,"machine",return_value="x86_64"),patch.object(linux,"hosted_stage_gate"),patch.object(linux,"Held") as held:
            with self.assertRaisesRegex(ValueError,"LINUX_EFFECTIVE_LINKER_AUDIT_NOT_ADMITTED"):
                linux.require_reviewed_linux_driver(Path("."),env)
            held.assert_not_called()
            with self.assertRaisesRegex(ValueError,"LINUX_DRIVER_IMAGE_DRIFT"):
                linux.require_reviewed_linux_driver(Path("."),{**env,"ImageVersion":"20270101.1.1"})
    def test_observation_digest_and_scope_cannot_be_relabelled(self):
        spec=linux.reviewed_spec();row=linux.reviewed_observation(spec)
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"forged.json"
            for key,value in (("effectiveLinkerProven",True),("rustcObservation",{"status":"OBSERVED"}),("productBuilt",True)):
                path.write_text(json.dumps({**row,key:value}))
                with self.assertRaisesRegex(ValueError,"LINUX_DRIVER_OBSERVATION_BYTES"):
                    linux.reviewed_observation(spec,path)
        with patch.object(linux,"REVIEWED_EFFECTIVE_LINKER_AUDIT",{"approved":True}):
            with self.assertRaisesRegex(ValueError,"LINUX_EFFECTIVE_LINKER_AUDIT_NOT_ADMITTED"):
                linux.require_effective_linker_audit({})
    def test_fixture_pin_canonical_source(self):
        spec=fixture()
        with patch.object(linux,"REVIEWED_LINUX_DRIVER",spec):
            self.assertEqual(linux.reviewed_spec(),spec)
    def test_noncanonical_driver_paths_rejected(self):
        for path in ("/usr//bin/reviewed-fixture-driver","/usr/bin/./reviewed-fixture-driver",
                     "/usr/bin/../bin/reviewed-fixture-driver","//usr/bin/reviewed-fixture-driver",
                     "/usr/bi\tn/reviewed-fixture-driver","cc"):
            spec=fixture();spec["path"]=path
            with patch.object(linux,"REVIEWED_LINUX_DRIVER",spec):
                with self.assertRaisesRegex(ValueError,"LINUX_DRIVER_SPEC_IDENTITY"):
                    linux.reviewed_spec()
    def test_pin_token_mismatch_rejected(self):
        spec=fixture();spec["pin"]["pathTokenSha256"]="0"*64
        with patch.object(linux,"REVIEWED_LINUX_DRIVER",spec):
            with self.assertRaisesRegex(ValueError,"LINUX_DRIVER_SPEC_PIN"):
                linux.reviewed_spec()
    def test_missing_observation_hash_rejected(self):
        spec=fixture();spec["observationReceiptSha256"]="unknown"
        with patch.object(linux,"REVIEWED_LINUX_DRIVER",spec):
            with self.assertRaisesRegex(ValueError,"LINUX_DRIVER_SPEC_IDENTITY"):
                linux.reviewed_spec()
    def test_future_pin_without_root_witness_rejected_before_file_probe(self):
        spec=fixture()
        with patch.object(linux,"REVIEWED_LINUX_DRIVER",spec),patch.object(linux.sys,"platform","linux"),patch.object(linux.platform,"machine",return_value="x86_64"),patch.object(linux,"hosted_stage_gate"),patch.object(linux,"Held") as held:
            with self.assertRaisesRegex(ValueError,"LINUX_CANDIDATE_ROOT_WITNESS_REQUIRED"):
                linux.require_reviewed_linux_driver(Path("."),{})
            held.assert_not_called()
    def test_future_pin_with_extra_target_rejected(self):
        spec=fixture()
        env={"NSH_AUDIT_ROOT_WITNESS":"1","NSH_AUDIT_ROOT_DRIVER_PINS":json.dumps({linux.TARGET:spec["pin"],"x86_64-linux-android":spec["pin"]})}
        with patch.object(linux,"REVIEWED_LINUX_DRIVER",spec),patch.object(linux.sys,"platform","linux"),patch.object(linux.platform,"machine",return_value="x86_64"),patch.object(linux,"hosted_stage_gate"),patch.object(linux,"Held") as held:
            with self.assertRaisesRegex(ValueError,"LINUX_CANDIDATE_ROOT_WITNESS_REQUIRED"):
                linux.require_reviewed_linux_driver(Path("."),env)
            held.assert_not_called()

class SourceBoundaryTests(unittest.TestCase):
    def test_guard_before_compile_and_before_cli(self):
        source=(Path(__file__).resolve().parents[1]/"candidate/cli.py").read_text()
        self.assertLess(source.index("driver = require_reviewed_linux_driver"),source.index('["cargo", "build", "--locked"'))
        self.assertLess(source.index("Frozen Linux lock or driver changed before CLI invocation"),source.index('read(str(exe), "--version")'))
        self.assertIn('def build(root, out, *, frozen_four_patch=False, quickjs_path=False)',source)
        self.assertIn('flags += ["-C", "linker=" + driver["path"]]',source)

class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.spec=fixture()
        self.proof={"mode":"FROZEN_CANDIDATE_ONLY","lockSha256":frozen.CANDIDATE_LOCK,
                    "receiptSha256":frozen.RECEIPT_SHA,"releaseAuthorized":False}
        self.env={"GITHUB_SHA":"d"*40,"GITHUB_RUN_ID":"12345","GITHUB_RUN_ATTEMPT":"1"}
        self.row={"commit":resolver.SOURCE,"tree":resolver.TREE,"cargoLockSha256":frozen.CANDIDATE_LOCK,
                  "cliSha256":"e"*64,"lockSelection":self.proof,"linuxDriverPin":self.spec["pin"],
                  "linuxDriverObservationReceiptSha256":self.spec["observationReceiptSha256"],
                  "cliVersion":"nsh 0.11.1 (9b9260c)","target":"linux","rustc":"rustc 1.99.1 fixture",
                  "recipe":self.env["GITHUB_SHA"],"run":self.env["GITHUB_RUN_ID"],
                  "attempt":"1","candidateOnly":True}
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/"receipt.json"
    def check(self,row):
        self.path.write_text(json.dumps(row));return linux.verify_cli_receipt(self.path,"e"*64,self.proof,self.spec,self.env)
    def test_exact_synthetic_receipt_binding(self):
        self.assertEqual(self.check(self.row),resolver.sha(self.path.read_bytes()))
    def test_old_cli_lock_or_driver_cannot_be_relabelled(self):
        for key,value in (("cargoLockSha256",resolver.BASE_LOCK),("cliSha256","f"*64),
                          ("linuxDriverPin",{}),("linuxDriverObservationReceiptSha256","f"*64),
                          ("target","win32"),("recipe","f"*40),("run","12344"),
                          ("cliVersion","nsh 0.9.0"),("lockSelection",{})):
            with self.assertRaisesRegex(ValueError,"FROZEN_LINUX_CLI_RECEIPT_IDENTITY"):
                self.check({**self.row,key:value})
    def test_missing_runtime_evidence_env_rejected(self):
        self.env={}
        with self.assertRaisesRegex(ValueError,"FROZEN_LINUX_CLI_RECEIPT_IDENTITY"):
            self.check(self.row)

if __name__=="__main__":unittest.main()
