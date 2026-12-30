"""Exact candidate supplement replay and tamper tests, no package or toolchain."""
from pathlib import Path
import tempfile
import unittest
from android_0111_frozen_source_notice_candidates import verify

ROOT=Path(__file__).parent
C=ROOT/"android-0111-frozen-android-material-observation.json"
M=ROOT/"android-0111-frozen-source-notice-closure-candidates.json"
Z=ROOT/"android-0111-frozen-source-notice-objects.zip"

class SourceNoticeCandidateTests(unittest.TestCase):
    def test_exact_observation(self):
        r=verify(C,M,Z);self.assertEqual((r["workspaceInheritedGrantCandidates"],r["registryHistoricalRootTextCandidates"],r["registryWithoutBundledRootText"],r["macSourceMembersByteEqual"],r["objects"]),(10,24,1,12,31));self.assertFalse(r["releaseAuthorized"]);self.assertFalse(r["rightsApproved"]);self.assertEqual(r["relinkStatus"],"NOT_RUN")
    def test_mutated_inputs(self):
        for n,path in enumerate((C,M,Z)):
            with self.subTest(path=path.name),tempfile.TemporaryDirectory() as d:
                p=Path(d)/path.name;raw=bytearray(path.read_bytes());raw[len(raw)//2]^=1;p.write_bytes(raw);args=[C,M,Z];args[n]=p
                with self.assertRaisesRegex(ValueError,"EXACT_FILE_SHA256"):verify(*args)
    def test_short_objects(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/Z.name;p.write_bytes(b"not evidence")
            with self.assertRaisesRegex(ValueError,"EXACT_FILE_SIZE"):verify(C,M,p)
if __name__=="__main__":unittest.main()
