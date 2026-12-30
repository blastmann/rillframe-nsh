import copy,os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import android_0111_frozen_pair_inputs as F
import android_0111_cross_run_promotion as P

class FrozenPairTests(unittest.TestCase):
    def setUp(self):self.raw=F.PAIR_FILE.read_bytes();self.pair=F.read_pair(self.raw,F.REVIEWED_PAIR_SHA)
    def reseal(self,p):return F.read_pair(P.pack(p),P.sha(P.pack(p)))
    def test_actual_frozen_pair_distinct_historical(self):
        m=F.pair_marker(self.pair);self.assertEqual(m["producerPairSha256"],P.sha(P.pack(P.pair_producers(self.pair))))
        self.assertEqual(m["androidArtifactId"],self.pair["producers"]["android"]["artifactId"]);self.assertEqual(m["linuxArtifactId"],self.pair["producers"]["linux"]["artifactId"]);self.assertNotEqual(m["androidAarSha256"],P.ANDROID_EXPECTED["productSha256"]);self.assertNotEqual(m["linuxCliSha256"],P.LINUX["productSha256"])
        self.assertEqual(self.pair["upstream"]["lockSha256"],F.UPSTREAM["lockSha256"]);self.assertNotEqual(self.pair["upstream"]["lockSha256"],P.UPSTREAM["lockSha256"])
        self.assertEqual(self.pair["nativeStatus"],"NOT_RUN")
    def test_native_gate_hardclosed_before_io(self):
        with patch.object(F,"PAIR_FILE",Path("missing-never-opened")),patch.object(F,"NATIVE_PAIR_ADMITTED_SHA",None):
            with self.assertRaisesRegex(ValueError,"native admission not reviewed"):F.load_native_pair()
    def test_exact_source_pin_only_activation(self):
        with patch.object(F,"NATIVE_PAIR_ADMITTED_SHA",F.REVIEWED_PAIR_SHA):self.assertEqual(F.load_native_pair(),self.pair)
        with patch.object(F,"NATIVE_PAIR_ADMITTED_SHA","0"*64),patch.object(F,"PAIR_FILE",Path("missing-never-opened")):
            with self.assertRaisesRegex(ValueError,"native admission not reviewed"):F.load_native_pair()
    def test_wrong_hash_and_noncanonical(self):
        with self.assertRaises(ValueError):F.read_pair(self.raw,"0"*64)
        b=self.raw+b"\n"
        with self.assertRaises(ValueError):F.read_pair(b,P.sha(b))
    def test_resealed_wrong_authority_lock_and_alias(self):
        for field,value in (("nativeStatus","PASS"),("releaseAuthorized",True),("rightsApproved",True),("schema",True)):
            q=copy.deepcopy(self.pair);q[field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):self.reseal(q)
        q=copy.deepcopy(self.pair);q["upstream"]["lockSha256"]=P.UPSTREAM["lockSha256"]
        with self.assertRaises(ValueError):self.reseal(q)
        for field in ("recipe","job","run","artifactId"):
            q=copy.deepcopy(self.pair);q["producers"]["linux"][field]=q["producers"]["android"][field]
            with self.subTest(field=field),self.assertRaises(ValueError):self.reseal(q)
    def test_resealed_inconsistent_subjects_reject(self):
        q=copy.deepcopy(self.pair);q["producers"]["linux"]["subjects"].pop("evidence/linux-effective-linker.json")
        with self.assertRaises(ValueError):self.reseal(q)
        q=copy.deepcopy(self.pair);q["producers"]["linux"]["productSha256"]="0"*64
        with self.assertRaises(ValueError):self.reseal(q)
    def test_wrong_actual_artifact_rejected_before_zip(self):
        with tempfile.TemporaryDirectory() as t:
            with self.assertRaisesRegex(ValueError,"wrapper digest"):F.verify_artifact("linux",b"wrong",self.pair["producers"]["linux"],Path(t))
    @unittest.skipUnless(os.environ.get("NSH_FROZEN_ANDROID_ARTIFACT") and os.environ.get("NSH_FROZEN_LINUX_ARTIFACT"),"optional retained actual producer wrappers, no native/build")
    def test_retained_actual_pair_replay(self):
        proofs=[];attestation_count=0
        for kind in ("android","linux"):
            p=Path(os.environ["NSH_FROZEN_"+kind.upper()+"_ARTIFACT"])
            with tempfile.TemporaryDirectory() as t:
                result=F.verify_artifact(kind,p.read_bytes(),self.pair["producers"][kind],Path(t));proofs.append(result["lockSelection"])
                # Only if already verified actual attestation results are present.
                for n,path in result["subjectFiles"].items():
                    suffix=".attestation-verification.json" if kind=="android" else ".verified-attestation.json";receipt=p.parent/(Path(n).name+suffix)
                    self.assertTrue(receipt.is_file());P.verify_attestation(path,self.pair["producers"][kind],result["subjects"],runner=lambda *a,**k:receipt.read_bytes());attestation_count+=1
        self.assertEqual(proofs[0],proofs[1]);self.assertEqual(attestation_count,sum(len(x["subjects"]) for x in self.pair["producers"].values()))

if __name__=="__main__":unittest.main()
