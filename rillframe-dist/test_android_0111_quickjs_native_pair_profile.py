import copy,os,unittest
from unittest.mock import patch
import android_0111_frozen_pair_inputs as F
import android_0111_cross_run_promotion as P
import android_0111_quickjs_native_pair_profile as Q

class DeterministicProfile(unittest.TestCase):
    def pair(self):
        old=F.read_pair(F.PAIR_FILE.read_bytes(),F.REVIEWED_PAIR_SHA)
        p=copy.deepcopy(old);p["upstream"]=dict(Q.UPSTREAM);p["scope"]=Q.SCOPE
        a,l=(p["producers"][k] for k in ("android","linux"))
        a["recipe"]=l["recipe"]=Q.RECIPE;a["tree"]=l["tree"]=Q.TREE
        a["artifactName"]=Q.ARTIFACT_NAMES["android"];l["artifactName"]=Q.ARTIFACT_NAMES["linux"]
        for n in F.ANDROID_RELINK_SIDECARS:a["subjects"][n]={"bytes":1,"sha256":"1"*64}
        return p
    def read(self,p,quickjs=True):
        raw=P.pack(p);return F.read_pair(raw,P.sha(raw),quickjs_path=quickjs)
    def test_new_explicit_old_default_unchanged(self):
        p=self.pair();self.assertEqual(self.read(p),p)
        self.assertEqual(len(p["producers"]["android"]["subjects"]),8);self.assertEqual(len(p["producers"]["linux"]["subjects"]),5)
        with self.assertRaises(ValueError):self.read(p,False)
        old=F.read_pair(F.PAIR_FILE.read_bytes(),F.REVIEWED_PAIR_SHA)
        with self.assertRaises(ValueError):self.read(old)
        self.assertNotEqual(F.pair_marker(p)["producerPairSha256"],F.pair_marker(old)["producerPairSha256"])
    def test_new_pair_rejects_recipe_or_subject_or_source_drift(self):
        for fld,val in (("recipe","f"*40),("tree","f"*40),("run",self.pair()["producers"]["android"]["run"]),("artifactName",F.ARTIFACT_NAMES["linux"])):
            p=self.pair();p["producers"]["linux"][fld]=val
            with self.assertRaises(ValueError):self.read(p)
        p=self.pair();p["upstream"]["lockSha256"]=F.UPSTREAM["lockSha256"]
        with self.assertRaises(ValueError):self.read(p)
        p=self.pair();p["producers"]["android"]["subjects"].pop(next(iter(F.ANDROID_RELINK_SIDECARS)))
        with self.assertRaises(ValueError):self.read(p)
    def test_native_gate_before_file_io_and_comparison(self):
        with patch.dict(os.environ,{"NSH_QUICKJS_NATIVE_PAIR":"true"}),patch.object(Q,"NATIVE_PAIR_ADMITTED_SHA",None),patch.object(P.G,"read_file",side_effect=AssertionError("no IO")):
            with self.assertRaisesRegex(ValueError,"admission not reviewed"):F.load_native_pair()
        with patch.dict(os.environ,{"NSH_QUICKJS_NATIVE_PAIR":"invalid"}):
            with self.assertRaises(ValueError):F.load_native_pair()
        p=self.pair();b=copy.deepcopy(p["producers"]["linux"])
        b.update(run=999,job=998,artifactId=997,zipSha256="8"*64)
        r={"schema":1,"scope":"deterministic-quickjs-linux-reproduction-review-only","producerPairSha256":F.pair_marker(p)["producerPairSha256"],"comparisonReceiptSha256":"9"*64,"status":"ACTUAL_INDEPENDENT_BINARY_BYTE_IDENTICAL","compare":b}
        def validate(r):
            raw=P.pack(r);Q.compare_identity(p,raw,P.sha(raw),F.validate_producer)
        validate(r)
        for field,value in (("run",p["producers"]["linux"]["run"]),("productSha256","0"*64),("recipe","f"*40),("productBytes",1)):
            bad=copy.deepcopy(r);bad["compare"][field]=value
            with self.assertRaises(ValueError):validate(bad)
        bad=copy.deepcopy(r);bad["producerPairSha256"]="0"*64
        with self.assertRaises(ValueError):validate(bad)
    def test_exact_proof_no_rights(self):
        Q.proof_equal(Q.PROOF)
        for k,v in (("rightsApproved",True),("sourceProjectionSha256","0"*64),("mode","FROZEN_CANDIDATE_ONLY"),("releaseAuthorized",True)):
            with self.assertRaises(ValueError):Q.proof_equal({**Q.PROOF,k:v})
    def test_material_root_notice_and_source_scope(self):
        q={"scope":"EXACT_PATCHED_REGISTRY_SOURCE_NOT_LINKED_CLOSURE_OR_RIGHTS","relativePath":"candidate-patches/quickjs-jit-macro-0.15.3","registrySource":"registry+https://github.com/rust-lang/crates.io-index","manifest":{"bytes":1795,"sha256":"3e3a5f575be011ec9f1585302f8337fa06af94451ff4c23ab8f19332f2b8acae"},"packageIdSha256":"a"*64,"baseSourceRevision":Q.UPSTREAM["commit"],"baseSourceTree":Q.UPSTREAM["tree"],"sourceProjectionSha256":Q.PROOF["sourceProjectionSha256"],"cargoLockSha256":Q.UPSTREAM["lockSha256"],"resolverReceiptSha256":Q.UPSTREAM["resolverReceiptSha256"],"productionPatch":{"sha256":Q.PROOF["productionPatchSha256"]},"rootManifest":{"patch":{"sha256":Q.PROOF["rootManifestPatchSha256"]}},"projectedFileCount":24,"rootNoticeStatus":"UNRESOLVED_NO_ROOT_NOTICE","declaredLicense":"MIT","rightsApproved":False,"linkedClosureApproved":False,"releaseAuthorized":False}
        row={"package":"quickjs-jit-macro","version":"0.15.3","source":None,"sourceStatus":"PATCHED_REGISTRY_ARCHIVE","archiveSha256":Q.PROOF["originalArchiveSha256"],"archiveBytes":40884,"declaredLicense":"MIT","noticeCandidates":[],"patchedRegistryArchive":q}
        def verify(x):Q.graph_material({"targets":{"target":{"declaredNormalBuildGraph":[x]}}})
        verify(row)
        for k,v in (("rootNoticeStatus","PASS"),("rightsApproved",True),("linkedClosureApproved",True),("sourceProjectionSha256","0"*64)):
            bad=copy.deepcopy(row);bad["patchedRegistryArchive"][k]=v
            with self.assertRaises(ValueError):verify(bad)
        for k,v in (("sourceStatus","PINNED_WORKSPACE_SOURCE"),("noticeCandidates",[{"name":"invented"}])):
            with self.assertRaises(ValueError):verify({**row,k:v})
    def test_same_byte_multi_attestation_exact_invocation(self):
        from pathlib import Path
        pin=self.pair()["producers"]["linux"];subjects={"out/linux/nsh":"a"*64}
        def entry(run):
            return {"verificationResult":{"statement":{"predicateType":"https://slsa.dev/provenance/v1","subject":[{"name":n,"digest":{"sha256":h}} for n,h in subjects.items()],"predicate":{"runDetails":{"metadata":{"invocationId":f"https://github.com/{P.REPO}/actions/runs/{run}/attempts/1"}},"buildDefinition":{"externalParameters":{"workflow":{"path":P.WORKFLOW,"ref":P.REF,"repository":"https://github.com/"+P.REPO}},"resolvedDependencies":[{"uri":"git+https://github.com/"+P.REPO+"@"+P.REF,"digest":{"gitCommit":pin["recipe"]}}],"internalParameters":{"github":{"runner_environment":"github-hosted"}}}}}}}
        a=entry(pin["run"]);b=entry(pin["run"]+1)
        result=P.verify_attestation(Path("not-read"),pin,subjects,runner=lambda *x,**k:P.pack([b,a]))
        self.assertEqual(P.parse(result),[a])
        for rows in ([b],[a,a]):
            with self.assertRaises(ValueError):P.verify_attestation(Path("not-read"),pin,subjects,runner=lambda *x,**k:P.pack(rows))
        bad=copy.deepcopy(a);bad["verificationResult"]["statement"]["predicate"]["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"]="9"*40
        with self.assertRaises(ValueError):P.verify_attestation(Path("not-read"),pin,subjects,runner=lambda *x,**k:P.pack([bad,b]))
    def test_exact_actual_admission_pair_and_comparison(self):
        self.assertEqual(Q.REVIEWED_PAIR_SHA,Q.NATIVE_PAIR_ADMITTED_SHA)
        self.assertIsNone(F.NATIVE_PAIR_ADMITTED_SHA)
        with patch.dict(os.environ,{"NSH_QUICKJS_NATIVE_PAIR":"true"}):
            pair=F.load_native_pair()
        self.assertEqual(F.pair_marker(pair)["producerPairSha256"],"b782357462fdbce83af48637b21164eaeb6019710d3deba3404ad25d204a9763")
        raw=Q.REPRODUCTION_FILE.read_bytes();review=Q.compare_identity(pair,raw,Q.REVIEWED_REPRODUCTION_SHA,F.validate_producer)
        comparison=Q.verify_comparison(pair,review,Q.COMPARISON_FILE.read_bytes());self.assertEqual(comparison["attestations"]["actualVerifiedSubjectCount"],10)
        with self.assertRaises(ValueError):Q.verify_comparison(pair,review,Q.COMPARISON_FILE.read_bytes()+b" ")
        with patch.dict(os.environ,{"NSH_QUICKJS_NATIVE_PAIR":"true"}),patch.object(Q,"REVIEWED_REPRODUCTION_SHA",None):
            with self.assertRaisesRegex(ValueError,"admission not reviewed"):F.load_native_pair()
if __name__=="__main__":unittest.main()