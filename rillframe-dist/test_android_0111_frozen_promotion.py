import copy,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import android_0111_frozen_promotion as M
import android_0111_frozen_pair_inputs as F
import android_0111_cross_run_promotion as P

H="a"*64

def source_fixture():
    # Synthetic future identity only; never actual published inputs or tag.
    p=F.read_pair(F.PAIR_FILE.read_bytes(),F.REVIEWED_PAIR_SHA);a=p["producers"]["android"]
    a.update(artifactName=F.FINAL_ANDROID_ARTIFACT_NAME,recipe="1"*40,tree="2"*40,run=99999990000,job=99999990001,artifactId=99999990002,zipSha256="3"*64)
    a["subjects"].update({n:{"bytes":1,"sha256":P.sha(n.encode())} for n in F.ANDROID_RELINK_SIDECARS})
    raw=P.pack(p);v="0.11.1-r999999"
    c={"schema":2,"scope":"frozen-android-cli-promotion-candidate-claim","pairInputSha256":P.sha(raw),"producerPairSha256":F.pair_marker(p)["producerPairSha256"],"fixture":{"recipe":"4"*40,"tree":"5"*40,"run":99999990003,"job":99999990004,"receiptSha256":"6"*64,"logSha256":"7"*64,"logBytes":1},"reviewSha256":"8"*64,"releaseIdentity":{"version":"0.11.1","revision":999999,"tagProposal":"nsh-android-v"+v,"assets":{"androidAar":"nsh-android-"+v+".aar","linuxCli":"nsh-linux-x64-"+v+".zip","evidence":"nsh-android-cli-"+v+"-evidence.zip","manifest":"candidate-manifest.json","checksums":"SHA256SUMS"}},"rollback":M.ROLLBACK,"rebuildProducers":{},"formalReleaseAuthorized":False,"publishAuthorized":False,"consumerDefaultAuthorized":False}
    return p,raw,c

class TestPromotion(unittest.TestCase):
    def test_synthetic_explicit_final_profile_and_claim_no_authority(self):
        p,raw,c=source_fixture();b=P.pack(c);self.assertEqual(M.claim_shape(b,P.sha(b)),c)
        pair,full=M.bind_pair(c,raw);self.assertEqual(pair,p);self.assertEqual(P.sha(P.pack(P.pair_producers(full))),c["producerPairSha256"])
        self.assertFalse(c["publishAuthorized"])
    def test_hardfalse_before_any_payload_and_direct_assembly(self):
        with patch.object(M,"APPROVED_FINAL_CLAIM_SHA",None):
            with self.assertRaisesRegex(ValueError,"not admitted"):M.admit_claim(Path("missing-never-read"))
            with tempfile.TemporaryDirectory() as d:
                out=Path(d)/"never-created"
                with self.assertRaisesRegex(ValueError,"assembly not admitted"):M.package_candidate(out,{},b"",b"",{},{},b"",{},Path(d),set(),{},{},{},{})
                self.assertFalse(out.exists())
    def test_resealed_wrong_claim_and_missing_final_subject_reject(self):
        p,raw,c=source_fixture()
        for field,val in (("schema",True),("publishAuthorized",True),("formalReleaseAuthorized",True),("consumerDefaultAuthorized",True),("rollback",{})):
            q=copy.deepcopy(c);q[field]=val;b=P.pack(q)
            with self.subTest(field=field),self.assertRaises(ValueError):M.claim_shape(b,P.sha(b))
        q=copy.deepcopy(c);q["releaseIdentity"]["assets"]["linuxCli"]="../unexpected.zip";b=P.pack(q)
        with self.assertRaises(ValueError):M.claim_shape(b,P.sha(b))
        pair=copy.deepcopy(p);pair["producers"]["android"]["subjects"].pop(next(iter(F.ANDROID_RELINK_SIDECARS)));b=P.pack(pair);q=copy.deepcopy(c);q["pairInputSha256"]=P.sha(b)
        with self.assertRaises(ValueError):M.bind_pair(q,b)
    def test_old_android_or_old_native_or_wrong_pair_rejected(self):
        p,raw,c=source_fixture();historical=F.PAIR_FILE.read_bytes();q=copy.deepcopy(c);q["pairInputSha256"]=P.sha(historical);q["producerPairSha256"]=F.pair_marker(F.read_pair(historical,P.sha(historical)))["producerPairSha256"]
        with self.assertRaisesRegex(ValueError,r"final 8\+5"):M.bind_pair(q,historical)
        q=copy.deepcopy(c);q["fixture"]["run"]=52703343597
        with self.assertRaises(ValueError):M.bind_pair(q,raw)
        q=copy.deepcopy(c);q["producerPairSha256"]="0"*64
        with self.assertRaises(ValueError):M.bind_pair(q,raw)
    def test_distinct_rebuild_claim_not_old_same_artifact(self):
        p,raw,c=source_fixture();q=copy.deepcopy(c);q["rebuildProducers"]["linux"]=copy.deepcopy(p["producers"]["linux"])
        with self.assertRaisesRegex(ValueError,"independent rebuild"):M.bind_pair(q,raw)
        q["rebuildProducers"]["linux"].update(run=99999990005,job=99999990006,artifactId=99999990007,zipSha256="9"*64)
        # A same recipe separate actual build is admissible in shape only.
        M.bind_pair(q,raw);q["rebuildProducers"]["linux"]["productSha256"]="0"*64
        with self.assertRaises(ValueError):M.bind_pair(q,raw)
    def test_all_four_reproduction_proofs_and_exact_linux_rebuild_required(self):
        pair,raw,c=source_fixture();art={k:{"targetProduct":{t:H for t in P.ARCHES[k]},"lockSelection":{"fixture":True}} for k in ("android","linux")}
        rbpin=copy.deepcopy(pair["producers"]["linux"]);rbpin.update(run=99999990005,job=99999990006,artifactId=99999990007,zipSha256="9"*64);c["rebuildProducers"]={"linux":rbpin};rebuild={"linux":copy.deepcopy(art["linux"])}
        with tempfile.TemporaryDirectory() as d:
            material=Path(d);rows={}
            for target,(kind,old) in M.TARGETS.items():
                q={"schema":2,"scope":"exact-frozen-root-byte-reproduction-not-release","method":"SAME_ROOT_RELINK" if kind=="android" else "INDEPENDENT_REBUILD","target":target,"producer":M.producer_identity(pair["producers"][kind]),"originalSha256":H,"reproducedSha256":H,"evidenceSha256":H if kind=="android" else P.sha(P.pack(rbpin)),"inputHistory":"PRE_FIRST_HELD" if kind=="android" else "SEPARATE_ACTUAL_REBUILD","discoveredAfterFirstPathTokens":[],"independentReview":"GO","releaseAuthorized":False};b=P.pack(q);h=P.sha(b);(material/h).write_bytes(b);rows[target]={"result":"PASS","originalSha256":H,"rebuiltOrRelinkedSha256":H,"proofSha256":h}
            files={"relink-receipt.json":P.pack(rows)}
            with patch.object(M,"checked_same_root",return_value=("PRE_FIRST_HELD",[])) as same:
                M.verify_reproduction(c,pair,art,rebuild,files,material);self.assertEqual(same.call_count,3)
                with self.assertRaisesRegex(ValueError,"actual independently verified"):M.verify_reproduction(c,pair,art,{},files,material)
                bad=copy.deepcopy(rows);bad["linux-cli:x86_64"]["rebuiltOrRelinkedSha256"]="0"*64
                with self.assertRaises(ValueError):M.verify_reproduction(c,pair,art,rebuild,{"relink-receipt.json":P.pack(bad)},material)
    def test_relink_after_first_discovery_kept_distinct(self):
        pair,_,_=source_fixture();pin=pair["producers"]["android"];target="aarch64-linux-android";name="evidence/"+target+".relink-observation.json";direct={"linkedOutput":{"identity":"workspace/lib.so","bytes":1,"sha256":H},"argvSha256":"4"*64,"argumentCount":6}
        tok="1"*64;inv={"inputs":[{"pathTokenSha256":tok}]};trace={"status":"OBSERVED","tracerExit":0,"returnedExit":0,"groupAbsent":True,"driverOutput":{"status":"BOUNDED_HASH_ONLY"},"tracerCommandSha256":"5"*64,"trace":{"scope":"OWNED_ACTUAL_EXEC_AND_OPEN_PATH_OBSERVATION_NOT_LINKED_CLOSURE","lineage":[{}],"successfulExecs":[{}],"openedPathCount":1,"openedPathTokens":[tok],"openedPathInventorySha256":P.sha(P.pack([tok]))}}
        row={"schema":1,"preflightSha256":"placeholder","plan":{"target":target,"releaseAuthorized":False,"basePlan":{"target":target,"originalArgvSha256":direct["argvSha256"],"originalArgumentCount":6,"releaseAuthorized":False}},"effectiveProbes":{"fixture":H},"librarySelectionCandidates":[],"secondMapSha256":H,"scope":"ACTUAL_ANDROID_FIRST_ROOT_RELINK_OBSERVATION_NOT_RELEASE","target":target,"rootWitnessSha256":P.sha(P.pack(direct)),"originalOutput":direct["linkedOutput"],"actualRelink":"BYTE_MATCH_CANDIDATE","status":"OBSERVED_NOT_INDEPENDENT_REVIEW","preFirstDependencyHoldComplete":True,"newlyDiscoveredAfterFirstPathTokens":[],"secondOutput":{"bytes":1,"sha256":H},"secondExit":0,"linkedClosureApproved":False,"rightsApproved":False,"releaseAuthorized":False,"firstTrace":trace,"secondTrace":{**trace,"tracerCommandSha256":"6"*64},"heldDependencyInventory":inv,"dependencyCount":1,"dependencyComparison":{"inputCount":1,"heldInventorySha256":P.sha(P.pack(inv)),"firstDependencySha256":"2"*64,"secondDependencySha256":"3"*64},"firstDepfileObservedOpenPathTokens":[tok],"secondDepfileObservedOpenPathTokens":[tok],"firstDependencySha256":"2"*64,"secondObservedDependencySha256":"3"*64,"firstMapDependencyMatchedPathTokens":[tok],"secondMapDependencyMatchedPathTokens":[tok],"mapComparison":{"linkedClosureApproved":False,"observedMapInputsSha256":H}}
        with tempfile.TemporaryDirectory() as d:
            file=Path(d)/"obs.json";pre=Path(d)/"pre.json";pref={"recipe":pin["recipe"],"tree":pin["tree"],"run":str(pin["run"]),"attempt":"1","productLinkerInvoked":False,"releaseAuthorized":False};pb=P.pack(pref);pre.write_bytes(pb);pre_name="evidence/android-relink-preflight.json";pin["subjects"][pre_name]=P.file_row(pb);row["preflightSha256"]=P.sha(pb)
            def materialize(row):
                b=P.pack(row);file.write_bytes(b);pin["subjects"][name]=P.file_row(b);return {"subjectFiles":{name:file,pre_name:pre},"reportJson":{"relinkPreflight":P.file_row(pb),"targets":{target:{"relinkObservation":P.file_row(b),"rootCodegenWitness":{"actualDirectDriverWitness":direct},"actualMap":{"rootCodegenWitnessSha256":P.sha(P.pack(direct))}}}}},P.sha(b)
            artifact,h=materialize(row);self.assertEqual(M.checked_same_root(artifact,target,pin,H,h),("PRE_FIRST_HELD",[]))
            row["actualRelink"]="BYTE_MATCH_AFTER_FIRST_DISCOVERY_CANDIDATE";row["preFirstDependencyHoldComplete"]=False;row["newlyDiscoveredAfterFirstPathTokens"]=[tok];artifact,h=materialize(row)
            self.assertEqual(M.checked_same_root(artifact,target,pin,H,h),("AFTER_FIRST_DISCOVERY_REVIEWED",[tok]))
            row["preFirstDependencyHoldComplete"]=True;artifact,h=materialize(row)
            with self.assertRaises(ValueError):M.checked_same_root(artifact,target,pin,H,h)

if __name__=="__main__":unittest.main()
