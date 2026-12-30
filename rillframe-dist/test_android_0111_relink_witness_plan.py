import copy,json,os,unittest
from pathlib import Path,PurePosixPath
from unittest.mock import patch
from android_0111_root_link_witness import pack,sha,validate_root_receipt
from android_0111_relink_witness_plan import plan,compare_observed_maps,validate_byte_match as _validate_byte_match
T="aarch64-linux-android";S="/runner/source";A="/runner/audit";O=S+"/target/"+T+"/release/deps/libnsh.so";M=A+"/"+T+".map"
ARGV=["--target=aarch64-linux-android28","-o",O,"@"+A+"/root.rsp","-Wl,-Map,"+M,"-Wl,--build-id=sha1"]
EXP=[x for x in ARGV if not x.startswith("@")]+["-lfoo"]
H="a"*64; X="b"*64; Y="c"*64; K="d"*64
DRIVER={"name":"aarch64-linux-android28-clang","bytes":201,"sha256":H,"pathTokenSha256":X,"resolvedPathTokenSha256":X}
ROOT_NAMES=["nsh.nsh.7608eb93fdf002d-cgu.0.rcgu.o","nsh.4db671gy6zdvsxooznvhntyyr.rcgu.o"]
ROOT_OBJECTS=[{"identity":"workspace/target/"+T+"/release/deps/"+n,"pathTokenSha256":sha((S+"/target/"+T+"/release/deps/"+n).encode()),"bytes":99,"sha256":Y,"heldPreAndPost":True} for n in ROOT_NAMES]
ROOT_TOKENS=[q["pathTokenSha256"] for q in ROOT_OBJECTS]
ROW={"identity":"workspace/target/"+T+"/release/deps/libfoo-aabb.rlib","bytes":77,"sha256":Y,"observedMemberCount":1,"observedMembers":[K]}
OBS={"files":[ROW],"linkedClosure":"UNREVIEWED_NOT_COMPLETE","observedOccurrences":2,"unresolvedTokenSha256":ROOT_TOKENS}
FIRST=b"first private map bytes";SECOND=b"second private map bytes"
LINKED={"mapBytes":len(FIRST),"mapSha256":sha(FIRST),"linkedOutput":"target/"+T+"/release/deps/libnsh.so","linkedBytes":99,"linkedSha256":Y}

def validate_byte_match(*args):
    # Actual producer is Linux; pure tests use POSIX Path semantics for the
    # existing root validator even when the source tests execute on Windows.
    with patch("android_0111_root_link_witness.Path",PurePosixPath):
        return _validate_byte_match(*args,source=S,linked=LINKED,expected_driver=DRIVER)

def fixture():
    _,p=plan(ARGV,EXP,S,A,T,O,M);c=compare_observed_maps(OBS,OBS,ROOT_TOKENS);root={"schema":1,"scope":"ACTUAL_ROOT_CODEGEN_DRIVER_WITNESS_NOT_RELINK","target":T,"argvSha256":p["originalArgvSha256"],"argumentCount":len(ARGV),"driver":DRIVER,"linkedOutput":{"identity":"workspace/target/"+T+"/release/deps/libnsh.so","bytes":99,"sha256":Y},"rootExit":0,"objectBytesRetained":False,"responseFiles":[{"pathTokenSha256":K,"bytes":30,"sha256":H}],"linkedClosureApproved":False,"rightsApproved":False,"releaseAuthorized":False,"relinkStatus":"NOT_RUN","map":{"bytes":len(FIRST),"sha256":sha(FIRST)},"rootObjects":copy.deepcopy(ROOT_OBJECTS)}
    a={"schema":1,"scope":"ACTUAL_SAME_ROOT_DRIVER_SECOND_LINK_OBSERVATION_NOT_RELEASE","target":T,"originalArgvSha256":p["originalArgvSha256"],"relinkArgvSha256":p["relinkArgvSha256"],"driver":DRIVER,"relinkExit":0,"firstOutputHeldPreAndPost":True,"rootAndResponsesHeldPreAndPost":True,"allObservedInputsHeldPreAndPost":True,"explicitNonMapInputsHeldPreAndPost":True,"toolchainIdentityRechecked":True,"observedMapInputsSha256":c["observedMapInputsSha256"],"originalOutput":{"bytes":99,"sha256":Y},"relinkedOutput":{"bytes":99,"sha256":Y},"relinkedMapSha256":sha(SECOND),"outputBytesRetained":False,"linkedClosureApproved":False,"rightsApproved":False,"releaseAuthorized":False}
    return root,p,a

class PlanTests(unittest.TestCase):
    def test_exact_two_slots_response_unchanged(self):
        v,p=plan(ARGV,EXP,S,A,T,O,M);self.assertEqual(v[:2],ARGV[:2]);self.assertEqual(v[3],ARGV[3]);self.assertEqual(v[-1],ARGV[-1]);self.assertEqual(v[2],A+"/"+T+".relink.so");self.assertEqual(v[4],"-Wl,-Map,"+A+"/"+T+".relink.map");self.assertEqual(p["changedArgumentIndexes"],[2,4]);self.assertEqual(p["actualRelink"],"NOT_RUN")
    def test_response_contains_required_output_fails_closed(self):
        with self.assertRaises(ValueError):plan([x for x in ARGV if x not in ("-o",O)],EXP,S,A,T,O,M)
    def test_output_aliases_and_nested_response(self):
        for x in ("--output=/other","-Wl,-o,/other","-Wl,--output=/other","-Wl,@/other","-Wl,-Map=/other","-o/other"):
            with self.subTest(x=x),self.assertRaises(ValueError):plan(ARGV+[x],EXP+[x],S,A,T,O,M)
        with self.assertRaises(ValueError):plan(ARGV,EXP+["-Xlinker","@/other"],S,A,T,O,M)
    def test_foreign_target_path(self):
        for o in ("/tmp/libnsh.so",O.replace("/release/","/debug/"),O.replace("/target/","//target/")):
            with self.subTest(out=o),self.assertRaises(ValueError):plan(ARGV,EXP,S,A,T,o,M)
    def test_equal_map_candidates_not_closure(self):
        r=compare_observed_maps(OBS,OBS,ROOT_TOKENS);self.assertEqual(r["observedFileCount"],1);self.assertFalse(r["linkedClosureApproved"])
    def test_map_mutations(self):
        for key,value in (("sha256",H),("identity","/private/libfoo.rlib"),("observedMembers",[H])):
            other=copy.deepcopy(OBS);other["files"][0][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):compare_observed_maps(OBS,other,ROOT_TOKENS)
        other=copy.deepcopy(OBS);other["unresolvedTokenSha256"].append(K)
        with self.assertRaises(ValueError):compare_observed_maps(OBS,other,ROOT_TOKENS)
    def test_mock_byte_match_candidate_never_passes_release(self):
        root,p,a=fixture();r=validate_byte_match(root,p,OBS,OBS,FIRST,SECOND,a);self.assertEqual(r["actualRelinkCandidate"],"BYTE_MATCH");self.assertNotIn("result",r);self.assertFalse(r["releaseAuthorized"])
    def test_mock_bad_relink_observation(self):
        for k,v in (("relinkExit",1),("firstOutputHeldPreAndPost",False),("allObservedInputsHeldPreAndPost",False),("explicitNonMapInputsHeldPreAndPost",False),("relinkedOutput",{"bytes":99,"sha256":H}),("relinkedMapSha256",H),("releaseAuthorized",True)):
            root,p,a=fixture();a[k]=v
            with self.subTest(key=k),self.assertRaises(ValueError):validate_byte_match(root,p,OBS,OBS,FIRST,SECOND,a)
        root,p,a=fixture()
        with self.assertRaises(ValueError):validate_byte_match(root,p,OBS,OBS,b"changed",SECOND,a)
    def test_unaccounted_config_and_joined_forwarding(self):
        for x in ("--config=/tmp/unheld.cfg","--config-system-dir=/tmp/","-Xlinker=-Map=/tmp/unknown","-Xlinker--output=/tmp/unknown","-Wl,--config=/tmp/unheld.cfg"):
            with self.subTest(x=x),self.assertRaises(ValueError):plan(ARGV+[x],EXP+[x],S,A,T,O,M)
        with self.assertRaises(ValueError):plan(ARGV+["--config","/tmp/unheld.cfg"],EXP+["--config","/tmp/unheld.cfg"],S,A,T,O,M)
    def test_occurrences_must_match(self):
        changed=copy.deepcopy(OBS);changed["observedOccurrences"]+=1
        with self.assertRaises(ValueError):compare_observed_maps(OBS,changed,ROOT_TOKENS)
    def test_resealed_plan_and_first_root_mutations(self):
        for k,v in (("changedArgumentIndexes",[2,2]),("changedArgumentIndexes",[-1,4]),("changedArgumentIndexes",[2,99]),("changedArgumentIndexes",[True,4]),("originalArgumentCount",True),("outputIdentity","audit/foreign.relink.so"),("mapIdentity","audit/foreign.relink.map"),("relinkArgvSha256","not-a-hash")):
            root,p,a=fixture();p[k]=v
            if k=="relinkArgvSha256":a[k]=v
            with self.subTest(k=k,v=v),self.assertRaises(ValueError):validate_byte_match(root,p,OBS,OBS,FIRST,SECOND,a)
        for k,v in (("schema",False),("rootObjects",[{"pathTokenSha256":x} for x in ROOT_TOKENS]),("responseFiles",[{"pathTokenSha256":X,"bytes":0,"sha256":Y}]),("rootObjects",[dict(ROOT_OBJECTS[0],heldPreAndPost=False),ROOT_OBJECTS[1]]),("rootObjects",[dict(ROOT_OBJECTS[0],bytes=129<<20),ROOT_OBJECTS[1]]),("rootObjects",[dict(ROOT_OBJECTS[0],identity="workspace/foreign.rcgu.o"),ROOT_OBJECTS[1]])):
            root,p,a=fixture();root[k]=v
            with self.subTest(k=k),self.assertRaises(ValueError):validate_byte_match(root,p,OBS,OBS,FIRST,SECOND,a)
    @unittest.skipUnless(os.environ.get("NSH_RELINK_ACTUAL_MAP_REPORT"),"optional retained actual first map report; no second actual link")
    def test_retained_actual_three_first_map_inventory_self_comparison_only(self):
        raw=Path(os.environ["NSH_RELINK_ACTUAL_MAP_REPORT"]).read_bytes();self.assertEqual(sha(raw),"2ac64c86e9ce459ce3e4f5425e74ec75bf03cd9af38d33da0b650b30c2db43ab");j=json.loads(raw)
        for target,count in (("aarch64-linux-android",234),("armv7-linux-androideabi",224),("x86_64-linux-android",236)):
            row=j["targets"][target];obs=row["linkedMaterialObservations"];direct=row["rootCodegenWitness"]["actualDirectDriverWitness"]
            with patch("android_0111_root_link_witness.Path",PurePosixPath):
                tokens=validate_root_receipt(direct,target,PurePosixPath("/home/runner/work/rillframe-nsh/rillframe-nsh/upstream"),row["actualMap"],row["actualMap"]["rootDriverPin"])
            self.assertEqual(tokens,set(row["rootCodegenWitness"]["matchedUnresolvedRootTokenSha256"]));res=compare_observed_maps(obs,obs,tokens);self.assertEqual(res["observedFileCount"],count);self.assertEqual(res["observedOccurrences"],obs["observedOccurrences"]);self.assertFalse(res["linkedClosureApproved"])
if __name__=="__main__":unittest.main()
