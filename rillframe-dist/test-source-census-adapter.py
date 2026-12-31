"""Pure retained evidence replay; no archive fetch, Cargo, compile or package."""
import json,os,pathlib,runpy,subprocess,unittest
A=runpy.run_path(str(pathlib.Path(__file__).with_name("windows-0111-source-census-adapter.py")))
T=pathlib.Path(os.environ["TEMP"])
SRC=T/"rf-nsh-0111-same-run-native-cohesive-20261230"
BASE=T/"rf-windows-0111-cross-platform-reuse-audit-20261231"
RAW=(T/"rf-windows-0111-native-producer-actual-52766896137-d042099b0be04197985a0a2f40015b4b"/"cargo-review.json").read_bytes()
W=(BASE/"workspace-source-provenance.json").read_bytes()
w=json.loads(W)
PATCH=subprocess.check_output(["git","-C",str(SRC),"diff","--binary","--full-index",w["upstream"],w["current"],"--",*[r["path"] for r in w["changedSourceRows"]]])
LOCK=subprocess.check_output(["git","-C",str(SRC),"show",w["current"]+":Cargo.lock"])
old=json.loads(RAW)
kw={"source":old["sourceRevision"],"tree":old["sourceTree"]}
class Census(unittest.TestCase):
 def test_actual(self):
    result=A["project"](RAW,LOCK,PATCH,W,**kw)
    self.assertEqual((len(result["archives"]),len(result["noticeReferences"]),len(result["observedUnmatched"])),(431,819,14))
    self.assertTrue(all(result[k] is False for k in ("rightsApproved","linkedClosureVerified","relinkVerified","releaseAuthorized")))
 def test_mixed_identity(self):
    with self.assertRaises(ValueError): A["project"](RAW,LOCK,PATCH,W,source="0"*40,tree=kw["tree"])
 def test_report_mutations(self):
    for edit in (lambda x:x["packages"].pop(),lambda x:x["packages"][0].update(sourceArchiveSha256="0"*64),lambda x:x["packages"][0]["notices"].pop("LICENSE-MIT"),lambda x:x["packages"][0].update(scope="build-only")):
        x=json.loads(RAW); edit(x)
        with self.assertRaises(ValueError): A["project"](json.dumps(x).encode(),LOCK,PATCH,W,**kw)
 def test_source_mutations(self):
    for args in ((LOCK+b"\n",PATCH,W),(LOCK,PATCH+b"\n",W),(LOCK,PATCH,W+b"\n")):
        with self.assertRaises(ValueError): A["project"](RAW,*args,**kw)
 def test_no_admission(self):
    with self.assertRaises(ValueError): A["require_activation"](kw["source"])
 def test_duplicate(self):
    with self.assertRaises(ValueError): A["parse"](b'{"a":1,"a":2}')
if __name__=="__main__": unittest.main()
