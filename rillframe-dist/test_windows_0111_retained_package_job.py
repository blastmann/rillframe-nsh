"""Pure synthetic producer metadata and package subject tests."""
import copy,io,tempfile,unittest,zipfile
from pathlib import Path
from windows_0111_official_producer_input import *
from windows_0111_retained_package_job import require_actual_review,verified_subjects,write_reviewed_package
from windows_0111_package_adapter import render_package,ARCHIVE,RECEIPT,BOM
from test_windows_0111_package_adapter import fixture_bytes,accepted_for_synthetic_test_only

def wrapper(members):
    out=io.BytesIO()
    with zipfile.ZipFile(out,"w",compression=zipfile.ZIP_DEFLATED) as z:
        for name,body in members.items():z.writestr(name,body)
    return out.getvalue()

def fake_official():
    f=fixture_bytes(product=True);d,i=f[:2];run=i["runId"];job=i["jobId"];recipe=i["recipeCommit"]
    run_meta={"id":run,"run_attempt":1,"workflow_id":WORKFLOW_ID,"head_branch":BRANCH,"head_sha":recipe,"event":"workflow_dispatch",
        "path":WORKFLOW,"status":"completed","conclusion":"success","repository":{"id":REPO_ID},"head_repository":{"id":REPO_ID}}
    routes={f"git/commits/{recipe}":{"sha":recipe,"tree":{"sha":i["recipeTree"]}},
        f"actions/runs/{run}":run_meta,f"actions/runs/{run}/attempts/1":copy.deepcopy(run_meta)}
    routes[f"actions/runs/{run}/attempts/1/jobs?per_page=100"]={"total_count":1,"jobs":[{
        "id":job,"name":JOB,"run_id":run,"run_attempt":1,"head_sha":recipe,"status":"completed","conclusion":"success",
        "started_at":"2027-01-02T00:00:00Z","completed_at":"2027-01-02T00:10:00Z",
        "steps":[{"name":name,"number":index,"status":"completed","conclusion":"success"}for index,name in enumerate(REQUIRED_STEPS,1)]}]}
    archives={d["rawCandidate"]["artifactId"]:(RAW_ARTIFACT,wrapper({"candidate.zip":f[2]}))}
    for role,(name,_) in PRODUCT_SAME_JOB.items():
        archives[d["sameJob"][role]["artifactId"]]=(name,wrapper(f[3][role]))
    rows=[]
    for artifact_id,(name,raw) in archives.items():
        row={"id":artifact_id,"name":name,"size_in_bytes":len(raw),"digest":"sha256:"+sha(raw),"expired":False,
            "created_at":"2027-01-02T00:05:00Z","workflow_run":{"id":run,"head_sha":recipe,"head_branch":BRANCH,"repository_id":REPO_ID,"head_repository_id":REPO_ID}}
        rows.append(row);routes[f"actions/artifacts/{artifact_id}"]=copy.deepcopy(row)
    routes[f"actions/runs/{run}/artifacts?per_page=100"]={"total_count":len(rows),"artifacts":rows}
    return f,routes,archives
class Tests(unittest.TestCase):
    def read(self,f,routes,archives):
        return read_producer(f[0],f[1],get=lambda route:routes[route],download=lambda aid,size,digest:archives[aid][1])
    def test_exact_original_product_bytes_only(self):
        f,routes,archives=fake_official()
        self.assertEqual(self.read(f,routes,archives),(f[2],f[3]))
    def test_run_attempt_tree_and_required_steps(self):
        f,routes,archives=fake_official();i=f[1];r=i["runId"]
        for path,key,value in ((f"actions/runs/{r}","conclusion","failure"),
                (f"actions/runs/{r}/attempts/1","run_attempt",2),
                (f"git/commits/{i['recipeCommit']}","tree",{"sha":"0"*40})):
            bad=copy.deepcopy(routes);bad[path][key]=value
            with self.subTest(path=path),self.assertRaises(ValueError):self.read(f,bad,archives)
        for name in REQUIRED_STEPS:
            bad=copy.deepcopy(routes)
            for s in bad[f"actions/runs/{r}/attempts/1/jobs?per_page=100"]["jobs"][0]["steps"]:
                if s["name"]==name:s["conclusion"]="skipped"
            with self.subTest(name=name),self.assertRaises(ValueError):self.read(f,bad,archives)
    def test_original_artifact_direct_and_download_drift(self):
        f,routes,archives=fake_official();aid=f[0]["rawCandidate"]["artifactId"]
        for key,value in (("expired",True),("name","foreign"),("digest","sha256:"+"0"*64),("size_in_bytes",True)):
            bad=copy.deepcopy(routes);bad[f"actions/artifacts/{aid}"][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):self.read(f,bad,archives)
        bad=dict(archives);bad[aid]=(RAW_ARTIFACT,archives[aid][1]+b"change")
        with self.assertRaises(ValueError):self.read(f,routes,bad)
    def test_missing_actual_approval_never_packages(self):
        for candidate in (None,"a"*64,"synthetic"):
            with self.subTest(candidate=candidate),self.assertRaisesRegex(ValueError,"ACTUAL_0111_REVIEW_NOT_ADMITTED"):
                require_actual_review(candidate)
    def test_exact_dormant_workflow_no_native_or_release(self):
        w=(Path(__file__).resolve().parent.parent/WORKFLOW).read_text()
        role=w.split("      package_reviewed_0111_retained:",1)[1].split("      package_review_0111_sha:",1)[0]
        self.assertIn("default: false",role)
        self.assertEqual(w.count("!inputs.package_reviewed_0111_retained && github.event_name"),2)
        package=w.split("  retained-0111-package:\n",1)[1].split("  attest-retained-0111-package:\n",1)[0]
        self.assertIn("runs-on: ubuntu-24.04",package)
        self.assertNotIn("contents: write",package);self.assertNotIn("cargo ",package);self.assertNotIn("setup-rust",package)
        self.assertIn("if: success()",package)
        attest=w.split("  attest-retained-0111-package:\n",1)[1]
        self.assertIn("needs.retained-0111-package.result == 'success'",attest)
        self.assertIn("attestations: write",attest);self.assertNotIn("contents: write",attest)
    def test_exact_attestation_subjects_recheck(self):
        f=fixture_bytes(product=True);parts=render_package(*f,verify_official_review=accepted_for_synthetic_test_only)
        expected=(sha(parts[ARCHIVE]),sha(parts[RECEIPT]),sha(parts[BOM]))
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp).resolve()/"new"
            write_reviewed_package(directory,parts)
            self.assertEqual(verified_subjects(directory,*expected),
                f"{expected[0]}  {ARCHIVE}\n{expected[1]}  {RECEIPT}\n".encode("ascii"))
            (directory/BOM).write_bytes(b"changed")
            with self.assertRaises(ValueError):verified_subjects(directory,*expected)
if __name__=="__main__":unittest.main()
