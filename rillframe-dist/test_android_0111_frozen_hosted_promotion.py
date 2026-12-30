import io, os, tempfile, unittest, zipfile
from pathlib import Path
from unittest.mock import patch
import android_0111_frozen_hosted_promotion as H
P=H.P
def archive(rows):
    b=io.BytesIO()
    with zipfile.ZipFile(b,"w") as z:
        for n,v in rows:z.writestr(n,v)
    return b.getvalue()

class TestHosted(unittest.TestCase):
    def test_no_pins_no_api(self):
        with patch.object(H,"scope",side_effect=AssertionError("scope before pin")):
            for f,args in ((H.candidate,(Path("not-created"),{},)),(H.publish,({},))):
                with self.assertRaises(ValueError):f(*args)
    def test_blob_exact(self):
        raw=b"exact";pin={"bytes":len(raw),"sha256":P.sha(raw)}
        self.assertEqual(H.blob("fixed",pin,lambda *a,**k:raw),raw)
        for wrong in (b"",b"other",b"exactx"):
            with self.assertRaises(ValueError):H.blob("fixed",pin,lambda *a,**k:wrong)
    def test_zip_member_guard(self):
        for name in ("../claim.json","/claim.json","review//review.json","nsh.aar","review/materials/"+"a"*64):
            with tempfile.TemporaryDirectory() as td,self.assertRaises(ValueError):
                H.unpack(archive([(name,b"x")]),Path(td),H.member_cap,count=1)
        with tempfile.TemporaryDirectory() as td:
            raw=b"exact";n="review/materials/"+P.sha(raw)
            self.assertEqual(H.unpack(archive([(n,raw)]),Path(td),H.member_cap,count=1),{n})
    def test_zip_count_and_total(self):
        with tempfile.TemporaryDirectory() as td,self.assertRaises(ValueError):
            H.unpack(archive([("claim.json",b"1")]),Path(td),H.member_cap,count=2)
        with tempfile.TemporaryDirectory() as td,self.assertRaises(ValueError):
            H.unpack(archive([("claim.json",b"12")]),Path(td),H.member_cap,count=1,total_cap=1)
        with tempfile.TemporaryDirectory() as td,self.assertRaises(ValueError):
            H.unpack(archive([("claim.json",b"1"),("claim.json",b"2")]),Path(td),H.member_cap,count=2)
    def test_symlink(self):
        b=io.BytesIO()
        with zipfile.ZipFile(b,"w") as z:
            r=zipfile.ZipInfo("claim.json");r.external_attr=0o120777<<16;z.writestr(r,b"x")
        with tempfile.TemporaryDirectory() as td,self.assertRaises(ValueError):
            H.unpack(b.getvalue(),Path(td),H.member_cap,count=1)
    def test_scope_exact_roles(self):
        e={"GITHUB_REPOSITORY":P.REPO,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_REF":H.REF,"GITHUB_WORKFLOW_REF":P.REPO+"/"+P.WORKFLOW+"@"+H.REF,"RUNNER_ENVIRONMENT":"github-hosted","GITHUB_SHA":"1"*40,"RELEASE_RECIPE":"1"*40,"RELEASE_TREE":"2"*40,"RELEASE_ATTEMPT":"1","FROZEN_CANDIDATE":"true","FROZEN_PUBLISH":"false","LEGACY_PUBLISH":"false","RELEASE_ANDROID_EMBED":"false"}
        with patch.object(H.subprocess,"check_output",side_effect=["1"*40,"2"*40]):H.scope("candidate",e)
        for k,v in (("GITHUB_REF","refs/heads/main"),("GITHUB_RUN_ATTEMPT","2"),("RUNNER_ENVIRONMENT","self-hosted"),("GITHUB_REPOSITORY","elsewhere"),("GITHUB_EVENT_NAME","push"),("FROZEN_PUBLISH","true"),("LEGACY_PUBLISH","true")):
            with self.assertRaises(ValueError):H.scope("candidate",{**e,k:v})
        with self.assertRaises(ValueError):H.scope("publication",e)
    def test_staging_draft_and_private_no_fetch(self):
        pin={"releaseId":1,"assetId":2,"stagingTag":"nsh-0111-source-intake-"+"a"*16,"name":"review-source-only.zip","bytes":1,"sha256":"a"*64,"members":1,"claimSha256":"b"*64}
        for private,draft in [(True,True),(False,False)]:
            def fake(path,**kwargs):
                if path=="":return {"full_name":P.REPO,"private":private}
                if path=="releases/1":return {"id":1,"draft":draft,"tag_name":pin["stagingTag"],"assets":[{"id":2}]}
                if path=="releases/assets/2":return {}
                raise AssertionError("unexpected payload read")
            with patch.object(H.FP,"APPROVED_FINAL_CLAIM_SHA",pin["claimSha256"]),self.assertRaises(ValueError):H.staging(Path("."),pin,fake)
        def unavailable(path,**kwargs):
            if path=="":return {"full_name":P.REPO,"private":False}
            raise ValueError("unavailable draft")
        with patch.object(H.FP,"APPROVED_FINAL_CLAIM_SHA",pin["claimSha256"]),self.assertRaisesRegex(ValueError,"unavailable"):H.staging(Path("."),pin,unavailable)
    def test_crypto_exact_invocation(self):
        pin={"recipe":"a"*40,"run":5,"assets":{f"f{i}":{"sha256":str(i)*64} for i in range(5)}}
        def row(run):
            return {"verificationResult":{"statement":{"predicateType":"https://slsa.dev/provenance/v1","subject":[{"name":n,"digest":{"sha256":v["sha256"]}} for n,v in pin["assets"].items()],"predicate":{"runDetails":{"metadata":{"invocationId":f"https://github.com/{P.REPO}/actions/runs/{run}/attempts/1"}},"buildDefinition":{"externalParameters":{"workflow":{"path":P.WORKFLOW,"ref":H.REF,"repository":"https://github.com/"+P.REPO}},"resolvedDependencies":[{"uri":"git+https://github.com/"+P.REPO+"@"+H.REF,"digest":{"gitCommit":pin["recipe"]}}],"internalParameters":{"github":{"runner_environment":"github-hosted"}}}}}}}
        H.verify_crypto(Path("f0"),pin,lambda *a,**k:P.pack([row(5),row(6)]))
        for rows in ([row(6)],[row(5),row(5)]):
            with self.assertRaises(ValueError):H.verify_crypto(Path("f0"),pin,lambda *a,**k:P.pack(rows))
    def test_candidate_online_exact_deleted_and_role(self):
        pin={"run":1,"job":2,"artifactId":3,"recipe":"a"*40,"tree":"b"*40,"zipBytes":99,"zipSha256":"c"*64}
        job={"id":2,"run_id":1,"name":"frozen-candidate","status":"completed","conclusion":"success","steps":[{"name":n,"status":"completed","conclusion":"success"} for n in ("Assemble exact reviewed frozen candidate","Attest five candidate assets","Retain exact five candidate assets")]}
        values={"actions/runs/1":{"id":1,"head_sha":pin["recipe"],"head_branch":H.REF.removeprefix("refs/heads/"),"workflow_id":P.WORKFLOW_ID,"path":P.WORKFLOW,"event":"workflow_dispatch","run_attempt":1,"status":"completed","conclusion":"success"},"actions/jobs/2":job,"actions/artifacts/3":{"id":3,"name":H.ARTIFACT,"size_in_bytes":99,"digest":"sha256:"+pin["zipSha256"],"expired":False,"workflow_run":{"id":1,"head_sha":pin["recipe"]}},"commits/"+pin["recipe"]:{"sha":pin["recipe"],"commit":{"tree":{"sha":pin["tree"]}}},"actions/runs/1/attempts/1/jobs?per_page=100":{"total_count":1,"jobs":[job]}}
        H.candidate_online(pin,values.__getitem__)
        mutations=(("actions/artifacts/3","expired",True),("actions/runs/1","run_attempt",2),("actions/jobs/2","name","frozen-publication"),("actions/runs/1/attempts/1/jobs?per_page=100","jobs",[{"id":2,"name":"frozen-candidate"},{"id":4,"name":"publish","status":"completed","conclusion":"success"}]))
        for route,key,value in mutations:
            wrong={**values,route:{**values[route],key:value}}
            with self.assertRaises(ValueError):H.candidate_online(pin,wrong.__getitem__)
        def gone(route):
            if route=="actions/artifacts/3":raise ValueError("deleted")
            return values[route]
        with self.assertRaisesRegex(ValueError,"deleted"):H.candidate_online(pin,gone)
    def test_workflow_permissions_and_exclusion(self):
        path=Path(H.__file__).parents[1]/".github/workflows/rillframe-promote.yml";raw=path.read_text()
        a=raw.split("  frozen-candidate:\n",1)[1].split("  frozen-publication:",1)[0]
        b=raw.split("  frozen-publication:",1)[1]
        self.assertIn("contents: read",a);self.assertNotIn("contents: write",a)
        self.assertIn("contents: write",b)
        self.assertIn("!inputs.frozen_publish && !inputs.publish && !inputs.android_embed",a)
        self.assertIn("!inputs.frozen_candidate && !inputs.publish && !inputs.android_embed",b)
        self.assertIn("invalid-frozen-mode",raw)

if __name__=="__main__":unittest.main()
