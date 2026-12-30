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
        with patch.object(H,"ADMITTED_STAGING",None),patch.object(H,"ADMITTED_PUBLICATION",None),patch.object(H.FP,"APPROVED_FINAL_CLAIM_SHA",None),patch.object(H,"scope",side_effect=AssertionError("scope before pin")):
            for f,args in ((H.candidate,(Path("not-created"),{},)),(H.publish,({},))):
                with self.assertRaises(ValueError):f(*args)
    def test_exact_admitted_candidate_only(self):
        self.assertEqual(H.ADMITTED_STAGING,{"releaseId":504291937,"assetId":973087945,"stagingTag":"nsh-0111-source-intake-c87a864d2e1934c9","name":"review-source-only.zip","bytes":228487839,"sha256":"c87a864d2e1934c99436b8c51ec7dd094aef8df817f743952748bf838dd21fce","members":5380,"claimSha256":"cdf5f92f16cb8cf744d207d1440b6350bbeef7792c57c3d9c96dcfd5cecadd02"})
        self.assertEqual(H.FP.APPROVED_FINAL_CLAIM_SHA,H.ADMITTED_STAGING["claimSha256"])
        self.assertIsNone(H.ADMITTED_PUBLICATION)
        with patch.object(H,"scope",side_effect=AssertionError("publication must stop before scope")),self.assertRaises(ValueError):H.publish({})
    @unittest.skipUnless(os.getenv("NSH_ACTUAL_SOURCE_STAGE"),"optional retained exact public-only source intake")
    def test_actual_staging_and_claim(self):
        base=Path(os.environ["NSH_ACTUAL_SOURCE_STAGE"])
        pin=H.ADMITTED_STAGING
        release=P.parse((base/"draft-uploaded-official.json").read_bytes())
        asset=P.parse((base/"source-intake-asset-official.json").read_bytes())
        def api(route,**kwargs):
            if route=="":return {"full_name":P.REPO,"private":False}
            if route==f'releases/{pin["releaseId"]}':return release
            if route==f'releases/assets/{pin["assetId"]}':
                if kwargs.get("raw"):return (base/"review-source-only.zip").read_bytes()
                return asset
            raise AssertionError("unexpected staging request")
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            c,pair=H.staging(root,pin,api)
            self.assertEqual(P.sha((root/"claim.json").read_bytes()),pin["claimSha256"])
            self.assertEqual(pair["upstream"],H.FP.F.QUICKJS_UPSTREAM)
            self.assertEqual(len(list((root/"review/materials").iterdir())),5367)
            self.assertFalse(c["formalReleaseAuthorized"])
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
        e={"GITHUB_REPOSITORY":P.REPO,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_REF":H.REF,"GITHUB_WORKFLOW_REF":P.REPO+"/"+P.WORKFLOW+"@"+H.REF,"RUNNER_ENVIRONMENT":"github-hosted","GITHUB_JOB":"frozen-candidate","GITHUB_SHA":"1"*40,"RELEASE_RECIPE":"1"*40,"RELEASE_TREE":"2"*40,"RELEASE_ATTEMPT":"1","FROZEN_CANDIDATE":"true","FROZEN_PUBLISH":"false","LEGACY_PUBLISH":"false","RELEASE_ANDROID_EMBED":"false"}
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
        bridge={"id":4,"run_id":1,"name":"frozen-source-intake","status":"completed","conclusion":"success","steps":[{"name":n,"status":"completed","conclusion":"success"} for n in H.BRIDGE_STEPS]}
        job={"id":2,"run_id":1,"name":"frozen-candidate","status":"completed","conclusion":"success","steps":[{"name":n,"status":"completed","conclusion":"success"} for n in ("Preflight exact same-run bridge artifact identity","Download only exact same-run source bridge artifact","Assemble exact reviewed frozen candidate","Attest five candidate assets","Retain exact five candidate assets")]}
        values={"actions/runs/1":{"id":1,"head_sha":pin["recipe"],"head_branch":H.REF.removeprefix("refs/heads/"),"workflow_id":P.WORKFLOW_ID,"path":P.WORKFLOW,"event":"workflow_dispatch","run_attempt":1,"status":"completed","conclusion":"success"},"actions/jobs/2":job,"actions/artifacts/3":{"id":3,"name":H.ARTIFACT,"size_in_bytes":99,"digest":"sha256:"+pin["zipSha256"],"expired":False,"workflow_run":{"id":1,"head_sha":pin["recipe"]}},"commits/"+pin["recipe"]:{"sha":pin["recipe"],"commit":{"tree":{"sha":pin["tree"]}}},"actions/runs/1/attempts/1/jobs?per_page=100":{"total_count":2,"jobs":[job,bridge]}}
        H.candidate_online(pin,values.__getitem__)
        mutations=(("actions/artifacts/3","expired",True),("actions/runs/1","run_attempt",2),("actions/jobs/2","name","frozen-publication"),("actions/runs/1/attempts/1/jobs?per_page=100","jobs",[{"id":2,"name":"frozen-candidate"},{"id":4,"name":"publish","status":"completed","conclusion":"success"}]))
        for route,key,value in mutations:
            wrong={**values,route:{**values[route],key:value}}
            with self.assertRaises(ValueError):H.candidate_online(pin,wrong.__getitem__)
        def gone(route):
            if route=="actions/artifacts/3":raise ValueError("deleted")
            return values[route]
        with self.assertRaisesRegex(ValueError,"deleted"):H.candidate_online(pin,gone)
    def test_require_platform_immutable_before_mutation(self):
        for x in ({},{"enabled":False,"enforced_by_owner":False},{"enabled":"true","enforced_by_owner":False},{"enabled":True}):
            with self.assertRaises(ValueError):H.require_platform_immutable(lambda _:x)
        H.require_platform_immutable(lambda route:{"enabled":True,"enforced_by_owner":False} if route=="immutable-releases" else {})
        with self.assertRaises(ValueError):H.require_platform_immutable(lambda route:{"enabled":False,"enforced_by_owner":True})
    def test_official_publication_scope_fail_closed(self):
        actual={"draft":False,"prerelease":False,"immutable":True}
        H.verify_published_scope(actual)
        for k in actual:
            for value in (None,not actual[k],"true"):
                with self.assertRaises(ValueError):H.verify_published_scope({**actual,k:value})
        with self.assertRaises(ValueError):H.verify_published_scope({"draft":False,"prerelease":False})
    def test_platform_immutability_is_observed_not_assumed(self):
        assets={f"f{i}":{"bytes":i+1,"sha256":str(i)*64} for i in range(5)}
        release={"id":1,"tag_name":"exact","draft":False,"assets":[{"name":n,"id":i+1} for i,n in enumerate(assets)]}
        for extra,expected in (({},"UNKNOWN"),({"immutable":False},"NOT_ENFORCED"),({"immutable":True},"ENFORCED"),({"immutable":"true"},"UNKNOWN")):
            r=H.platform_immutability_observation({**release,**extra},"exact","a"*40,assets)
            self.assertEqual(r["platformImmutable"],expected)
            self.assertFalse(r["overwritePerformed"])
            self.assertEqual(r["assets"]["f0"]["assetId"],1)
        with self.assertRaises(ValueError):H.platform_immutability_observation({**release,"draft":True},"exact","a"*40,assets)
    def test_actual_publication_self_identity(self):
        e={"GITHUB_RUN_ID":"9","GITHUB_SHA":"a"*40,"RELEASE_TREE":"b"*40}
        run={"id":9,"head_sha":e["GITHUB_SHA"],"head_branch":"main","workflow_id":P.WORKFLOW_ID,"path":P.WORKFLOW,"event":"workflow_dispatch","run_attempt":1,"status":"in_progress"}
        job={"name":"frozen-publication","id":2,"run_id":9,"status":"in_progress"}
        data={"actions/runs/9":run,"actions/runs/9/attempts/1/jobs?per_page=100":{"total_count":1,"jobs":[job]}}
        self.assertEqual(H.publication_self(e,data.__getitem__)["job"],2)
        with self.assertRaises(ValueError):H.publication_self(e,{**data,"actions/runs/9":{**run,"head_branch":"wrong"}}.__getitem__)
        with self.assertRaises(ValueError):H.publication_self(e,{**data,"actions/runs/9/attempts/1/jobs?per_page=100":{"total_count":2,"jobs":[job,{"name":"publish","id":3,"status":"completed","conclusion":"success"}]}}.__getitem__)
    def test_official_receipt_exact_scope(self):
        assets={f"f{i}":{"bytes":i+1,"sha256":str(i)*64} for i in range(5)}
        pin={"run":1,"job":2,"recipe":"a"*40,"tree":"b"*40,"artifactId":3,"zipBytes":4,"zipSha256":"c"*64,"claimSha256":"d"*64,"assets":assets,"releaseIdentity":{"tagProposal":"version","assets":{"manifest":"f0"}}}
        m={k:"d"*64 for k in ("pairInputSha256","pairSha256","nativeFixtureReceiptSha256","independentReviewSha256","promotionClaimSha256")}
        r={"id":1,"tag_name":"version","draft":False,"prerelease":False,"immutable":True,"assets":[{"name":n,"id":i+1} for i,n in enumerate(assets)]}
        observation=H.official_publication_receipt(r,pin,m,{"run":9})
        self.assertEqual(observation["scope"],"official-frozen-android-cli-publication-observation-v2")
        self.assertEqual(observation["candidate"]["candidateManifestSha256"],assets["f0"]["sha256"])
        self.assertEqual(len(observation["assets"]),5)
        self.assertFalse(observation["consumerDefaultChanged"])
        with self.assertRaises(ValueError):H.official_publication_receipt({**r,"immutable":False},pin,m,{})
        with self.assertRaises(ValueError):H.official_publication_receipt(r,pin,{**m,"promotionClaimSha256":"e"*64},{})
    def test_workflow_permissions_and_exclusion(self):
        path=Path(H.__file__).parents[1]/".github/workflows/rillframe-promote.yml";raw=path.read_text()
        a=raw.split("  frozen-candidate:\n",1)[1].split("  frozen-publication:",1)[0]
        b=raw.split("  frozen-publication:",1)[1]
        self.assertIn("contents: read",a);self.assertNotIn("contents: write",a)
        self.assertIn("contents: read",b)
        self.assertNotIn("contents: write",b)
        self.assertIn("Verify exact official immutable release and CI candidate without mutation",b)
        self.assertIn("owner_publication_observation.py --output",b)
        self.assertNotIn("frozen_hosted_promotion.py publication",b)
        self.assertIn("!inputs.frozen_publish && !inputs.publish && !inputs.android_embed",a)
        self.assertIn("needs: frozen-source-intake",a)
        self.assertIn("!inputs.frozen_candidate && !inputs.publish && !inputs.android_embed",b)
        self.assertIn("invalid-frozen-mode",raw)

    def draft_id_fixture(self,root,fail=None):
        tag="nsh-android-v0.11.1-r1";rid=17;recipe="a"*40;names={f"asset-{i}.zip" for i in range(5)}
        assets={}
        for n in names:
            raw=n.encode();(root/n).write_bytes(raw);assets[n]={"bytes":len(raw),"sha256":P.sha(raw)}
        pin={"recipe":recipe,"assets":assets};upload=f"https://uploads.github.com/repos/{P.REPO}/releases/{rid}/assets"
        state={"draft":True,"assets":[],"calls":[]};prefix=f"repos/{P.REPO}/";slug="untagged-86a71774dfc6217c756e"
        def row():
            return {"id":rid,"tag_name":tag,"draft":state["draft"],"prerelease":False,"immutable":not state["draft"],"published_at":None if state["draft"] else "2026-12-31T00:00:00Z","html_url":f"https://github.com/{P.REPO}/releases/tag/{slug if state['draft'] else tag}","url":f"https://api.github.com/repos/{P.REPO}/releases/{rid}","assets_url":f"https://api.github.com/repos/{P.REPO}/releases/{rid}/assets","upload_url":upload+"{?name,label}","assets":[{**a,"browser_download_url":a["browser_download_url"].replace("/"+slug+"/","/"+tag+"/") if not state["draft"] else a["browser_download_url"]} for a in state["assets"]]}
        def api(route):
            state["calls"].append(("get",route))
            if route==f"releases/{rid}":
                if fail=="draft_read" and state["draft"]:raise ValueError("draft read failed")
                r=row()
                if fail=="draft_asset" and len(r["assets"])==1:r["assets"][0]["id"]=999
                if fail=="changed_slug" and len(r["assets"])==1:r["html_url"]=r["html_url"].replace(slug,"untagged-"+"a"*20)
                if fail=="changed_asset_slug" and len(r["assets"])==1:r["assets"][0]["browser_download_url"]=r["assets"][0]["browser_download_url"].replace(slug,"untagged-"+"a"*20)
                return r
            if route=="releases/tags/"+tag:
                if state["draft"]:raise AssertionError("published tag read before publish")
                r=row()
                if fail=="final_tag":r["id"]=999
                if fail=="final_slug":r["html_url"]=r["html_url"].replace(tag,slug)
                if fail=="final_asset_slug":r["assets"][0]["browser_download_url"]=r["assets"][0]["browser_download_url"].replace(tag,slug)
                return r
            if route=="git/ref/tags/"+tag:return {"object":{"type":"commit","sha":"b"*40 if fail=="tag" else recipe}}
            if route=="immutable-releases":return {"enabled":fail!="immutable","enforced_by_owner":False}
            raise AssertionError(route)
        def mutate(args):
            state["calls"].append(("mutate",args));method,route=args[2:4]
            if (method,route)==("POST",prefix+"releases"):
                self.assertIn("draft=true",args);self.assertIn("make_latest=false",args);r=row()
                if fail=="bad_id":r["id"]=True
                if fail=="bad_url":r["upload_url"]="https://example.invalid/assets{?name,label}"
                if fail=="foreign_slug":r["html_url"]=r["html_url"].replace("github.com","example.invalid")
                if fail=="invalid_slug":r["html_url"]=r["html_url"].replace(slug,"untagged-"+"a"*19)
                return P.pack(r)
            if method=="POST" and route.startswith(upload+"?name="):
                n=route.split("?name=")[1];self.assertEqual(args[-2:],["--input",str(root/n)]);self.assertIn("Content-Type: application/octet-stream",args)
                a={"name":n,"id":100+len(state["assets"]),"state":"uploaded","size":assets[n]["bytes"],"digest":"sha256:"+assets[n]["sha256"],"url":f"https://api.github.com/repos/{P.REPO}/releases/assets/{100+len(state['assets'])}","browser_download_url":f"https://github.com/{P.REPO}/releases/download/{slug}/{n}"};state["assets"].append(a)
                if fail=="upload_digest":a={**a,"digest":"sha256:"+"0"*64}
                if fail=="upload_slug":a={**a,"browser_download_url":a["browser_download_url"].replace(slug,"untagged-"+"a"*20)}
                if fail=="foreign_asset":a={**a,"browser_download_url":a["browser_download_url"].replace("github.com","example.invalid")}
                return P.pack(a)
            if (method,route)==("PATCH",prefix+f"releases/{rid}"):
                self.assertIn("draft=false",args);self.assertIn("make_latest=false",args);self.assertEqual(len(state["assets"]),5);state["draft"]=False;return P.pack(row())
            raise AssertionError(args)
        return tag,pin,names,api,mutate,state
    def test_exact_draft_id_lifecycle(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);tag,pin,names,api,mutate,state=self.draft_id_fixture(root)
            final=H.publish_exact_draft(tag,pin,root,names,api,mutate)
            self.assertTrue(final["immutable"]);self.assertFalse(final["draft"])
            mut=[a for k,a in state["calls"] if k=="mutate"];self.assertEqual(len(mut),7);self.assertEqual([a[2] for a in mut],["POST"]*6+["PATCH"])
            pub=state["calls"].index(("mutate",mut[-1]));self.assertTrue(all(not (k=="get" and a.startswith("releases/tags/")) for k,a in state["calls"][:pub]));self.assertIn(("get","releases/tags/"+tag),state["calls"][pub:])
    def test_exact_draft_id_lifecycle_fail_closed(self):
        for fail,mutation_count in (("tag",0),("bad_id",1),("bad_url",1),("foreign_slug",1),("invalid_slug",1),("draft_read",1),("upload_digest",2),("upload_slug",2),("foreign_asset",2),("draft_asset",2),("changed_slug",2),("changed_asset_slug",2),("immutable",6),("final_tag",7),("final_slug",7),("final_asset_slug",7)):
            with self.subTest(fail=fail),tempfile.TemporaryDirectory() as td:
                root=Path(td);tag,pin,names,api,mutate,state=self.draft_id_fixture(root,fail)
                with self.assertRaises(ValueError):H.publish_exact_draft(tag,pin,root,names,api,mutate)
                self.assertEqual(sum(k=="mutate" for k,_ in state["calls"]),mutation_count)
                self.assertEqual(state["draft"],not fail.startswith("final_"))
    def test_actual_draft_browser_metadata_shape(self):
        # Exact selected public fields retained from release 504291937 and
        # asset 973087945 (official raw local receipts, no network).
        tag="nsh-0111-source-intake-c87a864d2e1934c9";slug="untagged-86a71774dfc6217c756e"
        name="review-source-only.zip";rid=504291937;aid=973087945
        sha="c87a864d2e1934c99436b8c51ec7dd094aef8df817f743952748bf838dd21fce"
        expect={name:{"bytes":228487839,"sha256":sha}}
        a={"id":aid,"name":name,"state":"uploaded","size":228487839,"digest":"sha256:"+sha,"url":f"https://api.github.com/repos/{P.REPO}/releases/assets/{aid}","browser_download_url":f"https://github.com/{P.REPO}/releases/download/{slug}/{name}"}
        d={"id":rid,"tag_name":tag,"draft":True,"prerelease":False,"html_url":f"https://github.com/{P.REPO}/releases/tag/{slug}","url":f"https://api.github.com/repos/{P.REPO}/releases/{rid}","assets_url":f"https://api.github.com/repos/{P.REPO}/releases/{rid}/assets","upload_url":f"https://uploads.github.com/repos/{P.REPO}/releases/{rid}/assets{{?name,label}}","assets":[a]}
        self.assertEqual(H.release_browser_slug(H.release_id_row(d,tag,rid,True),tag,True),slug)
        self.assertEqual(H.release_asset_ids(d,slug,expect),{name:aid})
        with self.assertRaises(ValueError):H.release_browser_slug(d,tag,False)
        with self.assertRaises(ValueError):H.release_asset_ids(d,tag,expect)
    def test_workflow_permissions_and_exclusion(self):
        path=Path(H.__file__).parents[1]/".github/workflows/rillframe-promote.yml";raw=path.read_text()
        a=raw.split("  frozen-candidate:\n",1)[1].split("  frozen-publication:",1)[0]
        b=raw.split("  frozen-publication:",1)[1]
        self.assertIn("contents: read",a);self.assertNotIn("contents: write",a)
        self.assertIn("contents: read",b)
        self.assertNotIn("contents: write",b)
        self.assertIn("Verify exact official immutable release and CI candidate without mutation",b)
        self.assertIn("owner_publication_observation.py --output",b)
        self.assertNotIn("frozen_hosted_promotion.py publication",b)
        self.assertIn("!inputs.frozen_publish && !inputs.publish && !inputs.android_embed",a)
        self.assertIn("!inputs.frozen_candidate && !inputs.publish && !inputs.android_embed",b)
        self.assertIn("invalid-frozen-mode",raw)

if __name__=="__main__":unittest.main()
