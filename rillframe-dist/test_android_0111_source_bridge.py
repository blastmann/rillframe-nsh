"""Pure source bridge tests: fake process/network only, no GitHub mutation."""
import hashlib, io, os, tempfile, unittest, zipfile, json, re, textwrap
from pathlib import Path
from unittest.mock import patch
import android_0111_frozen_hosted_promotion as H
P=H.P
WF=Path(H.__file__).parents[1]/".github/workflows/rillframe-promote.yml"
def inline():
    block=WF.read_text().split("  frozen-source-intake:\n",1)[1].split("  frozen-candidate:\n",1)[0]
    code=block.split("python3 -B - <<'PY'\n",1)[1].split("          PY\n",1)[0]
    return block,textwrap.dedent(code)
def env():
    return {"GITHUB_REPOSITORY":P.REPO,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_JOB":"frozen-source-intake","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_REF":H.REF,"GITHUB_WORKFLOW_REF":P.REPO+"/"+P.WORKFLOW+"@"+H.REF,"GITHUB_SHA":"a"*40,"RELEASE_RECIPE":"a"*40,"RELEASE_TREE":"b"*40,"GITHUB_RUN_ID":"9","FROZEN_CANDIDATE":"true","FROZEN_PUBLISH":"false","LEGACY_PUBLISH":"false","RELEASE_ANDROID_EMBED":"false","RELEASE_RUN":"973087945","RELEASE_ATTEMPT":"1","RELEASE_TAG":"nsh-android-v0.11.1-r1","RELEASE_SOURCE":"9b9260cd8ce04e797729e424c6188f79715bce85"}
def metadata(payload):
    pin={**H.ADMITTED_STAGING,"bytes":len(payload),"sha256":P.sha(payload)}
    release={"id":pin["releaseId"],"tag_name":pin["stagingTag"],"draft":True,"published_at":None,"target_commitish":"490c58c3fc9d7147eb9223cd81ac7964358b586c","assets":[{"id":pin["assetId"]}]}
    asset={"id":pin["assetId"],"name":pin["name"],"state":"uploaded","size":pin["bytes"],"digest":"sha256:"+pin["sha256"]}
    return pin,release,asset
class Bridge(unittest.TestCase):
    def test_inline_source_privilege_and_only_exact_gets(self):
        block,code=inline();compile(code,"fixed-inline","exec")
        self.assertIn("contents: write",block)
        self.assertNotIn("actions/checkout",block)
        self.assertNotIn("id-token:",block);self.assertNotIn("attestations:",block)
        self.assertIn('["gh","api","--method","GET"',code)
        for token in ("POST","PATCH","DELETE","PUT","gh release","git push","exec(","eval("):
            self.assertNotIn(token,code)
        self.assertIn(str(H.ADMITTED_STAGING["bytes"]),code)
        self.assertIn(H.ADMITTED_STAGING["sha256"],code)
        self.assertIn("compression-level: 0",block)
        self.assertIn("!inputs.frozen_publish && !inputs.publish && !inputs.android_embed",block)
    def execute_inline(self,mut=None,wrong_env=None):
        block,code=inline();data=b"synthetic exact public source ZIP";pin,release,asset=metadata(data)
        # Pure mock uses a tiny payload; deployed literal pin remains unchanged.
        code=code.replace(str(H.ADMITTED_STAGING["bytes"]),str(len(data))).replace(H.ADMITTED_STAGING["sha256"],P.sha(data))
        if mut:mut(release,asset)
        commands=[]
        class Proc:
            def __init__(self,cmd,**kwargs):
                commands.append(cmd);route=cmd[-1];self.stdout=io.BytesIO(data if "Accept: application/octet-stream" in cmd else P.pack(release if route.endswith("/504291937") else asset))
            def __enter__(self):return self
            def __exit__(self,*a):return False
            def wait(self,timeout):return 0
            def kill(self):raise AssertionError("unexpected kill")
        here=Path.cwd()
        with tempfile.TemporaryDirectory() as td:
            try:
                os.chdir(td)
                with patch.dict(os.environ,{**env(),**(wrong_env or {})},clear=True),patch("subprocess.Popen",Proc):
                    exec(compile(code,"fixed-inline-mock","exec"),{})
                receipt=P.parse(Path("bridge-source-input/source-intake-observation.json").read_bytes())
                self.assertFalse(receipt["repositoryMutationPerformed"]);self.assertFalse(receipt["releaseAuthorized"])
                self.assertEqual(Path("bridge-source-input/review-source-only.zip").read_bytes(),data)
            finally:os.chdir(here)
        return commands
    def test_inline_exact_get_sequence(self):
        cmds=self.execute_inline()
        self.assertEqual([x[-1] for x in cmds],[f"repos/{P.REPO}/releases/504291937",f"repos/{P.REPO}/releases/assets/973087945",f"repos/{P.REPO}/releases/assets/973087945"])
        self.assertTrue(all(x[:4]==["gh","api","--method","GET"] for x in cmds))
    def test_inline_negative_scope_and_source_mutation(self):
        for mut in (lambda r,a:r.update(draft=False),lambda r,a:r.update(published_at="now"),lambda r,a:r.update(assets=[]),lambda r,a:a.update(digest="sha256:"+"a"*64),lambda r,a:a.update(size=1),lambda r,a:a.update(state="starter")):
            with self.assertRaises(ValueError):self.execute_inline(mut)
        for e in ({"GITHUB_JOB":"frozen-candidate"},{"FROZEN_PUBLISH":"true"},{"RELEASE_RUN":"1"},{"GITHUB_SHA":"f"*40}):
            with self.assertRaises(ValueError):self.execute_inline(wrong_env=e)
    def make_candidate(self,change=None):
        data=b"tiny source stage";pin,rel,asset=metadata(data)
        receipt={"schema":1,"scope":"OWNED_FIXED_GET_ONLY_DRAFT_SOURCE_BRIDGE_NOT_RELEASE","run":9,"recipe":"a"*40,"requestedTree":"b"*40,"release":rel,"asset":asset,"repositoryMutationPerformed":False,"releaseAuthorized":False}
        if change:change(receipt)
        raw=io.BytesIO()
        with zipfile.ZipFile(raw,"w") as z:
            z.writestr("review-source-only.zip",data);z.writestr("source-intake-observation.json",P.pack(receipt))
        wrapper=raw.getvalue()
        run={"id":9,"head_sha":"a"*40,"head_branch":H.REF.removeprefix("refs/heads/"),"workflow_id":P.WORKFLOW_ID,"path":P.WORKFLOW,"event":"workflow_dispatch","run_attempt":1,"status":"in_progress"}
        bridge={"name":"frozen-source-intake","id":2,"run_id":9,"status":"completed","conclusion":"success","steps":[{"name":n,"status":"completed","conclusion":"success"} for n in H.BRIDGE_STEPS]}
        candidate={"name":"frozen-candidate","id":3,"run_id":9,"status":"in_progress"}
        artifact={"id":4,"name":H.BRIDGE_ARTIFACT,"expired":False,"workflow_run":{"id":9,"head_sha":"a"*40},"size_in_bytes":len(wrapper),"digest":"sha256:"+P.sha(wrapper)}
        routes={"actions/runs/9":run,"actions/runs/9/attempts/1/jobs?per_page=100":{"total_count":2,"jobs":[bridge,candidate]},"actions/artifacts/4":artifact,"actions/artifacts/4/zip":wrapper,"":{"full_name":P.REPO,"private":False}}
        def validate(root,actual,api):
            self.assertEqual(actual,pin);self.assertEqual(api(""),routes[""])
            self.assertEqual(api("releases/504291937"),rel)
            self.assertEqual(api("releases/assets/973087945"),asset)
            self.assertEqual(api("releases/assets/973087945",raw=True),data)
            return {"checked":True},{"checked":True}
        return pin,routes,validate,receipt,data
    def test_candidate_transport_pinned_wrapper_and_underlying(self):
        pin,routes,validate,receipt,data=self.make_candidate()
        e={**env(),"SOURCE_BRIDGE_ARTIFACT_ID":"4"}
        def prepare(td,receipt,data):
            root=Path(td);bridge=root/"download";member=bridge/H.BRIDGE_ARTIFACT;member.mkdir(parents=True)
            (member/"review-source-only.zip").write_bytes(data);(member/"source-intake-observation.json").write_bytes(P.pack(receipt))
            return root,bridge
        with tempfile.TemporaryDirectory() as td,patch.object(H,"staging",validate):
            root,bridge=prepare(td,receipt,data)
            c,p,stage=H.bridge_staging(root,e,pin,lambda route,**kw:routes[route],bridge=bridge);self.assertTrue(c["checked"] and p["checked"])
        for route,key,value in (("actions/artifacts/4","expired",True),("actions/artifacts/4","workflow_run",{"id":8,"head_sha":"a"*40}),("actions/artifacts/4","digest","unknown"),("actions/runs/9","run_attempt",2)):
            altered={**routes,route:{**routes[route],key:value}}
            with tempfile.TemporaryDirectory() as td,patch.object(H,"staging",side_effect=AssertionError("source parsing before identity")),self.assertRaises(ValueError):
                root,bridge=prepare(td,receipt,data)
                H.bridge_staging(root,e,pin,lambda route,**kw:altered[route],bridge=bridge)
        for change in (lambda r:r.update(repositoryMutationPerformed=True),lambda r:r.update(run=8),lambda r:r.update(requestedTree="c"*40),lambda r:r["release"].update(published_at="now")):
            pin,altered,_,bad,data=self.make_candidate(change)
            with tempfile.TemporaryDirectory() as td,patch.object(H,"staging",side_effect=AssertionError("source parsing before identity")),self.assertRaises(ValueError):
                root,bridge=prepare(td,bad,data)
                H.bridge_staging(root,e,pin,lambda route,**kw:altered[route],bridge=bridge)
        with tempfile.TemporaryDirectory() as td,patch.object(H,"staging",side_effect=AssertionError("source parsing before inventory")),self.assertRaises(ValueError):
            root,bridge=prepare(td,receipt,data);(bridge/"unexpected").mkdir()
            H.bridge_staging(root,e,pin,lambda route,**kw:routes[route],bridge=bridge)
        with tempfile.TemporaryDirectory() as td,patch.object(H,"staging",validate),self.assertRaises(ValueError):
            root,bridge=prepare(td,receipt,b"changed")
            H.bridge_staging(root,e,pin,lambda route,**kw:routes[route],bridge=bridge)

    def test_pinned_action_exact_id_only(self):
        candidate=WF.read_text().split("  frozen-candidate:\n",1)[1].split("  frozen-publication:",1)[0]
        self.assertIn("actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093",candidate)
        self.assertIn("artifact-ids: ${{ needs.frozen-source-intake.outputs.artifact-id }}",candidate)
        self.assertIn("merge-multiple: false",candidate)
        self.assertNotIn("github-token:",candidate);self.assertNotIn("run-id:",candidate);self.assertNotIn("pattern:",candidate)
        self.assertIn("bridge-preflight --output frozen-bridge-input",candidate)
        self.assertLess(candidate.index("bridge-preflight"),candidate.index("actions/download-artifact"))

    def test_redirect_safe_producer_wrapper(self):
        import urllib.error
        secret="test-token";data=b"exact";url="https://unit.blob.core.windows.net/blob?opaque=signature"
        class Response(io.BytesIO):
            status=200
        calls=[]
        def opener(req,timeout):
            calls.append(req)
            if len(calls)==1:raise urllib.error.HTTPError(req.full_url,302,"",{"Location":url},None)
            return Response(data)
        self.assertEqual(H.artifact_raw("actions/artifacts/123/zip",len(data),secret,opener),data)
        self.assertEqual(calls[0].get_header("Authorization"),"Bearer "+secret)
        self.assertEqual(calls[0].get_header("Accept"),"application/vnd.github+json")
        self.assertIsNone(calls[1].get_header("Authorization"))
        self.assertEqual(calls[1].full_url,url)
        for loc in ("http://unit.blob.core.windows.net/blob","https://unit.blob.core.windows.net.evil.test/blob","https://name:pass@unit.blob.core.windows.net/blob","https://unit.blob.core.windows.net:81/blob"):
            def bad(req,timeout):raise urllib.error.HTTPError(req.full_url,302,"",{"Location":loc},None)
            with self.assertRaises(ValueError):H.artifact_raw("actions/artifacts/123/zip",len(data),secret,bad)
        for status in (401,403,404):
            def denied(req,timeout):raise urllib.error.HTTPError(req.full_url,status,"",{},None)
            with self.assertRaisesRegex(ValueError,f"HTTP status {status}"):H.artifact_raw("actions/artifacts/123/zip",len(data),secret,denied)
        for payload in (b"tiny",b"oversize"):
            def wrong(req,timeout):
                if req.full_url.startswith("https://api.github.com"):raise urllib.error.HTTPError(req.full_url,302,"",{"Location":url},None)
                return Response(payload)
            with self.assertRaises(ValueError):H.artifact_raw("actions/artifacts/123/zip",len(data),secret,wrong)
        with self.assertRaises(ValueError):H.artifact_raw("releases/123",5,secret,opener)

if __name__=="__main__":unittest.main()
