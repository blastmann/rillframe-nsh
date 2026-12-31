import copy,os,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import Mock,patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import owner_publication_observation as O
H=O.H
P=O.P
tag="nsh-android-v0.11.1-r999999";recipe="a"*40
assets={f"asset-{i}":dict(bytes=10+i,sha256=str(i)*64) for i in range(1,6)}
candidate={"recipe":recipe,"releaseIdentity":{"tagProposal":tag},"assets":assets}
pin={"candidate":candidate,"release":{"id":777,"assets":{n:{"assetId":100+i,**r} for i,(n,r) in enumerate(assets.items())}}}
release={"id":777,"tag_name":tag,"draft":False,"prerelease":False,"immutable":True,"published_at":"synthetic","url":f"https://api.github.com/repos/{P.REPO}/releases/777","assets_url":f"https://api.github.com/repos/{P.REPO}/releases/777/assets","upload_url":f"https://uploads.github.com/repos/{P.REPO}/releases/777/assets{{?name,label}}","html_url":f"https://github.com/{P.REPO}/releases/tag/{tag}","assets":[{"id":row["assetId"],"name":n,"state":"uploaded","size":row["bytes"],"digest":"sha256:"+row["sha256"],"url":f'https://api.github.com/repos/{P.REPO}/releases/assets/{row["assetId"]}',"browser_download_url":f"https://github.com/{P.REPO}/releases/download/{tag}/{n}"} for n,row in pin["release"]["assets"].items()]}
class Test(unittest.TestCase):
    def api(self):
        lookup={f'releases/{pin["release"]["id"]}':release,"releases/tags/"+tag:release,"git/ref/tags/"+tag:{"ref":"refs/tags/"+tag,"object":{"type":"commit","sha":recipe}}}
        lookup.update({f'releases/assets/{a["id"]}':a for a in release["assets"]})
        return lookup
    def test_valid_exact(self):
        self.assertEqual(O.current_release(pin,self.api().__getitem__),release)
    def test_mutables_draft_wrong_tag_and_duplicate(self):
        for edit in ({"immutable":False},{"draft":True},{"prerelease":True},{"tag_name":"wrong"},{"published_at":None},{"url":"wrong"},{"assets_url":"wrong"},{"upload_url":"wrong"},{"html_url":f"https://github.com/{P.REPO}/releases/tag/untagged-86a71774dfc6217c756e"},{"id":True},{"assets":release["assets"][:-1]},{"assets":[*release["assets"][:-1],release["assets"][0]]}):
            with self.subTest(edit=edit),self.assertRaises(ValueError):O.official_rows(dict(release,**edit),pin["release"],candidate)
    def test_same_bytes_wrong_id_or_wrong_url(self):
        for key,value in (("id",900),("browser_download_url","https://github.com/"+P.REPO+"/releases/download/untagged-123/asset-1"),("digest","sha256:"+"b"*64),("size",0),("state","new")):
            wrong=copy.deepcopy(release);wrong["assets"][0][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):O.official_rows(wrong,pin["release"],candidate)
    def test_direct_id_tag_mismatch(self):
        lookup=self.api();lookup["releases/tags/"+tag]=dict(release,id=778)
        with self.assertRaises(ValueError):O.current_release(pin,lookup.__getitem__)
    def test_tag_target_mismatch(self):
        lookup=self.api();lookup["git/ref/tags/"+tag]={"ref":"refs/tags/"+tag,"object":{"type":"commit","sha":"b"*40}}
        with self.assertRaises(ValueError):O.current_release(pin,lookup.__getitem__)
    def test_direct_asset_mismatch(self):
        lookup=self.api();a=release["assets"][0];lookup[f'releases/assets/{a["id"]}']=dict(a,size=99)
        with self.assertRaises(ValueError):O.current_release(pin,lookup.__getitem__)
    def test_no_admission_no_api_no_output(self):
        api=Mock();crypto=Mock()
        with tempfile.TemporaryDirectory() as td,patch.object(O,"ADMITTED_OWNER_OBSERVATION",None):
            target=Path(td)/"receipt.json"
            with self.assertRaises(ValueError):O.observe({},target,api,crypto)
            self.assertFalse(target.exists())
        api.assert_not_called();crypto.assert_not_called()
    def actual_fixture(self):
        # Synthetic fixed identities only, actual source code for production
        # byte/receipt/crypto validators; no real API or cryptographic tool.
        v="0.11.1-r999999"
        ns={"androidAar":f"nsh-android-{v}.aar","linuxCli":f"nsh-linux-x64-{v}.zip","evidence":f"nsh-android-cli-{v}-evidence.zip","manifest":"candidate-manifest.json","checksums":"SHA256SUMS"}
        raw={ns[k]:("synthetic-"+k).encode() for k in ("androidAar","linuxCli","evidence")}
        def rows():return {n:{"bytes":len(b),"sha256":P.sha(b)} for n,b in raw.items()}
        claim="d"*64
        m={k:"e"*64 for k in ("pairInputSha256","pairSha256","nativeFixtureReceiptSha256","independentReviewSha256")}
        m.update(schema=2,scope="frozen-android-cli-promotion-candidate-only",tagProposal=tag,upstream={},producerPair={},promotionClaimSha256=claim,assets=rows(),kotlinStdlib={},androidMinSdk=28,androidAbis=[],rollback={},formalReleaseAuthorized=False,publishAuthorized=False,consumerDefaultAuthorized=False)
        raw[ns["manifest"]]=P.pack(m);raw[ns["checksums"]]="".join(row["sha256"]+"  "+n+"\n" for n,row in sorted(rows().items())).encode()
        q={"run":11,"job":12,"artifactId":13,"recipe":recipe,"tree":"b"*40,"zipBytes":999,"zipSha256":"c"*64,"claimSha256":claim,"releaseIdentity":{"version":"0.11.1","revision":999999,"tagProposal":tag,"assets":ns},"assets":rows()}
        rpin={"id":777,"assets":{n:{"assetId":100+i,**row} for i,(n,row) in enumerate(q["assets"].items())}}
        r={**release,"assets":[{"id":row["assetId"],"name":n,"state":"uploaded","size":row["bytes"],"digest":"sha256:"+row["sha256"],"url":f'https://api.github.com/repos/{P.REPO}/releases/assets/{row["assetId"]}',"browser_download_url":f"https://github.com/{P.REPO}/releases/download/{tag}/{n}"} for n,row in rpin["assets"].items()]}
        owner={"schema":1,"scope":"owner-admin-exact-ci-asset-transport-observation-not-hosted","repository":P.REPO,"candidateSha256":P.sha(P.pack(q)),"tag":tag,"tagCommit":recipe,"release":rpin,"preCreatePolicy":{"enabled":True,"enforced_by_owner":False},"prePublishPolicy":{"enabled":True,"enforced_by_owner":False},"immutable":True,"draft":False,"prerelease":False,"overwritePerformed":False}
        b=P.pack(owner);p={"candidate":q,"release":rpin,"ownerReceipt":{"bytes":len(b),"sha256":P.sha(b),"receipt":owner}}
        pub={"recipe":"f"*40,"tree":"1"*40,"run":21,"job":22,"workflowId":P.WORKFLOW_ID,"ref":"refs/heads/main","attempt":1}
        env={"RELEASE_RUN":str(q["run"]),"RELEASE_SOURCE":recipe,"RELEASE_TAG":tag,"GITHUB_RUN_ID":"21","GITHUB_SHA":pub["recipe"],"RELEASE_TREE":pub["tree"]}
        job={"id":12,"run_id":11,"name":"frozen-candidate","status":"completed","conclusion":"success","steps":[{"name":n,"status":"completed","conclusion":"success"} for n in ("Preflight exact same-run bridge artifact identity","Download only exact same-run source bridge artifact","Assemble exact reviewed frozen candidate","Attest five candidate assets","Retain exact five candidate assets")]}
        values={"releases/777":r,"releases/tags/"+tag:r,"git/ref/tags/"+tag:{"ref":"refs/tags/"+tag,"object":{"type":"commit","sha":recipe}},"actions/runs/11":{"id":11,"head_sha":recipe,"head_branch":H.REF.removeprefix("refs/heads/"),"workflow_id":P.WORKFLOW_ID,"path":P.WORKFLOW,"event":"workflow_dispatch","run_attempt":1,"status":"completed","conclusion":"success"},"actions/jobs/12":job,"actions/artifacts/13":{"id":13,"name":H.ARTIFACT,"size_in_bytes":q["zipBytes"],"digest":"sha256:"+q["zipSha256"],"expired":False,"workflow_run":{"id":11,"head_sha":recipe}},"commits/"+recipe:{"sha":recipe,"commit":{"tree":{"sha":q["tree"]}}},"actions/runs/11/attempts/1/jobs?per_page=100":{"total_count":1,"jobs":[job]},"actions/runs/21":{"id":21,"head_sha":pub["recipe"],"head_branch":"main","workflow_id":P.WORKFLOW_ID,"path":P.WORKFLOW,"event":"workflow_dispatch","run_attempt":1,"status":"in_progress"},"actions/runs/21/attempts/1/jobs?per_page=100":{"total_count":1,"jobs":[{"name":"frozen-publication","id":22,"run_id":21,"status":"in_progress"}]}}
        bridge={"name":"frozen-source-intake","id":14,"run_id":11,"status":"completed","conclusion":"success","steps":[{"name":n,"status":"completed","conclusion":"success"} for n in H.BRIDGE_STEPS]}
        values["actions/runs/11/attempts/1/jobs?per_page=100"]={"total_count":2,"jobs":[job,bridge]}
        values.update({f'releases/assets/{a["id"]}':a for a in r["assets"]})
        return p,r,m,raw,pub,env,values
    def test_exact_owner_receipt_not_impersonation(self):
        p,*_=self.actual_fixture()
        self.assertEqual(O.reviewed_owner_receipt(p),p["ownerReceipt"]["sha256"])
        for key,value in (("scope","hosted"),("candidateSha256","a"*64),("immutable",False),("tag","other"),("release",{"id":778}),("prePublishPolicy",{"enabled":False,"enforced_by_owner":False})):
            bad=copy.deepcopy(p);v=bad["ownerReceipt"]["receipt"];v[key]=value
            b=P.pack(v);bad["ownerReceipt"].update(bytes=len(b),sha256=P.sha(b))
            with self.subTest(key=key),self.assertRaises(ValueError):O.reviewed_owner_receipt(bad)
        bad=copy.deepcopy(p);bad["ownerReceipt"]["sha256"]="1"*64
        with self.assertRaises(ValueError):O.reviewed_owner_receipt(bad)
    def test_end_to_end_exact_blobs_and_receipt_no_mutation_retry(self):
        for fail in (None,"bad-bytes","alternate-crypto","asset-alias"):
            p,r,m,raw,pub,env,values=self.actual_fixture();q=p["candidate"];requests=[];crypt=[]
            if fail=="asset-alias":
                a=r["assets"][0];route=f'releases/assets/{a["id"]}';values[route]=dict(a,id=900)
            def api(route,**kw):
                requests.append((route,kw.get("raw",False)))
                if not kw.get("raw",False):return values[route]
                a=values[route];body=raw[a["name"]];return bytes(len(body)) if fail=="bad-bytes" else body
            def crypto(path,pin):
                crypt.append(path.name);self.assertEqual(path.read_bytes(),raw[path.name])
                source_run=99 if fail=="alternate-crypto" else q["run"]
                statement={"predicateType":"https://slsa.dev/provenance/v1","subject":[{"name":n,"digest":{"sha256":v["sha256"]}} for n,v in q["assets"].items()],"predicate":{"runDetails":{"metadata":{"invocationId":f"https://github.com/{P.REPO}/actions/runs/{source_run}/attempts/1"}},"buildDefinition":{"externalParameters":{"workflow":{"path":P.WORKFLOW,"ref":H.REF,"repository":"https://github.com/"+P.REPO}},"resolvedDependencies":[{"uri":"git+https://github.com/"+P.REPO+"@"+H.REF,"digest":{"gitCommit":q["recipe"]}}],"internalParameters":{"github":{"runner_environment":"github-hosted"}}}}}
                H.verify_crypto(path,pin,lambda *a,**kw:P.pack([{"verificationResult":{"statement":statement}}]))
            with self.subTest(fail=fail),tempfile.TemporaryDirectory() as td,patch.object(O,"ADMITTED_OWNER_OBSERVATION",p),patch.object(H.FP,"APPROVED_FINAL_CLAIM_SHA",q["claimSha256"]),patch.object(H,"ADMITTED_STAGING",{"claimSha256":q["claimSha256"]}),patch.object(H,"scope") as scope,patch.object(H,"mutation",side_effect=AssertionError("mutation")):
                out=Path(td)/"receipt.json"
                if fail is None:
                    self.assertEqual(O.observe(env,out,api,crypto),0)
                    self.assertEqual(P.parse(out.read_bytes()),H.official_publication_receipt(r,q,m,pub))
                    self.assertEqual(sorted(crypt),sorted(raw));self.assertEqual(sum(x[1] for x in requests),5)
                else:
                    with self.assertRaises(ValueError):O.observe(env,out,api,crypto)
                    self.assertFalse(out.exists())
                    self.assertEqual(sum(x[1] for x in requests),{"bad-bytes":1,"alternate-crypto":5,"asset-alias":0}[fail])
                scope.assert_called_once_with("publication",env)
                self.assertEqual(len([x for x in requests if x[1]]),len(set(x for x in requests if x[1])))
    def test_explicit_separate_owner_cli_stays_hardfalse(self):
        import contextlib,io
        import owner_admin_publication as C
        self.assertIsNone(H.ADMITTED_OWNER_PUBLICATION);self.assertIsNone(H.ADMITTED_PUBLICATION)
        # The sole admitted role is the exact independently reviewed GET-only
        # observation; it does not authorize either mutation entry.
        q=O.ADMITTED_OWNER_OBSERVATION
        self.assertIsInstance(q,dict)
        self.assertEqual(P.sha(P.pack(q)),"8801b8e58c32dac84493a071654d2be74caba5007ae6a622aa0d126a4b4a0771")
        self.assertEqual(O.reviewed_owner_receipt(q),"fa0b506ff10a6c875063d577a5f0b481a3ce1b4d218557669638f282e7403b42")
        self.assertEqual(q["release"]["id"],504775928)
        argv=["--expected-head","a"*40,"--expected-tree","b"*40,"--candidate-wrapper","candidate.zip","--output","owner.json"]
        with patch.object(H,"owner_publish",return_value=0) as invoke:
            self.assertEqual(C.main(argv),0)
            invoke.assert_called_once_with("a"*40,"b"*40,os.environ,Path("owner.json"),Path("candidate.zip"))
        with patch.object(H,"owner_publish") as invoke,contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):C.main(argv[:-2])
            invoke.assert_not_called()
        with patch.object(H,"owner_scope",side_effect=AssertionError("source or API before hardfalse")):
            with self.assertRaises(ValueError):C.main(argv)
        hosted=Path(H.__file__).read_text();self.assertIn('choices=("candidate","bridge-preflight")',hosted);self.assertNotIn('choices=("candidate","publication","bridge-preflight")',hosted)
        workflow=(Path(H.__file__).parent.parent/".github/workflows/rillframe-promote.yml").read_text()
        self.assertNotIn("owner_admin_publication.py",workflow)
    def test_owner_gate_and_scope_before_api(self):
        api=Mock();mutate=Mock();verify=Mock()
        with tempfile.TemporaryDirectory() as td:
            output=Path(td)/"owner.json"
            with self.assertRaises(ValueError):H.owner_publish(None,None,{},output,api=api,mutate=mutate,verify=verify)
            self.assertFalse(output.exists())
        api.assert_not_called();mutate.assert_not_called();verify.assert_not_called()
        for env in ({"GITHUB_ACTIONS":"true"},{"GH_TOKEN":"synthetic"},{"GITHUB_TOKEN":"synthetic"},{"GH_ENTERPRISE_TOKEN":"synthetic"}):
            with patch.object(H.subprocess,"check_output",side_effect=AssertionError("git before owner scope")),self.assertRaises(ValueError):H.owner_scope("a"*40,"b"*40,env)
    def test_owner_local_wrapper_exact_no_download_or_alias(self):
        data=b"exact bounded wrapper";pin={"zipBytes":len(data),"zipSha256":P.sha(data)}
        with tempfile.TemporaryDirectory() as td:
            path=Path(td).resolve()/"archive.zip";path.write_bytes(data)
            self.assertEqual(H.owner_cached_wrapper(path,pin),data)
            for wrong in (None,Path("relative"),path.parent/"absent",path):
                testpin=dict(pin,zipSha256="a"*64) if wrong==path else pin
                with self.assertRaises((ValueError,FileNotFoundError)):H.owner_cached_wrapper(wrong,testpin)
            alias=path.parent/"alias.zip"
            os.link(path,alias)
            with self.assertRaises(ValueError):H.owner_cached_wrapper(path,pin)
            with self.assertRaises(ValueError):H.owner_cached_wrapper(alias,pin)
    def test_owner_exact_wrapper_and_receipt_contract(self):
        import io,zipfile
        p,r,m,raw,pub,env,values=self.actual_fixture();q=p["candidate"]
        b=io.BytesIO()
        with zipfile.ZipFile(b,"w") as z:
            for n,v in raw.items():z.writestr(n,v)
        wrapper=b.getvalue();q.update(zipBytes=len(wrapper),zipSha256=P.sha(wrapper));values["actions/artifacts/13"].update(size_in_bytes=len(wrapper),digest="sha256:"+P.sha(wrapper))
        policy={"enabled":True,"enforced_by_owner":False};values["immutable-releases"]=policy;values["git/matching-refs/tags/"+tag]=[];values["releases?per_page=100&page=1"]=[]
        calls=[];crypt=[]
        def api(route,**kw):
            calls.append(route)
            if kw.get("raw"):raise AssertionError("owner must not download wrapper again")
            return values[route]
        def verify(path,pin):
            self.assertEqual(path.read_bytes(),raw[path.name]);crypt.append(path.name)
        def draft(t,pin,root,extracted,tracked_get,mutate):
            self.assertEqual(t,tag);self.assertEqual(pin,q);self.assertEqual(extracted,set(raw));self.assertEqual({n:(root/n).read_bytes() for n in raw},raw)
            H.require_platform_immutable(tracked_get);return r
        with tempfile.TemporaryDirectory() as td,patch.object(H,"ADMITTED_OWNER_PUBLICATION",q),patch.object(H.FP,"APPROVED_FINAL_CLAIM_SHA",q["claimSha256"]),patch.object(H,"ADMITTED_STAGING",{"claimSha256":q["claimSha256"],"stagingTag":"other"}),patch.object(H,"owner_scope"),patch.object(H,"publish_exact_draft",side_effect=draft) as run_draft:
            out=Path(td)/"receipt.json";mutation=Mock();archive=Path(td).resolve()/"candidate.zip";archive.write_bytes(wrapper)
            # Exercise the actual default H.gh API path without any auth/token
            # or network. Every metadata call is exact GET via gh api.
            def cli(args,**kwargs):
                self.assertEqual(args[:2],["gh","api"]);self.assertEqual(len(args),3)
                prefix=f"repos/{P.REPO}/";self.assertTrue(args[2].startswith(prefix))
                return P.pack(api(args[2][len(prefix):]))
            with patch.object(P,"bounded_output",side_effect=cli),patch.object(H,"artifact_raw",side_effect=AssertionError("token artifact download forbidden")):
                self.assertEqual(H.owner_publish("a"*40,"b"*40,{},out,archive,mutate=mutation,verify=verify),0)
            receipt=P.parse(out.read_bytes());p["ownerReceipt"]={"bytes":len(out.read_bytes()),"sha256":P.sha(out.read_bytes()),"receipt":receipt}
            self.assertEqual(O.reviewed_owner_receipt(p),p["ownerReceipt"]["sha256"])
            self.assertEqual(sorted(crypt),sorted(raw));self.assertEqual(calls.count("immutable-releases"),3);mutation.assert_called_once();run_draft.assert_called_once()
            with self.assertRaises(ValueError):H.owner_publish("a"*40,"b"*40,{},out,archive,api=api,mutate=mutation,verify=verify)
            mutation.assert_called_once();run_draft.assert_called_once()
if __name__=="__main__":unittest.main()
