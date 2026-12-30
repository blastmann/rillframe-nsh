"""Source-only verification; optional exact retained archive replay, no Cargo."""
import copy, json, os, subprocess, tempfile, tomllib, unittest
from pathlib import Path
from unittest.mock import patch
import android_0111_material_observation as M
import android_0111_quickjs_material_provenance as P
Q=P.Q; R=P.R; F=P.F

def receipt_fixture():
    graph={t:{"root":r,"count":c,"normalizedGraphSha256":F.GRAPH_SHA[t],"pathGraphSha256":"1"*64,"selectedMacro":True} for t,(r,c) in R.TARGETS.items()}
    d={"scope":"QUICKJS_PATH_RESOLVER_ONLY_NOT_BUILD","oldLockSha256":F.CANDIDATE_LOCK,"newLockSha256":"2"*64,"graphs":graph,"build":"NOT_RUN","native":"NOT_RUN","relink":"NOT_RUN","rightsApproved":False,"releaseAuthorized":False,"consumerDefaultChanged":False,"oneResolutionMetadataSha256":"3"*64,"oneResolutionGraph":graph["x86_64-unknown-linux-gnu"],"schema":1,"recipe":"4"*40,"recipeTree":"5"*40,"run":"12345","attempt":1,"source":R.SOURCE,"tree":R.TREE,"sourceProjectionSha256":P.PROJECTION_SHA,"sourceProjectionOnlyBeforeBuild":True,"oldFrozenReceiptSha256":F.RECEIPT_SHA,"metadataSha256":{side+"-"+t:"6"*64 for side in ("old","new") for t in R.TARGETS}}
    return d

def bind_receipt(d):
    raw=R.canonical(d)+b"\n";reviewed={k:d[k] for k in ("newLockSha256","recipe","recipeTree","run")};reviewed["receiptSha256"]=Q.sha(raw);return raw,reviewed

def tiny_meta(root,macro):
    p={"id":"root","name":"nsh-cli","version":"0.11.1","source":None,"license":"MIT","manifest_path":str(root/"Cargo.toml")};return {"packages":[p,macro],"resolve":{"nodes":[{"id":"root","features":[],"deps":[{"pkg":macro["id"],"dep_kinds":[{"kind":"normal"}]}]},{"id":macro["id"],"features":[],"deps":[]}]}}

class ExactPatchedProvenance(unittest.TestCase):
    def test_reviewed_receipt_pin_and_flags(self):
        d=receipt_fixture();raw,pins=bind_receipt(d);self.assertEqual(P.verified_receipt(raw,pins),d)
        for key,v in (("newLockSha256","7"*64),("recipe","7"*40),("receiptSha256","7"*64)):
            with self.assertRaises(ValueError):P.verified_receipt(raw,{**pins,key:v})
        for key,v in (("sourceProjectionSha256","7"*64),("rightsApproved",True),("relink","PASS"),("source", "7"*40),("attempt",True)):
            bad={**d,key:v};b,p=bind_receipt(bad)
            with self.assertRaises(ValueError):P.verified_receipt(b,p)
        for target in R.TARGETS:
            bad=copy.deepcopy(d);bad["graphs"][target]["normalizedGraphSha256"]="8"*64;b,p=bind_receipt(bad)
            with self.assertRaises(ValueError):P.verified_receipt(b,p)
    def test_path_metadata_exact_lexical_and_uri(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve();path=root/Q.RELATIVE_PATH/"Cargo.toml";path.parent.mkdir(parents=True);path.write_text("fixture")
            p={"name":Q.PKG,"version":Q.VERSION,"source":None,"license":"MIT","manifest_path":str(path),"id":"path+"+path.parent.as_uri()+"#"+Q.PKG+"@"+Q.VERSION}
            self.assertEqual(P.metadata_package(p,root),path)
            for mutation in ({"manifest_path":str(path.parent)+os.sep+"."+os.sep+"Cargo.toml"},{"id":"path+"+root.as_uri()+"#0.15.3"},{"source":R.REGISTRY},{"name":"foreign"},{"license":"Apache-2.0"}):
                with self.assertRaises(ValueError):P.metadata_package({**p,**mutation},root)
    def test_unreviewed_overlay_never_workspace_and_old_workspace_unchanged(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve();base=root/"candidate-patches"/"quickjs-jit-macro-0.15.3";base.mkdir(parents=True);(base/"Cargo.toml").write_text("fixture");(root/"Cargo.toml").write_text("fixture")
            p={"name":Q.PKG,"version":Q.VERSION,"source":None,"license":"MIT","manifest_path":str(base/"Cargo.toml"),"id":"macro"}
            n=root/"notices";n.mkdir()
            for x in (p,{**p,"name":"foreign"}):
                with self.assertRaisesRegex(ValueError,"overlay"):M.inventory(tiny_meta(root,x),"nsh-cli",root,root/"cargo",{"package":[]},n)
            old=root/"crates"/"ordinary";old.mkdir(parents=True);(old/"Cargo.toml").write_text("fixture")
            rows=M.inventory(tiny_meta(root,{**p,"name":"ordinary","manifest_path":str(old/"Cargo.toml")}),"nsh-cli",root,root/"cargo",{"package":[]},n)
            self.assertEqual({x["sourceStatus"] for x in rows},{"PINNED_WORKSPACE_SOURCE"});self.assertTrue(all("patchedRegistryArchive" not in x for x in rows))
    def test_inventory_explicit_verified_candidate_row_and_no_workspace_claim(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve();base=root/Q.RELATIVE_PATH;base.mkdir(parents=True);(base/"Cargo.toml").write_text("fixture");(root/"Cargo.toml").write_text("fixture");notice=root/"notices";notice.mkdir()
            p={"name":Q.PKG,"version":Q.VERSION,"source":None,"license":"MIT","manifest_path":str(base/"Cargo.toml"),"id":"macro"};row={"sourceStatus":P.STATUS,"archiveSha256":Q.ARCHIVE_SHA,"archiveBytes":Q.ARCHIVE_BYTES,"patchedRegistryArchive":{"rootNoticeStatus":"UNRESOLVED_NO_ROOT_NOTICE","rightsApproved":False}}
            with patch.object(P,"verified_inventory_row",return_value=row) as verify:
                rows=M.inventory(tiny_meta(root,p),"nsh-cli",root,root/"cargo",{"package":[]},notice,patched_registry={},target="x86_64-unknown-linux-gnu")
            self.assertEqual(verify.call_count,1);macro=next(x for x in rows if x["package"]==Q.PKG);self.assertEqual(macro["sourceStatus"],P.STATUS);self.assertEqual(macro["noticeCandidates"],[]);self.assertIsNone(macro["source"]);self.assertNotIn("workspacePath",macro);self.assertNotIn("revision",macro);self.assertNotIn("tree",macro)
    @unittest.skipUnless(os.environ.get("RF_QUICKJS_TEST_ARCHIVE") and os.environ.get("RF_QUICKJS_TEST_GIT"),"optional exact retained archive and original Git manifest, no build")
    def test_actual_projection_exact_and_mutations(self):
        archive=Path(os.environ["RF_QUICKJS_TEST_ARCHIVE"]).resolve();repo=os.environ["RF_QUICKJS_TEST_GIT"]
        original=subprocess.check_output(["git","-C",repo,"show",R.SOURCE+":Cargo.toml"])
        report,root,files=Q.source_projection(archive.read_bytes(),original,(Q.MATERIAL/"quickjs-jit-macro-0.15.3-deterministic-order.patch").read_bytes(),(Q.MATERIAL/"candidate-only-root-manifest-path-patch.diff").read_bytes());self.assertEqual(len(files),24)
        self.assertEqual(Q.sha(R.canonical(report)+b"\n"),P.PROJECTION_SHA)
        with tempfile.TemporaryDirectory() as t:
            base=Path(t).resolve();(base/"Cargo.toml").write_bytes(root)
            for n,b in files.items():
                x=base/Q.RELATIVE_PATH/n;x.parent.mkdir(parents=True,exist_ok=True);x.write_bytes(b)
            def git(*args):
                if args[1:]==("show","HEAD:Cargo.toml"):return original
                if args[1:]==("status","--porcelain=v1","--untracked-files=all"):return ("\n".join(sorted({" M Cargo.toml"," M Cargo.lock"}|{"?? "+Q.RELATIVE_PATH+"/"+n for n in files}))+"\n").encode()
                return (R.SOURCE+":"+R.TREE).encode()
            with patch.object(P,"git",side_effect=git):
                self.assertEqual(P.projection_manifest(base,archive),report)
                x=base/Q.RELATIVE_PATH/"src/methods.rs";old=x.read_bytes();x.write_bytes(old+b"mutation")
                with self.assertRaises(ValueError):P.projection_manifest(base,archive)
                x.write_bytes(old);extra=base/Q.RELATIVE_PATH/"LICENSE";extra.write_text("fabricated")
                with self.assertRaises(ValueError):P.projection_manifest(base,archive)
                extra.unlink();(base/"Cargo.toml").write_bytes(root+b"mutation")
                with self.assertRaises(ValueError):P.projection_manifest(base,archive)
    def test_compiler_candidate_carries_exact_overlay_provenance(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve();base=root/Q.RELATIVE_PATH;base.mkdir(parents=True);mf=base/"Cargo.toml";mf.write_bytes(b"fixture")
            maps=root/"maps";c=maps/"compiler-output-candidates";c.mkdir(parents=True)
            identity="workspace/"+Q.RELATIVE_PATH+"/Cargo.toml";pid="path+"+base.as_uri()+"#0.15.3";ms=Q.sha(mf.read_bytes());outid="workspace/target/deps/fixture.rlib"
            p={"id":pid,"name":Q.PKG,"version":Q.VERSION,"manifest_path":str(mf)};q={"target":"x86_64-unknown-linux-gnu","package":Q.PKG,"version":Q.VERSION,"manifestIdentity":identity,"manifestSha256":ms,"outputIdentity":outid,"outputBytes":123,"outputSha256":"a"*64,"scope":"ACTUAL_SUCCESSFUL_RUSTC_RLIB_CANDIDATE_NOT_LINKED_CLOSURE"}
            raw=R.canonical(q)+b"\n";(c/(Q.sha(raw)+".json")).write_bytes(raw)
            proof={"relativePath":Q.RELATIVE_PATH,"manifest":{"sha256":ms},"packageIdSha256":Q.sha(pid.encode()),"rightsApproved":False};g={"package":Q.PKG,"version":Q.VERSION,"sourceStatus":P.STATUS,"archiveSha256":Q.ARCHIVE_SHA,"patchedRegistryArchive":proof}
            linked={"files":[{"identity":outid,"bytes":123,"sha256":"a"*64}]}
            result=M.correlate_compiler_outputs(maps,q["target"],{"packages":[p]},[g],linked,root,root/"cargo");self.assertEqual(result["matched"][0]["patchedRegistryArchive"],proof)
            bad=copy.deepcopy(g);bad["patchedRegistryArchive"]["manifest"]["sha256"]="b"*64
            with self.assertRaisesRegex(ValueError,"patched registry compiler manifest identity"):M.correlate_compiler_outputs(maps,q["target"],{"packages":[p]},[bad],linked,root,root/"cargo")
    @unittest.skipUnless(os.environ.get("RF_QUICKJS_TEST_ARCHIVE") and os.environ.get("RF_QUICKJS_TEST_GIT"),"optional exact retained archive/lock source, synthetic future receipt and graph only")
    def test_actual_source_and_lock_delta_control_with_synthetic_future_graph(self):
        # Synthetic future lock *fixture* only; never actual resolver receipt.
        # Exact existing frozen lock and actual archive/patch/source bytes are real.
        archive=Path(os.environ["RF_QUICKJS_TEST_ARCHIVE"]).resolve();repo=os.environ["RF_QUICKJS_TEST_GIT"]
        original=subprocess.check_output(["git","-C",repo,"show",R.SOURCE+":Cargo.toml"])
        report,root,files=Q.source_projection(archive.read_bytes(),original,(Q.MATERIAL/"quickjs-jit-macro-0.15.3-deterministic-order.patch").read_bytes(),(Q.MATERIAL/"candidate-only-root-manifest-path-patch.diff").read_bytes())
        old=(F.MATERIAL/"Cargo.lock").read_bytes();start=old.index(b'[[package]]\nname = "quickjs-jit-macro"\nversion = "0.15.3"');end=old.index(b'[[package]]',start+1);block=old[start:end];new=old[:start]+block.replace(b'source = "registry+https://github.com/rust-lang/crates.io-index"\n',b'').replace((f'checksum = "{Q.ARCHIVE_SHA}"\n').encode(),b'')+old[end:]
        Q.verify_lock_delta(old,new);lock=tomllib.loads(new.decode());target="x86_64-unknown-linux-gnu";package,count=R.TARGETS[target];g=[[Q.OLD,[],[]]]+[[("synthetic",str(i),""),[],[]] for i in range(count-1)];pg=[[Q.NEW,[],[]]]+g[1:]
        d=receipt_fixture();d["newLockSha256"]=Q.sha(new);d["graphs"][target]["normalizedGraphSha256"]=Q.sha(R.canonical(g));d["graphs"][target]["pathGraphSha256"]=Q.sha(R.canonical(pg));d["oneResolutionGraph"]=d["graphs"][target];raw,pins=bind_receipt(d)
        with tempfile.TemporaryDirectory() as t:
            base=Path(t).resolve();(base/"Cargo.toml").write_bytes(root);(base/"Cargo.lock").write_bytes(new)
            for n,b in files.items():
                x=base/Q.RELATIVE_PATH/n;x.parent.mkdir(parents=True,exist_ok=True);x.write_bytes(b)
            def git(*args):
                if args[1:]==("show","HEAD:Cargo.toml"):return original
                if args[1:]==("status","--porcelain=v1","--untracked-files=all"):return ("\n".join(sorted({" M Cargo.toml"," M Cargo.lock"}|{"?? "+Q.RELATIVE_PATH+"/"+n for n in files}))+"\n").encode()
                return (R.SOURCE+":"+R.TREE).encode()
            mf=base/Q.RELATIVE_PATH/"Cargo.toml";p={"name":Q.PKG,"version":Q.VERSION,"source":None,"license":"MIT","manifest_path":str(mf),"id":"path+"+mf.parent.as_uri()+"#0.15.3"};meta={"packages":[p]};inputs={"receipt":raw,"reviewed":pins,"archive":archive}
            with patch.object(P,"git",side_effect=git),patch.dict(F.GRAPH_SHA,{target:d["graphs"][target]["normalizedGraphSha256"]}),patch.object(R,"graph",side_effect=lambda meta,rows,package,mapping:g if mapping else pg):
                row=P.verified_inventory_row(meta,target,package,base,lock,inputs);proof=row["patchedRegistryArchive"];self.assertEqual(row["sourceStatus"],P.STATUS);self.assertEqual(proof["projectedFileCount"],24);self.assertEqual(proof["rootNoticeStatus"],"UNRESOLVED_NO_ROOT_NOTICE");self.assertFalse(proof["rightsApproved"])
                with self.assertRaises(ValueError):P.verified_inventory_row({"packages":[{**p,"source":R.REGISTRY}]},target,package,base,lock,inputs)
                with self.assertRaises(ValueError):P.verified_inventory_row(meta,target,package,base,lock,{**inputs,"reviewed":{**pins,"newLockSha256":"7"*64}})
                (base/"Cargo.lock").write_bytes(new+b"\n")
                with self.assertRaises(ValueError):P.verified_inventory_row(meta,target,package,base,lock,inputs)
    @unittest.skipUnless(os.environ.get("RF_QUICKJS_TEST_ARCHIVE"),"optional exact retained archive")
    def test_old_official_registry_macro_retains_old_status(self):
        archive=Path(os.environ["RF_QUICKJS_TEST_ARCHIVE"]).resolve();raw=archive.read_bytes();self.assertEqual(Q.sha(raw),Q.ARCHIVE_SHA)
        with tempfile.TemporaryDirectory() as t:
            base=Path(t).resolve();upstream=base/"upstream";upstream.mkdir();(upstream/"Cargo.toml").write_text("fixture");cargo=base/"cargo";src=cargo/"registry/src/index"/(Q.PKG+"-"+Q.VERSION);src.mkdir(parents=True);(src/"Cargo.toml").write_text("fixture");cache=cargo/"registry/cache/index";cache.mkdir(parents=True);(cache/archive.name).write_bytes(raw);notice=base/"notices";notice.mkdir()
            p={"name":Q.PKG,"version":Q.VERSION,"source":R.REGISTRY,"license":"MIT","manifest_path":str(src/"Cargo.toml"),"id":"registry-macro"};rows=M.inventory(tiny_meta(upstream,p),"nsh-cli",upstream,cargo,{"package":[{"name":Q.PKG,"version":Q.VERSION,"source":R.REGISTRY,"checksum":Q.ARCHIVE_SHA}]},notice)
            macro=next(x for x in rows if x["package"]==Q.PKG);self.assertEqual(macro["sourceStatus"],"REGISTRY_ARCHIVE_HASH_MATCH");self.assertEqual(macro["archiveSha256"],Q.ARCHIVE_SHA);self.assertEqual(macro["noticeCandidates"],[]);self.assertNotIn("patchedRegistryArchive",macro)
    def test_explicit_material_selector_rejects_flags_before_io(self):
        with patch.object(M,"sha",side_effect=AssertionError("before IO")):
            for frozen,quickjs,env in ((False,True,{"NSH_USE_QUICKJS_PATH_LOCK":"true"}),(True,False,{"NSH_USE_QUICKJS_PATH_LOCK":"true"}),(True,True,{}),(True,True,{"NSH_USE_QUICKJS_PATH_LOCK":"false"}),(False,False,{"NSH_USE_QUICKJS_PATH_LOCK":"invalid"})):
                with self.assertRaises(ValueError):M.select_material_lock("android",Path("src"),Path("product"),Path("cargo"),frozen,quickjs,env)
    def test_old_material_selector_keeps_old_signatures_and_result(self):
        import sys
        from types import SimpleNamespace as NS
        from unittest.mock import Mock
        gate=Mock();verify=Mock(return_value={"lockSha256":F.CANDIDATE_LOCK});receipt=Mock(return_value="a"*64)
        old=NS(verify_lock=verify,verify_product_receipt=receipt,hosted_stage_gate=gate)
        env={};src=Path("src");product=Path("out/android/nsh.aar")
        with patch.dict(sys.modules,{"android_0111_producer_lock":old}),patch.object(M,"sha",return_value="b"*64):
            actual=M.select_material_lock("android",src,product,Path("cargo"),True,False,env)
        self.assertEqual(actual,(F.CANDIDATE_LOCK,{"lockSha256":F.CANDIDATE_LOCK},"a"*64,None));gate.assert_called_once_with(src,F.CANDIDATE_LOCK,env);verify.assert_called_once_with(src,use_frozen=True,tracked_only=True);receipt.assert_called_once_with(product.parent/"candidate.json","b"*64,{"lockSha256":F.CANDIDATE_LOCK},env)
        with patch.object(M,"sha",return_value=M.LOCK),patch.object(M,"call",return_value=b""):
            self.assertEqual(M.select_material_lock("android",src,product,Path("cargo"),False,False,{}),(M.LOCK,None,None,None))
    @unittest.skipUnless(os.environ.get("RF_QUICKJS_TEST_ARCHIVE") and os.environ.get("RF_QUICKJS_TEST_ACTUAL_RESOLVER"),"optional exact actual resolver and archive; selector mocks, no producer")
    def test_new_selector_exact_actual_pins_both_platforms(self):
        import sys
        from types import SimpleNamespace as NS
        from unittest.mock import Mock
        actual=Path(os.environ["RF_QUICKJS_TEST_ACTUAL_RESOLVER"]).resolve();raw=(actual/"resolver-receipt.json").read_bytes();receipt=json.loads(raw)
        fq=NS(CANDIDATE_LOCK="007c1a65de43cde2634ab63f41ff65c982f508db332534f3d0543c5345ec5252",RECEIPT_SHA="40561703ecbcf28d30efc0af37bd76d07637d6af48d258c35f70c19627fdd2d5",RECIPE="0b97912775f0e9111c5234834e4547ba61bda9bf",RECIPE_TREE="bf2bd2bcbbbc5ba2b57b80d81820a86e0407df5d",RUN="52777478993",MATERIAL=actual)
        self.assertEqual(Q.sha((actual/"Cargo.lock").read_bytes()),fq.CANDIDATE_LOCK);self.assertEqual(Q.sha(raw),fq.RECEIPT_SHA)
        proof={"mode":"FROZEN_QUICKJS_PATH_CANDIDATE_ONLY","lockSha256":fq.CANDIDATE_LOCK,"receiptSha256":fq.RECEIPT_SHA,"sourceProjectionSha256":P.PROJECTION_SHA};env={"NSH_USE_QUICKJS_PATH_LOCK":"true"}
        archive=Path(os.environ["RF_QUICKJS_TEST_ARCHIVE"]).resolve()
        for part in ("android","linux-cli"):
            with self.subTest(part=part), tempfile.TemporaryDirectory() as t:
                base=Path(t).resolve();cache=base/"cargo/registry/cache/index";cache.mkdir(parents=True);source=base/"src";source.mkdir();a=cache/archive.name;a.write_bytes(archive.read_bytes());product=base/"product";product.write_bytes(b"fixture")
                gate=Mock();verify=Mock(return_value=proof);android=Mock(return_value="a"*64);driver=Mock(return_value={"fixture":True});linux=Mock(return_value="a"*64)
                with patch.dict(sys.modules,{"android_0111_frozen_quickjs_path_lock":fq,"android_0111_producer_lock":NS(verify_lock=verify,verify_product_receipt=android,hosted_stage_gate=gate),"linux_0111_frozen_cli":NS(require_reviewed_linux_driver=driver,verify_cli_receipt=linux)}):
                    lock,p,r,inputs=M.select_material_lock(part,source,product,base/"cargo",True,True,env)
                    self.assertEqual((lock,p,r),(fq.CANDIDATE_LOCK,proof,"a"*64));self.assertEqual(inputs["archive"],a);self.assertEqual(inputs["receipt"],raw)
                    gate.assert_called_once_with(source,fq.CANDIDATE_LOCK,env,quickjs_path=True);verify.assert_called_once_with(source,use_frozen=True,tracked_only=True,quickjs_path=True)
                    if part=="android":android.assert_called_once_with(product.parent/"candidate.json",Q.sha(b"fixture"),proof,env,quickjs_path=True);linux.assert_not_called()
                    else:driver.assert_called_once_with(source,env,quickjs_path=True);linux.assert_called_once_with(product.parent/"receipt.json",Q.sha(b"fixture"),proof,{"fixture":True},env,quickjs_path=True);android.assert_not_called()
                    other=cache.parent/"other";other.mkdir();(other/archive.name).write_bytes(a.read_bytes())
                    with self.assertRaisesRegex(ValueError,"exact original QuickJS registry archive retained"):M.select_material_lock(part,source,product,base/"cargo",True,True,env)
if __name__=="__main__":unittest.main()
