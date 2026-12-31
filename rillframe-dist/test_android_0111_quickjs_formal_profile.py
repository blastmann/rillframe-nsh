"""Synthetic source-only profile checks; optional old actual relink replay."""
import copy,json,os,tempfile,unittest
from pathlib import Path
import android_0111_frozen_pair_inputs as F
import android_0111_frozen_promotion as M
import android_0111_cross_run_promotion as P
from test_android_0111_frozen_promotion import source_fixture

def candidate_pair():
    p,_,c=source_fixture();p["scope"]=F.QUICKJS_SCOPE;p["upstream"]=copy.deepcopy(F.QUICKJS_UPSTREAM)
    for kind,a in p["producers"].items():a.update(recipe=F.QUICKJS_RECIPE,tree=F.QUICKJS_TREE,artifactName=F.QUICKJS_ARTIFACT_NAMES[kind])
    raw=P.pack(p);c["pairInputSha256"]=P.sha(raw);c["producerPairSha256"]=F.pair_marker(p)["producerPairSha256"]
    return p,raw,c

def macro():
    u=F.QUICKJS_UPSTREAM
    return {"package":"quickjs-jit-macro","version":"0.15.3","source":None,"declaredLicense":"MIT","features":[],"noticeCandidates":[],"sourceStatus":"PATCHED_REGISTRY_ARCHIVE","archiveSha256":u["originalArchiveSha256"],"archiveBytes":40884,"patchedRegistryArchive":{"scope":"EXACT_PATCHED_REGISTRY_SOURCE_NOT_LINKED_CLOSURE_OR_RIGHTS","registrySource":"registry+https://github.com/rust-lang/crates.io-index","relativePath":"candidate-patches/quickjs-jit-macro-0.15.3","manifest":F.QUICKJS_MANIFEST,"packageIdSha256":"a"*64,"baseSourceRevision":u["commit"],"baseSourceTree":u["tree"],"sourceProjectionSha256":u["sourceProjectionSha256"],"projectedFileCount":24,"productionPatch":{"bytes":1246,"sha256":u["productionPatchSha256"]},"rootManifest":F.QUICKJS_ROOT_MANIFEST,"resolverReceiptSha256":u["resolverReceiptSha256"],"cargoLockSha256":u["lockSha256"],"rootNoticeStatus":"UNRESOLVED_NO_ROOT_NOTICE","declaredLicense":"MIT","rightsApproved":False,"linkedClosureApproved":False,"releaseAuthorized":False}}

class QuickjsFormalTests(unittest.TestCase):
    def test_exact_new_profile_same_recipe_only_distinct_invocations(self):
        p,raw,c=candidate_pair();self.assertEqual(F.read_pair(raw,P.sha(raw)),p);M.bind_pair(c,raw)
        old=F.read_pair(F.PAIR_FILE.read_bytes(),F.REVIEWED_PAIR_SHA);self.assertNotEqual(old['producers']['android']['recipe'],old['producers']['linux']['recipe']);self.assertIsNone(F.NATIVE_PAIR_ADMITTED_SHA)
        for field,value in (("recipe","9"*40),("tree","9"*40),("artifactName",F.ARTIFACT_NAMES["linux"]),("run",p['producers']['android']['run']),("job",p['producers']['android']['job']),("artifactId",p['producers']['android']['artifactId']),("zipSha256",p['producers']['android']['zipSha256']),("productSha256",p['producers']['android']['productSha256'])):
            bad=copy.deepcopy(p);bad['producers']['linux'][field]=value;b=P.pack(bad)
            with self.assertRaises(ValueError):F.read_pair(b,P.sha(b))
        bad=copy.deepcopy(p);bad['upstream']=F.UPSTREAM;b=P.pack(bad)
        with self.assertRaises(ValueError):F.read_pair(b,P.sha(b))
        bad=copy.deepcopy(old);bad['producers']['android']['recipe']=bad['producers']['linux']['recipe'];b=P.pack(bad)
        with self.assertRaises(ValueError):F.read_pair(b,P.sha(b))
    def test_valid_synthetic_quickjs_claim_is_not_the_reviewed_candidate(self):
        _, _, claim = candidate_pair()
        raw = P.pack(claim)
        self.assertEqual(M.claim_shape(raw, P.sha(raw)), claim)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "claim.json"
            path.write_bytes(raw)
            with self.assertRaisesRegex(ValueError, "input digest mismatch"):
                M.admit_claim(path)

    def test_exact_new_profile_linux_rebuild_still_distinct_and_byte_equal(self):
        p,raw,c=candidate_pair();pin=copy.deepcopy(p['producers']['linux']);pin.update(run=p['producers']['android']['run']+100,job=99999990100,artifactId=99999990101,zipSha256='9'*64);c['rebuildProducers']={'linux':pin};M.bind_pair(c,raw)
        for field,value in (("run",p['producers']['linux']['run']),("recipe","9"*40),("productSha256","9"*64)):
            bad=copy.deepcopy(c);bad['rebuildProducers']['linux'][field]=value
            with self.assertRaises(ValueError):M.bind_pair(bad,raw)
    def test_exact_new_lock_selection_proof_no_old_fallback(self):
        p,_,_=candidate_pair();a=p['producers']['android'];u=p['upstream'];proof=copy.deepcopy(F.QUICKJS_PROOF)
        info={'repository':u['repository'],'tag':'v'+u['version'],'commit':u['commit'],'tree':u['tree'],'recipe':a['recipe'],'run':str(a['run']),'attempt':'1','candidateOnly':True,'licenseSha256':P.G.LICENSE,'cargoLockSha256':u['lockSha256'],'lockSelection':proof};report={'cargoLockSha256':u['lockSha256'],'source':u['commit'],'tree':u['tree'],'candidateReceiptSha256':a['receiptSha256'],'productSha256':a['productSha256'],'lockSelection':proof}
        self.assertEqual(F.lock_binding(info,report,a),proof)
        for field,value in (("mode","FROZEN_CANDIDATE_ONLY"),("sourceProjectionSha256","9"*64),("producerActivated",True),("rightsApproved",True),("originalArchiveSha256","9"*64)):
            bad={**proof,field:value}
            with self.assertRaises(ValueError):F.lock_binding({**info,'lockSelection':bad},{**report,'lockSelection':bad},a)
    def test_explicit_new_metadata_job_and_exclusive_upload(self):
        p,_,_=candidate_pair();a=p['producers']['android'];art={'id':a['artifactId'],'name':a['artifactName'],'size_in_bytes':a['zipBytes'],'digest':'sha256:'+a['zipSha256'],'expired':False,'workflow_run':{'id':a['run'],'head_sha':a['recipe']}};run={'id':a['run'],'head_sha':a['recipe'],'head_branch':P.REF.removeprefix('refs/heads/'),'workflow_id':P.WORKFLOW_ID,'path':P.WORKFLOW,'event':'workflow_dispatch','run_attempt':1,'status':'completed','conclusion':'success'};commit={'sha':a['recipe'],'commit':{'tree':{'sha':a['tree']}}};steps=[{'name':x,'status':'completed','conclusion':'success'} for x in F.STEPS['android'][:-1]+('Observe held NDK LLD help and owned tracer before Cargo (no product link)','Retain exact Android final candidate and sanitized relink evidence (not release)','Verify frozen lock source contract without activation')];steps.append({'name':F.STEPS['android'][-1],'status':'completed','conclusion':'skipped'});job={'id':a['job'],'run_id':a['run'],'name':F.JOB_NAMES['android'],'status':'completed','conclusion':'success','steps':steps};api=lambda path:{'actions/artifacts':art,'actions/runs':run,'actions/jobs':job,'commits':commit}[path.rsplit('/',1)[0]]
        self.assertTrue(F.online_identity('android',a,api));steps[-1]['conclusion']='success'
        with self.assertRaises(ValueError):F.online_identity('android',a,api)
        steps[-1]['conclusion']='skipped';steps[-2]['conclusion']='skipped'
        with self.assertRaises(ValueError):F.online_identity('android',a,api)
    def test_patched_source_and_notice_unresolved_not_workspace(self):
        r=macro();self.assertEqual(F.validate_patched_macro(r),r['patchedRegistryArchive']);self.assertEqual(P.declared_material_key(r,True),'quickjs-jit-macro@0.15.3:patched-registry');src={'macro':{'sourceSha256':r['archiveSha256']}};d={'disposition':'BUILD_ONLY_MATERIAL','materialId':'macro'};self.assertEqual(P.patched_source_objects(r,src,['macro'],d),{F.QUICKJS_UPSTREAM[k] for k in ('sourceProjectionSha256','productionPatchSha256','rootManifestPatchSha256','resolverReceiptSha256','lockSha256')})
        for bad in ({**r,'workspacePath':'candidate-patches'},{**r,'sourceStatus':'PINNED_WORKSPACE_SOURCE'},{**r,'noticeCandidates':[{'name':'fabricated'}]}, {**r,'archiveSha256':'9'*64}):
            with self.assertRaises(ValueError):P.declared_material_key(bad,True)
        with self.assertRaises(ValueError):P.declared_material_key(r,False)
        with self.assertRaises(ValueError):P.patched_source_objects(r,src,['macro'],{**d,'disposition':'INDEPENDENTLY_REVIEWED_NOT_LINKED'})
        with self.assertRaises(ValueError):P.patched_source_objects(r,{'macro':{'sourceSha256':'9'*64}},['macro'],d)
    def test_same_byte_multiple_crypto_results_select_exact_invocation_only(self):
        p,_,_=candidate_pair();pin=p['producers']['linux'];subjects={'out/linux/nsh':'a'*64};
        def entry(run):return {'verificationResult':{'statement':{'predicateType':'https://slsa.dev/provenance/v1','subject':[{'name':n,'digest':{'sha256':h}} for n,h in subjects.items()],'predicate':{'runDetails':{'metadata':{'invocationId':f'https://github.com/{P.REPO}/actions/runs/{run}/attempts/1'}},'buildDefinition':{'externalParameters':{'workflow':{'path':P.WORKFLOW,'ref':P.REF,'repository':'https://github.com/'+P.REPO}},'resolvedDependencies':[{'uri':'git+https://github.com/'+P.REPO+'@'+P.REF,'digest':{'gitCommit':pin['recipe']}}],'internalParameters':{'github':{'runner_environment':'github-hosted'}}}}}}}
        a=entry(pin['run']);b=entry(pin['run']+1);res=P.verify_attestation(Path('not-read'),pin,subjects,runner=lambda *args,**k:P.pack([b,a]));self.assertEqual(P.parse(res),[a])
        for rows in ([b],[a,a]):
            with self.assertRaises(ValueError):P.verify_attestation(Path('not-read'),pin,subjects,runner=lambda *a,**k:P.pack(rows))
        bad=copy.deepcopy(a);bad['verificationResult']['statement']['predicate']['buildDefinition']['resolvedDependencies'][0]['digest']['gitCommit']='9'*40
        with self.assertRaises(ValueError):P.verify_attestation(Path('not-read'),pin,subjects,runner=lambda *a,**k:P.pack([bad,b]))
    @unittest.skipUnless(os.environ.get('RF_FORMAL_OLD_RELINK_ACTUAL'), 'optional retained prior actual old relinks, no new product/crypto')
    def test_actual_prior_three_relinks_exact_profile(self):
        p=Path(os.environ['RF_FORMAL_OLD_RELINK_ACTUAL']);r=json.loads((p/'run.json').read_bytes());j=json.loads((p/'job.json').read_bytes());a=json.loads((p/'artifact.json').read_bytes());d=json.loads((p/'material-observation.json').read_bytes());pin={'recipe':r['head_sha'],'tree':'921abc9f4d5f78ccf6742717efbf917a6b8edfae','run':r['id'],'job':j['id'],'artifactId':a['id'],'artifactName':a['name'],'subjects':{}};files={}
        for k in F.ANDROID_RELINK_SIDECARS:
            x=p/Path(k).name;pin['subjects'][k]=P.file_row(x.read_bytes());files[k]=x
        for target in d['targets']:
            n='evidence/'+target+'.relink-observation.json';row=json.loads(files[n].read_bytes());self.assertEqual(M.checked_same_root({'subjectFiles':files,'reportJson':d},target,pin,row['originalOutput']['sha256'],pin['subjects'][n]['sha256']),('PRE_FIRST_HELD',[]));self.assertTrue(M.checked_effective_probes(row['effectiveProbes'],True))
            bad=copy.deepcopy(row['effectiveProbes']);bad['effectiveAliasBindings'].pop()
            with self.assertRaises(ValueError):M.checked_effective_probes(bad,True)
if __name__=='__main__':unittest.main()
