"""Synthetic structure/negative tests; never execute an AAR, CLI or release."""
import copy,io,json,tempfile,types,unittest,zipfile
from pathlib import Path
import android_0111_cross_run_promotion as P

H='a'*64;B='b'*64;C='c'*64;D='d'*64;E='e'*64

def pair():
    a={**P.ANDROID_EXPECTED,'artifactId':999999,'zipBytes':100,'zipSha256':H,'productBytes':80,'productSha256':B,'reportSha256':C,'receiptSha256':D,'sdkSha256':E}
    return {'schema':1,'scope':'android-cli-cross-run-candidate-pair','upstream':P.UPSTREAM,'producers':{'android':a,'linux':P.LINUX},'fixture':{'recipe':'f'*40,'tree':'a'*40,'run':P.ANDROID_EXPECTED['run']+1,'job':123456,'receiptSha256':H,'logSha256':B,'logBytes':100}}

def raw(x):return P.pack(x)
def receipt_pair(p):return {k:p['fixture'][k] for k in ('recipe','tree','run','job')}

class CrossRunTests(unittest.TestCase):
    def test_exact_distinct_pair_no_missing_android_or_historical_fixture(self):
        p=pair();self.assertEqual(P.pair_claim(raw(p),P.sha(raw(p))),p)
        for mut in (lambda q:q['producers'].pop('android'),lambda q:q['producers']['android'].update(run=P.LINUX['run']),lambda q:q['producers']['linux'].update(reportSha256=H),lambda q:q['producers']['android'].update(recipe='a'*40),lambda q:q['fixture'].update(run=52678325049),lambda q:q['producers']['android'].pop('sdkSha256')):
            q=copy.deepcopy(p);mut(q)
            with self.assertRaises((ValueError,KeyError)):P.pair_claim(raw(q),P.sha(raw(q)))
        with self.assertRaises(ValueError):P.pair_claim(raw(p),H)
        q=json.dumps(p).encode()
        with self.assertRaises(ValueError):P.pair_claim(q,P.sha(q))
    def test_linux_job_success_not_overall_success_and_exact_android_success(self):
        for kind,pin in pair()['producers'].items():
            part='android' if kind=='android' else 'linux-cli';steps=['Gate exact reviewed identity and observer tests','Build existing exact producer with actual root-link observation','Attest actual candidate products and material report (not release)','Retain exact candidate and bounded public material observations']+(['Observe exact preinstalled Android SDK and prepare pinned Kotlin','Fetch immutable public workspace lock then prove three target graphs offline'] if kind=='android' else [])
            data={f'actions/artifacts/{pin["artifactId"]}':{'id':pin['artifactId'],'name':f'android-0111-material-observation-{part}-1','size_in_bytes':pin['zipBytes'],'digest':'sha256:'+pin['zipSha256'],'expired':False,'workflow_run':{'id':pin['run'],'head_sha':pin['recipe']}},f'actions/runs/{pin["run"]}':{'id':pin['run'],'head_sha':pin['recipe'],'head_branch':P.REF.removeprefix('refs/heads/'),'workflow_id':P.WORKFLOW_ID,'path':P.WORKFLOW,'event':'workflow_dispatch','run_attempt':1,'status':'completed','conclusion':'success' if kind=='android' else 'failure'},f'commits/{pin["recipe"]}':{'sha':pin['recipe'],'commit':{'tree':{'sha':pin['tree']}}},f'actions/jobs/{pin["job"]}':{'id':pin['job'],'run_id':pin['run'],'name':f'observe ({part})','status':'completed','conclusion':'success','steps':[{'name':s,'status':'completed','conclusion':'success'} for s in steps]}}
            self.assertTrue(P.online_identity(kind,pin,data.__getitem__))
            for key,k,v in ((f'actions/jobs/{pin["job"]}','conclusion','failure'),(f'actions/runs/{pin["run"]}', 'run_attempt',2),(f'actions/artifacts/{pin["artifactId"]}','expired',True)):
                bad=copy.deepcopy(data);bad[key][k]=v
                with self.assertRaises(ValueError):P.online_identity(kind,pin,bad.__getitem__)
    def test_actual_origin_exact_subjects_and_invocation(self):
        p=P.LINUX;subjects={'out/cli/nsh':p['productSha256'],'evidence/material-observation.json':p['reportSha256']};stmt={'predicateType':'https://slsa.dev/provenance/v1','subject':[{'name':n,'digest':{'sha256':h}} for n,h in subjects.items()],'predicate':{'runDetails':{'metadata':{'invocationId':f'https://github.com/{P.REPO}/actions/runs/{p["run"]}/attempts/1'}},'buildDefinition':{'externalParameters':{'workflow':{'path':P.WORKFLOW,'ref':P.REF,'repository':'https://github.com/'+P.REPO}}}}};calls=[]
        def check(ctx,code=0):
            def r(args,**kw):calls.append(args);return types.SimpleNamespace(returncode=code,stdout=raw(ctx))
            return P.verify_attestation(Path('fixture'),p,subjects,r)
        good=[{'verificationResult':{'statement':stmt}}];self.assertEqual(check(good),raw(good));self.assertIn('--deny-self-hosted-runners',calls[0]);self.assertEqual(calls[0][calls[0].index('--source-digest')+1],p['recipe']);self.assertEqual(calls[0][calls[0].index('--signer-digest')+1],p['recipe'])
        for change in (lambda s:s['subject'].pop(),lambda s:s['subject'][0]['digest'].update(sha256=H),lambda s:s['predicate']['runDetails']['metadata'].update(invocationId='wrong')):
            bad=copy.deepcopy(good);change(bad[0]['verificationResult']['statement'])
            with self.assertRaises(ValueError):check(bad)
        for v,code in (([],0),(good,1)):
            with self.assertRaises(ValueError):check(v,code)
    def test_actual_paired_fixture_proof_required(self):
        p=pair();a=p['producers']['android'];l=p['producers']['linux'];f=p['fixture'];ps=P.sha(raw(P.pair_producers(p)))
        receipt={'schema':1,'scope':'cross-run-neutral-generic-native-fixture-only','producerPairSha256':ps,'fixture':{**receipt_pair(p),'attempt':1,'result':'PASS'},'androidAarSha256':a['productSha256'],'linuxCliSha256':l['productSha256'],'hostGuestApkSha256':E,'observedOrderedCases':P.CASES,'instrumentationReturnCode':0,'instrumentationCodes':[-1],'unknownCaseCount':0,'retiredAStaleTerms':[],'sdk':{'emulator':'37.3.10','image':'android-35;google_apis;x86_64 rev9','licenseSha1':'efa68a6b3c661d18699d5c026771d5911cdc2f83','restored':True},'teardown':{'forcedKillCount':0,'groups':2,'ownerExit':[-15,0],'portsEmpty':True}}
        markers=[('PAIR_INPUTS_OBSERVED ',{'producerPairSha256':ps,'androidAarSha256':a['productSha256'],'linuxCliSha256':l['productSha256'],'androidArtifactId':a['artifactId'],'linuxArtifactId':l['artifactId']}),('OWNER ',{'stage':'apk_installed_identity','base_apk_only':True,'sha256':E,'package_exact':True,'user0_uid':True}),('OWNER ',{'stage':'instrumentation','fixture_kind':'PASS','known_observed_cases':P.CASES,'returncode':0,'instrumentation_codes':[-1],'unknown_case_count':0,'retired_a_stale_terms':[]})]
        log=b''.join(n.encode()+raw(v) for n,v in markers)+b'EXACT_SDK_LICENSE_RESTORED\n'+('Native nested fixture exact markers observed (pre-drain): '+', '.join(P.CASES)+'\n').encode()+b'OWNER '+raw({'stage':'teardown','state':'PASS','forced_kill_count':0,'groups':2,'ports_empty':True,'owner_exit':[-15,0]})
        f.update(receiptSha256=P.sha(raw(receipt)),logSha256=P.sha(log),logBytes=len(log))
        data={f'actions/runs/{f["run"]}':{'id':f['run'],'head_sha':f['recipe'],'head_branch':P.FIXTURE_REF.removeprefix('refs/heads/'),'workflow_id':P.FIXTURE_WORKFLOW_ID,'path':P.FIXTURE_WORKFLOW,'event':'workflow_dispatch','run_attempt':1,'status':'completed','conclusion':'success'},f'actions/jobs/{f["job"]}':{'id':f['job'],'run_id':f['run'],'name':'neutral','status':'completed','conclusion':'success','steps':[{'name':'Execute exact neutral APK native acceptance','status':'completed','conclusion':'success'}]},f'commits/{f["recipe"]}':{'sha':f['recipe'],'commit':{'tree':{'sha':f['tree']}}}}
        self.assertEqual(P.verify_fixture(p,raw(receipt),log,data.__getitem__,lambda _:log),receipt)
        for mut in (lambda r:r.update(linuxCliSha256=P.G.PINS['cli/nsh']),lambda r:r['teardown'].update(forcedKillCount=1),lambda r:r.update(observedOrderedCases=P.CASES[:-1])):
            bad=copy.deepcopy(receipt);mut(bad);q=copy.deepcopy(p);q['fixture']['receiptSha256']=P.sha(raw(bad))
            with self.assertRaises(ValueError):P.verify_fixture(q,raw(bad),log,data.__getitem__,lambda _:log)
        with self.assertRaises(ValueError):P.verify_fixture(p,raw(receipt),log,data.__getitem__,lambda _:b'not actual')
        badlog=log.replace(b'"forced_kill_count":0',b'"forced_kill_count":1');q=copy.deepcopy(p);q['fixture'].update(logSha256=P.sha(badlog),logBytes=len(badlog))
        with self.assertRaises(ValueError):P.verify_fixture(q,raw(receipt),badlog,data.__getitem__,lambda _:badlog)
    def review_fixture(self):
        p=pair();mid='crate:synthetic@1';src=[{'id':mid,'sourceSha256':H}];files={'source-inventory.json':raw(src),'graph.json':raw({target:[mid] for target in P.G.TARGETS}),'bom.json':raw([{'id':mid,'sourceSha256':H,'licenseId':'MIT'}]),'notice-manifest.json':raw([{'id':mid,'noticeSha256':B}]),'redistribution-review.json':raw([{'id':mid,'licenseId':'MIT','redistributionAllowed':True,'proofSha256':C}]),'rebuild.md':b'Synthetic fixture instructions '*10}
        artifacts={};link={};relink={}
        for kind,arches in P.ARCHES.items():
            targets={};products={}
            for old,new in arches.items():
                products[old]=D;targets[old]={'declaredNormalBuildGraph':[{'package':'synthetic','version':'1','source':'registry+public','sourceStatus':'REGISTRY_ARCHIVE_HASH_MATCH','archiveSha256':H,'noticeCandidates':[{'status':'SOURCE_BYTES_MATCH','sha256':B}]}],'linkedMaterialObservations':{'files':[{'identity':'cargo/x.a','sha256':E}],'unresolvedTokenSha256':[H]},'retainedPublicMap':{'rawMapSha256':B,'redactedLineSha256':[C,C]}}
                link[new]={'reportSha256':p['producers'][kind]['reportSha256'],'rawMapSha256':B,'declaredPackages':{'synthetic@1:registry+public':{'disposition':'SELECTED_MATERIAL','materialId':mid,'proofSha256':C,'observedNoticeSha256':[B]}},'linkedFiles':{'cargo/x.a':{'observedSha256':E,'materialId':mid,'proofSha256':C}},'unresolvedTokens':{H:{'disposition':'ATTRIBUTED_MATERIAL','materialId':mid,'proofSha256':C}},'redactedLines':{C:{'disposition':'INDEPENDENTLY_REVIEWED_NONMATERIAL','materialId':None,'proofSha256':C,'count':2}},'additionalMaterials':{}}
                relink[new]={'result':'PASS','originalSha256':D,'rebuiltOrRelinkedSha256':E,'proofSha256':C}
            artifacts[kind]={'reportJson':{'targets':targets},'targetProduct':products}
        files.update({'link-reconciliation.json':raw(link),'relink-receipt.json':raw(relink)})
        return p,artifacts,files
    def review(self,p,files):return raw({'schema':1,'scope':'android-cli-cross-run-candidate-material-review','pairSha256':P.sha(raw(p)),'evidenceSha256':{k:P.sha(v) for k,v in files.items()},**{k:'GO' for k in ('independentReview','rightsReview','linkedClosureReview','correspondingSourceReview','relinkReview')}})
    def test_complete_material_coverage_only_with_independent_review_and_actual_objects(self):
        p,a,files=self.review_fixture();r=self.review(p,files);out=P.material_review(r,P.sha(r),p,a,files,lambda expected:expected);self.assertEqual(out['materials'],1);self.assertEqual(out['objects'],{H,B,C})
        with self.assertRaises(ValueError):P.material_review(r,P.sha(r),p,a,files,lambda _:set())
        q=json.loads(r);q['rightsReview']='HOLD';q=raw(q)
        with self.assertRaises(ValueError):P.material_review(q,P.sha(q),p,a,files,lambda expected:expected)
        partial={k:v for k,v in files.items() if k!='relink-receipt.json'};r2=self.review(p,partial)
        with self.assertRaises(ValueError):P.material_review(r2,P.sha(r2),p,a,partial,lambda expected:expected)
    def test_resealed_omitted_observation_redaction_rights_notice_and_relink_fail(self):
        p,a,files=self.review_fixture();target='android:arm64-v8a'
        cases=[('link-reconciliation.json',lambda d:d[target]['linkedFiles'].clear()),('link-reconciliation.json',lambda d:d[target]['unresolvedTokens'].clear()),('link-reconciliation.json',lambda d:d[target]['redactedLines'][C].update(count=1)),('link-reconciliation.json',lambda d:d[target]['declaredPackages'].clear()),('link-reconciliation.json',lambda d:d[target]['declaredPackages']['synthetic@1:registry+public'].update(observedNoticeSha256=[])),('redistribution-review.json',lambda d:d[0].update(redistributionAllowed=False)),('relink-receipt.json',lambda d:d[target].update(result='NOT_RUN')),('relink-receipt.json',lambda d:d[target].update(originalSha256=H)),('bom.json',lambda d:d[0].update(licenseId='NOASSERTION'))]
        for name,mut in cases:
            with self.subTest(name=name):
                d=json.loads(files[name]);mut(d);bad={**files,name:raw(d)};r=self.review(p,bad)
                with self.assertRaises(ValueError):P.material_review(r,P.sha(r),p,a,bad,lambda expected:expected)
    def test_deterministic_package_zip_and_content_addressed_object(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);data=b'synthetic';h=P.sha(data);p=root/'x';p.write_bytes(data);members={'nsh':p,'materials/'+h:p}
            P.deterministic_zip(root/'a.zip',members);P.deterministic_zip(root/'b.zip',members);self.assertEqual((root/'a.zip').read_bytes(),(root/'b.zip').read_bytes())
            p.write_bytes(b'tampered')
            with self.assertRaises(ValueError):P.deterministic_zip(root/'c.zip',members)
    def test_synthetic_candidate_assembly_never_authorizes_publication(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);p=pair();p=copy.deepcopy(p)
            aa=root/'aa';ll=root/'ll';ar=root/'ar';lr=root/'lr';am=root/'am';lm=root/'lm'
            for x in (aa,ll,ar,lr,am,lm):x.write_bytes(x.name.encode())
            p['producers']['android'].update(productSha256=P.sha_file(aa),reportSha256=P.sha_file(ar),receiptSha256=P.sha(b'android receipt'),sdkSha256=P.sha(b'synthetic sdk'));p['producers']['linux'].update(productSha256=P.sha_file(ll),reportSha256=P.sha_file(lr),receiptSha256=P.sha(b'linux receipt'))
            mats=root/'materials';mats.mkdir();b=b'synthetic object';h=P.sha(b);(mats/h).write_bytes(b)
            a={'product':aa,'report':ar,'maps':{'android-am.map.gz':am},'reportJson':{'targets':{'am':{'retainedPublicMap':{'gzipSha256':P.sha_file(am)}}}},'sdk':b'synthetic sdk','receipt':b'android receipt','license':b'license'}
            l={'product':ll,'report':lr,'maps':{'linux-lm.map.gz':lm},'reportJson':{'targets':{'lm':{'retainedPublicMap':{'gzipSha256':P.sha_file(lm)}}}},'sdk':None,'receipt':b'linux receipt','license':b'license'}
            args=(p,b'independent review',b'fixture receipt',{'rebuild.md':b'notes'},mats,{h},{'android':a,'linux':l},{'linux-attestation.json':b'proof'})
            m=P.assemble(root/'out',*args);P.assemble(root/'again',*args)
            self.assertFalse(m['formalReleaseAuthorized']);self.assertFalse(m['publishAuthorized']);self.assertFalse(m['consumerDefaultAuthorized']);self.assertEqual(m['producerPair'],P.pair_producers(p))
            names={'nsh-android-0.11.1-r1.aar','nsh-linux-x64-0.11.1-r1.zip','nsh-android-cli-0.11.1-r1-evidence.zip','candidate-manifest.json','SHA256SUMS'};self.assertEqual({x.name for x in (root/'out').iterdir()},names)
            for n in names:self.assertEqual((root/'out'/n).read_bytes(),(root/'again'/n).read_bytes())
            for row in (root/'out/SHA256SUMS').read_text().splitlines():
                digest,name=row.split('  ',1);self.assertEqual(P.sha_file(root/'out'/name),digest)
            with self.assertRaises(ValueError):P.assemble(root/'out',*args)

    def test_wrapper_rejects_zip_escape_duplicate_or_symlink(self):
        for names in (['../outside'],['safe','SAFE'],['a//b']):
            f=io.BytesIO()
            with zipfile.ZipFile(f,'w') as z:
                for n in names:z.writestr(n,b'x')
            with self.assertRaises(ValueError):P.zip_rows(f.getvalue())

if __name__=='__main__':unittest.main()
