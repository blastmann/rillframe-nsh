"""Synthetic structure/negative tests; never execute an AAR, CLI or release."""
import copy,io,json,sys,tempfile,types,unittest,zipfile
from pathlib import Path
import android_0111_cross_run_promotion as P

H='a'*64;B='b'*64;C='c'*64;D='d'*64;E='e'*64

def pair():
    a=copy.deepcopy(P.ANDROID_EXPECTED)
    return {'schema':1,'scope':'android-cli-cross-run-candidate-pair','upstream':P.UPSTREAM,'producers':{'android':a,'linux':P.LINUX},'fixture':{'recipe':'f'*40,'tree':'a'*40,'run':P.ANDROID_EXPECTED['run']+1,'job':123456,'receiptSha256':H,'logSha256':B,'logBytes':100}}

def raw(x):return P.pack(x)
def receipt_pair(p):return {k:p['fixture'][k] for k in ('recipe','tree','run','job')}

class CrossRunTests(unittest.TestCase):
    def test_exact_distinct_pair_no_missing_android_or_historical_fixture(self):
        p=pair();self.assertEqual(P.pair_claim(raw(p),P.sha(raw(p))),p)
        for mut in (lambda q:q['producers'].pop('android'),lambda q:q['producers']['android'].update(run=P.LINUX['run']),lambda q:q['producers']['linux'].update(reportSha256=H),lambda q:q['producers']['android'].update(recipe='a'*40),lambda q:q['fixture'].update(run=52678325049),lambda q:q['producers']['android'].pop('sdkSha256'),lambda q:q['producers']['android'].update(artifactId=999999),lambda q:q['producers']['android'].update(productSha256=B),lambda q:q['producers']['android'].update(reportSha256=C),lambda q:q['producers']['android'].update(sdkSha256=E)):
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
            def r(args,**kw):
                calls.append(args)
                if code:raise ValueError('synthetic nonpass')
                return raw(ctx)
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
        prefix=lambda step,body:b'neutral\t'+step.encode()+b'\t2026-12-30T03:42:12.1633035Z '+body.rstrip(b'\n')+b'\n'
        owner=lambda stage,state,**kw:prefix(P.NATIVE_STEP,b'OWNER '+raw({'stage':stage,'state':state,**kw}))
        io_ok={'returncode':0,'stdout':{'bytes':100,'sample_sha256':H},'stderr':{'bytes':0,'sample_sha256':P.sha(b'')}}
        pair_marker={'producerPairSha256':ps,'androidAarSha256':a['productSha256'],'linuxCliSha256':l['productSha256'],'androidArtifactId':a['artifactId'],'linuxArtifactId':l['artifactId']}
        log=prefix(P.PAIR_STEP,b'PAIR_INPUTS_OBSERVED '+raw(pair_marker))+prefix(P.SDK_STEP,b'EXACT_SDK_LICENSE_RESTORED')
        stage='apk_installed_identity';log+=owner(stage,'START')+b''.join(owner(stage,'OBSERVE',check=c,**io_ok) for c in ('package_uid','base_apk_path','guest_sha256'))+owner(stage,'OBSERVE',base_apk_only=True,sha256=E,package_exact=True,user0_uid=True)+owner(stage,'PASS')
        stage='instrumentation';log+=owner(stage,'START')+owner(stage,'OBSERVE',fixture_kind='PASS',known_observed_cases=P.CASES,instrumentation_codes=[-1],unknown_case_count=0,retired_a_stale_terms=[],content_denial_terms={},failure_code='UNKNOWN_OR_ABSENT',instrumentation_code_count=1,known_labels=[],ordered_prefix=True,raw_result_stream_count=1,status_line_count=0,**io_ok)+prefix(P.NATIVE_STEP,P.PRE_DRAIN.encode())+owner(stage,'PASS')
        stage='teardown';log+=owner(stage,'START')+owner(stage,'OBSERVE',console_stop='sent',**io_ok)+owner(stage,'OBSERVE',console_stop='leader_exited',returncode=0)+b''.join(owner(stage,'OBSERVE',log=kind,summary={'bytes':100,'labels':[],'sample_sha256':H}) for kind in ('adb','emulator'))+owner(stage,'OBSERVE',adopted_exit_codes=[0],adopted_previously_tracked=0,forced_kill_count=0,group_kinds=[{},{}],group_members=[{},{}],own_children_absent=True,owner_exit=[-15,0],ports={},process_groups=['absent','absent'],reaped_direct_adopted=1,reaped_exit_codes=[0,0],reaped_owned_descendants=2,unscoped_adopted={},unscoped_kinds={})+owner(stage,'PASS',forced_kill_count=0,groups=2,ports_empty=True,owner_exit=[-15,0])+prefix(P.NATIVE_STEP,P.FINAL_DRAIN.encode())
        f.update(receiptSha256=P.sha(raw(receipt)),logSha256=P.sha(log),logBytes=len(log))
        data={f'actions/runs/{f["run"]}':{'id':f['run'],'head_sha':f['recipe'],'head_branch':P.FIXTURE_REF.removeprefix('refs/heads/'),'workflow_id':P.FIXTURE_WORKFLOW_ID,'path':P.FIXTURE_WORKFLOW,'event':'workflow_dispatch','run_attempt':1,'status':'completed','conclusion':'success'},f'actions/jobs/{f["job"]}':{'id':f['job'],'run_id':f['run'],'name':'neutral','status':'completed','conclusion':'success','steps':[{'name':step,'status':'completed','conclusion':'success'} for step in (P.PAIR_STEP,P.SDK_STEP,P.NATIVE_STEP)]},f'commits/{f["recipe"]}':{'sha':f['recipe'],'commit':{'tree':{'sha':f['tree']}}}}
        for step in data[f'actions/jobs/{f["job"]}']['steps']:
            step.update(started_at='2026-12-30T03:42:12Z',completed_at='2026-12-30T03:42:12Z')
        def raw_job(log):return b'\n'.join(x.split(b'\t',2)[2] for x in log.splitlines())+b'\n'
        def transport(log):return lambda run,job:(log,raw_job(log))
        self.assertEqual(P.verify_fixture(p,raw(receipt),log,data.__getitem__,transport(log)),receipt)
        for badraw in (raw_job(log).replace(b'PAIR_INPUTS_OBSERVED ',b'WRONG_PAIR ',1),raw_job(log)+raw_job(log),raw_job(log).replace(b'03:42:12.1633035Z',b'03:42:13.1633035Z'),raw_job(log).replace(b'"forced_kill_count":0',b'"forced_kill_count":1'),raw_job(log)+b'2026-12-30T03:42:12Z OWNER {"stage":"teardown","state":"FAIL"}\n'):
            with self.assertRaises(ValueError):P.verify_fixture(p,raw(receipt),log,data.__getitem__,lambda run,job:(log,badraw))
        badmeta=copy.deepcopy(data);badmeta[f'actions/jobs/{f["job"]}']['steps'][-1]['completed_at']='2026-12-30T03:42:11Z'
        with self.assertRaises(ValueError):P.verify_fixture(p,raw(receipt),log,badmeta.__getitem__,transport(log))
        for mut in (lambda r:r.update(linuxCliSha256=P.G.PINS['cli/nsh']),lambda r:r['teardown'].update(forcedKillCount=1),lambda r:r.update(observedOrderedCases=P.CASES[:-1])):
            bad=copy.deepcopy(receipt);mut(bad);q=copy.deepcopy(p);q['fixture']['receiptSha256']=P.sha(raw(bad))
            with self.assertRaises(ValueError):P.verify_fixture(q,raw(bad),log,data.__getitem__,transport(log))
        with self.assertRaises(ValueError):P.verify_fixture(p,raw(receipt),log,data.__getitem__,lambda run,job:(b'not actual',raw_job(log)))
        badlog=log.replace(b'"forced_kill_count":0',b'"forced_kill_count":1');q=copy.deepcopy(p);q['fixture'].update(logSha256=P.sha(badlog),logBytes=len(badlog))
        with self.assertRaises(ValueError):P.verify_fixture(q,raw(receipt),badlog,data.__getitem__,transport(badlog))
        # Reseal into exact live log mock, including contradictory late FAIL,
        # repeated PASS, late pre-drain, duplicate installed/SDK rows and reordering.
        for badlog in (log+owner('teardown','FAIL',forced_kill_count=1),log+owner('instrumentation','FAIL'),log+owner('apk_installed_identity','FAIL'),log+owner('teardown','PASS',forced_kill_count=0,groups=2,ports_empty=True,owner_exit=[-15,0]),log+prefix(P.NATIVE_STEP,P.PRE_DRAIN.encode()),log+owner('apk_installed_identity','OBSERVE',base_apk_only=False),log+prefix(P.SDK_STEP,b'EXACT_SDK_LICENSE_RESTORED'),log.replace(prefix(P.NATIVE_STEP,P.PRE_DRAIN.encode()),b'')+prefix(P.NATIVE_STEP,P.PRE_DRAIN.encode()),log.replace(b'"own_children_absent":true',b'"own_children_absent":false'),log.replace(b'"ordered_prefix":true',b'"ordered_prefix":false')):
            q=copy.deepcopy(p);q['fixture'].update(logSha256=P.sha(badlog),logBytes=len(badlog))
            with self.assertRaises(ValueError):P.verify_fixture(q,raw(receipt),badlog,data.__getitem__,transport(badlog))
        # Actual step stdout only: source test and command text cannot count as
        # real markers, and do not contradict actual native terminal rows.
        safe=prefix('Gate exact reviewed identity and source tests',b'OWNER {"stage":"teardown","state":"FAIL"}')+prefix(P.NATIVE_STEP,b'\x1b[36mprint("OWNER {}")\x1b[0m')+log
        q=copy.deepcopy(p);q['fixture'].update(logSha256=P.sha(safe),logBytes=len(safe))
        self.assertEqual(P.verify_fixture(q,raw(receipt),safe,data.__getitem__,transport(safe)),receipt)
        calls=[]
        def runner(args,**kw):calls.append((args,kw));return log if len(calls)==1 else raw_job(log)
        self.assertEqual(P.fixture_log_transport(f['run'],f['job'],runner),(log,raw_job(log)))
        self.assertEqual(calls[0][0],['gh','run','view',str(f['run']),'--repo',P.REPO,'--job',str(f['job']),'--log'])
        self.assertEqual(calls[1][0],['gh','api','--allow-escape-sequences',f'repos/{P.REPO}/actions/jobs/{f["job"]}/logs'])
    def test_live_output_bounded_at_retrieval(self):
        self.assertEqual(P.bounded_output([sys.executable,'-B','-c','print("ok")'],limit=16,timeout=2).strip(),b'ok')
        for code,limit,timeout in [('print("x"*1000)',16,2),('import time;time.sleep(2)',16,0.05),('raise SystemExit(3)',16,2)]:
            with self.assertRaises(ValueError):P.bounded_output([sys.executable,'-B','-c',code],limit=limit,timeout=timeout)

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
