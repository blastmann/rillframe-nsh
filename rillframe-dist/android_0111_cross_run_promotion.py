#!/usr/bin/env python3
"""Validate and assemble the independent Android/Linux candidate; never publish or switch defaults."""
from pathlib import Path, PurePosixPath
import argparse, collections, gzip, hashlib, io, json, re, stat, struct, subprocess, sys, tempfile, threading, zipfile
import android_0111_release_gate as G
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'candidate'))
from android_aar import verify_aar

REPO=G.REPO;REF='refs/heads/dot/android-0111-release-graph';WORKFLOW='.github/workflows/rillframe-promote.yml';WORKFLOW_ID=454414093
FIXTURE_REF='refs/heads/codex/nsh-0111-generic-nested-view';FIXTURE_WORKFLOW='.github/workflows/rillframe-packages.yml';FIXTURE_WORKFLOW_ID=454412015
UPSTREAM={'repository':'longbridge/nsh','version':'0.11.1','commit':G.UPSTREAM,'tree':G.UPSTREAM_TREE,'lockSha256':G.LOCK}
LINUX={'recipe':'a8708e3f7b80828ce47088cfa4ae22cdd36d7655','tree':'b1e9eb9c55048bba2e047221cee32d71e9038824','run':52683704954,'job':163043677955,'artifactId':18214056730,'zipBytes':59834673,'zipSha256':'b7aea55a629eb02780e42c47692428f1112161246fb10678d99d8839d7f8a05d','productBytes':146509416,'productSha256':'4b5c9bdda72f86cabb871f3286adf5a297509d4fad04df37e4a6c3f4b610e94b','reportSha256':'3c274b2c05df8600eff0d1a4820b9ff068a0488114756b894952006786389d21','receiptSha256':'fb9c497cb35cde508c29d8a620447d24509c787b2f6ea900ea75ea1148060287'}
# Exact actual independently verified candidate; no release authorization.
ANDROID_EXPECTED={'recipe': 'c82c705014925c179fb7ca4e3e4d74ff9ffbdcb4', 'tree': 'a61475dc5470b32ef222e96a9497c30fccdf663b', 'run': 52696722530, 'job': 163086189250, 'artifactId': 18220410299, 'zipBytes': 93186141, 'zipSha256': 'da6180411a1f91ce95939ecce3a0c0dab97942ca84650a2ab9f6a755544e7e67', 'productBytes': 75720321, 'productSha256': '609f66dfddc033f270c8932b04cdcd69ca7aa11e82350a681db31037084582f8', 'reportSha256': '3fdd88828926b69100b93aad7629716a70cc7c3a590362b96126f4131d059991', 'receiptSha256': '790bb5dab03d520e79b93eb1363581681f7ac489a8e4636178f7bf980b526196', 'sdkSha256': 'dbdbf08feabd062376b377a5545024296238c508ed8a58a0782ed8b68f644ca8'}
ARCHES={'android':{'aarch64-linux-android':'android:arm64-v8a','armv7-linux-androideabi':'android:armeabi-v7a','x86_64-linux-android':'android:x86_64'},'linux':{'x86_64-unknown-linux-gnu':'linux-cli:x86_64'}}
CASES=['progressive_load_progress','nested_resize_parent_focus_back_key_window_local_session','retire_A_fresh_B','intersection_empty_ceiling_old_path','pending_prepare_replaced','progressive_gate_refuses_4_modes','component_destroy_parent_survives']
PATCHES={'mixed.patch':'8f3084d695b7dd37734713b3dfd26f3bbc2f546e5e684155e065850b363c3116','video.patch':'c009625c99aa50c580d33c34b00e2d74e81c243e32f55a5d93d0f82ec1f639c0'}
REVIEW_FILES=G.EVIDENCE|{'link-reconciliation.json','redistribution-review.json','relink-receipt.json'}
need=G.need;sha=G.digest;hex64=G.full_digest

def pack(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()+b'\n'
def parse(raw):return json.loads(raw,object_pairs_hook=G.unique_pairs,parse_constant=lambda x:(_ for _ in ()).throw(ValueError('nonfinite JSON')))
def shape(x,names):need(type(x) is dict and set(x)==set(names.split()),'unexpected exact document shape')
def positive(x):return type(x) is int and x>0
def hex40(x):return type(x) is str and re.fullmatch('[0-9a-f]{40}',x) is not None

def pair_producers(pair):return {'upstream':pair['upstream'],'producers':pair['producers']}

def pair_claim(raw,expected):
    need(hex64(expected) and sha(raw)==expected,'exact independently reviewed pair digest required')
    p=parse(raw);need(raw==pack(p),'canonical pair bytes required');shape(p,'schema scope upstream producers fixture')
    need(type(p['schema']) is int and p['schema']==1 and p['scope']=='android-cli-cross-run-candidate-pair' and p['upstream']==UPSTREAM,'pair scope or source differs')
    shape(p['producers'],'android linux');l=p['producers']['linux'];a=p['producers']['android']
    need(pack(l)==pack(LINUX),'exact successful Linux evidence required')
    shape(a,'recipe tree run job artifactId zipBytes zipSha256 productBytes productSha256 reportSha256 receiptSha256 sdkSha256')
    need(pack(a)==pack(ANDROID_EXPECTED) and all(type(a[k]) is type(v) for k,v in ANDROID_EXPECTED.items()) and all(positive(a[k]) for k in ('artifactId','zipBytes','productBytes')) and a['zipBytes']<=512<<20 and a['productBytes']<=256<<20 and all(hex64(a[k]) for k in ('zipSha256','productSha256','reportSha256','receiptSha256','sdkSha256')),'Android exact candidate artifact approval required')
    need(a['run']!=l['run'] and a['recipe']!=l['recipe'] and a['artifactId']!=l['artifactId'],'cross-run identities cannot alias')
    f=p['fixture'];shape(f,'recipe tree run job receiptSha256 logSha256 logBytes')
    need(hex40(f['recipe']) and hex40(f['tree']) and f['recipe'] not in (a['recipe'],l['recipe']) and positive(f['run']) and f['run']>max(a['run'],l['run']) and positive(f['job']) and f['job'] not in (a['job'],l['job']) and hex64(f['receiptSha256']) and hex64(f['logSha256']) and 0<f['logBytes']<=8<<20 and type(f['logBytes']) is int,'new exact paired fixture proof required')
    return p


def job_step(job,name):
    rows=[x for x in job.get('steps',[]) if x.get('name')==name]
    need(len(rows)==1 and rows[0].get('status')=='completed' and rows[0].get('conclusion')=='success','required actual producer step incomplete')


def online_identity(kind,p,api):
    artifact=api(f'actions/artifacts/{p["artifactId"]}');run=api(f'actions/runs/{p["run"]}');job=api(f'actions/jobs/{p["job"]}');commit=api(f'commits/{p["recipe"]}')
    part='android' if kind=='android' else 'linux-cli'
    need((artifact.get('id'),artifact.get('name'),artifact.get('size_in_bytes'),artifact.get('digest'),artifact.get('expired'))==(p['artifactId'],f'android-0111-material-observation-{part}-1',p['zipBytes'],'sha256:'+p['zipSha256'],False) and artifact.get('workflow_run',{}).get('id')==p['run'] and artifact['workflow_run'].get('head_sha')==p['recipe'],'actual artifact metadata differs')
    need((run.get('id'),run.get('head_sha'),run.get('head_branch'),run.get('workflow_id'),run.get('path'),run.get('event'),run.get('run_attempt'),run.get('status'),run.get('conclusion'))==(p['run'],p['recipe'],REF.removeprefix('refs/heads/'),WORKFLOW_ID,WORKFLOW,'workflow_dispatch',1,'completed','success' if kind=='android' else 'failure'),'actual producer run differs')
    need(commit.get('sha')==p['recipe'] and commit.get('commit',{}).get('tree',{}).get('sha')==p['tree'],'actual producer tree differs')
    need((job.get('id'),job.get('run_id'),job.get('name'),job.get('status'),job.get('conclusion'))==(p['job'],p['run'],f'observe ({part})','completed','success'),'exact material job did not succeed')
    for step in ('Gate exact reviewed identity and observer tests','Build existing exact producer with actual root-link observation','Attest actual candidate products and material report (not release)','Retain exact candidate and bounded public material observations'):job_step(job,step)
    if kind=='android':
        job_step(job,'Observe exact preinstalled Android SDK and prepare pinned Kotlin');job_step(job,'Fetch immutable public workspace lock then prove three target graphs offline')
    return True


def file_row(raw):return {'bytes':len(raw),'sha256':sha(raw)}

def zip_rows(raw,cap=768<<20):
    z=zipfile.ZipFile(io.BytesIO(raw));rows={};fold=set();total=0
    try:
        for i in z.infolist():
            n=i.filename;pp=PurePosixPath(n);mode=stat.S_IFMT(i.external_attr>>16)
            need(n==i.orig_filename and not i.is_dir() and mode in (0,stat.S_IFREG) and not pp.is_absolute() and n==pp.as_posix() and '..' not in pp.parts and '\\' not in n and re.fullmatch('[A-Za-z0-9_.+/-]+',n) and n.casefold() not in fold and i.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED) and not i.flag_bits&1 and 0<=i.file_size<=256<<20,'unsafe material wrapper member')
            fold.add(n.casefold());total+=i.file_size;need(total<=cap and len(rows)<12000,'material wrapper cap');rows[n]=i
        return z,rows
    except Exception:z.close();raise


def verify_map(z,n,report):
    gz=z.read(n);need(file_row(gz)=={'bytes':report['gzipBytes'],'sha256':report['gzipSha256']},'exported map gzip differs')
    with gzip.GzipFile(fileobj=io.BytesIO(gz)) as f:exported=f.read((256<<20)+1)
    need(0<len(exported)<=256<<20 and file_row(exported)=={'bytes':report['exportedMapBytes'],'sha256':report['exportedMapSha256']},'exported map differs')
    redacted=[x.decode() for x in re.findall(rb'^REDACTED_UNREVIEWED_PATH_LINE_SHA256 ([0-9a-f]{64})$',exported,re.M)]
    need(redacted==report['redactedLineSha256'] and len(redacted)==report['redactedLineCount'] and report['rawMapExported'] is (not redacted) and hex64(report['rawMapSha256']) and positive(report['rawMapBytes']),'raw map/redaction binding differs')
    if not redacted:need(report['rawMapSha256']==report['exportedMapSha256'] and report['rawMapBytes']==len(exported),'unredacted map identity differs')


def receipt_common(info,p):
    need((info.get('repository'),info.get('tag'),info.get('commit'),info.get('tree'),info.get('cargoLockSha256'),info.get('recipe'),info.get('run'),info.get('attempt'),info.get('candidateOnly'),info.get('licenseSha256'))==('longbridge/nsh','v0.11.1',G.UPSTREAM,G.UPSTREAM_TREE,G.LOCK,p['recipe'],str(p['run']),'1',True,G.LICENSE),'producer receipt exact source/recipe differs')


def artifact_bytes(kind,raw,p,temp):
    need(file_row(raw)=={'bytes':p['zipBytes'],'sha256':p['zipSha256']},'actual material wrapper digest differs')
    z,rows=zip_rows(raw);part='android' if kind=='android' else 'cli';product_name=f'out/{part}/'+('nsh.aar' if kind=='android' else 'nsh');receipt_name=f'out/{part}/'+('candidate.json' if kind=='android' else 'receipt.json');report_name='evidence/material-observation.json'
    with z:
        product=z.read(product_name);receipt=z.read(receipt_name);report=z.read(report_name);license=z.read(f'out/{part}/LICENSE-APACHE')
        need(file_row(product)=={'bytes':p['productBytes'],'sha256':p['productSha256']} and sha(receipt)==p['receiptSha256'] and sha(report)==p['reportSha256'] and sha(license)==G.LICENSE,'material member identity differs')
        info=parse(receipt);receipt_common(info,p);d=parse(report)
        need(d.get('scope')=='ACTUAL_MAP_AND_DECLARED_GRAPH_OBSERVATION_NOT_LINKED_BOM' and d.get('source')==G.UPSTREAM and d.get('tree')==G.UPSTREAM_TREE and d.get('cargoLockSha256')==G.LOCK and d.get('productSha256')==p['productSha256'] and d.get('part')==('android' if kind=='android' else 'linux-cli') and d.get('releaseAuthorized') is False and d.get('rightsStatus')=='NOT_REVIEWED' and set(d['targets'])==set(ARCHES[kind]),'material report scope differs')
        expected={product_name,receipt_name,f'out/{part}/LICENSE-APACHE',report_name,'evidence/product-name.txt','evidence/subject-checksums.txt'}
        subjects={product_name:p['productSha256'],report_name:p['reportSha256']};target_product={}
        if kind=='android':
            sdk_name='evidence/preinstalled-sdk.json';sdk=z.read(sdk_name);need(sha(sdk)==p['sdkSha256'],'exact SDK observation differs');sd=parse(sdk);need(sd.get('sdkInstall') is False and sd.get('licenseAcceptedByWorkflow') is False and sd.get('releaseAuthorized') is False and {(x['package'],x['revision']) for x in sd['sdkPackages']}=={('platforms;android-35','2'),('build-tools;35.0.0','35.0.0'),('ndk;30.0.16248370','30.0.16248370')},'SDK scope differs');expected.add(sdk_name);subjects[sdk_name]=p['sdkSha256']
            need(info.get('aarSha256')==p['productSha256'] and info.get('minSdk')==28 and info.get('abis')==['arm64-v8a','armeabi-v7a','x86_64'] and info.get('externalKotlinStdlib')=={'version':'2.1.20','sha256':G.KOTLIN} and info.get('patchesSha256')==PATCHES and 'packaged-lifecycle-jvm' in info.get('checks',[]) and 'com/longbridge/nsh/ViewLifetime.class' in info.get('classes',[]),'Android bridge/patch contract differs')
            aar=temp/'android.aar';aar.write_bytes(product);need(verify_aar(aar)==info['membersSha256'],'actual AAR member/ABI inventory differs')
            target_product={t:info['membersSha256']['jni/'+abi.split(':')[1]+'/libnsh.so'] for t,abi in ARCHES[kind].items()}
        else:
            need(info.get('cliSha256')==p['productSha256'] and info.get('target')=='linux' and info.get('cliVersion')=='nsh 0.11.1 (9b9260c)' and len(product)>64 and product[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<H',product,18)[0]==62,'exact Linux executable contract differs');target_product={next(iter(ARCHES[kind])):p['productSha256']}
        need(z.read('evidence/product-name.txt')==(product_name+'\n').encode(),'product path receipt differs')
        sums=z.read('evidence/subject-checksums.txt').decode('ascii').splitlines();need(len(sums)==len(subjects) and set(sums)=={h+'  '+n for n,h in subjects.items()},'attestation subjects differ')
        notice_ids=set();maps={}
        for target,t in d['targets'].items():
            b=t['binaryBinding'];m=t['actualMap'];raw_hash=target_product[target]
            need(m.get('target')==target and m.get('package')==('nsh-platform-android' if kind=='android' else 'nsh-cli') and m.get('version')=='0.11.1' and type(m.get('rootExit')) is int and m['rootExit']==0 and m.get('linkedSha256')==b.get('rawLinkedSha256')==b.get('packagedElfSha256')==raw_hash and b.get('relation')==('AAR_MEMBER_BYTE_IDENTICAL' if kind=='android' else 'CLI_BYTE_IDENTICAL') and b['rawLinkElf']['buildId']==b['packagedElf']['buildId'] and b['rawLinkElf']['needed']==b['packagedElf']['needed'] and hex64(b['rawLinkElf']['readelfSha256']) and hex64(b['packagedElf']['readelfSha256']) and m.get('mapSha256')==t['retainedPublicMap'].get('rawMapSha256') and m.get('mapBytes')==t['retainedPublicMap'].get('rawMapBytes'),'actual raw link/member map binding differs')
            map_name='evidence/'+target+'.map.gz';expected.add(map_name);verify_map(z,map_name,t['retainedPublicMap']);mp=temp/(kind+'-'+target+'.map.gz');mp.write_bytes(z.read(map_name));maps[kind+'-'+target+'.map.gz']=mp
            need(t.get('bomStatus')=='CANDIDATES_NOT_REVIEWED' and t['linkedMaterialObservations'].get('linkedClosure')=='UNREVIEWED_NOT_COMPLETE','material candidate falsely claims linked closure')
            for crate in t['declaredNormalBuildGraph']:
                for n in crate['noticeCandidates']:
                    if n['status']=='SOURCE_BYTES_MATCH':need(hex64(n.get('sha256')),'notice digest invalid');notice_ids.add(n['sha256'])
        expected.update('evidence/notice-candidates/'+x for x in notice_ids);need(set(rows)==expected,'exact public material wrapper inventory differs')
        for h in notice_ids:need(sha(z.read('evidence/notice-candidates/'+h))==h,'notice object altered')
    # Only exact verified product and report bytes leave the wrapper for attestation.
    product_path=temp/('linux-nsh' if kind=='linux' else 'android.aar');product_path.write_bytes(product)
    report_path=temp/(kind+'-material-observation.json');report_path.write_bytes(report)
    return {'product':product_path,'report':report_path,'receipt':receipt,'license':license,'reportJson':d,'subjects':subjects,'targetProduct':target_product,'maps':maps,'sdk':sdk if kind=='android' else None}


def bounded_output(cmd,*,limit,timeout):
    # Read at most limit+1 bytes, not an unbounded communicate/capture_output.
    # Only this exact owned gh subprocess is terminated on a timeout/overflow.
    with subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as proc:
        result=[]
        def read():
            try:result.append(proc.stdout.read(limit+1))
            except OSError:result.append(None)
        reader=threading.Thread(target=read,daemon=True);reader.start();reader.join(timeout)
        if reader.is_alive() or not result or result[0] is None or len(result[0])>limit:
            proc.kill();proc.wait(timeout=5);reader.join(5);raise ValueError('bounded GitHub output unavailable')
        try:code=proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill();proc.wait(timeout=5);raise ValueError('bounded GitHub caller did not exit')
        need(code==0,'bounded GitHub caller failed')
        return result[0]


def verify_attestation(path,p,subjects,runner=bounded_output):
    cmd=['gh','attestation','verify',str(path),'--repo',REPO,'--signer-workflow',REPO+'/'+WORKFLOW,'--signer-digest',p['recipe'],'--source-digest',p['recipe'],'--source-ref',REF,'--deny-self-hosted-runners','--predicate-type','https://slsa.dev/provenance/v1','--format','json']
    result=runner(cmd,limit=2<<20,timeout=60);need(0<len(result)<=2<<20,'actual producer attestation missing');v=parse(result)
    from android_0111_frozen_pair_inputs import QUICKJS_ARTIFACT_NAMES,quickjs_profile
    quick=p.get('artifactName') in QUICKJS_ARTIFACT_NAMES.values()
    if quick:
        kind=next(k for k,n in QUICKJS_ARTIFACT_NAMES.items() if n==p['artifactName']);need(quickjs_profile(kind,p),'exact deterministic attestation profile')
        # Two actual independent byte-identical Linux builds can sign the
        # same CLI. Select exactly the reviewed invocation among cryptographically
        # verified gh results, never accept an unrelated or duplicate statement.
        need(type(v) is list and 0<len(v)<=16,'bounded deterministic attestation results')
        expected_invocation=f'https://github.com/{REPO}/actions/runs/{p["run"]}/attempts/1'
        matches=[x for x in v if x['verificationResult']['statement']['predicate']['runDetails']['metadata']['invocationId']==expected_invocation]
        need(len(matches)==1,'exact deterministic producer invocation attestation count');v=matches
    else:need(type(v) is list and len(v)==1,'exact producer attestation count')
    statement=v[0]['verificationResult']['statement'];actual=statement['subject'];need(type(actual) is list and len(actual)==len(subjects) and {x['name']:x['digest']['sha256'] for x in actual}==subjects and all(set(x['digest'])=={'sha256'} for x in actual),'actual attestation subject set differs')
    predicate=statement['predicate'];need(statement.get('predicateType')=='https://slsa.dev/provenance/v1' and predicate['runDetails']['metadata']['invocationId']==f'https://github.com/{REPO}/actions/runs/{p["run"]}/attempts/1' and predicate['buildDefinition']['externalParameters']['workflow']=={'path':WORKFLOW,'ref':REF,'repository':'https://github.com/'+REPO},'attestation actual invocation differs')
    if quick:
        definition=predicate['buildDefinition'];need(definition['resolvedDependencies']==[{'uri':'git+https://github.com/'+REPO+'@'+REF,'digest':{'gitCommit':p['recipe']}}] and definition['internalParameters']['github']['runner_environment']=='github-hosted','exact deterministic attested source and hosted runner')
        return pack(v)
    return result


PAIR_STEP='Verify exact cross-run producer artifacts'
SDK_STEP='Prepare only reviewed missing official emulator and API35 image'
NATIVE_STEP='Execute exact neutral APK native acceptance'
LOG_PREFIX=re.compile(r'neutral\t([^\t]+)\t\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z (.*)')
PRE_DRAIN='Native nested fixture exact markers observed (pre-drain): '+', '.join(CASES)
FINAL_DRAIN='Owned ADB/emulator groups and ports drained; native acceptance PASS'


# Only the independently reviewed final deterministic pair can use the
# extended teardown evidence grammar; historical receipts stay unchanged.
V3_FIXTURE={"recipe":"716f63c26b1ccefb54a9614bad079537bea64f2d","tree":"7602290dd02df7d3fb428f758500580a89572e2b","run":52799706285,"job":163433760240}
V3_PAIR_SHA="b782357462fdbce83af48637b21164eaeb6019710d3deba3404ad25d204a9763"

def fixture_v3(pair):
    f=pair.get("fixture",{})
    if f.get("recipe")!=V3_FIXTURE["recipe"]:return False
    need(all(f.get(k)==v and type(f.get(k)) is type(v) for k,v in V3_FIXTURE.items()) and pair.get("schema")==2 and sha(pack(pair_producers(pair)))==V3_PAIR_SHA,"exact reviewed V3 fixture identity")
    return True

def verify_v3_drain(drain,output_ok):
    def fields(row,names):shape(row,"stage state "+names)
    def child(q,role,state):
        shape(q,"birth_ticks comm_role pgid pid ppid state")
        need(q["comm_role"]==role and q["state"]==state and all(positive(q[k]) for k in ("birth_ticks","pgid","pid","ppid")),"exact natural child identity")
        return q
    def reap(row,role,pre,parent,group):
        fields(row,"reaped_child");q=row["reaped_child"]
        shape(q,"birth_ticks comm_role group_sigkill_sent group_sigterm_sent pgid pid ppid prestop previously_tracked returncode state wait_code wait_status")
        basic=child({k:q[k] for k in ("birth_ticks","comm_role","pgid","pid","ppid","state")},role,"Z")
        need(q["ppid"]==parent and q["pgid"]==group and q["group_sigkill_sent"] is False and q["group_sigterm_sent"] is False and q["prestop"]==pre and q["previously_tracked"] is (pre is not None) and type(q["returncode"]) is int and q["returncode"]==0 and type(q["wait_code"]) is int and q["wait_code"]==1 and type(q["wait_status"]) is int and q["wait_status"]==0,"natural owned reap differs")
        return basic
    fields(drain[1],"prestop_children");children=drain[1]["prestop_children"]
    need(type(children) is list and len(children)==3,"exact three pre-stop children")
    adb,qemu,netsimd=(child(x,r,"S") for x,r in zip(children,("adb","qemu","netsimd")))
    parent=adb["ppid"];group=qemu["pid"]
    need(adb["pgid"]==adb["pid"] and qemu["pgid"]==group and qemu["ppid"]==parent and netsimd["ppid"]==group and netsimd["pgid"]==group and len({parent,adb["pid"],qemu["pid"],netsimd["pid"]})==4 and adb["birth_ticks"]<qemu["birth_ticks"]<netsimd["birth_ticks"],"exact pre-stop owned groups")
    fields(drain[2],"console_stop returncode stderr stdout")
    need(drain[2]["console_stop"]=="sent" and type(drain[2]["returncode"]) is int and output_ok(drain[2]),"actual owned emulator stop differs")
    need(pack(drain[3])==pack({"stage":"teardown","state":"OBSERVE","console_stop":"leader_exited","returncode":0}),"actual emulator leader exit differs")
    old=reap(drain[4],"netsimd",netsimd,parent,group)
    need(all(old[k]==netsimd[k] for k in ("pid","pgid","birth_ticks","comm_role")),"tracked descendant changed identity")
    fields(drain[5],"natural_adopted_child");fresh=child(drain[5]["natural_adopted_child"],"emulator","S")
    need(fresh["pgid"]==group and fresh["ppid"]==parent and fresh["birth_ticks"]>netsimd["birth_ticks"] and fresh["pid"] not in {parent,adb["pid"],qemu["pid"],netsimd["pid"]},"exact new adopted child in owned emulator group")
    new=reap(drain[6],"emulator",None,parent,group)
    need(all(new[k]==fresh[k] for k in ("pid","pgid","birth_ticks","comm_role","ppid")),"adopted child changed identity")
    need(pack(drain[7])==pack({"stage":"teardown","state":"OBSERVE","emulator_grace_reason":"group_absent","emulator_natural_grace":"absent","reaped_exit_codes":[0,0]}),"natural grace or actual exit evidence differs")
    for row,kind in zip(drain[8:10],("adb","emulator")):
        fields(row,"log summary");shape(row["summary"],"bytes labels sample_sha256")
        need(row["log"]==kind and type(row["summary"]["bytes"]) is int and row["summary"]["bytes"]>=0 and row["summary"]["labels"]==[] and hex64(row["summary"]["sample_sha256"]),"actual bounded teardown log differs")
    crash=reap(drain[10],"crashpad",None,parent,drain[10]["reaped_child"]["pgid"])
    need(crash["pgid"] not in {parent,group,adb["pgid"]} and crash["pid"] not in {parent,adb["pid"],qemu["pid"],netsimd["pid"],fresh["pid"]} and qemu["birth_ticks"]<crash["birth_ticks"]<fresh["birth_ticks"],"exact naturally reaped separate crashpad scope")
    expected={"stage":"teardown","state":"OBSERVE","adopted_exit_codes":[0],"adopted_previously_tracked":0,"forced_kill_count":0,"group_kinds":[{},{}],"group_members":[{},{}],"own_children_absent":True,"owner_exit":[-15,0],"ports":{},"process_groups":["absent","absent"],"reaped_direct_adopted":1,"reaped_exit_codes":[0,0],"reaped_owned_descendants":2,"unscoped_adopted":{},"unscoped_kinds":{}}
    need(pack(drain[11])==pack(expected),"exact V3 final absence and natural exit inventory differs")
    need(pack(drain[12])==pack({"stage":"teardown","state":"PASS","forced_kill_count":0,"groups":2,"ports_empty":True,"owner_exit":[-15,0]}),"actual final owned drain differs")

def verify_fixture_log(log,pair,receipt):
    # Real GitHub job logs carry job/step/timestamp. Exact stdout prefixes,
    # selected actual steps only: workflow shell script printout and unit-test
    # fake OWNER rows are not acceptance evidence. No substring PASS filtering.
    a=pair['producers']['android'];l=pair['producers']['linux'];pair_sha=sha(pack(pair_producers(pair)))
    v3=fixture_v3(pair)
    events=[];native=[]
    for line in log.decode('utf8',errors='strict').splitlines():
        m=LOG_PREFIX.fullmatch(line)
        if not m:continue
        step,body=m.groups()
        if body.startswith('PAIR_INPUTS_OBSERVED '):
            need(step==PAIR_STEP,'unexpected pair marker emitter')
            events.append(('pair',parse(body.removeprefix('PAIR_INPUTS_OBSERVED '))))
        elif step==SDK_STEP and body=='EXACT_SDK_LICENSE_RESTORED':events.append(('sdk',None))
        elif step==NATIVE_STEP:
            if body.startswith('OWNER '):
                row=parse(body.removeprefix('OWNER '));need(type(row) is dict and row.get('state') in ('START','OBSERVE','PASS'),'actual native OWNER negative or malformed')
                stage=row.get('stage')
                if stage in ('apk_installed_identity','instrumentation','teardown'):native.append((stage,row));events.append((stage,row))
            elif body.startswith('Native nested fixture exact markers observed') or body.startswith('Owned ADB/emulator groups and ports drained'):
                need(body in (PRE_DRAIN,FINAL_DRAIN),'contradictory native terminal marker')
                events.append(('pre' if body==PRE_DRAIN else 'final',None))
    need([n for n,_ in events]==['pair','sdk']+['apk_installed_identity']*6+['instrumentation']*2+['pre','instrumentation']+['teardown']*(13 if v3 else 7)+['final'],'actual pair/SDK/native critical ordering or duplicate row differs')
    need(events[0][1]=={'producerPairSha256':pair_sha,'androidAarSha256':a['productSha256'],'linuxCliSha256':l['productSha256'],'androidArtifactId':a['artifactId'],'linuxArtifactId':l['artifactId']},'actual new pair marker missing')
    apk=[x for n,x in native if n=='apk_installed_identity'];inst=[x for n,x in native if n=='instrumentation'];drain=[x for n,x in native if n=='teardown']
    def phases(rows,stage,count):
        need(rows[0]=={'stage':stage,'state':'START'} and [x.get('state') for x in rows]==['START']+['OBSERVE']*count+['PASS'],'actual critical stage states differ')
    phases(apk,'apk_installed_identity',4);phases(inst,'instrumentation',1);phases(drain,'teardown',11 if v3 else 5)
    def output_ok(row):
        return all(type(row.get(k)) is dict and set(row[k])=={'bytes','sample_sha256'} and type(row[k]['bytes']) is int and row[k]['bytes']>=0 and hex64(row[k]['sample_sha256']) for k in ('stdout','stderr')) and row['stderr']['bytes']==0 and row.get('returncode')==0
    for row,check in zip(apk[1:4],('package_uid','base_apk_path','guest_sha256')):
        shape(row,'stage state check returncode stderr stdout');need(row['check']==check and output_ok(row),'installed identity observation differs')
    need(apk[4]=={'stage':'apk_installed_identity','state':'OBSERVE','base_apk_only':True,'sha256':receipt['hostGuestApkSha256'],'package_exact':True,'user0_uid':True} and apk[5]=={'stage':'apk_installed_identity','state':'PASS'},'actual exact installed APK differs')
    q=inst[1];shape(q,'stage state fixture_kind known_observed_cases returncode instrumentation_codes unknown_case_count retired_a_stale_terms content_denial_terms failure_code instrumentation_code_count known_labels ordered_prefix raw_result_stream_count status_line_count stderr stdout')
    need(output_ok(q) and q['fixture_kind']=='PASS' and q['known_observed_cases']==CASES and q['instrumentation_codes']==[-1] and q['unknown_case_count']==0 and q['retired_a_stale_terms']==[] and q['content_denial_terms']=={} and q['failure_code']=='UNKNOWN_OR_ABSENT' and q['instrumentation_code_count']==1 and q['known_labels']==[] and q['ordered_prefix'] is True and q['raw_result_stream_count']==1 and q['status_line_count']==0 and inst[2]=={'stage':'instrumentation','state':'PASS'},'actual instrumentation evidence differs')
    if v3:
        verify_v3_drain(drain,output_ok);return
    shape(drain[1],'stage state console_stop returncode stderr stdout');need(drain[1]['console_stop']=='sent' and output_ok(drain[1]),'actual owned emulator stop differs')
    need(drain[2]=={'stage':'teardown','state':'OBSERVE','console_stop':'leader_exited','returncode':0},'actual emulator leader exit differs')
    for row,kind in zip(drain[3:5],('adb','emulator')):
        shape(row,'stage state log summary');shape(row['summary'],'bytes labels sample_sha256');need(row['log']==kind and type(row['summary']['bytes']) is int and row['summary']['bytes']>=0 and type(row['summary']['labels']) is list and not row['summary']['labels'] and hex64(row['summary']['sample_sha256']),'actual bounded teardown log differs')
    q=drain[5];shape(q,'stage state adopted_exit_codes adopted_previously_tracked forced_kill_count group_kinds group_members own_children_absent owner_exit ports process_groups reaped_direct_adopted reaped_exit_codes reaped_owned_descendants unscoped_adopted unscoped_kinds')
    need(q['forced_kill_count']==0 and q['group_members']==q['group_kinds']==[{},{}] and q['own_children_absent'] is True and q['owner_exit']==[-15,0] and q['ports']=={} and q['process_groups']==['absent','absent'] and q['unscoped_adopted']==q['unscoped_kinds']=={} and all(type(q[k]) is int and q[k]>=0 for k in ('adopted_previously_tracked','reaped_direct_adopted','reaped_owned_descendants')) and all(type(q[k]) is list and all(type(v) is int and v==0 for v in q[k]) for k in ('adopted_exit_codes','reaped_exit_codes')),'actual owned process and port absence differs')
    need(drain[6]=={'stage':'teardown','state':'PASS','forced_kill_count':0,'groups':2,'ports_empty':True,'owner_exit':[-15,0]},'actual final owned drain differs')



RAW_LINE=re.compile(r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?Z (.*)')
def fixture_log_transport(run,job,runner=bounded_output):
    need(positive(run) and positive(job),'exact fixture transport identity')
    pref=runner(['gh','run','view',str(run),'--repo',REPO,'--job',str(job),'--log'],limit=8<<20,timeout=90)
    raw=runner(['gh','api','--allow-escape-sequences',f'repos/{REPO}/actions/jobs/{job}/logs'],limit=8<<20,timeout=60)
    need(0<len(pref)<=8<<20 and 0<len(raw)<=8<<20,'exact fixture transport cap')
    return pref,raw

def corroborate_raw_job(prefixed,raw,job,*,v3=False):
    # GitHub's job endpoint returns timestamp-only stdout. The official CLI
    # attaches the actual job and step labels. The two captures can differ in
    # subsecond timestamps, but the exact critical payloads, seconds and
    # order must agree; never manufacture step labels for the raw stream.
    def critical(body):
        if body.startswith('OWNER '):
            row=parse(body.removeprefix('OWNER '))
            need(type(row) is dict and row.get('state') in ('START','OBSERVE','PASS'),'raw actual native OWNER negative or malformed')
            return row.get('stage') in ('apk_installed_identity','instrumentation','teardown')
        return body.startswith('PAIR_INPUTS_OBSERVED ') or body=='EXACT_SDK_LICENSE_RESTORED' or body.startswith('Native nested fixture exact markers observed') or body.startswith('Owned ADB/emulator groups and ports drained')
    expected=[]
    for line in prefixed.decode('utf8',errors='strict').splitlines():
        m=LOG_PREFIX.fullmatch(line)
        if not m:continue
        step,body=m.groups()
        if step not in (PAIR_STEP,SDK_STEP,NATIVE_STEP) or not critical(body):continue
        row=RAW_LINE.fullmatch(line.split('\t',2)[2]);need(row is not None,'prefixed actual timestamp missing')
        sec,rawbody=row.groups();need(body==rawbody,'prefixed actual payload mismatch')
        steps=[x for x in job['steps'] if x.get('name')==step];need(len(steps)==1,'exact actual step missing')
        lo=steps[0].get('started_at');hi=steps[0].get('completed_at')
        need(type(lo) is str and type(hi) is str and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z',lo) and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z',hi) and lo<=sec+'Z'<=hi,'actual critical timestamp outside step')
        expected.append((sec,body))
    observed=[];seen=False
    for line in raw.decode('utf8',errors='strict').splitlines():
        m=RAW_LINE.fullmatch(line)
        if not m:continue
        sec,body=m.groups()
        if body.startswith('PAIR_INPUTS_OBSERVED '):
            need(not seen,'duplicate raw pair marker');seen=True
        if seen and critical(body):observed.append((sec,body))
    need(seen and expected==observed and len(expected)==(26 if v3 else 20),'actual raw critical marker payload/order/second differs')


def verify_fixture(pair,receipt_raw,log,api,fetch_job_logs):
    f=pair['fixture'];need(sha(receipt_raw)==f['receiptSha256'] and file_row(log)=={'bytes':f['logBytes'],'sha256':f['logSha256']},'new paired fixture actual evidence missing')
    receipt=parse(receipt_raw);shape(receipt,'schema scope producerPairSha256 fixture androidAarSha256 linuxCliSha256 hostGuestApkSha256 observedOrderedCases instrumentationReturnCode instrumentationCodes unknownCaseCount retiredAStaleTerms sdk teardown')
    a=pair['producers']['android'];l=pair['producers']['linux'];pair_sha=sha(pack(pair_producers(pair)))
    identity={k:f[k] for k in ('recipe','tree','run','job')}
    need(type(receipt['schema']) is int and receipt['schema']==1 and receipt['scope']=='cross-run-neutral-generic-native-fixture-only' and receipt['producerPairSha256']==pair_sha and receipt['fixture']=={**identity,'attempt':1,'result':'PASS'} and receipt['androidAarSha256']==a['productSha256'] and receipt['linuxCliSha256']==l['productSha256'] and hex64(receipt['hostGuestApkSha256']) and receipt['observedOrderedCases']==CASES and type(receipt['instrumentationReturnCode']) is int and receipt['instrumentationReturnCode']==0 and receipt['instrumentationCodes']==[-1] and type(receipt['unknownCaseCount']) is int and receipt['unknownCaseCount']==0 and receipt['retiredAStaleTerms']==[],'new paired actual native fixture mismatch')
    need(receipt['sdk']=={'emulator':'37.3.10','image':'android-35;google_apis;x86_64 rev9','licenseSha1':'efa68a6b3c661d18699d5c026771d5911cdc2f83','restored':True} and receipt['teardown']=={'forcedKillCount':0,'groups':2,'ownerExit':[-15,0],'portsEmpty':True},'paired fixture drain/SDK mismatch')
    # Future exact fixture prints this line AFTER validating/extracting both
    # independent producer archive members. Historical same-run receipts cannot match.
    verify_fixture_log(log,pair,receipt)
    r=api(f'actions/runs/{f["run"]}');j=api(f'actions/jobs/{f["job"]}');commit=api(f'commits/{f["recipe"]}')
    need((r.get('id'),r.get('head_sha'),r.get('head_branch'),r.get('workflow_id'),r.get('path'),r.get('event'),r.get('run_attempt'),r.get('status'),r.get('conclusion'))==(f['run'],f['recipe'],FIXTURE_REF.removeprefix('refs/heads/'),FIXTURE_WORKFLOW_ID,FIXTURE_WORKFLOW,'workflow_dispatch',1,'completed','success') and (j.get('id'),j.get('run_id'),j.get('name'),j.get('status'),j.get('conclusion'))==(f['job'],f['run'],'neutral','completed','success') and commit.get('sha')==f['recipe'] and commit.get('commit',{}).get('tree',{}).get('sha')==f['tree'],'actual paired fixture origin differs')
    for step in (PAIR_STEP,SDK_STEP,NATIVE_STEP):job_step(j,step)
    prefixed,raw=fetch_job_logs(f['run'],f['job'])
    need(prefixed==log,'reviewed fixture log is not the actual GitHub step-prefixed job log')
    corroborate_raw_job(prefixed,raw,j,v3=fixture_v3(pair))
    return receipt


def declared_material_key(row,quickjs):
    if row.get("sourceStatus")=="PATCHED_REGISTRY_ARCHIVE":
        need(quickjs,"patched registry material cannot alias old frozen scope")
        from android_0111_frozen_pair_inputs import validate_patched_macro
        validate_patched_macro(row)
        return f'{row["package"]}@{row["version"]}:patched-registry'
    if quickjs and (row["package"],row["version"])==("quickjs-jit-macro","0.15.3"):
        raise ValueError("exact deterministic macro cannot be ordinary registry or workspace")
    return f'{row["package"]}@{row["version"]}:{row["source"] or "workspace"}'

def patched_source_objects(row,src,graph,disposition):
    # Include actual original source archive plus exact patch/root/projection
    # objects; do not call the original archive the modified workspace tree.
    from android_0111_frozen_pair_inputs import validate_patched_macro, QUICKJS_UPSTREAM
    q=validate_patched_macro(row)
    need(disposition["disposition"] in ("SELECTED_MATERIAL","BUILD_ONLY_MATERIAL","DECLARED_NOT_OBSERVED") and disposition["materialId"] in graph and (disposition["disposition"]!="DECLARED_NOT_OBSERVED" or disposition["materialId"]=="quickjs-jit-macro@0.15.3:patched-registry") and src[disposition["materialId"]]["sourceSha256"]==row["archiveSha256"],"patched macro source/archive and attribution required")
    return {q["sourceProjectionSha256"],q["productionPatch"]["sha256"],q["rootManifest"]["patch"]["sha256"],QUICKJS_UPSTREAM["resolverReceiptSha256"],QUICKJS_UPSTREAM["lockSha256"]}

# Independently observed exact current NDK vendor inputs. These are prebuilt
# package provenance, not reconstructed vendor source or a release/rights approval.
CURRENT_NDK_VENDOR_REPORT = 'da68c6d9ff92f8e67064e6e375dd30915cdbd18b7c749dbc675d6c5de56f366d'
CURRENT_NDK_VENDOR_PRODUCT = '8a49f6882e610bfbdfc32f476206f3ad95bfab79f3798bf5e837f237c34fc99d'
CURRENT_NDK_VENDOR_PINS = {'vendor:aarch64-linux-android:android-ndk/toolchains/llvm/prebuilt/linux-x86_64/lib/clang/21/lib/linux/aarch64/libunwind.a': {'actualNdkBuildNumber': '16248370', 'archiveBytes': 727980788, 'archiveSha256': 'b830098aaf18b67a42eb831c404e15e5f2990a474f054ac145b0bc957ac6d729', 'category': 'VENDOR_PREBUILT_ANDROID_NDK_LIBUNWIND', 'exactVendorSourceCorrespondenceProven': False, 'linkedIdentity': 'android-ndk/toolchains/llvm/prebuilt/linux-x86_64/lib/clang/21/lib/linux/aarch64/libunwind.a', 'linkedSha256': 'bfbe474acf75b59fd2f19f0b7210588aa662410d5d8d0996812fe50e9e0143ab', 'member': 'android-ndk-r30/toolchains/llvm/prebuilt/windows-x86_64/lib/clang/21/lib/linux/aarch64/libunwind.a', 'memberBytes': 92456, 'memberSha256': 'bfbe474acf75b59fd2f19f0b7210588aa662410d5d8d0996812fe50e9e0143ab', 'noticeSha256': ['0ed879a95b81b7d73beb4bc8ca5d1899ce5e3d65cedecbb9b642fc34d00005e8', '6b8633011d874b75629180e60de13ebfd546a10e56dc7d0380a35f6609f30617', 'a3c12eee897f63991da71464b690433a15d0d74a508ce0e275436279bdcaff58', 'f96f763beb66a7ba7a667647fc64c0226ace875e590c831fdd9579ec1c1d91e1'], 'officialR30ManifestBuildNumber': '16248506', 'sourceCandidateSha256': None, 'target': 'aarch64-linux-android', 'vendorProvenanceSha256': '00bf4d903136b379625d826c04efbf221bdb608ed87b677f861621e3d8e722d8'}, 'vendor:aarch64-linux-android:android-ndk/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/aarch64-linux-android/28/crtbegin_so.o': {'actualNdkBuildNumber': '16248370', 'archiveBytes': 727980788, 'archiveSha256': 'b830098aaf18b67a42eb831c404e15e5f2990a474f054ac145b0bc957ac6d729', 'category': 'VENDOR_PREBUILT_ANDROID_NDK_BIONIC_CRT', 'exactVendorSourceCorrespondenceProven': False, 'linkedIdentity': 'android-ndk/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/aarch64-linux-android/28/crtbegin_so.o', 'linkedSha256': '0a02b3a32b09b0b9d178e59ecc4f49a3f593204191346efd4d50d3a4b1460c1f', 'member': 'android-ndk-r30/toolchains/llvm/prebuilt/windows-x86_64/sysroot/usr/lib/aarch64-linux-android/28/crtbegin_so.o', 'memberBytes': 4696, 'memberSha256': '0a02b3a32b09b0b9d178e59ecc4f49a3f593204191346efd4d50d3a4b1460c1f', 'noticeSha256': ['0ed879a95b81b7d73beb4bc8ca5d1899ce5e3d65cedecbb9b642fc34d00005e8', '6b8633011d874b75629180e60de13ebfd546a10e56dc7d0380a35f6609f30617', 'a3c12eee897f63991da71464b690433a15d0d74a508ce0e275436279bdcaff58', 'f96f763beb66a7ba7a667647fc64c0226ace875e590c831fdd9579ec1c1d91e1'], 'officialR30ManifestBuildNumber': '16248506', 'sourceCandidateSha256': None, 'target': 'aarch64-linux-android', 'vendorProvenanceSha256': 'a71f466ff95517a2fd85e011d366600c3727ca44868ae4a13cd53b7ff48733e7'}, 'vendor:armv7-linux-androideabi:android-ndk/toolchains/llvm/prebuilt/linux-x86_64/lib/clang/21/lib/linux/arm/libunwind.a': {'actualNdkBuildNumber': '16248370', 'archiveBytes': 727980788, 'archiveSha256': 'b830098aaf18b67a42eb831c404e15e5f2990a474f054ac145b0bc957ac6d729', 'category': 'VENDOR_PREBUILT_ANDROID_NDK_LIBUNWIND', 'exactVendorSourceCorrespondenceProven': False, 'linkedIdentity': 'android-ndk/toolchains/llvm/prebuilt/linux-x86_64/lib/clang/21/lib/linux/arm/libunwind.a', 'linkedSha256': '9b6f606b1983a05c31b6d5eeacb7aab46d03cbe6ab09eb04c7f270d9bf12e92c', 'member': 'android-ndk-r30/toolchains/llvm/prebuilt/windows-x86_64/lib/clang/21/lib/linux/arm/libunwind.a', 'memberBytes': 57056, 'memberSha256': '9b6f606b1983a05c31b6d5eeacb7aab46d03cbe6ab09eb04c7f270d9bf12e92c', 'noticeSha256': ['0ed879a95b81b7d73beb4bc8ca5d1899ce5e3d65cedecbb9b642fc34d00005e8', '6b8633011d874b75629180e60de13ebfd546a10e56dc7d0380a35f6609f30617', 'a3c12eee897f63991da71464b690433a15d0d74a508ce0e275436279bdcaff58', 'f96f763beb66a7ba7a667647fc64c0226ace875e590c831fdd9579ec1c1d91e1'], 'officialR30ManifestBuildNumber': '16248506', 'sourceCandidateSha256': None, 'target': 'armv7-linux-androideabi', 'vendorProvenanceSha256': 'c872a8145449ac42df7e0d97de89d4ff4e8e1c9c53bb410d7c27395d51de13bc'}, 'vendor:armv7-linux-androideabi:android-ndk/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/arm-linux-androideabi/28/crtbegin_so.o': {'actualNdkBuildNumber': '16248370', 'archiveBytes': 727980788, 'archiveSha256': 'b830098aaf18b67a42eb831c404e15e5f2990a474f054ac145b0bc957ac6d729', 'category': 'VENDOR_PREBUILT_ANDROID_NDK_BIONIC_CRT', 'exactVendorSourceCorrespondenceProven': False, 'linkedIdentity': 'android-ndk/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/arm-linux-androideabi/28/crtbegin_so.o', 'linkedSha256': '1d5aa5ed52d50456d5193a1320ae2a1d1c2694627c4d53b8a2b60bf9211220c1', 'member': 'android-ndk-r30/toolchains/llvm/prebuilt/windows-x86_64/sysroot/usr/lib/arm-linux-androideabi/28/crtbegin_so.o', 'memberBytes': 4040, 'memberSha256': '1d5aa5ed52d50456d5193a1320ae2a1d1c2694627c4d53b8a2b60bf9211220c1', 'noticeSha256': ['0ed879a95b81b7d73beb4bc8ca5d1899ce5e3d65cedecbb9b642fc34d00005e8', '6b8633011d874b75629180e60de13ebfd546a10e56dc7d0380a35f6609f30617', 'a3c12eee897f63991da71464b690433a15d0d74a508ce0e275436279bdcaff58', 'f96f763beb66a7ba7a667647fc64c0226ace875e590c831fdd9579ec1c1d91e1'], 'officialR30ManifestBuildNumber': '16248506', 'sourceCandidateSha256': None, 'target': 'armv7-linux-androideabi', 'vendorProvenanceSha256': '7e234b4d5aa1db9161da4022246778f9e266dda5f96c61d9b6d8300bb9efad5b'}, 'vendor:x86_64-linux-android:android-ndk/toolchains/llvm/prebuilt/linux-x86_64/lib/clang/21/lib/linux/x86_64/libunwind.a': {'actualNdkBuildNumber': '16248370', 'archiveBytes': 727980788, 'archiveSha256': 'b830098aaf18b67a42eb831c404e15e5f2990a474f054ac145b0bc957ac6d729', 'category': 'VENDOR_PREBUILT_ANDROID_NDK_LIBUNWIND', 'exactVendorSourceCorrespondenceProven': False, 'linkedIdentity': 'android-ndk/toolchains/llvm/prebuilt/linux-x86_64/lib/clang/21/lib/linux/x86_64/libunwind.a', 'linkedSha256': 'e310290bd80569adc4c8450216ffff87d828688b8bd0eee9791c6ceb9aa9a68b', 'member': 'android-ndk-r30/toolchains/llvm/prebuilt/windows-x86_64/lib/clang/21/lib/linux/x86_64/libunwind.a', 'memberBytes': 93134, 'memberSha256': 'e310290bd80569adc4c8450216ffff87d828688b8bd0eee9791c6ceb9aa9a68b', 'noticeSha256': ['0ed879a95b81b7d73beb4bc8ca5d1899ce5e3d65cedecbb9b642fc34d00005e8', '6b8633011d874b75629180e60de13ebfd546a10e56dc7d0380a35f6609f30617', 'a3c12eee897f63991da71464b690433a15d0d74a508ce0e275436279bdcaff58', 'f96f763beb66a7ba7a667647fc64c0226ace875e590c831fdd9579ec1c1d91e1'], 'officialR30ManifestBuildNumber': '16248506', 'sourceCandidateSha256': None, 'target': 'x86_64-linux-android', 'vendorProvenanceSha256': '2c8359ee6227aafb752140ad181fa79d8eb02f1e1b913a17bb353db829e17553'}, 'vendor:x86_64-linux-android:android-ndk/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/x86_64-linux-android/28/crtbegin_so.o': {'actualNdkBuildNumber': '16248370', 'archiveBytes': 727980788, 'archiveSha256': 'b830098aaf18b67a42eb831c404e15e5f2990a474f054ac145b0bc957ac6d729', 'category': 'VENDOR_PREBUILT_ANDROID_NDK_BIONIC_CRT', 'exactVendorSourceCorrespondenceProven': False, 'linkedIdentity': 'android-ndk/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/x86_64-linux-android/28/crtbegin_so.o', 'linkedSha256': 'f8bcee65ce1022c4f849f3956758389b28e1cd5d6e209411aa7c5fc2f4b7edc6', 'member': 'android-ndk-r30/toolchains/llvm/prebuilt/windows-x86_64/sysroot/usr/lib/x86_64-linux-android/28/crtbegin_so.o', 'memberBytes': 4176, 'memberSha256': 'f8bcee65ce1022c4f849f3956758389b28e1cd5d6e209411aa7c5fc2f4b7edc6', 'noticeSha256': ['0ed879a95b81b7d73beb4bc8ca5d1899ce5e3d65cedecbb9b642fc34d00005e8', '6b8633011d874b75629180e60de13ebfd546a10e56dc7d0380a35f6609f30617', 'a3c12eee897f63991da71464b690433a15d0d74a508ce0e275436279bdcaff58', 'f96f763beb66a7ba7a667647fc64c0226ace875e590c831fdd9579ec1c1d91e1'], 'officialR30ManifestBuildNumber': '16248506', 'sourceCandidateSha256': None, 'target': 'x86_64-linux-android', 'vendorProvenanceSha256': '278f633769a0019fd81d168d1c3449b7093faaec1f4a30bb08ae48daf7e952f2'}}

CURRENT_NDK_VENDOR_REDACTIONS = {'aarch64-linux-android': ['fa8af20ae8b003a6f026fb6dcd1b140e73426b6e352318e1f745a98e5639d551', '6b1d28eb1b6fa3310efaac36c9b6876fc4cc44d211aee704ebe85f47c48bba3f', 'fe887625787e59b9f874c792435d50c6052cc640fcb3efb345ac3004de483258', '3107a9f756af1354e3b699f4e0b0f7489022dfc7b166fda24e09ae0127162b85', '1f5adea9a11582e117c51f7436704cc938c835a919b55d4d1768bbea3b827940', '61157cdaff62739e534916202227d61135a077d59cab2204502aaeae8bb510f5', 'e938f62278b9670a47863292bb3088a01d52d7a8e768d41780ffe11e1f36a5df', '2414d9fb2d910d98a0d93abe9252695030b4e836ce5b8125d8ea41861dfdac89'], 'armv7-linux-androideabi': ['b773010e0cafe839e92a3893a405b3ae514b65aa9e767514387ee845bfe3da2e', 'baa6b5bdf1d7997ffaad8e443dee733f64b6818c12b4808faa536b4af06bee79', '7ecf5763c8ba0954f4a2ba3c7c77d74e3bf4bdcf6627bef39f458262327fb59a', '44b6eb43505a4aadbca010239380dd2dcfd0f3e7d7cb9fd2f248d070660d474d', 'fe8644d1699803dc3558727ecfbe7719ad244526c20e45dde5ebab9e06420a68', 'fe20364c0abf53e0df8c5314ea775f7f81b6c9612fb9fa81c73d472a5c29f9e6', 'e5c08830313caff818f7535b2d527c71ce138ae7bff0597466026405aba700d8', '4cb4ebbcb2297f88dbb7eea55509ba716f53c39503eafcea7946831d6dd21b4b'], 'x86_64-linux-android': ['1e1cbc68f842046a1dbed2ae4cc68616209668be89b5d9f03d42aa3dd2f62f08', 'b2bffedc23a24a7c4639025794e8ad3d4168ef05b277f042f5feed50b4becb1a', '677c08ef306bd0214caadef9af17def780b73201d4d6985eca03c7964780edc6', 'beb0fbc327df02746d85aa6473a2b05194fd876ce982177003fd9fb36da2c3dd', '749140d04d9282da1b84ee5c21be0a85b302630b29243fa39c610681ea45cced', '5400d7902b84093592deb6db45d446a60edb386aa90c73d305e34a8b1577de0f', 'dbf0e93465ed8b9287e8794542c4aacb0ad2d6d4bf55a617dc3bc67c1bf52115', 'be195f2aa9c23acc3c44e1bb8aa659877a786cb545cff0a5b7f16c358e647d28']}

def reviewed_vendor_prebuilt_source(mid,row,bom_row,quickjs,pair,artifacts,graph,link):
    # No generic vendor classification. The only null source allowance is the
    # six independently pinned permissive NDK objects of this exact product.
    need(quickjs and mid in CURRENT_NDK_VENDOR_PINS,'unknown or legacy vendor prebuilt source')
    shape(row,'id sourceSha256 vendorPrebuilt')
    need(row['id']==mid and row['sourceSha256'] is None,'vendor prebuilt must not masquerade as source')
    pin=CURRENT_NDK_VENDOR_PINS[mid]
    need(type(row['vendorPrebuilt']) is dict and pack(row['vendorPrebuilt'])==pack(pin),'exact vendor provenance/notice/source limitation differs')
    need(bom_row['sourceSha256'] is None and bom_row['licenseId']==('Apache-2.0 WITH LLVM-exception' if pin['category']=='VENDOR_PREBUILT_ANDROID_NDK_LIBUNWIND' else 'LicenseRef-NDK-r30-Sysroot-NOTICE-permissive-CRT'),'exact permissive vendor license disposition required')
    android=pair['producers']['android'];need(android['reportSha256']==CURRENT_NDK_VENDOR_REPORT and android['productSha256']==CURRENT_NDK_VENDOR_PRODUCT and android['run']==52781874909 and android['artifactId']==18256656147 and android['recipe']=='cc4188154fd85b197c5d6bc0685c2fd7953710c6','vendor provenance not bound to exact current product')
    target=pin['target'];arch=ARCHES['android'][target]
    report=artifacts['android']['reportJson']['targets'][target]
    matches=[v for v in report['linkedMaterialObservations']['files'] if v['identity']==pin['linkedIdentity']]
    need(len(matches)==1 and matches[0]['sha256']==pin['linkedSha256']==pin['memberSha256'] and matches[0]['bytes']==pin['memberBytes'],'actual linked vendor prebuilt row differs')
    q=link[arch]['linkedFiles'].get(pin['linkedIdentity'],{})
    need(mid in graph[arch] and all(mid not in graph[x] for x in graph if x!=arch) and q.get('materialId')==mid and q.get('observedSha256')==pin['linkedSha256'],'vendor prebuilt actual target/material relation differs')
    # Reverse relation is exact: one real linked file and only its independently
    # reconstructed CRT alias lines. No generic source-null sink for another file,
    # declared package, root token, extra material or other architecture.
    expected_redactions=CURRENT_NDK_VENDOR_REDACTIONS[target] if pin['category']=='VENDOR_PREBUILT_ANDROID_NDK_BIONIC_CRT' else []
    need(report['retainedPublicMap']['redactedLineSha256']==CURRENT_NDK_VENDOR_REDACTIONS[target],'exact NDK redaction observations differ')
    linked_refs=[];redacted_refs=[]
    for a,rel in link.items():
        linked_refs.extend((a,k) for k,v in rel['linkedFiles'].items() if v['materialId']==mid)
        redacted_refs.extend((a,k) for k,v in rel['redactedLines'].items() if v['materialId']==mid)
        need(all(v['materialId']!=mid for k in ('declaredPackages','unresolvedTokens') for v in rel[k].values()) and mid not in rel['additionalMaterials'],'vendor prebuilt reused for unrelated material')
    need(linked_refs==[(arch,pin['linkedIdentity'])] and set(redacted_refs)=={(arch,k) for k in expected_redactions} and len(redacted_refs)==len(expected_redactions),'vendor prebuilt reverse linked/redaction relation differs')
    for k in expected_redactions:
        r=link[arch]['redactedLines'][k]
        need(r['disposition']=='ATTRIBUTED_MATERIAL' and type(r['count']) is int and r['count']==1 and hex64(r['proofSha256']),'exact vendor redaction attribution required')
    return {pin['vendorProvenanceSha256'],*pin['noticeSha256']}

def declared_not_observed_allowed(quickjs,disposition,key,mid,linked_files,source):
    if disposition!='DECLARED_NOT_OBSERVED':return False
    # Conservatively include every exact source+notice+rights row. No assertion
    # that an absent direct map basename is build-only or not linked.
    need(quickjs and key==mid and mid in source and hex64(source[mid]['sourceSha256']) and all(v['materialId']!=mid for v in linked_files.values()),'declared conservative source disposition invalid')
    return True

def material_review(raw,expected,pair,artifacts,files,verify_objects):
    need(hex64(expected) and sha(raw)==expected and set(files)==REVIEW_FILES,'exact independent release material review required');review=parse(raw);shape(review,'schema scope pairSha256 evidenceSha256 independentReview rightsReview linkedClosureReview correspondingSourceReview relinkReview')
    need(type(review['schema']) is int and review['schema']==1 and review['scope']=='android-cli-cross-run-candidate-material-review' and review['pairSha256']==sha(pack(pair)) and review['evidenceSha256']=={k:sha(v) for k,v in files.items()} and all(review[k]=='GO' for k in ('independentReview','rightsReview','linkedClosureReview','correspondingSourceReview','relinkReview')),'independent reviewed actual material claims incomplete')
    src=G.material_map(parse(files['source-inventory.json']));graph=parse(files['graph.json']);bom=G.material_map(parse(files['bom.json']));notices=G.material_map(parse(files['notice-manifest.json']));rights=G.material_map(parse(files['redistribution-review.json']));link=parse(files['link-reconciliation.json']);relink=parse(files['relink-receipt.json'])
    need(set(graph)==set(link)==set(relink)==G.TARGETS and all(type(v) is list and v and len(v)==len(set(v)) and set(v)<=set(src) for v in graph.values()),'exact target graph missing')
    used=set().union(*map(set,graph.values()));need(used==set(src)==set(bom)==set(notices)==set(rights),'source/graph/BOM/notice/rights coverage differs')
    from android_0111_frozen_pair_inputs import QUICKJS_UPSTREAM
    quickjs=pair['upstream']==QUICKJS_UPSTREAM
    objects=set(PATCHES.values()) if quickjs else set()
    for k in used:
        shape(bom[k],'id sourceSha256 licenseId');shape(notices[k],'id noticeSha256');shape(rights[k],'id licenseId redistributionAllowed proofSha256')
        if 'vendorPrebuilt' in src[k]:
            objects.update(reviewed_vendor_prebuilt_source(k,src[k],bom[k],quickjs,pair,artifacts,graph,link))
        else:
            shape(src[k],'id sourceSha256')
            need(hex64(src[k]['sourceSha256']) and bom[k]['sourceSha256']==src[k]['sourceSha256'],'unresolved actual corresponding source')
            objects.add(src[k]['sourceSha256'])
        need(type(bom[k]['licenseId']) is str and bom[k]['licenseId'].strip() and bom[k]['licenseId'] not in ('UNKNOWN','NOASSERTION','UNRESOLVED') and hex64(notices[k]['noticeSha256']) and rights[k]['licenseId']==bom[k]['licenseId'] and rights[k]['redistributionAllowed'] is True and hex64(rights[k]['proofSha256']),'unresolved license/notice/redistribution rights')
        objects.update((notices[k]['noticeSha256'],rights[k]['proofSha256']))
    for kind,artifact in artifacts.items():
        for old,new in ARCHES[kind].items():
            t=artifact['reportJson']['targets'][old];obs=t['linkedMaterialObservations'];m=t['retainedPublicMap'];x=link[new];shape(x,'reportSha256 rawMapSha256 declaredPackages linkedFiles unresolvedTokens redactedLines additionalMaterials')
            need(x['reportSha256']==pair['producers'][kind]['reportSha256'] and x['rawMapSha256']==m['rawMapSha256'],'exact actual material report/map reconciliation missing')
            rows=obs['files'];need(len({v['identity'] for v in rows})==len(rows),'duplicate observed linked file');need(set(x['linkedFiles'])=={v['identity'] for v in rows} and set(x['unresolvedTokens'])==set(obs['unresolvedTokenSha256']) and set(x['redactedLines'])==set(m['redactedLineSha256']),'unreconciled actual linked files/tokens/redactions')
            ids=set();declared={declared_material_key(d,quickjs):d for d in t['declaredNormalBuildGraph']}
            need(len(declared)==len(t['declaredNormalBuildGraph']) and set(x['declaredPackages'])==set(declared),'actual declared package observations incomplete')
            for key,d in declared.items():
                q=x['declaredPackages'][key];shape(q,'disposition materialId proofSha256 observedNoticeSha256')
                h=sorted({n['sha256'] for n in d['noticeCandidates'] if n['status']=='SOURCE_BYTES_MATCH'})
                approved_disposition=q['disposition'] in ('SELECTED_MATERIAL','BUILD_ONLY_MATERIAL','INDEPENDENTLY_REVIEWED_NOT_LINKED') or declared_not_observed_allowed(quickjs,q['disposition'],key,q['materialId'],x['linkedFiles'],src)
                need(q['observedNoticeSha256']==h and all(hex64(v) for v in h) and hex64(q['proofSha256']) and approved_disposition,'actual declared package disposition incomplete');objects.update(h);objects.add(q['proofSha256'])
                if d.get('sourceStatus')=='PATCHED_REGISTRY_ARCHIVE':objects.update(patched_source_objects(d,src,graph[new],q))
                if q['disposition']=='INDEPENDENTLY_REVIEWED_NOT_LINKED':need(q['materialId'] is None,'nonlinked package carries material identity')
                else:
                    mid=q['materialId'];need(mid in graph[new] and hex64(src[mid]['sourceSha256']) and 'vendorPrebuilt' not in src[mid],'declared package source missing or misclassified as vendor prebuilt')
                    if d['sourceStatus']=='REGISTRY_ARCHIVE_HASH_MATCH':need(src[mid]['sourceSha256']==d['archiveSha256'],'declared archive source digest differs')
                    ids.add(mid)
            for row in rows:
                q=x['linkedFiles'][row['identity']];shape(q,'observedSha256 materialId proofSha256');need(q['observedSha256']==row['sha256'] and q['materialId'] in graph[new] and hex64(q['proofSha256']),'linked file actual source attribution missing');ids.add(q['materialId']);objects.add(q['proofSha256'])
            for kind_map in ('unresolvedTokens','redactedLines'):
                for key,q in x[kind_map].items():
                    shape(q,'disposition materialId proofSha256'+(' count' if kind_map=='redactedLines' else ''))
                    if kind_map=='redactedLines':need(type(q['count']) is int and q['count']==collections.Counter(m['redactedLineSha256'])[key],'redacted line occurrence count differs')
                    need(q['disposition'] in ('ATTRIBUTED_MATERIAL','INDEPENDENTLY_REVIEWED_NONMATERIAL') and hex64(q['proofSha256']) and (q['materialId'] in graph[new] if q['disposition']=='ATTRIBUTED_MATERIAL' else q['materialId'] is None),'unresolved linked token or redaction');objects.add(q['proofSha256'])
                    if q['materialId'] is not None:ids.add(q['materialId'])
            extra=x['additionalMaterials'];need(type(extra) is dict and all(i in graph[new] and hex64(v) for i,v in extra.items()) and ids|set(extra)==set(graph[new]),'native/generated/embedded material coverage differs');objects.update(extra.values())
            z=relink[new];shape(z,'result originalSha256 rebuiltOrRelinkedSha256 proofSha256');need(z['result']=='PASS' and z['originalSha256']==artifact['targetProduct'][old] and hex64(z['rebuiltOrRelinkedSha256']) and hex64(z['proofSha256']),'actual independently reviewed per-target rebuild/relink proof missing');objects.add(z['proofSha256'])
    need(len(files['rebuild.md'].strip())>=100 and verify_objects(objects)==objects,'source/notice/rights/link/relink actual object proof missing')
    return {'reviewedMaterialCoverage':'PASS','materials':len(used),'objects':objects}


def sha_file(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()


def deterministic_zip(path,files):
    expected={name:(sha(source) if isinstance(source,bytes) else sha_file(source)) for name,source in files.items()}
    need(all(not n.startswith('materials/') or n.split('/')[-1]==h for n,h in expected.items()),'content-addressed release object changed')
    with zipfile.ZipFile(path,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for name,source in sorted(files.items()):
            info=zipfile.ZipInfo(name,date_time=(1980,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.create_system=3;info.external_attr=(stat.S_IFREG|(0o755 if name=='nsh' else 0o644))<<16
            info._compresslevel=6
            with z.open(info,'w',force_zip64=True) as out:
                if isinstance(source,bytes):out.write(source)
                else:
                    with source.open('rb') as f:
                        while chunk:=f.read(1<<20):out.write(chunk)
    with zipfile.ZipFile(path) as z:
        need(set(z.namelist())==set(expected),'assembled ZIP inventory differs')
        for name,h in expected.items():
            with z.open(name) as f:need(hashlib.file_digest(f,'sha256').hexdigest()==h,'assembled ZIP member digest differs')


def assemble(out,pair,review_raw,fixture_raw,files,materials,objects,artifacts,attestations):
    # Candidate-only assets are reproducibly assembled only after all validation.
    need(not out.exists() and not out.is_symlink(),'fresh candidate directory required')
    a=artifacts['android'];l=artifacts['linux']
    for kind,artifact in artifacts.items():
        pin=pair['producers'][kind]
        need(sha_file(artifact['product'])==pin['productSha256'] and sha_file(artifact['report'])==pin['reportSha256'] and sha(artifact['receipt'])==pin['receiptSha256'],'validated material inputs changed before candidate assembly')
        if kind=='android':need(sha(artifact['sdk'])==pin['sdkSha256'],'validated SDK receipt changed')
        for target,row in artifact['reportJson']['targets'].items():
            mp=artifact['maps'][kind+'-'+target+'.map.gz'];need(sha_file(mp)==row['retainedPublicMap']['gzipSha256'],'validated sanitized map changed')
    out.mkdir(mode=0o700)
    aar=out/'nsh-android-0.11.1-r1.aar';aar.write_bytes(a['product'].read_bytes())
    need(sha_file(aar)==pair['producers']['android']['productSha256'] and sha_file(l['product'])==pair['producers']['linux']['productSha256'],'validated product changed before assembly')
    cli=out/'nsh-linux-x64-0.11.1-r1.zip';deterministic_zip(cli,{'nsh':l['product'],'LICENSE-APACHE':l['license']})
    with zipfile.ZipFile(cli) as z:
        with z.open('nsh') as f:need(hashlib.file_digest(f,'sha256').hexdigest()==pair['producers']['linux']['productSha256'],'assembled Linux payload differs')
    evidence={**files,'pair.json':pack(pair),'review.json':review_raw,'native-fixture.json':fixture_raw,'android-producer-receipt.json':a['receipt'],'linux-producer-receipt.json':l['receipt'],'android-material-observation.json':a['report'],'linux-material-observation.json':l['report'],'android-sdk-observation.json':a['sdk'],'LICENSE-APACHE':a['license'],**attestations}
    for artifact in (a,l):evidence.update({'maps/'+n:p for n,p in artifact['maps'].items()})
    evidence.update({'materials/'+h:materials/h for h in objects});ev=out/'nsh-android-cli-0.11.1-r1-evidence.zip';deterministic_zip(ev,evidence)
    assets={p.name:{'bytes':p.stat().st_size,'sha256':sha_file(p)} for p in (aar,cli,ev)}
    manifest={'schema':1,'scope':'android-cli-promotion-candidate-only','tagProposal':G.TAG,'upstream':UPSTREAM,'producerPair':pair_producers(pair),'pairSha256':sha(pack(pair)),'nativeFixtureReceiptSha256':sha(fixture_raw),'independentReviewSha256':sha(review_raw),'assets':assets,'kotlinStdlib':{'version':'2.1.20','sha256':G.KOTLIN},'androidMinSdk':28,'androidAbis':['arm64-v8a','armeabi-v7a','x86_64'],'formalReleaseAuthorized':False,'publishAuthorized':False,'consumerDefaultAuthorized':False}
    (out/'candidate-manifest.json').write_bytes(pack(manifest));assets['candidate-manifest.json']={'bytes':(out/'candidate-manifest.json').stat().st_size,'sha256':sha_file(out/'candidate-manifest.json')};(out/'SHA256SUMS').write_text(''.join(v['sha256']+'  '+k+'\n' for k,v in sorted(assets.items())),encoding='ascii',newline='\n')
    return manifest


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('android-artifact','linux-artifact','pair','native-receipt','native-log','review-directory'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--pair-sha256',required=True);p.add_argument('--review-sha256',required=True);p.add_argument('--candidate-output',type=Path);a=p.parse_args()
    pair=pair_claim(G.read_file(a.pair,1<<20),a.pair_sha256)
    def api(path):return parse(bounded_output(['gh','api',f'repos/{REPO}/{path}'],limit=2<<20,timeout=60))
    with tempfile.TemporaryDirectory(prefix='nsh-cross-run-pair-') as t:
        temp=Path(t);artifacts={};attest={}
        for kind,path in (('android',a.android_artifact),('linux',a.linux_artifact)):
            pin=pair['producers'][kind];online_identity(kind,pin,api);artifact=artifact_bytes(kind,G.read_file(path,pin['zipBytes']),pin,temp);artifacts[kind]=artifact
            for n in ('product','report'):attest[kind+'-'+n+'-attestation-verification.json']=verify_attestation(artifact[n],pin,artifact['subjects'])
        fixture_raw=G.read_file(a.native_receipt,1<<20)
        verify_fixture(pair,fixture_raw,G.read_file(a.native_log,8<<20),api,fixture_log_transport)
        d=a.review_directory;need(d.is_dir() and not d.is_symlink() and {x.name for x in d.iterdir()}==REVIEW_FILES|{'review.json','materials'},'exact independent review directory');review_raw=G.read_file(d/'review.json',1<<20);files={n:G.read_file(d/n,32<<20) for n in REVIEW_FILES}
        review=material_review(review_raw,a.review_sha256,pair,artifacts,files,lambda objects:G.verify_material_objects(d/'materials',objects))
        if a.candidate_output:assemble(a.candidate_output,pair,review_raw,fixture_raw,files,d/'materials',review['objects'],artifacts,attest)
    print(json.dumps({'scope':'ANDROID_CLI_CROSS_RUN_PACKAGE_CANDIDATE','producerPair':'PASS','originAttestations':'PASS','newPairedNativeFixture':'PASS','independentMaterialReview':'PASS','packageCandidateAssembled':bool(a.candidate_output),'releaseStatus':'BLOCKED_PENDING_FORMAL_PACKAGE_ATTEST_AND_APPROVAL','publishAuthorized':False,'consumerDefaultAuthorized':False},sort_keys=True));return 0

if __name__=='__main__':raise SystemExit(main())
