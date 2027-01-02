"""Explicit isolated pre-product ordinary source listing observer caller.

No retained external caller qualification; only a sanitized pending receipt.
Separate explicit candidate policy; no default or external authority.
"""
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess

HERE=Path(__file__).resolve().parent
MODE='RF_SOURCE_ORDINARY_MAPPING_ONLY_0111'
SCOPE='ORDINARY_CPWL_SOURCE_LISTING_ONLY_OBSERVATION'
# Exactly mirror the existing LifecycleTrace finite phase registry. A pure test
# checks equality to the registry, so new labels require explicit source review.
TRACE_PHASES=frozenset(('account-cleanup', 'account-dependent-close', 'account-ready', 'job-call', 'manifest-create', 'manifest-hold', 'manifest-remove', 'manifest-validate', 'material', 'material-release', 'profile', 'profile-cleanup', 'profile-hold', 'resources-complete', 'runtime-dir-create', 'runtime-dir-descriptor', 'runtime-dir-hold', 'runtime-drain', 'runtime-file-close', 'runtime-file-copy', 'runtime-file-create', 'runtime-file-descriptor', 'runtime-file-final-hold', 'runtime-file-identity', 'runtime-release', 'runtime-remove-directory', 'runtime-remove-file', 'runtime-scope', 'ui', 'ui-cleanup', 'work-absent', 'work-create', 'work-dacl', 'work-descriptor', 'work-drain', 'work-hold', 'work-remove', 'work-retain', 'work-scope'))
TRACE_CLEANUP_PHASES=frozenset(('account-cleanup', 'account-dependent-close', 'manifest-remove', 'material-release', 'profile-cleanup', 'runtime-drain', 'runtime-file-close', 'runtime-release', 'runtime-remove-directory', 'runtime-remove-file', 'ui-cleanup', 'work-absent', 'work-drain', 'work-remove'))


def need(ok):
    if not ok:raise ValueError('ORDINARY_SOURCE_LISTING_CALLER_NONPASS')


def load(name):return runpy.run_path(str(HERE/('windows-0111-'+name+'.py')))
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()+b'\n'
def sha(b):return hashlib.sha256(b).hexdigest()


def selected(env):
    flag=env.get(MODE,'false');need(flag in ('true','false'))
    if flag=='false':return False
    need(load('listing-only')['selected'](env) and env.get('RF_SOURCE_MAPPING_ONLY_0111','false')=='false')
    return True


def require(env):
    need(selected(env));return load('ordinary-source-listing-owner')['require_hosted_parent'](env)


def validate_owned(actual,source,identity):
    """Recompute the closed source-only result against exact retained receipt.

    Never turn this same process into independent external caller authority.
    """
    O=load('ordinary-source-listing-owner');G=load('standard-user-contract');P=load('standard-user-cpwl');N=load('same-run-native');A=load('standard-user-account')
    need(set(actual)=={'scope','expected','sourceExpected','actual','membershipProvisioning','initialToken','userenvObservation','runtimeManifest','cleanupVerified','externalCallerVerified','runtimeTrustAuthorized','testExecutionAuthorized','productBuildAuthorized','releaseAuthorized'} and actual['scope']=='ORDINARY_CPWL_PROVISIONED_SOURCE_LISTING_PENDING_EXTERNAL_CALLER' and actual['cleanupVerified'] is True and all(actual[k] is False for k in ('externalCallerVerified','runtimeTrustAuthorized','testExecutionAuthorized','productBuildAuthorized','releaseAuthorized')))
    expected=actual['expected'];need(set(expected)=={'recipeHead','recipeTree','runId','nonce','policySha256'} and all(expected[k]==identity[v] for k,v in (('recipeHead','recipeHeadSha'),('recipeTree','recipeTree'),('runId','runId'))) and G['nonce'](expected['nonce']) and G['digest'](expected['policySha256']))
    se={k:identity[k] for k in ('recipeHeadSha','recipeTree','runId','runAttempt')};need(actual['sourceExpected']==se)
    p=actual['actual'];need(set(p)=={'scope','claim','claimSha256','resultSha256','fileCapture','child','members','actualSupervisorToken','outerJob','externalCallerVerified','runtimeTrustAuthorized','testExecutionAuthorized','releaseAuthorized'} and p['scope']=='ORDINARY_CPWL_SOURCE_OWNER_PENDING_EXTERNAL_CALLER' and all(p[k] is False for k in ('externalCallerVerified','runtimeTrustAuthorized','testExecutionAuthorized','releaseAuthorized')))
    claim=p['claim'];need(set(claim)=={'scope','ordinaryPolicySha256','harmlessClaim','expected','pins','supervisorRoot','runtimeTrustAuthorized','testExecutionAuthorized'} and claim['scope']=='EXACT_ORDINARY_SOURCE_LISTING_CLAIM' and claim['ordinaryPolicySha256']==O['APPROVED_POLICY_SHA'] and claim['expected']==se and claim['runtimeTrustAuthorized'] is claim['testExecutionAuthorized'] is False)
    closure=claim['pins']['sourceClosure'];need(set(claim['pins'])=={'exe','receipt','sourceClosure'} and set(closure)=={'count','sha256'} and type(closure['count']) is int and closure['count']==len(O['listing_source_names']('sourceTestVariant' in identity)) and G['digest'](closure['sha256']))
    token=P['child_token'](actual['initialToken'],p['actualSupervisorToken']);h=claim['harmlessClaim'];need(h['nonce']==expected['nonce'] and h['token']==token and h['privilegeNames']==list(A['PRIVILEGE_NAMES']))
    A['validate_provisioning'](actual['membershipProvisioning'],complete=True);load('standard-user-cpwl-userenv')['require_reviewed'](actual['userenvObservation'])
    runtime=load('standard-user-runtime');manifest=runtime['validate_manifest'](actual['runtimeManifest'],cpwl=True,native_layout=True);need(h['runtimeManifestSha256']==sha(G['canonical'](manifest)))
    child=p['child'];proof=P['validate_file_proof'](G['canonical'](child['baselineProof']),h);runtime['verify_subset'](manifest['modules'],proof['moduleSubset'],native_layout=True);runtime['verify_subset'](manifest['stdlib'],proof['stdlibSubset'])
    q=N['strict_json'](source);meta=q['compile']['actualTestExe'];receipt,imports=O['exact_source_receipt'](source,se,meta);need((q.get('schema')==3)==('sourceTestVariant' in identity) and ('sourceTestVariant' not in identity or N['canonical'](q['sourceTestVariant'])==N['canonical'](identity['sourceTestVariant'])));need(claim['pins']['exe']['sha256']==meta['sha256'] and claim['pins']['exe']['bytes']==meta['bytes'] and claim['pins']['receipt']['sha256']==sha(source) and claim['pins']['receipt']['bytes']==len(source))
    progress=receipt['postCompileProgress'];d=[x for x in progress['peDescriptorDiagnostic']['rows'] if x['knownAllowedName']=='comctl32.dll'];need(len(d)==1);pe=progress['peThunkProof']['rows'][d[0]['descriptorIndex']];lo,hi=pe['iatRvaRange'];count=pe['numThunks'];need(0<count<=4096 and hi-lo==8*(count+1));slots=tuple(lo+8*i for i in range(count))
    raw=canon(child);O['validate_child_result'](raw,claim,slots);O['validate_outer_members'](p['members'],claim,child)
    f=p['fileCapture'];need(set(f)=={'claimSize','claimSha256','resultSize','resultSha256','claimIdentitySha256','resultIdentitySha256','noDeleteHold','noWriteFinalHold','naturalDrain'} and all(f[k] is True for k in ('noDeleteHold','noWriteFinalHold','naturalDrain')) and G['digest'](f['claimIdentitySha256']) and G['digest'](f['resultIdentitySha256']) and f['claimIdentitySha256']!=f['resultIdentitySha256'])
    claim_raw=G['canonical']({'schema':1,'claim':claim,'claimIdentitySha256':f['claimIdentitySha256'],'resultIdentitySha256':f['resultIdentitySha256']});need(f['claimSha256']==p['claimSha256']==sha(claim_raw) and f['claimSize']==len(claim_raw) and 0<len(claim_raw)<=4096 and f['resultSha256']==p['resultSha256']==sha(raw) and f['resultSize']==len(raw) and 0<len(raw)<=O['RESULT_CAP'])
    need(p['outerJob']=={'activeLimit':3,'total':3,'active':0,'rootExit':0,'assignedBeforeResume':True,'naturalDrain':True,'forcedTermination':False})
    return actual



def project_owner_failure(trace_observation):
    """Only finite existing phase labels; no exception, error code, path or identity."""
    trace=trace_observation[0] if type(trace_observation) is list and len(trace_observation)==1 else None
    def phase(row,allowed):
        label=row.get('phase') if type(row) is dict else None
        return label if type(label) is str and label in allowed else None
    first=phase(getattr(trace,'first',None),TRACE_PHASES-TRACE_CLEANUP_PHASES)
    cleanup=phase(getattr(trace,'cleanup',None),TRACE_CLEANUP_PHASES)
    # Absence of recorded failure never claims cleanup completed.
    material=None
    raw=getattr(trace,'material',None)
    if first=='material' and type(raw) is dict:
        try:
            R=load('standard-user-runtime');R['validate_material_diagnostic'](raw)
            need(raw['schema']==3 and raw['stage']!='runtime-cleanup')
            material={k:raw[k] for k in ('stage','rowKind','rowIndex','stdlibHoldStage')}
        except (ValueError,KeyError,TypeError):
            pass  # Preserve the original failure without unqualified finer evidence.
    result={'firstPhase':first,'cleanupPhase':cleanup,'cleanupStatus':'failure-observed' if cleanup else 'unknown','material':material}
    raw=getattr(trace,'job',None)
    if first=='job-call' and type(raw) is dict:
        try:result['job']=load('ordinary-source-listing-owner')['validate_job_call_diagnostic'](raw)
        except (ValueError,KeyError,TypeError):pass
    return result


def validate_owner_diagnostic(value):
    need(type(value) is dict and set(value) in ({'firstPhase','cleanupPhase','cleanupStatus','material'},{'firstPhase','cleanupPhase','cleanupStatus','material','job'}))
    first=value['firstPhase'];cleanup=value['cleanupPhase']
    need(first is None or type(first) is str and first in TRACE_PHASES-TRACE_CLEANUP_PHASES)
    need(cleanup is None or type(cleanup) is str and cleanup in TRACE_CLEANUP_PHASES)
    need(value['cleanupStatus']==('failure-observed' if cleanup else 'unknown'))
    if 'job' in value:
        need(first=='job-call');load('ordinary-source-listing-owner')['validate_job_call_diagnostic'](value['job'])
    m=value['material']
    if m is not None:
        need(first=='material' and type(m) is dict and set(m)=={'stage','rowKind','rowIndex','stdlibHoldStage'})
        R=load('standard-user-runtime');stages=R['MATERIAL_STAGES'];limits=R['MATERIAL_LIMITS']
        stage=m['stage'];kind=m['rowKind'];i=m['rowIndex'];hold=m['stdlibHoldStage']
        need(type(stage) is str and stage in stages and stage!='runtime-cleanup' and kind==stages[stage])
        need(i is None if kind is None else type(i) is int and 0<=i<=limits[kind]-1+(1 if kind in ('module','held') else 0))
        need(hold is None or stage=='stdlib-hold' and type(hold) is str and hold in ('path','open','canonical','identity','hash','rehash','close'))


def record_owner_nonpass(row,trace_observation):
    # This can annotate only the existing failure; it cannot change authority.
    need(row['status']=='NONPASS' and row['failedStage']=='ordinary-owner')
    row['ordinaryOwnerDiagnostic']=project_owner_failure(trace_observation)
    return row

def validate(row,identity,source=None):
    false=('externalCallerVerified','runtimeTrustAuthorized','testBodiesExecuted','testExecutionAuthorized','nativeProductAuthorized','candidateDllLoaded','foreignExecuted','releaseAuthorized')
    common=set(identity)|{'schema','scope','status','failedStage',*false}
    need(type(row) is dict and row['schema']==1 and type(row['schema']) is int and row['scope']==SCOPE and all(type(row[k]) is type(v) and row[k]==v for k,v in identity.items()) and all(row[k] is False for k in false))
    if row['status']=='NONPASS':
        need(row['failedStage'] in ('held-source','static-manifest','ordinary-owner','post-owner-recheck'))
        if row['failedStage']=='static-manifest':
            need(set(row)==common|{'staticManifestClass'} and type(row['staticManifestClass']) is str and row['staticManifestClass'] in ('absent','default-no-common-controls','unsupported'))
        elif row['failedStage']=='ordinary-owner':
            need(set(row)==common|{'ordinaryOwnerDiagnostic'});validate_owner_diagnostic(row['ordinaryOwnerDiagnostic'])
        else:need(set(row)==common)
    else:
        need(row['status']=='PENDING_EXTERNAL_CALLER' and row['failedStage'] is None and set(row)==common|{'sourceFirstSha256','actual'} and type(source) is bytes and row['sourceFirstSha256']==sha(source));validate_owned(row['actual'],source,identity)
    return row


def typed_listing_identity(D,env,identity):
    proof=D['variant_for_source'](env,HERE.parent,lineage=False)
    return identity if proof is None else {**identity,'sourceTestVariant':proof['variant']}

def observe(lease,env,identity,work):
    require(env);require(os.environ);need(lease is not None)
    D=load('source-compile-diagnostic');_,current,_,_=D['require_source_first_admission'](env);need(current==identity and work==Path(env['RUNNER_TEMP']).resolve(strict=True)/f"nsh-0111-producer-{current['runId']}")
    identity=typed_listing_identity(D,env,identity)
    row={'schema':1,'scope':SCOPE,**identity,'status':'NONPASS','failedStage':'held-source',**dict.fromkeys(('externalCallerVerified','runtimeTrustAuthorized','testBodiesExecuted','testExecutionAuthorized','nativeProductAuthorized','candidateDllLoaded','foreignExecuted','releaseAuthorized'),False)}
    trace_observation=[]
    try:
        F=load('final-link-proof');O=load('ordinary-source-listing-owner');C=load('standard-user-native-caller');G=load('standard-user-contract')
        hold=D['held_variant_source_first'] if 'sourceTestVariant' in identity else load('product-root-route')['held_source_first']
        with hold(F,env,work,F['api_scope']()) as held:
            binding=held['binding'];args=(binding,HERE.parent,work/'cargo',work,env);exe,receipt,imports=lease.verify(*args);need(receipt==held['receipt']);raw=(work/'standard-source-first.json').read_bytes();need(raw==D['canonical'](receipt) and sha(raw)==held['proof']['receiptSha256'])
            # The source-first lease remains held. Classify the exact built PE
            # before minting an ordinary account/CPWL Job. Only the existing v6
            # policy remains eligible: absent/default/unsupported stop early.
            meta=receipt['compile']['actualTestExe'];image=exe.read_bytes();need(len(image)==meta['bytes'] and sha(image)==meta['sha256'])
            classification=load('source-comctl-provenance')['classify_manifest'](image);del image
            need(lease.verify(*args)==(exe,receipt,imports) and raw==(work/'standard-source-first.json').read_bytes())
            need(type(classification) is str and classification in ('absent','default-no-common-controls','v6','unsupported'))
            if classification=='v6':
                base={'recipeHead':identity['recipeHeadSha'],'recipeTree':identity['recipeTree'],'runId':identity['runId']};policy=G['require_native_admission'](env);expected=C['expected'](base,policy);effective=C['effective_policy'](policy,base['recipeHead']);row['failedStage']='ordinary-owner'
                intent={'lease':lease,'binding':binding,'producerWork':work,'sourceExpected':{k:identity[k] for k in ('recipeHeadSha','recipeTree','runId','runAttempt')}}
                actual=O['run_provisioned_listing'](effective,expected,intent,trace_observation);row['failedStage']='post-owner-recheck';need(lease.verify(*args)==(exe,receipt,imports) and raw==(work/'standard-source-first.json').read_bytes() and actual['expected']==expected);validate_owned(actual,raw,identity)
        # Publish static nonpass only once the existing held-source context
        # exits normally; cleanup failure remains the original held-source NONPASS.
        if classification!='v6':row.update(failedStage='static-manifest',staticManifestClass=classification)
        else:row.update(status='PENDING_EXTERNAL_CALLER',failedStage=None,sourceFirstSha256=sha(raw),actual=actual)
    except (OSError,ValueError,KeyError,RuntimeError,subprocess.SubprocessError):
        if row['failedStage']=='ordinary-owner':record_owner_nonpass(row,trace_observation) # finite phase only; no exception strings or private path
    return validate(row,identity,raw if row['status']!='NONPASS' else None)


def publish(row):
    require(os.environ);D=load('source-compile-diagnostic');_,identity,_,_=D['require_source_first_admission'](os.environ);work=Path(os.environ['RUNNER_TEMP']).resolve(strict=True)/f"nsh-0111-producer-{identity['runId']}"
    identity=typed_listing_identity(D,os.environ,identity)
    source=None if row['status']=='NONPASS' else D['O']['ordinary'](work/'standard-source-first.json',256<<10);validate(row,identity,source)
    path=work/'source-ordinary-listing-only.json';load('final-link-proof')['exact_new_path'](path);load('standard-user-native-caller')['save'](path,row)
    load('standard-user-native-caller')['workflow_output'](work.parent,{'ordinary_listing_evidence_ready':'true'})
    need(row['status']=='PENDING_EXTERNAL_CALLER')
