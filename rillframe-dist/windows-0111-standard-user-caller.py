"""Separate candidate-only harmless standard-user hosted caller, hardfalse."""
import hashlib,json,os,runpy,secrets,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent;ROOT=HERE.parent
G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
def need(ok):G["need"](ok,"STANDARD_USER_PREFLIGHT_CALLER_NONPASS")
def sha(raw):return hashlib.sha256(raw).hexdigest()
def ordinary(p,directory):
    need(p.is_absolute() and p.resolve(strict=True)==p and (p.is_dir() if directory else p.is_file()) and all(not x.is_symlink() and not getattr(x.lstat(),"st_file_attributes",0)&0x400 for x in (p,*p.parents)))
    return p
DYNAMIC_SOURCE_NAMES=("windows-0111-standard-user-admission.py","windows-0111-standard-user-policy-proposal.json","producer-evidence-history/52721133852/native-baseline-evidence.json","producer-evidence-history/52727797385/standard-user-preflight.json","producer-evidence-history/52729481921/standard-user-preflight.json","producer-evidence-history/52730726113/standard-user-preflight.json","producer-evidence-history/52731874708/standard-user-preflight.json","producer-evidence-history/52732697299/standard-user-preflight.json","producer-evidence-history/52733792358/standard-user-preflight.json","producer-evidence-history/52735640681/standard-user-preflight.json","producer-evidence-history/52737169656/standard-user-preflight.json","producer-evidence-history/52738555064/standard-user-preflight.json","producer-evidence-history/52740095977/standard-user-preflight.json","producer-evidence-history/52742091125/standard-user-preflight.json","producer-evidence-history/52743118584/standard-user-preflight.json","producer-evidence-history/52744251066/standard-user-preflight.json","producer-evidence-history/52746097448/standard-user-preflight.json","producer-evidence-history/52749966159/standard-user-cpwl-preflight.json","producer-evidence-history/52751914911/standard-user-cpwl-preflight.json","producer-evidence-history/52753397855/standard-user-cpwl-preflight.json","producer-evidence-history/52755226390/standard-user-cpwl-preflight.json","producer-evidence-history/52758107086/standard-user-cpwl-preflight.json","observe-windows-0111-producer.py")
def dynamic_pins(head):
    out={}
    for n in DYNAMIC_SOURCE_NAMES:
        p=ordinary(HERE/n,False);raw=subprocess.check_output(["git","show",head+":rillframe-dist/"+n],cwd=ROOT,timeout=30)
        need(0<len(raw)<=1<<20 and p.read_bytes()==raw);out[n]=sha(raw)
    return out
def runtime_policy(policy,head):
    exe=ordinary(Path(sys.executable),False);cache=ordinary(Path(os.environ["RUNNER_TOOL_CACHE"]),True)
    rel=exe.relative_to(cache)
    need(len(rel.parts)==4 and rel.parts[0].casefold()=="python" and rel.parts[1]==".".join(str(x) for x in sys.version_info[:3]) and rel.parts[2].casefold()=="x64" and rel.parts[3].casefold()=="python.exe")
    need(sys.version_info[:2]==(3,12) and sys.maxsize>2**32 and exe.stat().st_size==policy["python"]["size"] and sha(exe.read_bytes())==policy["python"]["sha256"])
    need(sys.flags.isolated==1 and sys.flags.no_site==1 and sys.flags.dont_write_bytecode==1)
    return {"pythonPath":str(exe),"pythonSha256":policy["python"]["sha256"],"sourcePins":{**policy["sourcePins"],**dynamic_pins(head)},"privilegeNames":policy["privilegeNames"],"modulePins":policy["modulePins"],"admissionSha256":sha(G["canonical"](policy))}
FAILURE_CODES=frozenset(("STANDARD_USER_HOST_MATERIAL_NONPASS","STANDARD_USER_PREFLIGHT_OWNER_NONPASS","name","account-existing","account-create","account-identity","account-membership","account-delete","account-absent","password","logon","token","token-close","sid","net-buffer","owner-context","not-admitted","profile-existing","profile-load","profile-identity","profile-unload","profile-delete","profile-absent","ui-name","ui-create","ui-identity","ui-restore","ui-close","ui-drain","owner","inputs","pipe","attributes","create","job","identity","resume","capture","drain","close","proof"))
def failure_code(problem):
    # Only exact one-value finite diagnostic, never arbitrary exception
    # text, usernames, paths, credentials, output or a traceback.
    if type(problem).__name__ in ("Refusal","MembershipFailure","TokenDiagnosticFailure","ProvisioningFailure","MaterialDiagnosticFailure","ScopeError","JobError","ValueError") and len(problem.args)==1 and type(problem.args[0]) is str and problem.args[0] in FAILURE_CODES:return problem.args[0]
    return "UNVERIFIED"
def failure(expected,problem):
    diagnostic=None;token_diagnostic=None;material_diagnostic=None;owner_diagnostic=None;profile_diagnostic=None;ui_diagnostic=None;job_diagnostic=None;provisioning=None;cleanup=False;cleanup_stage="UNVERIFIED"
    if type(problem).__name__ in ("MembershipFailure","ProvisioningFailure"):
        account=runpy.run_path(str(HERE/"windows-0111-standard-user-account.py"))
        if problem.diagnostic is not None:
            diagnostic=account["validate_membership_report"](problem.diagnostic)
            need(all(diagnostic[k] is not None for k in ("direct","includingIndirect","usersAliasLookup")))
        if problem.provisioningDiagnostic is not None:provisioning=account["validate_provisioning"](problem.provisioningDiagnostic)
        if getattr(problem,"tokenDiagnostic",None) is not None:token_diagnostic=account["validate_token_diagnostic"](problem.tokenDiagnostic)
        need(type(problem.accountCleanupVerified) is bool and problem.cleanupStage in ("NOT_RUN","UNVERIFIED","EXACT_SID_DELETED_ABSENT") and problem.accountCleanupVerified==(problem.cleanupStage=="EXACT_SID_DELETED_ABSENT"))
        cleanup=problem.accountCleanupVerified;cleanup_stage=problem.cleanupStage
    if type(problem).__name__=="TokenDiagnosticFailure":
        account=runpy.run_path(str(HERE/"windows-0111-standard-user-account.py"));token_diagnostic=account["validate_token_diagnostic"](problem.tokenDiagnostic)
    if getattr(problem,"materialDiagnostic",None) is not None:
        runtime=runpy.run_path(str(HERE/"windows-0111-standard-user-runtime.py"));material_diagnostic=runtime["validate_material_diagnostic"](problem.materialDiagnostic)
    if getattr(problem,"ownerDiagnostic",None) is not None:
        stage=runpy.run_path(str(HERE/"windows-0111-standard-user-stage.py"));owner_diagnostic=stage["validate_lifecycle"](problem.ownerDiagnostic)
    if getattr(problem,"profileDiagnostic",None) is not None:
        scope=runpy.run_path(str(HERE/"windows-0111-standard-user-scope.py"));profile_diagnostic=scope["validate_profile_diagnostic"](problem.profileDiagnostic)
    if getattr(problem,"uiDiagnostic",None) is not None:
        scope=runpy.run_path(str(HERE/"windows-0111-standard-user-scope.py"));ui_diagnostic=scope["validate_ui_diagnostic"](problem.uiDiagnostic)
    if getattr(problem,"jobDiagnostic",None) is not None:
        job=runpy.run_path(str(HERE/"windows-0111-standard-user-job.py"));job_diagnostic=job["validate_job_diagnostic"](problem.jobDiagnostic)
    return {"schema":9,"status":"STANDARD_USER_PREFLIGHT_NONPASS","failureBoundary":failure_code(problem),"membershipDiagnostic":diagnostic,"tokenDiagnostic":token_diagnostic,"materialDiagnostic":material_diagnostic,"ownerDiagnostic":owner_diagnostic,"profileDiagnostic":profile_diagnostic,"uiDiagnostic":ui_diagnostic,"jobDiagnostic":job_diagnostic,"membershipProvisioning":provisioning,"accountCleanupStage":cleanup_stage,**expected,"restrictedBaseline":{"status":"NOT_PASS","runId":G["RESTRICTED_RUN"],"jobId":G["RESTRICTED_JOB"],"artifactId":G["RESTRICTED_ARTIFACT"],"receiptSha256":G["RESTRICTED_RECEIPT"]},"accountCleanupVerified":cleanup,"externalCallerVerified":False,"cargoInvoked":False,"candidateLoaded":False,"nativeLoadAuthorized":False,"releaseAuthorized":False,"retentionAuthorized":False}
def main():
    # No output/scratch/account/API before exact immutable source admission.
    policy=G["require_cpas_admission"](os.environ)
    need(os.name=="nt")
    obs=runpy.run_path(str(HERE/"observe-windows-0111-producer.py"))
    head=obs["run"](["git","rev-parse","HEAD"]);tree=obs["run"](["git","rev-parse","HEAD^{tree}"])
    obs["hosted_identity"](os.environ,head,tree);obs["attest_source_paths"]()
    runner=ordinary(Path(os.environ["RUNNER_TEMP"]).resolve(strict=True),True)
    runid=int(os.environ["GITHUB_RUN_ID"]);dest=runner/f"nsh-0111-standard-preflight-{runid}"
    need(not dest.exists() and not dest.is_symlink() and not (runner/"nsh-desktop-cargo").exists())
    expected={"recipeHead":head,"recipeTree":tree,"runId":runid,"nonce":secrets.token_hex(16),"policySha256":sha(G["canonical"](policy))}
    dest.mkdir(exist_ok=False)
    try:
        effective=runtime_policy(policy,head);owner=runpy.run_path(str(HERE/"windows-0111-standard-user-owner.py"))
        row=owner["run_preflight"](effective,expected)
        G["validate_preflight"](row,expected);obs["attest_source_paths"]()
        need(not (runner/"nsh-desktop-cargo").exists() and not (runner/("rf-standard-preflight-"+expected["nonce"])).exists())
        code=0
    except Exception as problem:
        row=failure(expected,problem);code=2
    raw=G["canonical"](row);need(0<len(raw)<=192<<10)
    paths=runpy.run_path(str(HERE/"windows-desktop-source-paths.py"));paths["require_no_private_paths"](raw)
    with (dest/"standard-user-preflight.json").open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    output=ordinary(Path(os.environ["GITHUB_OUTPUT"]),False)
    need(output.is_relative_to(runner) and output.parent.name=="_runner_file_commands")
    with output.open("a",encoding="ascii",newline="\n") as f:f.write("standard_preflight_ready=true\nrun_id="+str(runid)+"\n")
    return code
if __name__=="__main__":
    try:code=main()
    except Exception:
        print("STANDARD_USER_PREFLIGHT_NOT_ADMITTED_OR_NONPASS");code=2
    raise SystemExit(code)
