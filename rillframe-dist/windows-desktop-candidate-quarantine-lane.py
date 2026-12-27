"""Exact prior sanitized inputs and native-gate receipt for quarantine-only CI."""
import ctypes
import shutil
import time
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import zipfile

HERE=Path(__file__).resolve().parent
REPO="blastmann/rillframe-nsh";REPO_ID=1493890331
WORKFLOW=".github/workflows/rillframe-windows-desktop-release-build.yml"
PLAN_SHA="3077bac247737b3d38afdf76865672430d847c7aeb394f73dab3fdbd73dd1be1"
PLAN_SIZE=548536;PLAN_NAME="nsh-windows-candidate-plan.json"
RECEIPT_NAME="candidate-quarantine-review-only.json"
D3D_TEST="desktop_embed::d3d11::tests::d3d_owner_lease"
NEGATIVE=("publishEligible","noticePolicyApproved","linkedBomVerified","releaseAuthorized","sourceCompletenessVerified","sourceCorrespondenceVerified","relinkVerified","promotionAuthorized","completeToolchainIdentityVerified")
HEX=re.compile(r"[0-9a-f]{64}\Z")
# Immutable public sanitized proof artifacts; no arbitrary run or URL input.
PINS=(dict(role="inventory",run=51920906662,head="8eee929b74bedf9cbd8cbe53a63131e9be499844",branch="proof/windows-desktop-notice-inventory-20261226",event="push",workflow=".github/workflows/rillframe-windows-desktop-notice-inventory-review.yml",artifact=17901283394,name="nsh-windows-desktop-cargo-notice-review-only",zipBytes=44447,zipSha="26b123a3b7798b80c53ab65e849e182a2ebd816e0e5e9438e8ca95d241a24c16",expires="2027-01-02T08:21:22Z",member="notice-review-only.json",innerBytes=379382,innerSha="5040991411b34008e364d0ee4cb3c49f62ee7c19b2e9cd49bb6a31ee46d86377"),
      dict(role="stage",run=51923951099,head="baffc921c9ad848b5a2d751f6e880e7c418906e3",branch="proof/windows-desktop-notice-stage-20261226",event="push",workflow=".github/workflows/rillframe-windows-desktop-notice-stage-review.yml",artifact=17902697894,name="nsh-windows-desktop-notice-stage-review-only",zipBytes=48176,zipSha="25c8a2a5081e8d1a2d83814244c6807320961980d1723ac2554037f90b9fe536",expires="2027-01-02T08:48:36Z",member="review-metadata.json",innerBytes=159458,innerSha="b7be5b764a87a8f9d60d12050219d8633fd192327d29cfcc58eff364cd428916"),
      dict(role="link",run=51930837038,head="40c8698cc43593cdc595cd8d840986f1aad47ecc",branch="main",event="workflow_dispatch",workflow=WORKFLOW,artifact=17905969569,name="nsh-windows-desktop-link-review-only",zipBytes=7197,zipSha="082ed8900a48fcfad7c3f58337995c4dd37025acae482b965bf9f0078e2374ca",expires="2027-01-02T10:22:03Z",member="link-review-only.json",innerBytes=29614,innerSha="6938726f3db9b377f9b63d14145520b62778cab5a10b0ca843e1932db0363d75"))

def need(ok,msg):
    if not ok:raise ValueError(msg)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(row):return (json.dumps(row,ensure_ascii=True,sort_keys=True,indent=2)+"\n").encode("ascii")
def pairs(rows):
    out={}
    for k,v in rows:need(k not in out,"duplicate metadata key");out[k]=v
    return out
def bad(_):raise ValueError("nonfinite metadata")
def parse(raw):return json.loads(raw.decode("utf8"),object_pairs_hook=pairs,parse_constant=bad)
def exact(value,fields):need(type(value) is dict and all(k in value and type(value[k]) is type(v) and value[k]==v for k,v in fields.items()),"exact quarantine metadata mismatch")
def digest(x):return type(x) is str and HEX.fullmatch(x) is not None

def verify_prior(pin,run,artifact):
    exact(run,{"id":pin["run"],"head_sha":pin["head"],"head_branch":pin["branch"],"event":pin["event"],"path":pin["workflow"],"status":"completed","conclusion":"success","run_attempt":1})
    exact(run.get("repository"),{"id":REPO_ID,"full_name":REPO});exact(run.get("head_repository"),{"id":REPO_ID,"full_name":REPO})
    exact(artifact,{"id":pin["artifact"],"name":pin["name"],"expired":False,"size_in_bytes":pin["zipBytes"],"digest":"sha256:"+pin["zipSha"],"expires_at":pin["expires"]})
    exact(artifact.get("workflow_run"),{"id":pin["run"],"head_sha":pin["head"],"head_branch":pin["branch"],"repository_id":REPO_ID,"head_repository_id":REPO_ID})

def unpack_prior(pin,raw):
    need(type(raw) is bytes and len(raw)==pin["zipBytes"] and sha(raw)==pin["zipSha"],"prior exact ZIP bytes differ")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        rows=z.infolist();need(len(rows)==1,"prior ZIP cardinality");m=rows[0]
        need(m.filename==m.orig_filename==pin["member"] and not m.is_dir() and m.file_size==pin["innerBytes"] and m.compress_type in (0,8) and not m.flag_bits&1 and m.create_system in (0,3),"prior ZIP member shape")
        need(stat.S_ISREG(m.external_attr>>16) if m.create_system==3 else not m.external_attr&(0x10|0x08|0x400),"prior ZIP regular member")
        with z.open(m) as stream:v=stream.read(pin["innerBytes"]+1)
    need(len(v)==pin["innerBytes"] and sha(v)==pin["innerSha"],"prior sanitized JSON differs")
    return v

def acquire_plan(gh,planner):
    raws=[]
    for pin in PINS:
        run=parse(gh(f"repos/{REPO}/actions/runs/{pin['run']}",limit=256*1024))
        asset=parse(gh(f"repos/{REPO}/actions/artifacts/{pin['artifact']}",limit=128*1024))
        verify_prior(pin,run,asset)
        raw=gh(f"repos/{REPO}/actions/artifacts/{pin['artifact']}/zip",limit=pin["zipBytes"])
        raws.append(unpack_prior(pin,raw))
    value=canonical(planner(*raws));need(len(value)==PLAN_SIZE and sha(value)==PLAN_SHA,"regenerated exact candidate plan differs")
    return value

def validate_mode(candidate,hosted,link,prelink,reviewed,skip,offline):
    if candidate:
        need(type(hosted) is dict and hosted.get("runAttempt")==1 and type(hosted.get("runAttempt")) is int and link is True and prelink is True and not reviewed and skip is False and offline is False,"quarantine requires fresh full explicit native review and no release/offline mode")

def validate_environment(env):
    exact(dict(env),{"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_REPOSITORY":REPO,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REF":"refs/heads/main","GITHUB_RUN_ATTEMPT":"1","GITHUB_WORKFLOW_REF":f"{REPO}/{WORKFLOW}@refs/heads/main"})
    need(re.fullmatch(r"[0-9a-f]{40}",env.get("GITHUB_SHA","")) and re.fullmatch(r"[1-9][0-9]{0,18}",env.get("GITHUB_RUN_ID","")),"fresh hosted identity")

def plain_runner(env):
    root=Path(env["RUNNER_TEMP"]);need(root.is_absolute() and ".." not in root.parts,"absolute hosted scratch")
    for d in (root,*root.parents):
        info=d.lstat();need(stat.S_ISDIR(info.st_mode) and not getattr(info,"st_file_attributes",0)&1024,"linked hosted scratch")
    return root

def read_plan(path,env):
    root=plain_runner(env);path=Path(path);need(str(path)==str(root/PLAN_NAME),"exact owned plan file required")
    info=path.lstat();need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and not getattr(info,"st_file_attributes",0)&1024 and info.st_size==PLAN_SIZE,"ordinary candidate plan")
    ident=lambda i:(i.st_dev,i.st_ino,i.st_mode,i.st_nlink,i.st_mtime_ns,i.st_size)
    with path.open("rb") as f:
        need(ident(os.fstat(f.fileno()))==ident(info),"candidate plan replaced")
        raw=f.read(PLAN_SIZE+1)
        need(len(raw)==PLAN_SIZE and sha(raw)==PLAN_SHA and ident(os.fstat(f.fileno()))==ident(info) and ident(path.lstat())==ident(info),"candidate plan identity differs")
    return raw

def capture_native_proof(argv,cwd,env,*,timeout=900):
    """Bound Windows stdout and own the full test tree before any execution.

    Do not use Popen's already-running root or a blocking reader future: a
    descendant may retain stdout even after that root exits. The suspended
    root is assigned to a private kill-on-close job before ResumeThread.
    """
    need(os.name=="nt" and type(timeout) in (int,float) and 0<timeout<=900,
         "Windows native capture deadline")
    import _winapi
    import msvcrt
    from ctypes import wintypes as w
    kernel=ctypes.WinDLL("kernel32.dll",use_last_error=True,winmode=0x800)

    class BasicLimits(ctypes.Structure):
        _fields_=[("PerProcessUserTimeLimit",ctypes.c_longlong),("PerJobUserTimeLimit",ctypes.c_longlong),
                  ("LimitFlags",w.DWORD),("MinimumWorkingSetSize",ctypes.c_size_t),("MaximumWorkingSetSize",ctypes.c_size_t),
                  ("ActiveProcessLimit",w.DWORD),("Affinity",ctypes.c_size_t),("PriorityClass",w.DWORD),("SchedulingClass",w.DWORD)]
    class IoCounters(ctypes.Structure):
        _fields_=[(n,ctypes.c_ulonglong) for n in ("ReadOperationCount","WriteOperationCount","OtherOperationCount","ReadTransferCount","WriteTransferCount","OtherTransferCount")]
    class ExtendedLimits(ctypes.Structure):
        _fields_=[("BasicLimitInformation",BasicLimits),("IoInfo",IoCounters),*( (n,ctypes.c_size_t) for n in ("ProcessMemoryLimit","JobMemoryLimit","PeakProcessMemoryUsed","PeakJobMemoryUsed"))]
    class BasicAccounting(ctypes.Structure):
        _fields_=[(n,ctypes.c_longlong) for n in ("TotalUserTime","TotalKernelTime","ThisPeriodTotalUserTime","ThisPeriodTotalKernelTime")]+[(n,w.DWORD) for n in ("TotalPageFaultCount","TotalProcesses","ActiveProcesses","TotalTerminatedProcesses")]
    create=kernel.CreateJobObjectW;create.argtypes=(w.LPVOID,w.LPCWSTR);create.restype=w.HANDLE
    configure=kernel.SetInformationJobObject;configure.argtypes=(w.HANDLE,ctypes.c_int,w.LPVOID,w.DWORD);configure.restype=w.BOOL
    assign=kernel.AssignProcessToJobObject;assign.argtypes=(w.HANDLE,w.HANDLE);assign.restype=w.BOOL
    terminate=kernel.TerminateJobObject;terminate.argtypes=(w.HANDLE,w.UINT);terminate.restype=w.BOOL
    query=kernel.QueryInformationJobObject;query.argtypes=(w.HANDLE,ctypes.c_int,w.LPVOID,w.DWORD,ctypes.POINTER(w.DWORD));query.restype=w.BOOL
    resume=kernel.ResumeThread;resume.argtypes=(w.HANDLE,);resume.restype=w.DWORD
    peek=kernel.PeekNamedPipe;peek.argtypes=(w.HANDLE,w.LPVOID,w.DWORD,ctypes.POINTER(w.DWORD),ctypes.POINTER(w.DWORD),ctypes.POINTER(w.DWORD));peek.restype=w.BOOL

    job=None;process=None;thread=None;reader=None;writer=None;duplicates=[];assigned=False;complete=False
    deadline=time.monotonic()+timeout;raw=bytearray();root_exit_deadline=None;cap=64*1024
    def close(handle):
        if handle is not None:_winapi.CloseHandle(handle)
    def inheritable(handle):
        current=_winapi.GetCurrentProcess()
        h=_winapi.DuplicateHandle(current,handle,current,0,True,_winapi.DUPLICATE_SAME_ACCESS)
        duplicates.append(h);return h
    def active():
        info=BasicAccounting();need(bool(query(job,1,ctypes.byref(info),ctypes.sizeof(info),None)),"owned job accounting failed")
        return info.ActiveProcesses
    try:
        job=create(None,None);need(bool(job),"cannot create owned native job")
        limits=ExtendedLimits();limits.BasicLimitInformation.LimitFlags=0x2000 # KILL_ON_JOB_CLOSE
        need(bool(configure(job,9,ctypes.byref(limits),ctypes.sizeof(limits))),"cannot bind owned native job limits")
        reader,writer=_winapi.CreatePipe(None,0)
        with open(os.devnull,"rb") as nullin,open(os.devnull,"wb") as nullout:
            stdin=inheritable(msvcrt.get_osfhandle(nullin.fileno()));stdout=inheritable(writer)
            stderr_handle=_winapi.GetStdHandle(_winapi.STD_ERROR_HANDLE)
            if stderr_handle in (None,0,-1,ctypes.c_void_p(-1).value):stderr_handle=msvcrt.get_osfhandle(nullout.fileno())
            stderr=inheritable(stderr_handle)
            startup=subprocess.STARTUPINFO(dwFlags=_winapi.STARTF_USESTDHANDLES,hStdInput=stdin,hStdOutput=stdout,hStdError=stderr,
                                           lpAttributeList={"handle_list":[stdin,stdout,stderr]})
            exe=shutil.which(argv[0],path=env.get("PATH"));need(exe is not None and Path(exe).is_absolute() and Path(exe).suffix.lower()==".exe","native executable identity")
            process,thread,_,_=_winapi.CreateProcess(exe,subprocess.list2cmdline(argv),None,None,True,0x4|0x08000000,env,str(cwd),startup)
            # While the root is suspended, no child can escape job assignment.
            need(bool(assign(job,process)),"cannot assign suspended native root to owned job");assigned=True
            need(resume(thread)==1,"cannot resume owned native root")
        close(thread);thread=None
        for h in duplicates:close(h)
        duplicates.clear();close(writer);writer=None
        eof=False
        while True:
            now=time.monotonic();need(now<deadline,"native regression deadline")
            if not eof:
                count=w.DWORD()
                if not peek(reader,None,0,None,ctypes.byref(count),None):
                    need(ctypes.get_last_error() in (109,232),"native stdout pipe failed");eof=True
                elif count.value:
                    chunk,code=_winapi.ReadFile(reader,min(count.value,cap-len(raw)+1,65536))
                    need(code==0 and bool(chunk),"native stdout read failed");raw.extend(chunk)
                    need(len(raw)<=cap,"native regression stdout oversized")
            if _winapi.WaitForSingleObject(process,0)==_winapi.WAIT_OBJECT_0:
                need(_winapi.GetExitCodeProcess(process)==0,"native regression command failed")
                if root_exit_deadline is None:root_exit_deadline=min(deadline,now+5)
                if eof and active()==0:
                    need(bool(raw),"native regression stdout absent");complete=True;return bytes(raw).decode("utf8")
                need(now<root_exit_deadline,"native root exited without full owned job and pipe drain")
            time.sleep(.01)
    finally:
        # No joins or blocking pipe reads. The only signalled processes are the
        # suspended exact root before successful assignment, or the owned job.
        if process is not None and not complete:
            if assigned:terminate(job,1) # closing the job also kills all descendants
            else:
                try:_winapi.TerminateProcess(process,1)
                except OSError:pass
        close(job)
        if process is not None and not complete:_winapi.WaitForSingleObject(process,5000)
        close(thread);close(process);close(reader);close(writer)
        for h in duplicates:close(h)


def observed_native_gate(identity,dll,abi_returncode,proof):
    need(type(abi_returncode) is int and abi_returncode==0 and type(dll) is bytes and 0<len(dll)<=64*1024**2,"native ABI gate failed")
    need(type(proof) is str and 0<len(proof.encode("utf8"))<=64*1024,"native test output bound")
    lines=proof.splitlines();tests=[l for l in lines if l.startswith("test ") and not l.startswith("test result:")];results=[l for l in lines if l.startswith("test result:")]
    need(tests==[f"test {D3D_TEST} ... ok"] and len(results)==1 and re.fullmatch(r"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out; finished in [0-9]+(?:\.[0-9]+)?s",results[0]),"exact native regression failed or ambiguous")
    return dict(schemaVersion=1,purpose="same-run-native-regression-observation",runId=identity["runId"],runAttempt=identity["runAttempt"],recipeHeadSha=identity["recipeHeadSha"],candidateDllSha256=sha(dll),candidateDllBytes=len(dll),genericAbiExitCode=0,d3d11Test=D3D_TEST,d3d11PassCount=1,d3d11FailureCount=0,d3d11StdoutSha256=sha(proof.encode("utf8")),rawNativeTestOutputIncluded=False,releaseAuthorized=False)

def verify_native_gate(gate,identity,dll):
    fields=dict(schemaVersion=1,purpose="same-run-native-regression-observation",runId=identity["runId"],runAttempt=1,recipeHeadSha=identity["recipeHeadSha"],candidateDllSha256=sha(dll),candidateDllBytes=len(dll),genericAbiExitCode=0,d3d11Test=D3D_TEST,d3d11PassCount=1,d3d11FailureCount=0,rawNativeTestOutputIncluded=False,releaseAuthorized=False)
    exact(gate,fields);need(set(gate)==set(fields)|{"d3d11StdoutSha256"} and digest(gate["d3d11StdoutSha256"]),"native gate exact schema")
    return gate

def sanitized_receipt(receipt,identity,gate):
    native_fields=dict(schemaVersion=1,purpose="same-run-native-regression-observation",runId=identity["runId"],runAttempt=1,recipeHeadSha=identity["recipeHeadSha"],genericAbiExitCode=0,d3d11Test=D3D_TEST,d3d11PassCount=1,d3d11FailureCount=0,rawNativeTestOutputIncluded=False,releaseAuthorized=False)
    exact(gate,native_fields)
    need(set(gate)==set(native_fields)|{"candidateDllSha256","candidateDllBytes","d3d11StdoutSha256"} and digest(gate["candidateDllSha256"]) and digest(gate["d3d11StdoutSha256"]) and type(gate["candidateDllBytes"]) is int and 0<gate["candidateDllBytes"]<=64*1024**2,"native upload projection schema")
    fields=dict(schemaVersion=2,purpose="ephemeral-quarantine-receipt-no-upload",**identity,candidateDllSha256=gate["candidateDllSha256"],nativeRegressionWitnessSha256=sha(canonical(gate)),graphPackageCount=443,registryArchiveCount=433,noticeFileCount=844,workspaceManifestCount=10,rawPayloadUploadAuthorized=False,distributionRightsReviewed=False,**{k:False for k in NEGATIVE})
    workspace=receipt.get("workspaceTrackedContent")
    workspace_fields=dict(schemaVersion=1,readMode="post-build-worktree-raw-bytes",trackedFileCount=3906,
        trackedPayloadBytes=81574825,sourceArchiveIncluded=False,sourceCorrespondenceVerified=False,completeSourceVerified=False)
    exact(workspace,workspace_fields)
    need(set(workspace)==set(workspace_fields)|{"inventoryBytes","inventorySha256"} and
         type(workspace["inventoryBytes"]) is int and 0<workspace["inventoryBytes"]<=4*1024**2 and
         digest(workspace["inventorySha256"]),"workspace tracked-content projection schema")
    archive=receipt.get("workspaceSourceArchive")
    archive_fields=dict(schemaVersion=1,format="deterministic-gzip-ustar-v1",sourceArchiveStaged=True,
        plainBytes=84602880,inventorySha256=workspace["inventorySha256"],rawArchiveUploaded=False)
    exact(archive,archive_fields)
    need(set(archive)==set(archive_fields)|{"compressedBytes","compressedSha256","plainSha256"} and
         type(archive["compressedBytes"]) is int and 0<archive["compressedBytes"]<=64*1024**2 and
         digest(archive["compressedSha256"]) and digest(archive["plainSha256"]),"workspace archive projection schema")
    exact(receipt,fields);need(set(receipt)==set(fields)|{"materialManifestSha256","materialBytes","workspaceTrackedContent","workspaceSourceArchive"} and digest(receipt["materialManifestSha256"]) and type(receipt["materialBytes"]) is int and archive["compressedBytes"]<receipt["materialBytes"]<=184*1024**2,"quarantine receipt exact shape")
    # Only this projection is exposed to upload-artifact, never a raw path,
    # material inventory, archive, original source/notice or native log.
    public={**receipt,"purpose":"hosted-candidate-quarantine-review-metadata-only","nativeRegressionWitness":gate,"rawPayloadIncluded":False,"reviewedPlanSha256":PLAN_SHA,"sdkOrCrtPayloadIncluded":False,"fullWorkspaceSourceArchiveIncluded":False}
    raw=canonical(public);need(len(raw)<=16*1024,"sanitized receipt bound")
    return raw

def main():
    validate_environment(os.environ)
    head=subprocess.check_output(["git","-C",str(HERE.parent),"rev-parse","HEAD"],timeout=10).decode().strip();need(head==os.environ["GITHUB_SHA"],"checkout differs")
    root=plain_runner(os.environ);out=root/PLAN_NAME
    need(not out.exists() and not out.is_symlink(),"candidate plan output exists")
    sup=runpy.run_path(str(HERE/"project-windows-desktop-notice-supplement.py"));planner=runpy.run_path(str(HERE/"project-windows-desktop-candidate-materials.py"))
    raw=acquire_plan(sup["gh"],planner["plan"])
    with out.open("xb") as f:f.write(raw)
    print("Verified exact prior sanitized candidate plan; no raw source acquisition or release approval.")

if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit("candidate_plan_intake_refused_or_expired")
