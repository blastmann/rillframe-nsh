"""Evidence-only wrapper: bounded helper subprocess, no product DLL invocation."""
import json,os,runpy,subprocess,sys,threading,time
from types import SimpleNamespace
from pathlib import Path
HERE=Path(__file__).resolve().parent
MAX=128<<10
STATUSES={"NOT_RUN","REVIEW_REQUIRED","UNAVAILABLE_TIMEOUT","UNAVAILABLE_HELPER","UNAVAILABLE_OUTPUT_LIMIT","INVALID_RECEIPT","UNAVAILABLE_OBSERVATION"}
ENV_KEYS={"SYSTEMROOT","WINDIR","SYSTEMDRIVE","COMSPEC","TEMP","TMP","GITHUB_ACTIONS","RUNNER_OS","GITHUB_REPOSITORY","RUNNER_ENVIRONMENT","GITHUB_RUN_ATTEMPT","GITHUB_REF","GITHUB_SHA","GITHUB_RUN_ID","GITHUB_EVENT_NAME","GITHUB_WORKFLOW_REF","RF_EXPECTED_RECIPE_SHA","RF_EXPECTED_RECIPE_TREE"}
def envelope(status="NOT_RUN",receipt=None):return {"status":status,"receipt":receipt}
def need(ok,msg):
    if not ok:raise ValueError(msg)
def exact_json(raw):
    def pairs(items):
        out={}
        for key,val in items:
            need(key not in out,"duplicate key")
            out[key]=val
        return out
    return json.loads(raw.decode("ascii"),object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(ValueError("constant")))
def validate_body(mode,doc,recipe,runid,runtime,candidate,packages):
    if mode=="signature":
        module=runpy.run_path(str(HERE/"windows-0111-held-signature-observation.py"))
        module["validate_observation"](doc,recipe,runid,runtime["sha256"],runtime["size"])
    elif mode=="access":
        module=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"))
        module["validate_access_observation"](doc,recipe,runid,candidate)
        need(doc["runtimeSha256"] in (None,runtime["sha256"]),"cross-host/runtime identity")
    elif mode=="access-stage":
        runpy.run_path(str(HERE/"windows-0111-v6-validation.py"))["validate_stage_access"](doc,recipe,runid,candidate)
        need(doc["access"]["runtimeSha256"] in (None,runtime["sha256"]),"cross-host/runtime identity")
    else:
        need(mode=="linked","mode")
        module=runpy.run_path(str(HERE/"windows-0111-linked-material-observation.py"))
        module["validate"](doc,candidate,packages)
def validate_envelope(mode,wrapped,recipe,runid,runtime,candidate,packages,*,attempted):
    need(type(wrapped) is dict and set(wrapped)=={"status","receipt"} and wrapped["status"] in STATUSES,"wrapper shape")
    status=wrapped["status"]
    need((status!="NOT_RUN")==attempted and (wrapped["receipt"] is not None)==(status=="REVIEW_REQUIRED"),"wrapper execution coherence")
    if mode=="linked":need(status in ("NOT_RUN","REVIEW_REQUIRED","UNAVAILABLE_OBSERVATION") ,"linked status")
    else:need(status!="UNAVAILABLE_OBSERVATION","helper status")
    if status=="REVIEW_REQUIRED":validate_body(mode,wrapped["receipt"],recipe,runid,runtime,candidate,packages)
class OutputLimit(OSError):pass


def read_stream(pipe,limit,out,failed):
    # At most limit retained bytes per pipe, plus one bounded read chunk.
    try:
        while True:
            block=pipe.read(min(8192,limit-len(out)+1))
            if not block:return
            if len(out)+len(block)>limit:
                failed.set()
                return
            out.extend(block)
    except (OSError,ValueError):
        failed.set()
    finally:pipe.close()


def bounded_run(args,*,cwd,env,capture_output,timeout):
    need(capture_output and timeout==120,"bounded helper invocation")
    p=subprocess.Popen(args,cwd=cwd,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    failed=threading.Event();out=bytearray();err=bytearray()
    readers=[threading.Thread(target=read_stream,args=(p.stdout,MAX,out,failed),daemon=True),
             threading.Thread(target=read_stream,args=(p.stderr,4096,err,failed),daemon=True)]
    for reader in readers:reader.start()
    deadline=time.monotonic()+timeout
    try:
        while p.poll() is None or any(r.is_alive() for r in readers):
            if failed.is_set():raise OutputLimit("bounded helper output")
            if time.monotonic()>=deadline:raise subprocess.TimeoutExpired("candidate-helper",timeout)
            time.sleep(.015)
        if failed.is_set():raise OutputLimit("bounded helper output")
        return SimpleNamespace(returncode=p.returncode,stdout=bytes(out),stderr=bytes(err))
    finally:
        if p.poll() is None:
            p.kill();p.wait(timeout=10)
        # No indefinite pipe/thread wait (e.g. a descendant retaining a pipe).
        for r in readers:r.join(timeout=1)


def bounded_helper(mode,recipe,runid,runtime,env,work,*,candidate_path=None,candidate_sha=None,runner=bounded_run):
    # Only explicitly necessary environment variables; never GitHub token/credentials.
    safe={}
    for k,v in env.items():
        key=k.upper()
        if key not in ENV_KEYS:continue
        if key in safe and safe[key]!=v:return envelope("UNAVAILABLE_HELPER")
        safe[key]=v
    args=[sys.executable,"-I","-B",str(HERE/"windows-0111-trust-observation-helper.py"),mode,recipe,runid]
    if mode in ("access","access-stage"):args.extend([str(candidate_path),candidate_sha])
    try:
        proc=runner(args,cwd=work,env=safe,capture_output=True,timeout=120)
    except subprocess.TimeoutExpired:return envelope("UNAVAILABLE_TIMEOUT")
    except OutputLimit:return envelope("UNAVAILABLE_OUTPUT_LIMIT")
    except (OSError,subprocess.SubprocessError):return envelope("UNAVAILABLE_HELPER")
    if proc.returncode!=0 or proc.stderr:return envelope("UNAVAILABLE_HELPER")
    if not isinstance(proc.stdout,bytes) or not 0<len(proc.stdout)<=MAX:return envelope("INVALID_RECEIPT")
    try:
        doc=exact_json(proc.stdout)
        validate_body(mode,doc,recipe,runid,runtime,candidate_sha,[])
        return envelope("REVIEW_REQUIRED",doc)
    except Exception:return envelope("INVALID_RECEIPT")
def linked_observation(link_log,link_map,candidate_sha,graph,target,tool_paths,env,read_bounded):
    try:
        roots={"build-target":target}
        link=Path(tool_paths["link.exe"])
        if link.is_absolute() and len(link.parents)>3:roots["msvc-x64-libraries"]=link.parents[3]/"lib"/"x64"
        rust=Path(env.get("RUSTC",""))
        if rust.is_absolute() and len(rust.parents)>1:roots["rust-target-libraries"]=rust.parents[1]/"lib"/"rustlib"/"x86_64-pc-windows-msvc"/"lib"
        module=runpy.run_path(str(HERE/"windows-0111-linked-material-observation.py"))
        raw_log=read_bounded(link_log,module["MAX_LOG"]);raw_map=read_bounded(link_map,module["MAX_LOG"])
        doc=module["observation"](raw_log,raw_map,candidate_sha,graph["packages"],roots)
        module["validate"](doc,candidate_sha,graph["packages"])
        return envelope("REVIEW_REQUIRED",doc)
    except Exception:return envelope("UNAVAILABLE_OBSERVATION")
