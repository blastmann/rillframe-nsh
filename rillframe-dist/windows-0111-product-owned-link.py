"""Dormant product-only native root LINK owner.
Reuses exact tiny image/backing verifier and CPWL completion-port event pattern.
Only the exact fixture can test controlled auxiliary completion. Product gate stays None.
"""
import ctypes as C,hashlib,json,os,re,runpy,subprocess,time,stat
from contextlib import ExitStack
from pathlib import Path
HERE=Path(__file__).resolve().parent
APPROVED_PRODUCT_JOB_SHA256="4d2c7c8ad2c1e5b7664903150eddea2c6467d765cc3e71658cf545c02cc7aec5"
APPROVED_DEBUG_PRODUCT_JOB_SHA256="981d99f2cc6eb56830a75af4f83170d6404de688ed07a478d37ac98f23919a5d"
DEBUG_PRODUCT_PLAN_SHA="f1283808deb778463d1bf68819cf59597c18f57db9b0bbdb96ddff517f1aec6c"
DEBUG_PDB_FIXTURE_SOURCE_SHA="c2d274f0cbaaa7a142be589284b7cacae111ea3df674e4b74122eedd80360757"
MANAGED_PROBE_SOURCE_SHA="561736e78ae46d7c229227175f4ccee19d2554f229c14836f67ce3d500d53f7a"
CONTROLLED_LEAF_SHA="957e73ffbced5789acea845100939a972ab735f66348d59580542a8d20bd6ccc"
SEAM_SHA="2f1b8042f9068257385e354925cca6487d0fc256a14e4a8edf85fb4da40226c6"
DEPENDENCIES={"windows-0111-owned-fixture-capture.py":"a697b8bc58c6e8804973498b27cbc11f24252b411cb522d3a31f810a3a8a8356","windows-0111-held-signature-observation.py":"db38285d102bb59c5666a70d1e92602c8613dc28decd170c034dd76cb6de812b","windows-0111-native-host-preflight.py":"1ed5197811d1447d0adc8b43df1b0d2acefa520fb9dff84ee4fc05cbdef56615","windows-0111-final-link-proof.py":"3ba0357bfb36a5c8f6bcb72cafbf5f51ea0680a9f8acb66816d151a00c7ebc1c"}
HOST_RECEIPT="windows-0111-host-git-core-actual-52971651576.json"
HOST_RECEIPT_SHA256="b231985e45a0ad70e855e077c60361db5f03be48479ae6064c0917490b827f94"
HOST_SOURCE_SHA256="0db5eaa02fc3155af9e4fcc3122c3139a9a361f714d645edb8ff41305e14da59"
MAX_MEMBERS=64;EVENT_CAP=256;STREAM_CAP=16<<20;KEY=0x52464c
def need(ok,stage):
    if not ok:raise ValueError(stage)
def sha(b):return hashlib.sha256(b).hexdigest()
def body(o):return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
def digest(s):return type(s) is str and re.fullmatch("[0-9a-f]{64}",s) is not None
def exact(o,keys):return type(o) is dict and set(o)==set(keys.split())
def load_exact(name,pin):
    path=HERE/name;need(sha(path.read_bytes())==pin,"product owner source pin");return runpy.run_path(str(path))
_NO_PIN=object()
def exact_host_git_pin(pin=_NO_PIN):
    H=load_exact("windows-0111-host-git-core-validation.py",HOST_SOURCE_SHA256)
    raw=(HERE/HOST_RECEIPT).read_bytes()
    need(sha(raw)==HOST_RECEIPT_SHA256,"exact reviewed host receipt")
    row=json.loads(raw)
    need(H["canonical"](row)==raw and row["status"]=="OBSERVED_ONLY_REVIEW_REQUIRED"
         and row["recipeHead"]=="12c5774832addec9603b7768b4e588416231f30a"
         and row["recipeTree"]=="cf22bfcbaa03f422c810d483df39c9400333c4ab"
         and row["runId"]==52971651576 and row["runAttempt"]==1
         and row["layoutStepSha256"]=="cea84a5ce5fa606548921deb4ef6b59639ed0665ad1797ed66b503122d6db3f6"
         and row["layoutReceiptSha256"]=="036effb43e3b32db9d921f7152b82bbcfc9c7eb29ca85f45f99fb1daf09f167e"
         and all(row[k] is False for k in H["NEGATIVE"]),"historical host identity only")
    g=row["gitExecutable"]
    need(g["role"] in H["CORE_ROLES"] and H["valid_signature"](g["signature"])
         and g["signatureSha256"]==sha(H["canonical"](g["signature"])),"exact reviewed Git signature")
    expected={k:g[k] for k in ("role","bytes","sha256","signatureSha256")}
    if pin is not _NO_PIN:need(type(pin) is dict and pin==expected and type(pin["bytes"]) is int,"exact installed Git core pin")
    return expected
def policy_gate(policy,env):
    # Policy supplied from future reviewed source literal only. No automatic
    # inheritance of the tiny signature or cleanup policy.
    debug=type(policy) is dict and policy.get("schema")==2
    pin=APPROVED_DEBUG_PRODUCT_JOB_SHA256 if debug else APPROVED_PRODUCT_JOB_SHA256
    need(pin is not None and type(policy) is dict and sha(body({k:v for k,v in policy.items() if k not in ("recipe","tree")}))==pin,"PRODUCT_JOB_DORMANT")
    if debug:need(policy.get("debugPlanSha256")==DEBUG_PRODUCT_PLAN_SHA and policy.get("controlledAuxiliaryAllowed") is True,"exact debug product owner policy")
    keys="schema scope recipe tree linker gitExecutable imagePins maxSeconds maxMembers controlledAuxiliaryAllowed releaseAuthorized"
    controlled=policy.get("controlledAuxiliaryAllowed") is True
    need(exact(policy,keys+(" systemConsole controlledReceiptSha256" if controlled else "")+(" debugPlanSha256" if debug else "")) and policy["schema"]==(2 if debug else 1) and policy["scope"]=="EXACT_DORMANT_PRODUCT_LINK_JOB" and type(policy["controlledAuxiliaryAllowed"]) is bool and policy["releaseAuthorized"] is False,"product job policy")
    if controlled:
        Ctl=load_exact("windows-0111-product-controlled-evidence.py",CONTROLLED_LEAF_SHA)
        M=load_exact("windows-0111-product-managed-probe.py",MANAGED_PROBE_SOURCE_SHA)
        need(policy["controlledReceiptSha256"]==Ctl["RECEIPT_SHA"] and policy["imagePins"]==Ctl["actual_basis"](int(env["GITHUB_RUN_ID"])) and policy["maxMembers"]==3
             and policy["systemConsole"]==M["FIXTURE_MATERIAL"]["systemConsole"] and policy["linker"]==M["FIXTURE_MATERIAL"]["linker"],"exact controlled product image policy")
    need(type(policy["maxSeconds"]) is int and 0<policy["maxSeconds"]<=2400 and type(policy["maxMembers"]) is int and 1<=policy["maxMembers"]<=MAX_MEMBERS,"product job bounds")
    need(re.fullmatch("[0-9a-f]{40}",policy["recipe"]) and re.fullmatch("[0-9a-f]{40}",policy["tree"]),"product recipe shape")
    need(all(env.get(k)==v for k,v in {"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_REF":"refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":policy["recipe"],"RF_EXPECTED_RECIPE_SHA":policy["recipe"],"RF_EXPECTED_RECIPE_TREE":policy["tree"],"RF_PRODUCT_FULLPATH_REPLAY_0111":"true"}.items()),"product hosted identity")
    # The composite marker is an internal CPWL child role, not source-first
    # proof. Product is an external standard-native consumer; the current live
    # source-first proof is independently held by the product root route.
    need(env.get("RF_STANDARD_USER_NATIVE_0111")=="true" and env.get("RF_PRODUCT_MANAGED_LINK_PROBE_0111","off")=="off" and env.get("RF_EXACT_SOURCE_FIRST_LAYOUT_0111","false")=="false" and all(env.get(k,"false")=="false" for k in ("RF_NATIVE_0111","RF_NATIVE_HOST_0111","RF_NATIVE_BASELINE_0111","RF_STANDARD_USER_PREFLIGHT_0111","RF_STANDARD_USER_CPWL_0111","RF_LINK_FORMAT_FIXTURE_0111","RF_COMPOSITE_LAYOUT_PROBE_0111","RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","RF_SOURCE_COMPILE_DIAGNOSTIC_0111")),"exclusive product role")
    exact_host_git_pin(policy["gitExecutable"])
    pins=policy["imagePins"];need(type(pins) is dict and "link.exe" in pins and 1<=len(pins)<=policy["maxMembers"],"exact product image roles")
    for n,p in pins.items():
        need(type(n) is str and re.fullmatch(r"[a-z0-9_.-]{1,100}\.exe",n) and exact(p,"bytes sha256 signatureSha256") and type(p["bytes"]) is int and 0<p["bytes"]<=128<<20 and digest(p["sha256"]) and digest(p["signatureSha256"]),"exact product image pin")
    need({k:pins["link.exe"][k] for k in ("bytes","sha256")}=={k:policy["linker"][k] for k in ("bytes","sha256")},"exact root image pin")
    return policy
def current_product_entry(policy,env):
    """Current native entry is V2 only. Historical policy_gate remains a pure
    structural helper for old receipts/tests; it cannot admit a real launch."""
    key="RF_PRODUCT_LINK_JOB_POLICY_JSON"
    matching=[k for k in env if k.casefold()==key.casefold()]
    need(type(policy) is dict and type(policy.get("schema")) is int and policy["schema"]==2 and policy.get("debugPlanSha256")==DEBUG_PRODUCT_PLAN_SHA
         and matching==[key] and type(env.get(key)) is str and env[key]==body(policy).decode("ascii")
         and env.get("GITHUB_WORKFLOW_REF")=="blastmann/rillframe-nsh/.github/workflows/rillframe-windows-desktop-release-r2.yml@refs/heads/dot/windows-0111-notice-candidate-intake","exact current debug product entry, no legacy fallback")
    return True
# Failure-only public names; this is a disclosure vocabulary, not image authority.
PUBLIC_DIAGNOSTIC_BASENAMES=frozenset(("link.exe","vctip.exe","conhost.exe","mspdbsrv.exe"))
def validate_member_image(path,held,row,images,mismatch=None,*,fixture_console=False):
    name=path.name.lower()
    pin=images.get(name)
    checks={"namePinned":pin is not None,"pathMatches":pin is not None and path==pin[0],
            "heldIdentityMatches":pin is not None and held[1]==pin[1],
            "imageShaMatches":pin is not None and row["imageSha256"]==pin[2]["sha256"],
            "sizeMatches":pin is not None and row["size"]==pin[2]["bytes"]}
    if not all(checks.values()):
        if mismatch is not None:
            # Only this already-observed private Job member. Never disclose a
            # path, PID, arbitrary basename, native exception or process args.
            need(not mismatch and row["role"] in ("ROOT","TOOLSET_SIBLING","OTHER_OWNED_IMAGE")
                 and all(digest(x) for x in (row["identitySha256"],row["imageSha256"],held[1]))
                 and type(row["size"]) is int and 0<row["size"]<=128<<20,"bounded member diagnostic")
            mismatch["member"]={"role":row["role"],"publicBasename":name if name in PUBLIC_DIAGNOSTIC_BASENAMES else None,
                  "basenameSha256":sha(name.encode("utf-8","surrogatepass")),
                  "identitySha256":row["identitySha256"],"heldIdentitySha256":held[1],
                  "imageSha256":row["imageSha256"],"size":row["size"],"checks":checks}
        raise ValueError("unknown product member image")
    if fixture_console:
        roles={"link.exe":"ROOT","vctip.exe":"TOOLSET_SIBLING","conhost.exe":"OTHER_OWNED_IMAGE"}
        need(name in roles and row["role"]==roles[name],"exact fixture member role")
        if name=="conhost.exe":row={**row,"role":"SYSTEM32_CONHOST"}
    return {**row,"signatureSha256":pin[2]["signatureSha256"]}
def fixture_role_once(seen,role):
    need(role in ("ROOT","SYSTEM32_CONHOST","TOOLSET_SIBLING") and role not in seen,"duplicate or unknown fixture member role")
    seen.add(role)
FIXTURE_ROLES=("ROOT","SYSTEM32_CONHOST","TOOLSET_SIBLING")
def fixture_output_states(work):
    rows={}
    for role,name,cap in (("dll","fixture.dll",16<<20),("map","fixture.map",256<<10),("object","fixture_entry.obj",4096)):
        try:
            st=(Path(work)/name).lstat()
            if not stat.S_ISREG(st.st_mode) or getattr(st,"st_file_attributes",0)&0x400:state="NONORDINARY";size=None
            elif not 0<=st.st_size<=cap:state="OUTSIDE_BOUND";size=None
            else:state="EMPTY" if st.st_size==0 else "NONEMPTY";size=st.st_size
        except FileNotFoundError:state="MISSING";size=None
        except OSError:state="UNAVAILABLE";size=None
        rows[role]={"state":state,"bytes":size}
    return rows
def fixture_deadline_snapshot(life,member_rows,members,wait_state,accounting,eof,stream_sizes,outputs,elapsed_ms,last_event_drain):
    # Failure-only, bounded, nonblocking projection; role labels are only those
    # already accepted from the held observer, never inferred from a PID.
    need(set(member_rows)==set(members) and len(members)<=3,"exact observed fixture deadline members")
    roles={}
    for pid,row in member_rows.items():
        role=row["role"];need(role in FIXTURE_ROLES and role not in roles,"exact deadline role")
        try:state,code=wait_state(members[pid])
        except (OSError,ValueError,RuntimeError):state,code="UNAVAILABLE",None
        need(state in ("ACTIVE","EXITED","UNAVAILABLE") and (code is None if state!="EXITED" else type(code) is int and 0<=code<=0xffffffff),"bounded deadline member state")
        roles[role]={"observed":True,"newObserved":pid in life.new,"exitObserved":pid in life.exits,"waitState":state,"exitCode":code}
    absent={"observed":False,"newObserved":False,"exitObserved":False,"waitState":"NOT_OBSERVED","exitCode":None}
    roles={role:roles.get(role,dict(absent)) for role in FIXTURE_ROLES}
    try:
        total,active=accounting()
        if not (type(total) is type(active) is int and 0<=active<=total<=MAX_MEMBERS):total=active=None
    except (OSError,ValueError,RuntimeError):total=active=None
    recognized=set(member_rows)
    return {"roles":roles,"recognizedCount":len(recognized),"accounting":{"total":total,"active":active},
            "eventLedger":{"newCount":len(life.new),"exitCount":len(life.exits),"unrecognizedNewCount":len(life.new-recognized),
                          "unrecognizedExitCount":len(life.exits-recognized),"zeroObserved":life.zero,"eventCount":life.count,"lastDrainComplete":last_event_drain},
            "rootExitState":roles["ROOT"]["waitState"],"rootExitCode":roles["ROOT"]["exitCode"],
            "stdout":{"eof":eof[0],"bytes":stream_sizes[0]},"stderr":{"eof":eof[1],"bytes":stream_sizes[1]},
            "outputs":outputs,"elapsedMs":elapsed_ms if type(elapsed_ms) is int and 0<=elapsed_ms<=600000 else None,"deadlineMs":90000}
CONTROLLED_EXIT=0xe0000111
# Exact current V2 product ABI, not the historical r4 PE default. The
# producer and restricted native verifier require these same six exports.
DEBUG_PRODUCT_NATIVE_EXPORTS=("nsh_desktop_embed_query_v1","nsh_desktop_embed_query_v2","nsh_desktop_embed_query_v3",
                              "nsh_windows_d3d11_target_query_v1","nsh_windows_d3d11_target_query_v2","nsh_windows_desktop_host_query_v1")
def inspect_debug_product_pe_map(pe,fullpath,dll,raw_map):
    # Separate source-line checkpoints; neither admits raw paths or relaxes the
    # existing import or MAP grammar. Keep historical non-debug helper intact.
    pe["inspect"](dll,expected_exports=DEBUG_PRODUCT_NATIVE_EXPORTS,observe_imports=True)
    fullpath["map_origins"](raw_map)
def verify_product_outputs(raws,metadata,P,pe,roots,direct,explicit,recovered):
    # This checks only bounded structural data and the exact held-input
    # projection. No complete link closure, rights or source attribution.
    caps={"dll":128<<20,"map":64<<20,"rsp":16<<20,"implib":128<<20}
    need(type(raws) is type(metadata) is dict and set(raws)==set(metadata) and set(raws) in ({"dll","map","rsp"},{"dll","map","rsp","implib"})
         and all(type(raw) is bytes and 0<len(raw)<=caps[k] and metadata[k]=={"bytes":len(raw),"sha256":sha(raw)} for k,raw in raws.items()),"exact bounded product outputs")
    pe["inspect"](raws["dll"],observe_imports=True)
    P["F"]["map_origins"](raws["map"])
    observed,_=P["path_rows"](raws["rsp"],roots,direct,explicit)
    if recovered is not None:need(set(observed)==set(recovered),"exact second fullpath held input set")
    if "implib" in raws:need(raws["implib"].startswith(b"!<arch>\n"),"exact import library archive")
    return metadata
def fixture_aux_candidate(life,rows,members,wait_state,accounting,eof,stderr,last_drain):
    # Merely return a target identity after all non-auxiliary lifetimes are
    # complete; no signals, no PID lookup and no acceptance from a sample.
    if set(rows)!=set(members) or len(rows)!=3 or len(set(members.values()))!=3:return None
    roles={row["role"]:p for p,row in rows.items()}
    if set(roles)!=set(FIXTURE_ROLES) or roles["ROOT"]!=life.root:return None
    aux=roles["TOOLSET_SIBLING"]
    if life.new!=set(rows) or life.exits!=set(rows)-{aux} or life.zero or life.count!=5 or not last_drain or eof!=[True,True] or stderr or accounting()!=(3,1):return None
    if any(wait_state(members[p])!=("EXITED",0) for p in life.exits) or wait_state(members[aux])!=("ACTIVE",None):return None
    return aux
def fixture_controlled_finish(life,total,active,codes,aux):
    need(type(aux) is int and aux!=life.root and total==len(codes)==3 and active==0 and life.zero and life.count==7
         and set(codes)==life.new==life.exits and codes[aux]==CONTROLLED_EXIT
         and all(type(v) is int and v==0 for p,v in codes.items() if p!=aux),"exact controlled auxiliary final coverage")
    return True
def fixture_controlled_completion(aux,life,rows,members,observer,images,wait_state,accounting,eof,stderr,events,drained,mark_signal,verify_output,verify_signature,close,deadline,*,product=False):
    # Called only in the exclusive fixture route, after the natural branch and
    # a grace period. No success on incomplete or changed observed ownership.
    need(fixture_aux_candidate(life,rows,members,wait_state,accounting,eof,stderr,drained())==aux and aux is not None,"exact fixture auxiliary precondition")
    before=verify_output()
    need(verify_signature()==images["vctip.exe"],"exact current auxiliary signature")
    handle=observer.open(0x1000|0x100000|1,False,aux);need(bool(handle),"exact fixture terminate handle unavailable")
    try:
        need(wait_state(handle)==("ACTIVE",None),"exact fixture terminate handle inactive")
        old=rows[aux];fresh=observer.observe(handle,aux)
        path,held=observer.material[aux]
        need(validate_member_image(path,held,fresh,images,fixture_console=True)==old and old["role"]=="TOOLSET_SIBLING" and path==images["vctip.exe"][0],"exact fixture terminate handle backing")
        need(observer.birth(handle,aux)==observer.birth(members[aux],aux),"exact fixture terminate handle identity")
        events()
        need(fixture_aux_candidate(life,rows,members,wait_state,accounting,eof,stderr,drained())==aux and verify_output()==before and wait_state(handle)==("ACTIVE",None) and time.monotonic()<deadline-5,"exact fixture final pre-signal proof")
        need(observer.birth(handle,aux)==observer.birth(members[aux],aux),"exact fixture final handle identity")
        mark_signal(aux)
        need(bool(observer.terminate_exact(handle,CONTROLLED_EXIT)),"exact fixture auxiliary signal failed")
        until=min(deadline,time.monotonic()+5)
        while time.monotonic()<until:
            events();total,active=accounting()
            need(total==3 and active<=1,"exact fixture controlled accounting")
            if active==0 and life.zero and life.exits==life.new and drained():
                codes={p:wait_state(h)[1] for p,h in members.items()}
                need(all(wait_state(h)[0]=="EXITED" for h in members.values()) and wait_state(handle)==("EXITED",CONTROLLED_EXIT),"exact fixture controlled exit handle")
                fixture_controlled_finish(life,total,active,codes,aux)
                after=verify_output();events()
                need(after==before and accounting()==(3,0) and drained() and time.monotonic()<(deadline if product else until),"exact fixture controlled stable outputs")
                fixture_controlled_finish(life,3,0,codes,aux)
                return codes,{"identitySha256":old["identitySha256"],"signalExitCode":CONTROLLED_EXIT,"preJobTotal":3,"preJobActive":1,"postJobTotal":3,"postJobActive":0,"terminationHandleRebound":True,"exitEventObserved":True,"zeroObserved":True,"preOutput":before,"postOutput":after}
            time.sleep(.01)
        raise ValueError("exact fixture controlled drain incomplete")
    finally:close(handle)

class Lifetime:
    """IOCP event ledger; no sampling-only success and no unknown child."""
    def __init__(self,root,max_members):
        self.root=root;self.cap=max_members;self.new=set();self.exits=set();self.zero=False;self.count=0
    def event(self,key,msg,pid,*,controlled=None):
        self.count+=1;need(self.count<=EVENT_CAP and key==KEY and msg in (4,6,7,8),"product Job event outside scope")
        if msg==4:
            need(pid==0 and not self.zero,"invalid active-zero event");self.zero=True;return False
        need(type(pid) is int and 0<pid<=0xffffffff,"invalid Job PID")
        if msg==6:
            need(not self.zero and pid not in self.new and len(self.new)<self.cap,"duplicate/overcap/late Job new")
            self.new.add(pid);return pid!=self.root
        need((msg==7 or msg==8 and controlled is not None and pid==controlled) and pid in self.new and pid not in self.exits,"unknown/abnormal/duplicate Job exit")
        self.exits.add(pid);return False
    def finish(self,total,active,rows):
        need(type(total) is type(active) is int and total==len(rows)==len(self.new)==len(self.exits) and 1<=total<=self.cap and active==0 and self.zero and self.root in rows and set(rows)==self.new==self.exits,"complete natural Job coverage")
        need(all(type(ec) is int and ec==0 for ec in rows.values()),"product member nonzero exit")
        return True
def ordinary_path(path,directory):
    path=Path(path);need(path.is_absolute() and path.resolve(strict=True)==path and (path.is_dir() if directory else path.is_file()) and not path.is_symlink(),"exact ordinary Git path")
    need(not getattr(path.lstat(),"st_file_attributes",0)&0x400,"Git reparse path")
    for parent in path.parents:need(not parent.is_symlink() and not getattr(parent.lstat(),"st_file_attributes",0)&0x400,"Git ancestor reparse path")
    return path

def git_env(env):
    redirect={"GIT_DIR","GIT_WORK_TREE","GIT_INDEX_FILE","GIT_COMMON_DIR","GIT_OBJECT_DIRECTORY","GIT_ALTERNATE_OBJECT_DIRECTORIES","GIT_NAMESPACE","GIT_CONFIG","GIT_CONFIG_GLOBAL","GIT_CONFIG_SYSTEM","GIT_CONFIG_COUNT","GIT_CONFIG_PARAMETERS","GIT_CEILING_DIRECTORIES","GIT_REPLACE_REF_BASE"}
    need(not any(k.upper() in redirect or k.upper().startswith(("GIT_CONFIG_KEY_","GIT_CONFIG_VALUE_")) for source in (env,os.environ) for k in source),"ambient Git redirect/config")
    # Core executable absolute; no arbitrary PATH or caller Git config.
    result={k:v for k,v in os.environ.items() if k.upper() in ("SYSTEMROOT","SYSTEMDRIVE","PROGRAMFILES","TEMP","TMP","USERPROFILE","HOME","HOMEDRIVE","HOMEPATH")}
    result.update(PATH="",GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL="NUL",GIT_CONFIG_SYSTEM="NUL",GIT_OPTIONAL_LOCKS="0",GIT_TERMINAL_PROMPT="0",GIT_NO_REPLACE_OBJECTS="1")
    return result

def exact_git(root,env,pin):
    clean=git_env(env);root=ordinary_path(root,True);gitdir=ordinary_path(root/".git",True)
    need(not os.path.lexists(gitdir/"commondir") and not os.path.lexists(gitdir/"objects/info/alternates"),"Git commondir or alternate store")
    objects=ordinary_path(gitdir/"objects",True)
    # At most the standard 256 loose object shard directories plus info/pack.
    # No redirected object-store directory, and no alternate through info.
    for i,d in enumerate(objects.iterdir()):
        need(i<258,"bounded ordinary Git object store")
        need(d.name in ("info","pack") or re.fullmatch(r"[0-9a-f]{2}",d.name) is not None,"unexpected Git object store entry")
        ordinary_path(d,True)
    exact_host_git_pin(pin)
    F=load_exact("windows-0111-final-link-proof.py",DEPENDENCIES["windows-0111-final-link-proof.py"])
    H=load_exact("windows-0111-host-git-core-validation.py",HOST_SOURCE_SHA256)
    W=load_exact("windows-0111-held-signature-observation.py",DEPENDENCIES["windows-0111-held-signature-observation.py"])
    N=load_exact("windows-0111-native-host-preflight.py",DEPENDENCIES["windows-0111-native-host-preflight.py"])
    program=os.environ.get("ProgramFiles")
    need(type(program) is str and [v for k,v in env.items() if k.casefold()=="programfiles"]==[program],"installed Git program root")
    role,exe=H["choose_core"](program,F)
    need(role==pin["role"],"exact installed Git role")
    api=F["api_scope"](); expected={k:pin[k] for k in ("bytes","sha256")}
    def check(h):
        need(H["choose_core"](program,F)==(role,exe) and h["path"]==exe
             and h["meta"]==expected and api.file_identity(h["handle"],False)==h["identity"],"exact held Git core")
    with F["held_parents"](api,[exe]),F["held_identity"](api,exe,limit=64<<20) as h:
        check(h);identity=h["identity"]
        sig=H["observe_signature"](W,N,exe,h)
        need(sha(H["canonical"](sig))==pin["signatureSha256"],"exact current Git signature")
        check(h)
    def git(*args,raw=False,input=None):
        with F["held_parents"](api,[exe]),F["held_identity"](api,exe,limit=64<<20) as h:
            check(h);need(h["identity"]==identity,"Git core identity drift")
            command=[str(exe),"--no-optional-locks","--no-pager","--no-replace-objects","--git-dir="+str(gitdir),"--work-tree="+str(root),"-c","core.fsmonitor=false","-c","core.untrackedCache=false","-c","core.hooksPath=NUL",*args]
            try:result=subprocess.check_output(command,cwd=root,env=clean,timeout=30,input=input)
            except subprocess.CalledProcessError:raise ValueError("exact local Git command rejected") from None
            check(h)
        return result if raw else result.decode("utf8").strip()
    need(Path(git("rev-parse","--absolute-git-dir"))==gitdir and Path(git("rev-parse","--path-format=absolute","--git-common-dir"))==gitdir and Path(git("rev-parse","--show-toplevel"))==root,"actual Git directory/worktree")
    need(git("for-each-ref","--format=%(refname)","refs/replace")=="","Git replacement refs forbidden")
    return git

def immutable_git_object(git,kind,oid):
    need(kind in ("commit","tree","blob") and type(oid) is str and re.fullmatch(r"[0-9a-f]{40}",oid) is not None,"exact Git object identity")
    raw=git("cat-file",kind,oid,raw=True)
    need(0<len(raw)<=64<<20 and git("hash-object","-t",kind,"--stdin",input=raw)==oid,"immutable Git object bytes")
    return raw

def exact_recipe(policy,env):
    # Runtime recipe/tree are compared to physical checked-out source by an
    # exact installed Git core, independent of redirected ambient Git state.
    root=HERE.parent;git=exact_git(root,env,policy["gitExecutable"])
    need(git("rev-parse","HEAD")==policy["recipe"] and git("rev-parse","HEAD^{tree}")==policy["tree"],"actual product recipe/tree")
    immutable_git_object(git,"commit",policy["recipe"]);immutable_git_object(git,"tree",policy["tree"])
    dist=git("rev-parse",policy["recipe"]+":rillframe-dist");immutable_git_object(git,"tree",dist)
    git("diff","--quiet","--no-ext-diff","--no-textconv","HEAD","--","rillframe-dist")
    # Do not rely on index assume-unchanged/skip-worktree bits for crucial
    # executable source; compare each local byte object to the tracked commit.
    names=("observe-windows-0111-producer.py","windows-0111-product-owned-link.py","windows-0111-product-root-route.py","windows-0111-final-link-proof.py","windows-0111-product-fullpath-seam.py","windows-0111-product-fullpath-replay-plan.py","windows_0111_fullpath_rsp.py","windows-0111-source-compile-diagnostic.py","windows-0111-source-compile-diagnostic-capture.py","windows-0111-source-first-composite.py","windows-0111-standard-user-native-runtime.py","windows-0111-standard-user-native-caller.py","windows-0111-source-import-exact-acceptance.py","windows-0111-same-run-native.py","observe-windows-desktop-prelink.py","project-windows-desktop-link-witness.py","windows-0111-owned-fixture-capture.py","windows-0111-held-signature-observation.py","windows-0111-native-host-preflight.py","windows-0111-v6-validation.py","windows-0111-product-replay-validation.py","windows-0111-product-evidence-transport.py","windows-0111-product-job-material.json","windows-0111-product-debug-job-material.json","windows-0111-product-debug-plan.py","windows-0111-product-debug-route.py","windows-0111-product-debug-validation.py","windows_0111_product_debug_identity.py","windows-0111-product-debug-fixture-actual-53030199545.json","windows-0111-product-argv-actual-53073242749.json","windows-0111-product-search-actual-53087050122.json","windows-0111-product-search-diagnostic.py",HOST_RECEIPT,"windows-0111-host-git-core-validation.py","windows-0111-host-git-core-observation.py")
    if policy.get("controlledAuxiliaryAllowed") is True:names+=("windows-0111-product-controlled-evidence.py","windows-0111-product-controlled-tiny-52988818175.json","windows-0111-product-managed-probe.py","windows-0111-system32-conhost-signed-metadata-52982183757.json","windows-0111-pe-review.py")
    for name in names:
        local=ordinary_path(HERE/name,False);oid=git("rev-parse",dist+":"+name)
        need(local.read_bytes()==immutable_git_object(git,"blob",oid),"exact tracked product source bytes")
    need(git("for-each-ref","--format=%(refname)","refs/replace")=="","Git replacement refs forbidden")
    return git

def registry_leaf_names(root):
    # Known exact registry lib directories only, while held. No extra member
    # is opened or emitted; any second directory entry is a hard refusal.
    names=[]
    for p in Path(root).iterdir():
        names.append(p.name)
        if len(names)>1:break
    return names

def default_leaf_present(n):
    # Only D's two fixed leaf names under already-held search directories
    # reach this helper. Any existing object (file, symlink, directory) is a
    # collision unless it is the separately canonical-held expected file.
    try:Path(n).lstat();return True
    except FileNotFoundError:return False

def search_names(first_args,second_args,env,cwd,roots,canonical_path):
    base=set(roots.values())|{cwd}
    def check(n):
        need(type(n) is str and n and str(canonical_path(n))==n and (n in base or sum(canonical_path(n).is_relative_to(canonical_path(r)) for r in roots.values())==1),"unheld/aliased search directory")
        return n
    def options(args):
        return [check(a.partition(":")[2]) for a in args if a.partition(":")[0].upper()=="/LIBPATH" and a.startswith("/")]
    first=options(first_args);second=options(second_args)
    need(first==second,"ordered replay search changed")
    lib=[v for k,v in env.items() if k.casefold()=="lib"]
    need(len(lib)<=1,"ambiguous environment LIB")
    raw_ambient=[] if not lib else lib[0].split(";")
    ambient=[];roles=[]
    for i,n in enumerate(raw_ambient):
        if not n:
            # Do not claim empty was stripped/ignored by LINK. Preserve that
            # actual observed terminal sentinel exactly; cwd is already held.
            # Only the exact observed 4-role pattern admits it, never arbitrary
            # empty paths or a changed ordered search environment.
            need(i==len(raw_ambient)-1 and roles==["msvc-lib","msvc-atlmfc-lib","sdk-ucrt","sdk-um"],"unreviewed empty LIB segment")
            ambient.append(None);continue
        role_matches=[k for k,v in roots.items() if n.casefold()==v.casefold()]
        need(len(role_matches)<=1,"ambiguous LIB role")
        role=role_matches[0] if role_matches else None
        # Case-only normalization solely of exact paired SDK roots, with actual
        # raw-path/physical validation in R.input_roots and rechecks under hold.
        chosen=roots[role] if role in ("sdk-um","sdk-ucrt") else n
        need(str(canonical_path(n))==n and n.casefold()==chosen.casefold(),"noncanonical LIB token")
        ambient.append(check(chosen));roles.append(role)
    need(len({n.casefold() for n in raw_ambient if n})==sum(bool(n) for n in raw_ambient),"duplicate ordered LIB token")
    names=base|set(first)|{n for n in ambient if n is not None}
    need(len(names)<=256 and len({n.casefold() for n in names})==len(names),"exact search scope")
    return names,sha(body({"libpath":first,"LIBRaw":lib[0] if lib else None,"LIB":ambient,"cwd":cwd}))

def search_binding(first_args,second_args,env,cwd,roots,held_directories,canonical_path):
    names,binding=search_names(first_args,second_args,env,cwd,roots,canonical_path)
    need(type(held_directories) is dict and set(held_directories)==names,"exact search scope")
    need(all(type(n) is str and str(canonical_path(n))==n and str(held_directories[n]["path"])==n for n in names),"canonical held search role")
    return binding
# Both public entries run their own exact admission before the shared *local*
# launcher. No exported helper can be invoked with arbitrary executable/argv.
def capture_product_link(policy,env,linker_path,role,original_argv,original_responses,first_binding,scratch,work,target,actual_out,map_path,cwd,roots,held_directories,first_context_sha,direct_held,recovered_held,second_argument,deadline,debug_context=None):
    return _managed_entry("product",(policy,env,linker_path,role,original_argv,original_responses,first_binding,scratch,work,target,actual_out,map_path,cwd,roots,held_directories,first_context_sha,direct_held,recovered_held,second_argument,deadline,debug_context))
def capture_probe_fixture(env):
    return _managed_entry("probe",(env,))
def capture_debug_pdb_fixture(env):
    return _managed_entry("debug-pdb",(env,))

def _managed_entry(kind,args):
    def capture_owned(policy,run_env,argv,cwd,images,api,T,linker,deadline,*,mismatch=None,fixture_output=None,fixture_signature=None):
        product_control=policy["scope"]=="EXACT_DORMANT_PRODUCT_LINK_JOB" and policy.get("controlledAuxiliaryAllowed") is True
        fixture_control=policy["scope"]=="EXACT_NATURAL_TINY_MANAGED_JOB_ONLY"
        need((fixture_output is None and fixture_signature is None and not product_control) or ((fixture_control or product_control) and callable(fixture_output) and callable(fixture_signature)),"exclusive reviewed controlled callbacks")
        need(mismatch is None or (type(mismatch) is dict and not mismatch and policy["scope"]=="EXACT_NATURAL_TINY_MANAGED_JOB_ONLY"),"fixture-only diagnostic sink")
        # Low-level scoped launch follows reviewed tiny capture: suspended root,
        # private kill-on-close Job, three explicit inherited handles, polling both
        # pipe EOFs. Product-specific NEW/EXIT IOCP evidence is mandatory.
        import _winapi,msvcrt
        from ctypes import wintypes as w
        K=C.WinDLL("kernel32.dll",use_last_error=True,winmode=0x800)
        def bind(n,res,args):
            f=getattr(K,n);f.restype=res;f.argtypes=args;return f
        H=w.HANDLE;D=w.DWORD;B=w.BOOL;P=C.c_void_p
        class Basic(C.Structure):
            _fields_=[("PerProcessUserTimeLimit",C.c_longlong),("PerJobUserTimeLimit",C.c_longlong),("LimitFlags",D),("MinimumWorkingSetSize",C.c_size_t),("MaximumWorkingSetSize",C.c_size_t),("ActiveProcessLimit",D),("Affinity",C.c_size_t),("PriorityClass",D),("SchedulingClass",D)]
        class Io(C.Structure):_fields_=[(n,C.c_ulonglong) for n in ("ReadOperationCount","WriteOperationCount","OtherOperationCount","ReadTransferCount","WriteTransferCount","OtherTransferCount")]
        class Extended(C.Structure):_fields_=[("BasicLimitInformation",Basic),("IoInfo",Io),*((n,C.c_size_t) for n in ("ProcessMemoryLimit","JobMemoryLimit","PeakProcessMemoryUsed","PeakJobMemoryUsed"))]
        class Accounting(C.Structure):_fields_=[(n,C.c_longlong) for n in ("TotalUserTime","TotalKernelTime","ThisPeriodTotalUserTime","ThisPeriodTotalKernelTime")]+[(n,D) for n in ("TotalPageFaultCount","TotalProcesses","ActiveProcesses","TotalTerminatedProcesses")]
        class Associate(C.Structure):_fields_=[("key",P),("port",H)]
        create=bind("CreateJobObjectW",H,(P,w.LPCWSTR));configure=bind("SetInformationJobObject",B,(H,C.c_int,P,D));assign=bind("AssignProcessToJobObject",B,(H,H));term=bind("TerminateJobObject",B,(H,w.UINT));query=bind("QueryInformationJobObject",B,(H,C.c_int,P,D,C.POINTER(D)));resume=bind("ResumeThread",D,(H,))
        peek=bind("PeekNamedPipe",B,(H,P,D,C.POINTER(D),C.POINTER(D),C.POINTER(D)));create_port=bind("CreateIoCompletionPort",H,(H,H,C.c_size_t,D));pop=bind("GetQueuedCompletionStatus",B,(H,C.POINTER(D),C.POINTER(C.c_size_t),C.POINTER(P),D))
        job=port=process=thread=reader=writer=errreader=errwriter=None;dups=[];members={};member_rows={};observer=None;assigned=False;complete=False;out=bytearray();err=bytearray();eof=[False,False]
        def close(h):
            if h is not None:_winapi.CloseHandle(h)
        def duplicate(h):
            current=_winapi.GetCurrentProcess();x=_winapi.DuplicateHandle(current,h,current,0,True,_winapi.DUPLICATE_SAME_ACCESS);dups.append(x);return x
        def accounting():
            info=Accounting();need(query(job,1,C.byref(info),C.sizeof(info),None),"product Job accounting");return int(info.TotalProcesses),int(info.ActiveProcesses)
        fixture_console=fixture_control or product_control
        roles_seen=set()
        if fixture_console:need(set(images)=={"link.exe","vctip.exe","conhost.exe"} and policy["maxMembers"]==3,"exact narrow fixture images")
        def validate_image(pid,row):
            path,held=observer.material[pid]
            observed=validate_member_image(path,held,row,images,mismatch,fixture_console=fixture_console)
            if fixture_console:
                fixture_role_once(roles_seen,observed["role"])
            return observed
        try:
            job=create(None,None);need(bool(job),"product Job create")
            limits=Extended();limits.BasicLimitInformation.LimitFlags=0x2000;need(configure(job,9,C.byref(limits),C.sizeof(limits)),"product Job kill-on-close")
            port=create_port(P(-1).value,None,0,1);need(bool(port),"product completion port")
            assoc=Associate(KEY,port);need(configure(job,7,C.byref(assoc),C.sizeof(assoc)),"product Job completion port association")
            reader,writer=_winapi.CreatePipe(None,0);errreader,errwriter=_winapi.CreatePipe(None,0)
            with open(os.devnull,"rb") as nullin:
                stdin=duplicate(msvcrt.get_osfhandle(nullin.fileno()));stdout=duplicate(writer);stderr=duplicate(errwriter)
                startup=subprocess.STARTUPINFO(dwFlags=_winapi.STARTF_USESTDHANDLES,hStdInput=stdin,hStdOutput=stdout,hStdError=stderr,lpAttributeList={"handle_list":[stdin,stdout,stderr]})
                exe=str(linker);process,thread,pid,_=_winapi.CreateProcess(exe,subprocess.list2cmdline([exe,*argv]),None,None,True,0x4|0x08000000,run_env,str(cwd),startup)
                need(assign(job,process),"product assign suspended root");assigned=True
                observer=T["ActiveJobObserver"](K,job,api,exe,policy["linker"]["sha256"]);birth=observer.birth(process,int(pid));observer.bind_root(process,int(pid),birth);root=validate_image(int(pid),observer.root)
                life=Lifetime(int(pid),policy["maxMembers"]);members[int(pid)]=process;member_rows[int(pid)]=root
                need(time.monotonic()<deadline and resume(thread)==1,"product resume")
            close(thread);thread=None
            for h in dups:close(h)
            dups.clear();close(writer);writer=None;close(errwriter);errwriter=None
            last_event_drain=False;controlled_pid=None;aux_since=None
            def mark_aux_signal(pid):
                nonlocal controlled_pid
                need(controlled_pid is None and fixture_console,"single fixture auxiliary signal")
                controlled_pid=pid
            def events():
                nonlocal last_event_drain
                last_event_drain=False
                # Drain only the exact owned Job completion port; unknown/short
                # lived members fail rather than infer that they were benign.
                for _ in range(EVENT_CAP):
                    msg=D();key=C.c_size_t();ptr=P();C.set_last_error(0)
                    if not pop(port,C.byref(msg),C.byref(key),C.byref(ptr),0):
                        need(C.get_last_error()==258,"product Job completion query");last_event_drain=True;return
                    member_pid=int(ptr.value or 0)
                    if life.event(int(key.value),int(msg.value),member_pid,controlled=controlled_pid):
                        handle=observer.open(0x1000|0x100000,False,member_pid);need(bool(handle),"product observed child unavailable")
                        try:
                            need(observer.wait(handle,0)==258,"product child exited before exact observation")
                            member_rows[member_pid]=validate_image(member_pid,observer.observe(handle,member_pid));members[member_pid]=handle;handle=None
                        finally:close(handle)
                need(False,"product Job completion event bound")
            def wait_state(handle):
                status=_winapi.WaitForSingleObject(handle,0)
                if status==_winapi.WAIT_OBJECT_0:return "EXITED",_winapi.GetExitCodeProcess(handle)
                return ("ACTIVE",None) if status==258 else ("UNAVAILABLE",None)
            while True:
                now=time.monotonic()
                if now>=deadline:
                    if fixture_console and fixture_control and mismatch is not None and not mismatch:
                        try:mismatch["deadline"]=fixture_deadline_snapshot(life,member_rows,members,wait_state,accounting,eof,(len(out),len(err)),fixture_output_states(cwd),int((now-(deadline-policy["maxSeconds"]))*1000),last_event_drain)
                        except (OSError,ValueError,RuntimeError,KeyError,TypeError):pass
                    raise ValueError("product root deadline")
                events()
                for i,(h,buf) in enumerate(((reader,out),(errreader,err))):
                    if eof[i]:continue
                    count=D()
                    if not peek(h,None,0,None,C.byref(count),None):
                        need(C.get_last_error() in (109,232),"product pipe error");eof[i]=True
                    elif count.value:
                        chunk,rc=_winapi.ReadFile(h,min(count.value,STREAM_CAP-len(buf)+1,65536));need(rc==0 and chunk,"product stream read");buf.extend(chunk);need(len(buf)<=STREAM_CAP,"product stream cap")
                total,active=accounting();need(1<=total<=policy["maxMembers"] and 0<=active<=total,"product accounting bound")
                if active==0 and all(eof) and life.zero:
                    events();rows={}
                    for p,h in members.items():
                        need(_winapi.WaitForSingleObject(h,0)==_winapi.WAIT_OBJECT_0,"product member not exited")
                        rows[p]=_winapi.GetExitCodeProcess(h)
                    life.finish(total,active,rows);need(accounting()==(total,0) and time.monotonic()<deadline,"product final accounting")
                    result={"rootIdentitySha256":root["identitySha256"],"assignedBeforeResume":True,"rootExitCode":rows[int(pid)],"jobTotal":total,"jobActive":0,"allLifetimeMembersObserved":True,"stdoutEof":True,"stderrEof":True,"stdout":{"bytes":len(out),"sha256":sha(out)},"stderr":{"bytes":len(err),"sha256":sha(err)},"naturalDrain":True,"forcedTermination":False,"controlledAuxiliaryDrain":False}
                    complete=True;return result,bytes(out),bytes(err),[{**member_rows[p],"exitCode":rows[p],"newObserved":True} for p in sorted(member_rows)]
                if fixture_console and fixture_output is not None and controlled_pid is None and deadline-now>5:
                    aux=fixture_aux_candidate(life,member_rows,members,wait_state,accounting,eof,err,last_event_drain)
                    if aux is None:aux_since=None
                    elif aux_since is None:aux_since=now
                    elif now-aux_since>=5:
                        codes,control_proof=fixture_controlled_completion(aux,life,member_rows,members,observer,images,wait_state,accounting,eof,err,events,lambda:last_event_drain,mark_aux_signal,fixture_output,fixture_signature,close,deadline,product=product_control)
                        result={"rootIdentitySha256":root["identitySha256"],"assignedBeforeResume":True,"rootExitCode":0,"jobTotal":3,"jobActive":0,"allLifetimeMembersObserved":True,"stdoutEof":True,"stderrEof":True,"stdout":{"bytes":len(out),"sha256":sha(out)},"stderr":{"bytes":len(err),"sha256":sha(err)},"naturalDrain":False,"forcedTermination":True,"controlledAuxiliaryDrain":True,"controlledAuxiliaryProof":control_proof}
                        complete=True;return result,bytes(out),bytes(err),[{**member_rows[p],"exitCode":codes[p],"newObserved":True} for p in sorted(member_rows)]
                time.sleep(.01)
        finally:
            ok=True
            if process is not None and not complete:
                try:
                    if assigned:ok=bool(term(job,1)) and ok
                    else:_winapi.TerminateProcess(process,1)
                except Exception:ok=False
            # Failed owned Job cleanup remains separate from the exact
            # fixture-only controlled completion. Kill-on-close remains active.
            if assigned and not complete:
                try:
                    until=time.monotonic()+5
                    while accounting()[1]!=0 and time.monotonic()<until:time.sleep(.02)
                    ok=(accounting()[1]==0) and ok
                except Exception:ok=False
            try:close(job)
            except Exception:ok=False
            if process is not None and not complete:
                try:ok=(_winapi.WaitForSingleObject(process,5000)==_winapi.WAIT_OBJECT_0) and ok
                except Exception:ok=False
            if observer is not None:
                try:observer.close()
                except Exception:ok=False
            for h in [*members.values(),thread,reader,writer,errreader,errwriter,port,*dups]:
                try:close(h)
                except Exception:ok=False
            if process is not None and process not in members.values():
                try:close(process)
                except Exception:ok=False
            if mismatch is not None and ("member" in mismatch or "deadline" in mismatch or mismatch.get("outputCallbackFailure") is True):
                # A rejected member never yields natural success. Only the
                # existing failed-owned-Job cleanup and handle checks may attest.
                mismatch["cleanup"]="OWNED_FAILURE_TERMINATION_AND_DRAIN_VERIFIED" if ok and assigned and not complete else "OWNED_FAILURE_CLEANUP_UNVERIFIED"
            need(ok,"product owned cleanup unverified")

    if kind=="product":return _capture_product_link(*args,capture_owned=capture_owned)
    if kind=="probe":
        P=load_exact("windows-0111-product-managed-probe.py",MANAGED_PROBE_SOURCE_SHA)
        return P["run_fixture"](globals(),*args,capture_owned=capture_owned)
    if kind=="debug-pdb":
        P=load_exact("windows-0111-debug-pdb-fixture.py",DEBUG_PDB_FIXTURE_SOURCE_SHA)
        return P["run_fixture"](globals(),*args,capture_owned=capture_owned)
    raise ValueError("unknown exact managed Job route")

def debug_output_directory_snapshot(names):
    """Bounded immediate owned output-parent inventory, never raw disclosure."""
    parents={Path(n).parent for n in names.values()};result={}
    for parent in parents:
        entries=set()
        for q in parent.iterdir():
            need(len(entries)<16384 and q.name.casefold() not in entries,"bounded exact debug output directory")
            entries.add(q.name.casefold())
        result[parent]=entries
    return result
def debug_output_directory_check(names,before):
    after=debug_output_directory_snapshot(names)
    expected={parent:{Path(n).name.casefold() for n in names.values() if Path(n).parent==parent} for parent in before}
    need(set(before)==set(after) and all(not (before[p]&expected[p]) and after[p]==before[p]|expected[p] for p in before),"exact six newly created debug output roles, no extra directory entries")
    return True
def live_held_input(F,api,name,item,deadline,directory=False,*,implicit_case=None):
    path=F["canonical"](Path(name));canonical=str(path)
    need(str(item["path"])==canonical,"exact native held canonical name")
    if implicit_case is None:need(canonical==name,"exact native held name")
    else:
        need(not directory,"recovered case never directory")
        implicit_case(name,canonical)
        # The canonical resolver has already excluded reparse and aliases;
        # independently compare the current named identities at this live gate.
        named=F["named_id"](path);need(F["named_id"](Path(name))==named,"exact native recovered named identity")
    h=item["handle"];buf=C.create_unicode_buffer(32768)
    observed=api.file_identity(h,directory);expected=item["identity"]
    need(0<api.final(h,buf,len(buf),0)<len(buf) and buf.value.casefold()==("\\\\?\\"+canonical).casefold() and (observed[:3]==expected[:3] if directory else observed==expected),"actual native live held identity")
    if implicit_case is not None:implicit_case(canonical,buf.value[4:])
    if not directory:
        from ctypes import wintypes as wt
        size=expected[3];need(type(size) is int and 0<size<=512<<20 and size==item["meta"]["bytes"] and api.seek(h,0,None,0),"actual native file size")
        digest_state=hashlib.sha256();remaining=size
        while remaining:
            need(time.monotonic()<deadline,"actual native held hash deadline")
            n=min(remaining,1<<20);chunk=C.create_string_buffer(n);got=wt.DWORD()
            need(api.read(h,chunk,n,C.byref(got),None) and got.value==n,"actual native held stream")
            digest_state.update(chunk.raw);remaining-=n
        need(digest_state.hexdigest()==item["meta"]["sha256"] and api.file_identity(h,False)==expected,"actual native held bytes")
    if implicit_case is not None:
        need(str(F["canonical"](Path(name)))==canonical and F["named_id"](Path(name))==F["named_id"](path)==named,"exact native recovered name changed")

def _capture_product_link(policy,env,linker_path,role,original_argv,original_responses,first_binding,scratch,work,target,actual_out,map_path,cwd,roots,held_directories,first_context_sha,direct_held,recovered_held,second_argument,deadline,debug_context=None,*,capture_owned):
    # No APIs, native imports, file reads or callbacks before dormant gate.
    policy_gate(policy,env);current_product_entry(policy,env);run_env=dict(env);policy_fixed=body(policy)
    need(type(policy) is dict,"exact product owner policy shape")
    debug=policy.get("schema")==2
    need((debug_context is None and not debug) or (debug and exact(debug_context,"debuggerHeld compilerHeld registryHeld outputStack outputHandles firstOutputHandles") and type(debug_context["outputStack"]) is ExitStack and type(debug_context["outputHandles"]) is dict and not debug_context["outputHandles"] and type(debug_context["firstOutputHandles"]) is dict),"exact product debug owner context")
    need(os.name=="nt" and role in ("first","second"),"exact Windows product role")
    git=exact_recipe(policy,env)
    S=load_exact("windows-0111-product-fullpath-seam.py",SEAM_SHA);S["admit"]((HERE/S["TINY_FILE"]).read_bytes(),policy["linker"]);P=S["P"]
    expanded,binding=S["expand_held"](original_argv,original_responses,scratch);need(binding==first_binding,"first argv/held response changed")
    # Debug plan is selected solely by the separately pinned V2 policy.
    D=load_exact("windows-0111-product-debug-plan.py",DEBUG_PRODUCT_PLAN_SHA) if debug else None
    F=load_exact("windows-0111-final-link-proof.py",DEPENDENCIES["windows-0111-final-link-proof.py"]) if debug else None
    if debug:
        compiler=F["canonical"](Path(env["RUSTC"]));need(compiler.name.casefold()=="rustc.exe" and compiler.parent.name=="bin","exact current Rust compiler for debugger hold")
        sysroot=str(F["canonical"](compiler.parent.parent));dbg=debug_context["debuggerHeld"]
        debugger_roles=D["debugger_candidates"](expanded,sysroot,actual_out)
        debug_binding=D["debugger_holds"](sysroot,dbg,deadline=deadline,product_paths=debugger_roles)
        compiler_held=debug_context["compilerHeld"];need(str(compiler_held["path"])==str(compiler),"exact current compiler hold")
        plan=D["debug_plan"](expanded,work,target,actual_out,map_path,env,sysroot,debug_binding,product=True)
    else:plan=S["P"]["plan"](expanded,work,target,actual_out,map_path,env)
    context=S["execution_binding"](cwd,env,roots,held_directories);need(context==first_context_sha,"first cwd/env/roots changed")
    search=search_binding(plan["firstExpandedProjection"],plan["secondArgs"],env,cwd,roots,held_directories,S["P"]["path"])
    if role=="first":
        need(second_argument is None,"first must not supply replay argument response");argv=[*original_argv,plan["firstExtraOption"]];replay_binding=None
    else:
        replay_binding=S["held_argument_response"](second_argument,plan);argv=["@"+plan["secondResponsePath"]]
    need(0<deadline-time.monotonic()<=policy["maxSeconds"],"product shared deadline")
    F=load_exact("windows-0111-final-link-proof.py",DEPENDENCIES["windows-0111-final-link-proof.py"]);T=load_exact("windows-0111-owned-fixture-capture.py",DEPENDENCIES["windows-0111-owned-fixture-capture.py"])
    W=load_exact("windows-0111-held-signature-observation.py",DEPENDENCIES["windows-0111-held-signature-observation.py"]);H=load_exact("windows-0111-native-host-preflight.py",DEPENDENCIES["windows-0111-native-host-preflight.py"])
    linker=F["canonical"](Path(linker_path));need(linker.name=="link.exe" and str(linker)==linker_path,"exact linker path")
    # Direct public owner entry cannot bypass the product route's same-run
    # source-first receipt or exact proxy paths. Verify the tracked route
    # blob against the already verified current recipe without a circular pin.
    route_path=HERE/"windows-0111-product-root-route.py"
    route_bytes=immutable_git_object(git,"blob",git("rev-parse",policy["recipe"]+":rillframe-dist/windows-0111-product-root-route.py"))
    need(route_path.read_bytes()==route_bytes,"exact current recipe product route source")
    route=runpy.run_path(str(route_path));work_path=Path(work)
    route["exact_product_paths"](F,env,work_path,Path(target),Path(scratch),work_path/"final-link-proxy"/"receipt.json",Path(map_path),cwd)
    base_roots=route["input_roots"](F,env,linker,Path(target),Path(scratch))
    if debug:
        home=route["exact_registry_home"](F,env);registry_held=debug_context["registryHeld"]
        need(type(registry_held) is dict and set(roots)==set(base_roots)|set(D["REGISTRY_ROLES"]) and all(roots[k]==v for k,v in base_roots.items()),"exact current base plus two registry roles")
    else:need(base_roots==roots,"exact actual canonical LIB roles")
    source_sha=route["exact_env"](env,route["SOURCE_SHA_ENV"]);need(digest(source_sha),"exact product source-first digest")
    api=F["api_scope"]();trust=W["APIs"]()
    def live_hold(name,item,directory=False,*,implicit_recovered=False):
        need(not implicit_recovered or (debug and role=="second" and name not in direct_held),"only V2 implicit recovered file spelling")
        live_held_input(F,api,name,item,deadline,directory,implicit_case=D["implicit_recovered_case"] if implicit_recovered else None)
    need(type(direct_held) is dict and set(plan["explicitInputs"])<=set(direct_held),"explicit inputs must be already held")
    if debug:
        default_name=D["default_library_path"](plan,roots)
        need(set(direct_held)==set(plan["explicitInputs"])|{default_name} and default_name not in plan["explicitInputs"],"exact separately preheld searched CRT scope")
    if role=="first":need(recovered_held is None,"first implicit only post-observed")
    else:need(type(recovered_held) is dict and set(direct_held)<=set(recovered_held) and len(recovered_held)<=1056,"exact recovered held scope")

    with ExitStack() as stack:
        held_source=stack.enter_context(route["held_source_first"](F,env,work_path,api,source_sha))
        if debug:
            D["source_debugger_basis"](held_source["graph"])
            materials=D["registry_materials"](expanded,plan,home,held_source["graph"]);need(D["registry_roots"](base_roots,materials)==roots,"exact graph-bound registry roles")
            for m in materials.values():
                for key in ("root","archive","buildSource","library"):
                    n=m[key];anchor=m["root"] if key=="library" else home
                    need(str(F["W"]["held_path"](Path(anchor),Path(n)))==n,"exact current registry physical anchor")
            registry_fixed=D["registry_hold_projection"](materials,direct_held,registry_held,held_directories,registry_leaf_names,deadline)
        # Exact named image set; no filesystem sweep, broad native scope, or
        # use of prior tiny termination admission. Hold and verify signatures.
        images={};controlled=policy.get("controlledAuxiliaryAllowed") is True
        M=load_exact("windows-0111-product-managed-probe.py",MANAGED_PROBE_SOURCE_SHA) if controlled else None
        for name,pin in policy["imagePins"].items():
            if controlled and name=="conhost.exe":
                cp,ci,cs=stack.enter_context(M["held_system_console"](F,W,H,api,policy["systemConsole"]))
                need(ci==policy["systemConsole"]["heldIdentitySha256"] and sha(S["canonical"](cs))==pin["signatureSha256"],"exact signed product console")
                images[name]=(cp,ci,pin);continue
            path=F["canonical"](linker.parent/name);need(path==linker.parent/name,"exact member image role")
            held=stack.enter_context(api.held(path,False));need(held[2]==pin["sha256"] and api.file_identity(held[0],False)[3]==pin["bytes"],"pinned image bytes")
            info=W["FILE_INFO"](C.sizeof(W["FILE_INFO"]),str(path),held[0],None)
            sig=H["signature_projection"](trust.verify(1,info));need(H["coherent_signature"](sig) and sha(S["canonical"](sig))==pin["signatureSha256"],"pinned product image signature")
            images[name]=(path,held[1],pin)
        def before_after():
            need(body(policy)==policy_fixed and env==run_env,"product owner policy/environment changed")
            for n,item in held_directories.items():live_hold(n,item,True)
            for n,item in original_responses.items():live_hold(n,item)
            for n,item in direct_held.items():live_hold(n,item)
            if role=="second":
                live_hold(plan["secondResponsePath"],second_argument)
                for n,item in recovered_held.items():live_hold(n,item,implicit_recovered=debug and n not in direct_held)
                for n,item in direct_held.items():need(item["meta"]==recovered_held[n]["meta"] and item["identity"]==recovered_held[n]["identity"],"original/recovered actual identity changed")
            now,b=S["expand_held"](original_argv,original_responses,scratch);need(now==expanded and b==binding and S["execution_binding"](cwd,env,roots,held_directories)==context,"product live argument/context changed")
            need(route["input_roots"](F,env,linker,Path(target),Path(scratch))==base_roots,"actual canonical LIB roles changed")
            if debug:
                need(route["exact_registry_home"](F,env)==home and D["registry_materials"](now,plan,home,held_source["graph"])==materials and D["registry_roots"](base_roots,materials)==roots,"actual registry role changed")
                for n,item in registry_held.items():live_hold(n,item)
                need(D["registry_hold_projection"](materials,direct_held,registry_held,held_directories,registry_leaf_names,deadline)==registry_fixed,"actual held registry material changed")
            need(search_binding(plan["firstExpandedProjection"],plan["secondArgs"],env,cwd,roots,held_directories,S["P"]["path"])==search,"product search scope changed")
            if role=="second":need(S["held_argument_response"](second_argument,plan)==replay_binding,"product second argument response changed")
            if debug:
                need(D["default_search_scope"](plan,roots,held_directories,default_leaf_present)==default_name,"exact current searched CRT candidate")
                D["default_library_metadata"](plan,roots,direct_held,deadline)
                live_hold(str(compiler),compiler_held)
                for n,h in dbg.items():live_hold(n,h)
                need(D["debugger_holds"](sysroot,dbg,deadline=deadline,product_paths=debugger_roles)==debug_binding,"exact current debugger identity changed")
                if role=="first":D["physical_roles_disjoint"](direct_held,registry_held,dbg,original_responses,{"compiler":compiler_held})
                else:
                    for k,h in debug_context["firstOutputHandles"].items():live_hold(plan["firstOutputs"][k],h)
                    D["physical_roles_disjoint"](recovered_held,registry_held,dbg,original_responses,debug_context["firstOutputHandles"],{"argumentResponse":second_argument,"compiler":compiler_held})
        if debug:
            need((role=="first" and not debug_context["firstOutputHandles"]) or (role=="second" and set(debug_context["firstOutputHandles"])==set(D["FILE_ROLES"])),"exact prior six output role")
            D["physical_roles_disjoint"](direct_held,registry_held,dbg,original_responses,{"compiler":compiler_held})
        before_after()
        output_handles=debug_context["outputHandles"] if debug else {}
        debug_baseline=debug_output_directory_snapshot(plan[role+"Outputs"]) if debug else None
        def controlled_outputs():
            before_after()
            if debug:
                names=plan[role+"Outputs"]
                debug_output_directory_check(names,debug_baseline)
                for out_role,name in names.items():
                    path=F["canonical"](Path(name));need(str(path)==name,"exact canonical debug product output")
                    if out_role not in output_handles:
                        output_handles[out_role]=debug_context["outputStack"].enter_context(F["held_identity"](api,path,limit=D["CAPS"][out_role],read_at=out_role in ("dll","pdb")))
                    live_hold(name,output_handles[out_role])
                groups=[direct_held if role=="first" else recovered_held,registry_held,dbg,original_responses,output_handles,{"compiler":compiler_held}]
                if role=="second":groups.extend((debug_context["firstOutputHandles"],{"argumentResponse":second_argument}))
                D["physical_roles_disjoint"](*groups)
                snapshot=D["output_snapshot"](plan,role,output_handles,deadline=deadline)
                # Preserve independent PE/MAP and import/EXP shape checks. PDB
                # reads bounded stream metadata only; full hashes are separate.
                raw={k:b"".join(output_handles[k]["chunks"]()) for k in ("dll","map","rsp")}
                need(all(D["F"]["meta"](v)==snapshot[k]["meta"] for k,v in raw.items()),"exact held debug product output bytes")
                pe=load_exact("windows-0111-pe-review.py","9c1c0795a1e379d85e1f75caed0e8ffb32f83ae73c68677fb5121e6b391cff46")
                inspect_debug_product_pe_map(pe,P["F"],raw["dll"],raw["map"])
                rows=D["typed_rsp"](raw["rsp"],plan,roots,{n:h["meta"] for n,h in direct_held.items()})
                if role=="second":need({n for kind,_,n in rows if kind=="linked"}==set(recovered_held),"exact debug recovered linked hold set")
                need(next(output_handles["implib"]["chunks"]()).startswith(b"!<arch>\n") and output_handles["exp"]["meta"]["bytes"]>=20 and next(output_handles["exp"]["chunks"]())[:2]==b"d\x86","exact debug import/EXP format")
                pair=D["I"]["observe_pair"](output_handles["dll"]["read_at"],snapshot["dll"]["meta"]["bytes"],output_handles["pdb"]["read_at"],snapshot["pdb"]["meta"]["bytes"])
                need(pair["pdbMatchesCodeview"] is True and len(pair["repro"])==1,"exact current debug pair before auxiliary completion")
                need(D["output_snapshot"](plan,role,output_handles,deadline=deadline)==snapshot,"exact debug output bytes changed")
                return {k:v["meta"] for k,v in snapshot.items()}
            names={"dll":str(actual_out) if role=="first" else plan["secondOutput"],"map":str(map_path) if role=="first" else plan["secondMap"],"rsp":plan["firstRsp" if role=="first" else "secondRsp"]}
            expected=set(plan["firstOutputs" if role=="first" else "secondOutputs"])
            if role=="second":expected.remove(plan["secondResponsePath"])
            extra=expected-set(names.values())
            need(len(extra)<=1 and all(Path(x).suffix.lower()==".lib" for x in extra),"exact optional product import output")
            if extra:names["implib"]=next(iter(extra))
            caps={"dll":128<<20,"map":64<<20,"rsp":16<<20,"implib":128<<20};raws={};metadata={}
            for out_role,name in names.items():
                path=F["canonical"](Path(name));need(str(path)==name,"canonical exact product output")
                if out_role not in output_handles:output_handles[out_role]=stack.enter_context(F["held_identity"](api,path,limit=caps[out_role]))
                h=output_handles[out_role];live_hold(name,h);raw=b"".join(h["chunks"]());need(S["meta"](h["meta"],caps[out_role]) and sha(raw)==h["meta"]["sha256"] and len(raw)==h["meta"]["bytes"],"exact held product output bytes")
                raws[out_role]=raw;metadata[out_role]=h["meta"].copy()
            pe=load_exact("windows-0111-pe-review.py","9c1c0795a1e379d85e1f75caed0e8ffb32f83ae73c68677fb5121e6b391cff46")
            verify_product_outputs(raws,metadata,P,pe,roots,{n:h["meta"] for n,h in direct_held.items()},plan["explicitInputs"],recovered_held if role=="second" else None)
            need(time.monotonic()<deadline,"product controlled output deadline")
            return metadata
        def controlled_signature():
            path,identity,pin=images["vctip.exe"]
            with api.held(path,False) as held:
                need(held[1]==identity and held[2]==pin["sha256"] and api.file_identity(held[0],False)[3]==pin["bytes"],"current product auxiliary backing")
                info=W["FILE_INFO"](C.sizeof(W["FILE_INFO"]),str(path),held[0],None);sig=H["signature_projection"](trust.verify(1,info))
                need(H["coherent_signature"](sig) and sha(S["canonical"](sig))==pin["signatureSha256"],"current product auxiliary signature")
                return images["vctip.exe"]
        if controlled:
            result,raw,err,member_rows=capture_owned(policy,run_env,argv,cwd,images,api,T,linker,deadline,fixture_output=controlled_outputs,fixture_signature=controlled_signature)
            if result["controlledAuxiliaryDrain"]:need(controlled_outputs()==result["controlledAuxiliaryProof"]["postOutput"],"final product controlled held outputs")
            elif debug:controlled_outputs()
        else:result,raw,err,member_rows=capture_owned(policy,run_env,argv,cwd,images,api,T,linker,deadline)
        before_after()
    # The Win32 capture returns only after exact natural or controlled accounting/EOF and all own
    # handle cleanup. Image hold contexts have also completed their checks.
    result.update(scope="EXACT_PRODUCT_ROOT_MANAGED_LINK_ONLY",argvSha256=sha(body(argv)),executionContextSha256=context,linker=policy["linker"],authority=False)
    if controlled:
        result["productControlledBasisSha256"]=policy["controlledReceiptSha256"]
        if result["controlledAuxiliaryDrain"]:load_exact("windows-0111-product-controlled-evidence.py",CONTROLLED_LEAF_SHA)["product_members"](result,member_rows,policy["linker"],debug=debug)
    S["validate_managed_link"](result,argv,policy["linker"],context,debug=debug)
    need(len(member_rows)==result["jobTotal"] and len({r["identitySha256"] for r in member_rows})==len(member_rows),"exact retained member evidence count")
    return result,raw,err,member_rows

