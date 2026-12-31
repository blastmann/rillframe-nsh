"""Dormant pre-Cargo current layout-host Git identity observation only."""
import ctypes,hashlib,json,os,re,runpy,stat
from pathlib import Path
HERE=Path(__file__).resolve().parent
APPROVED_HOST_GIT_CORE_OBSERVATION_SHA256="5c19c13cbb0cfc1cc792d164437edc23c1e3035afa3caed02b52bad41b91202f"
DEPS={"windows-0111-standard-user-native-caller.py":"97b8ee72d10ce1b8d9d93e3d7975b5ec8242d5831e60c4f8506b036bda4d815c","windows-0111-final-link-proof.py":"c24a79aee9a38105723e5cf6acc305738164cc5a37196eab4f483cc2d886da08","windows-0111-source-import-exact-acceptance.py":"941cc2e098a3a8f2fde985e9c4d92d136de3e6b63aa8dd1f4c2b94ff7d62b40f","windows-0111-source-compile-diagnostic.py":"ca1480b93b749a7e8a12406a97523a4fc30ca3af3ecad00abcbad272e99d30a0","windows-0111-held-signature-observation.py":"db38285d102bb59c5666a70d1e92602c8613dc28decd170c034dd76cb6de812b","windows-0111-native-host-preflight.py":"1ed5197811d1447d0adc8b43df1b0d2acefa520fb9dff84ee4fc05cbdef56615","windows-0111-source-first-git-core.py":"95e49ecb77600a1c624dfca6f8026172c52b1aa8c0b824e69717e5c32f2439d8"}
SCOPE="EXACT_CURRENT_NATIVE_LAYOUT_HOST_GIT_CORE_OBSERVATION_ONLY"
NEGATIVE=("sourceFirstCompileAuthorized","sourceFirstCompileInvoked","graphVerified","gitExecuted","productBuildAuthorized","rightsApproved","releaseAuthorized")
MAX_BYTES=64<<20
MAX_RECEIPT=16<<10
# Official Git for Windows v2.56 changed the native executable prefix from
# mingw64 to ucrt64. Public bin/cmd launchers are not the native core.
CORE_ROLES=("mingw64/bin/git.exe","ucrt64/bin/git.exe")
def need(ok):
    if not ok:raise ValueError("HOST_GIT_CORE_OBSERVATION_NONPASS")
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")+b"\n"
def digest(v):return type(v) is str and re.fullmatch("[0-9a-f]{64}",v) is not None
def policy():
    return {"schema":1,"scope":SCOPE,"dependencySourcePins":DEPS,"canonicalInstalledRoles":["ProgramFiles/Git/"+r for r in CORE_ROLES],"exactlyOneCore":True,"priorFailure":{"runId":52934264329,"jobId":163884390886,"logSha256":"b15a928316a14f13862a3f2ddce825515314c6221029536414cd33a618572cd6","layoutReceiptSha256":"3442b2507eb79197cc3c2f8f20e67685594b0b5c2a0b0a72fc54d12a1aff2be6","reportedVersion":"2.56.1.windows.2","missingRole":"mingw64/bin/git.exe"},"heldEmbeddedAuthenticodeRequired":True,"maxReceipt":MAX_RECEIPT,"maxBytes":MAX_BYTES,"currentOfficialLayoutRequired":True,"heldLayoutAndGitIdentity":True,**dict.fromkeys(NEGATIVE,False)}
def selected(env):return APPROVED_HOST_GIT_CORE_OBSERVATION_SHA256 is not None and env.get("RF_STANDARD_USER_NATIVE_0111","false")=="true"
def load(name):
    p=HERE/name;need(sha(p.read_bytes())==DEPS[name]);return runpy.run_path(str(p))
def admit(env):
    need(selected(env) and APPROVED_HOST_GIT_CORE_OBSERVATION_SHA256==sha(canonical(policy())))
    need(all(env.get(k,"false")=="false" for k in ("RF_PRODUCT_FULLPATH_REPLAY_0111","RF_EXACT_SOURCE_FIRST_LAYOUT_0111","RF_NATIVE_0111","RF_NATIVE_HOST_0111","RF_NATIVE_BASELINE_0111","RF_STANDARD_USER_PREFLIGHT_0111","RF_STANDARD_USER_CPWL_0111","RF_LINK_FORMAT_FIXTURE_0111","RF_COMPOSITE_LAYOUT_PROBE_0111","RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","RF_SOURCE_COMPILE_DIAGNOSTIC_0111")))
    need(all(env.get(k)==v for k,v in {"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_REF":"refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1"}.items()))
    need(env.get("GITHUB_SHA")==env.get("RF_EXPECTED_RECIPE_SHA") and re.fullmatch("[0-9a-f]{40}",env.get("GITHUB_SHA","")) and re.fullmatch("[0-9a-f]{40}",env.get("RF_EXPECTED_RECIPE_TREE","")) and re.fullmatch("[1-9][0-9]{0,18}",env.get("GITHUB_RUN_ID","")))
    need(load("windows-0111-source-import-exact-acceptance.py")["POLICY_SHA256"] is None)
    need(load("windows-0111-source-compile-diagnostic.py")["SOURCE_FIRST_POLICY_SHA256"] is None)
    need(load("windows-0111-source-first-git-core.py")["APPROVED_GIT_CORE_OBSERVATION_SHA256"] is None)
def choose_core(program,F):
    root=Path(program)/"Git"
    need(root.is_absolute() and F["canonical"](root)==root and root.is_dir())
    found=[]
    for role in CORE_ROLES:
        p=root.joinpath(*role.split("/"))
        # Missing components are the only permitted reason to skip a role;
        # reject reparse points including dangling links, nonordinary objects,
        # permission errors and ambiguous installed core paths.
        for q in (p,*p.parents):
            try:st=q.lstat()
            except FileNotFoundError:continue
            need(not stat.S_ISLNK(st.st_mode) and not getattr(st,"st_file_attributes",0)&0x400)
        try:st=p.lstat()
        except FileNotFoundError:continue
        need(stat.S_ISREG(st.st_mode) and F["canonical"](p)==p)
        found.append((role,p))
    need(len(found)==1)
    return found[0]
def observe_signature(W,N,p,h):
    info=W["FILE_INFO"](ctypes.sizeof(W["FILE_INFO"]),str(p),h["handle"],None)
    sig=N["signature_projection"](W["APIs"]().verify(1,info))
    need(N["coherent_signature"](sig) and valid_signature(sig))
    return sig
def valid_signature(sig):
    keys="status winVerifyTrustStatus subjectMode wholeChainRevocationRequested noUI signer timestamps catalog"
    if type(sig) is not dict or set(sig)!=set(keys.split()):return False
    if not (sig["status"]=="OBSERVED" and type(sig["winVerifyTrustStatus"]) is int and sig["winVerifyTrustStatus"]==0 and sig["subjectMode"]=="embedded" and sig["wholeChainRevocationRequested"] is sig["noUI"] is True and sig["catalog"] is None and type(sig["timestamps"]) is list and len(sig["timestamps"])<=4):return False
    for c in [sig["signer"],*sig["timestamps"]]:
        if type(c) is not dict or set(c)!=set("derSha256 trustedRoot chainErrorStatus policyError providerError policyApiSuccess elementErrors".split()):return False
        if not (type(c["derSha256"]) is list and 1<=len(c["derSha256"])<=16 and all(digest(x) for x in c["derSha256"]) and c["trustedRoot"] is c["policyApiSuccess"] is True and all(type(c[k]) is int and c[k]==0 for k in ("chainErrorStatus","policyError","providerError")) and type(c["elementErrors"]) is list and len(c["elementErrors"])==len(c["derSha256"]) and all(type(v) is list and len(v)==3 and all(type(n) is int and n==0 for n in v) for v in c["elementErrors"])):return False
    return True
def validate(row,base,layout,step):
    keys="schema scope status recipeHead recipeTree runId runAttempt layoutReceiptSha256 layoutStepSha256 gitExecutable "+" ".join(NEGATIVE)
    need(type(row) is dict and set(row)==set(keys.split()) and type(row["schema"]) is int and row["schema"]==1 and row["scope"]==SCOPE and row["status"]=="OBSERVED_ONLY_REVIEW_REQUIRED")
    need(all(row[k]==base[k] and type(row[k]) is type(base[k]) for k in ("recipeHead","recipeTree","runId")) and type(row["runAttempt"]) is int and row["runAttempt"]==1)
    need(type(row["runId"]) is int and row["runId"]>0 and all(re.fullmatch("[0-9a-f]{40}",row[k]) for k in ("recipeHead","recipeTree")))
    need(row["layoutReceiptSha256"]==sha(layout) and row["layoutStepSha256"]==sha(canonical(step)) and step=={**base,"runAttempt":1,"jobName":"observe-windows-0111-producer","stepName":"Separate current CPWL native-layout preflight","outcome":"success","receiptSha256":sha(layout)})
    need(all(digest(row[k]) for k in ("layoutReceiptSha256","layoutStepSha256")) and all(row[k] is False for k in NEGATIVE))
    p=row["gitExecutable"];need(type(p) is dict and set(p)=={"bytes","sha256","role","signature","signatureSha256"} and p["role"] in CORE_ROLES and valid_signature(p["signature"]) and p["signatureSha256"]==sha(canonical(p["signature"])) and type(p["bytes"]) is int and 0<p["bytes"]<=MAX_BYTES and digest(p["sha256"]))
    return row
def observe_and_publish(env,base,runner,layout,step):
    # No Cargo, graph, source-first compile, test or product/native authority.
    # The caller already checked official layout; independently bind it again.
    admit(env);C=load("windows-0111-standard-user-native-caller.py");F=load("windows-0111-final-link-proof.py")
    need(base=={"recipeHead":env["GITHUB_SHA"],"recipeTree":env["RF_EXPECTED_RECIPE_TREE"],"runId":int(env["GITHUB_RUN_ID"])})
    need(runner==Path(env["RUNNER_TEMP"]).resolve(strict=True)==F["canonical"](runner))
    layout_path=runner/f"nsh-0111-standard-native-layout-{base['runId']}"/"native-layout.json"
    dest=runner/f"nsh-0111-git-core-host-{base['runId']}"
    def no_product():
        need(not (runner/"nsh-desktop-cargo").exists() and not (runner/f"nsh-0111-producer-{base['runId']}").exists())
    def verify_layout():
        need(C["layout_step"](base,runner,env)==(layout,step));no_product()
    verify_layout();need(not dest.exists() and not dest.is_symlink())
    values=[v for k,v in env.items() if k.casefold()=="programfiles"];program=os.environ.get("ProgramFiles");need(type(program) is str and values==[program])
    role,p=choose_core(program,F)
    W=load("windows-0111-held-signature-observation.py");N=load("windows-0111-native-host-preflight.py")
    api=F["api_scope"]()
    with F["held_parents"](api,[layout_path,p]),F["held_identity"](api,layout_path,limit=128<<10) as l,F["held_identity"](api,p,limit=MAX_BYTES) as h:
        lm={"bytes":len(layout),"sha256":sha(layout)};need(l["path"]==layout_path and l["meta"]==lm and b"".join(l["chunks"]())==layout)
        before=h["identity"];meta=dict(h["meta"]);need(h["path"]==p and api.file_identity(h["handle"],False)==before and before[3]==meta["bytes"])
        sig=observe_signature(W,N,p,h)
        verify_layout();need(choose_core(program,F)==(role,p))
        need(api.file_identity(h["handle"],False)==before and h["meta"]==meta and F["canonical"](p)==p and l["meta"]==lm and b"".join(l["chunks"]())==layout)
        row={"schema":1,"scope":SCOPE,"status":"OBSERVED_ONLY_REVIEW_REQUIRED",**base,"runAttempt":1,"layoutReceiptSha256":sha(layout),"layoutStepSha256":sha(canonical(step)),"gitExecutable":{**meta,"role":role,"signature":sig,"signatureSha256":sha(canonical(sig))},**dict.fromkeys(NEGATIVE,False)}
        validate(row,base,layout,step)
    # Full helper rehash/identity/path verification takes place on context exit.
    # Publish exclusively only after all holds and current layout recheck pass.
    verify_layout();need(choose_core(program,F)==(role,p) and not dest.exists() and not dest.is_symlink());dest.mkdir(exist_ok=False)
    raw=canonical(row);need(0<len(raw)<=MAX_RECEIPT and F["canonical"](dest)==dest)
    path=F["exact_new_path"](dest/"host-git-core-observation.json")
    need(C["save"](path,row)==sha(raw) and path.read_bytes()==raw)
    C["workflow_output"](runner,{"run_id":base["runId"],"host_git_core_observation_ready":"true","host_git_core_receipt_sha":sha(raw)})
    return row
