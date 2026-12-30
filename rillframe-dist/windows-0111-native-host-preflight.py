"""Read-only hosted module/tool pin discovery; never a native admission."""
import ctypes as C,ctypes.wintypes as W,hashlib,json,os,re,runpy,shutil,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
OBS=runpy.run_path(str(HERE/"observe-windows-0111-producer.py"))
PRIOR=HERE/"producer-evidence-history/52686722349/producer-evidence.json"
PRIOR_SHA="e433c833bd2229964c0b6f95ae9763bc6fb493710160242aaa5423166bf0519f"
ACCESS=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"))
TRUST=runpy.run_path(str(HERE/"windows-0111-held-signature-observation.py"))
HEX=re.compile("[0-9a-f]{64}\\Z")
MAX_ROWS=192
MAX_TOOLCHAIN=4096
TOOL_NAMES={"cl.exe","link.exe","dumpbin.exe"}
HELD_TOOL_NAMES=TOOL_NAMES|{"cargoProxy","cargoActual","python","rustc"}
COMPARISON_NAMES={"toolchainMatchesPrior","toolchainStableIdentityMatchesPrior","linkerMatchesPrior","runtimeMatchesPrior","exactDirectBaselineObserved","ownMappedPathsRecognized","directBaselineTrustCoherent","restrictedHelperStaticCoherent"}
SETUP_PROBE_SCOPE="HOST_PROBE_EXCLUDES_PINNED_SETUP_ACTION_VERSION_PROBES"
TOOL=runpy.run_path(str(HERE/"windows-0111-toolchain-observation.py"))
def need(v,m):
    if not v:raise ValueError(m)
def sha(b):return hashlib.sha256(b).hexdigest()
def digest(v):return type(v) is str and HEX.fullmatch(v) is not None
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")+b"\n"
def baseline():
    raw=PRIOR.read_bytes();need(sha(raw)==PRIOR_SHA,"historical actual receipt changed")
    doc=OBS["exact_json"](raw)
    sig=doc["heldSignatureObservation"]["receipt"];s=sig["signature"]
    expected_imports=doc["dll"]["imports"]
    need(len(expected_imports)==43 and expected_imports==sorted(set(expected_imports)) and doc["runtimeObservation"]["symbols"]==["__CxxFrameHandler4"] and sig["stage"]=="complete" and s["winVerifyTrustStatus"]==0,"historical prerequisites differ")
    return {"priorRun":doc["runId"],"priorReceiptSha256":PRIOR_SHA,"directImports":expected_imports,"runtime":{"sha256":sig["runtimeSha256"],"size":sig["runtimeSize"],"signature":signature_projection(s)},"toolchain":doc["toolchainPreflight"]}
def signature_projection(s):
    if s["winVerifyTrustStatus"]!=0:return {"status":"NONPASS","winVerifyTrustStatus":s["winVerifyTrustStatus"]}
    def chain(row):
        return {"derSha256":[x["derSha256"] for x in row["certs"]],"trustedRoot":row["certs"][-1]["trustedRoot"],"chainErrorStatus":row["chainErrorStatus"],"policyError":row["policyError"],"providerError":row["providerError"],"policyApiSuccess":row["policyApiSuccess"],"elementErrors":[[x["chainElementErrorStatus"],x["providerError"],x["revokedReason"]] for x in row["certs"]]}
    return {"status":"OBSERVED","winVerifyTrustStatus":0,"subjectMode":s["subjectMode"],"wholeChainRevocationRequested":s["wholeChainRevocationRequested"],"noUI":s["noUI"],"signer":chain(s["signer"]),"timestamps":[chain(x) for x in s["counterSigners"]],"catalog":s.get("catalog")}
def coherent_signature(sig):
    if sig.get("status")!="OBSERVED":return False
    chains=[sig["signer"],*sig["timestamps"]]
    return all(c["trustedRoot"] is True and c["policyApiSuccess"] is True and c["chainErrorStatus"]==c["policyError"]==c["providerError"]==0 and all(v==[0,0,0] for v in c["elementErrors"]) for c in chains)
def role_for(path,system,python_root):
    p=Path(path)
    if p.parent==system and re.fullmatch("[A-Za-z0-9_.-]{1,100}\\.(dll|exe)",p.name,re.I):return ("system32",p.name.lower())
    try:rel=p.relative_to(python_root)
    except ValueError:return None
    if 1<=len(rel.parts)<=4 and all(re.fullmatch("[A-Za-z0-9_.-]{1,100}",x) and x not in (".","..") for x in rel.parts) and p.suffix.lower() in (".dll",".exe",".pyd"):return ("python",rel.as_posix().lower())
    return None
def current_mapped_paths(api):
    k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True);fn=ACCESS["api"]
    enum=fn(k,"K32EnumProcessModules",W.BOOL,[W.HANDLE,C.POINTER(W.HANDLE),W.DWORD,C.POINTER(W.DWORD)])
    file=fn(k,"GetModuleFileNameW",W.DWORD,[W.HANDLE,W.LPWSTR,W.DWORD])
    mapped=fn(k,"K32GetMappedFileNameW",W.DWORD,[W.HANDLE,C.c_void_p,W.LPWSTR,W.DWORD])
    rows=(W.HANDLE*MAX_ROWS)();size=W.DWORD()
    need(enum(api.process(),rows,C.sizeof(rows),C.byref(size)) and 0<size.value<=C.sizeof(rows) and size.value%C.sizeof(W.HANDLE)==0,"bounded own module inventory")
    out={}
    for h in rows[:size.value//C.sizeof(W.HANDLE)]:
        p=C.create_unicode_buffer(32768);n=file(h,p,len(p));nt=C.create_unicode_buffer(32768);z=mapped(api.process(),C.c_void_p(h),nt,len(nt))
        need(0<n<len(p)-1 and 0<z<len(nt)-1,"own mapped module identity")
        path=Path(p.value);need(path not in out,"duplicate own module")
        out[path]=nt.value
    return out
def ordinary_path(path):
    p=Path(path);need(p.is_absolute() and p.resolve(strict=True)==p and p.is_file() and not any(x.is_symlink() or getattr(x.lstat(),"st_file_attributes",0)&0x400 for x in (p,*p.parents)),"canonical ordinary held file")
    return p
def held_observe(path,api,trust,token,*,mapped_nt=None,sign=True,system=False):
    path=ordinary_path(path)
    with api.held(path,False) as h:
        _,ident,dig=h
        if mapped_nt is not None:
            b=C.create_unicode_buffer(32768);n=api.final(h[0],b,len(b),2)
            need(0<n<len(b)-1 and b.value.casefold()==mapped_nt.casefold(),"own mapped backing differs")
        size=api.file_identity(h[0],False)[3]
        with path.open("rb") as f:head=f.read(4096)
        need(len(head)>=128 and head[:2]==b"MZ","actual PE header unavailable")
        p=int.from_bytes(head[60:64],"little")
        need(p+26<=len(head) and head[p:p+4]==b"PE\0\0" and int.from_bytes(head[p+4:p+6],"little")==0x8664 and int.from_bytes(head[p+24:p+26],"little")==0x20b,"actual AMD64 PE32+")
        access=api.effective_access(h[0],token)
        sig={"status":"NOT_RUN"}
        if sign:
            try:
                it=TRUST["FILE_INFO"](C.sizeof(TRUST["FILE_INFO"]),str(path),h[0],None)
                s=trust.verify(1,it)
                if s["winVerifyTrustStatus"]==TRUST["NOSIG"] and system:s=trust.catalog(path,h[0])
                sig=signature_projection(s)
            except (TRUST["Stop"],OSError,ValueError,TypeError,AttributeError):sig={"status":"NONPASS_UNAVAILABLE"}
        return {"sha256":dig,"identitySha256":ident,"size":size,"machine":"AMD64","restrictedAccess":access,"signature":sig,"mappedBackingVerified":mapped_nt is not None}
def toolchain_projection(value):
    # Exact already-reviewed public version/banner/hash schema, not raw tool
    # output, a path, or a claim that the current files match the prior run.
    need(type(value) is dict and 0<len(canonical(value))<=MAX_TOOLCHAIN,"bounded toolchain projection")
    TOOL["validate"](value,None)
    return value

def stable_toolchain_projection(tc):
    # Strip only raw presentation-banner digests, not the locator/config/toolset,
    # exact executable hash+size, or each independently parsed numeric version.
    toolchain_projection(tc)
    return {**tc,"tools":{n:{k:v for k,v in row.items() if k!="bannerSha256"} for n,row in tc["tools"].items()}}

def derive_banner_observation(r,prior):
    tc=r["toolchainObservation"]
    if tc is None:return {"status":"NOT_RUN","bannerChanged":None,"reviewRequired":True,"tools":{}}
    rows={n:{"priorSha256":prior["toolchain"]["tools"][n]["bannerSha256"],"observedSha256":tc["tools"][n]["bannerSha256"],"changed":prior["toolchain"]["tools"][n]["bannerSha256"]!=tc["tools"][n]["bannerSha256"]} for n in sorted(TOOL_NAMES)}
    changed=any(x["changed"] for x in rows.values())
    return {"status":"OBSERVED","bannerChanged":changed,"reviewRequired":changed,"tools":rows}

def derive_helper_scope(r):
    # The hosted compiler tools are not restricted child executables or a
    # module allowlist. Only the separately held, own-mapped Python interpreter
    # can contribute to a prospective restricted helper observation. Nothing
    # here grants that future worker admission or complete transitive trust.
    tool=r["tools"].get("python")
    own=[x for x in r["modules"] if x["ownMapped"]]
    py=[x for x in own if x["base"]=="python" and x["relative"]=="python.exe"]
    trusted=lambda z:coherent_signature(z["signature"]) and z["restrictedAccess"]["readOnlyCandidate"] is True
    complete=r["stage"]=="complete" and r["unknownMapped"]==0 and type(r["ownMappedCount"]) is int and r["ownMappedCount"]>0 and len(own)==r["ownMappedCount"]
    matching=bool(tool is not None and len(py)==1 and py[0]["status"]=="OBSERVED" and all(tool[k]==v for k,v in py[0]["observation"].items() if k!="mappedBackingVerified"))
    coherent=bool(complete and matching and trusted(tool) and all(x["status"]=="OBSERVED" and x["observation"]["mappedBackingVerified"] is True and trusted(x["observation"]) for x in own))
    return {"buildOnlyToolNames":sorted(HELD_TOOL_NAMES-{"python"}),"buildToolRole":"HOSTED_BUILD_ONLY_NOT_RESTRICTED_HELPER","restrictedHelperTool":"python","restrictedHelperStaticCoherent":coherent,"restrictedHelperAuthorized":False,"completeDynamicTrust":False}

def derive_comparison(r,prior):
    """Only report conclusions derivable from the bounded evidence itself.
    A partial stage cannot imply a completed direct or mapped baseline.
    """
    toolchain=r["toolchainObservation"]
    tools=r["tools"]
    direct_names=set(prior["directImports"])-set(r["virtualImports"])
    direct={x["relative"]:x for x in r["modules"] if x["directImport"]}
    runtime=direct.get("vcruntime140_1.dll")
    observed=lambda x:x is not None and x["status"]=="OBSERVED"
    complete=r["stage"]=="complete"
    linked=tools.get("link.exe")
    same_held=lambda n:toolchain is not None and n in tools and all(tools[n][k]==toolchain["tools"][n][k] for k in ("sha256","size"))
    direct_complete=complete and set(direct)==direct_names and all(observed(x) for x in direct.values())
    own=[x for x in r["modules"] if x["ownMapped"]]
    return {"toolchainMatchesPrior":toolchain is not None and toolchain==prior["toolchain"] and all(same_held(n) for n in TOOL_NAMES),
            "toolchainStableIdentityMatchesPrior":toolchain is not None and stable_toolchain_projection(toolchain)==stable_toolchain_projection(prior["toolchain"]) and all(same_held(n) for n in TOOL_NAMES),
            "linkerMatchesPrior":linked is not None and same_held("link.exe") and all(linked[k]==prior["toolchain"]["tools"]["link.exe"][k] for k in ("sha256","size")),
            "runtimeMatchesPrior":observed(runtime) and all(runtime["observation"][k]==prior["runtime"][k] for k in ("sha256","size","signature")),
            "exactDirectBaselineObserved":direct_complete,
            "ownMappedPathsRecognized":complete and type(r["ownMappedCount"]) is int and r["ownMappedCount"]>0 and r["unknownMapped"]==0 and len(own)==r["ownMappedCount"] and all(observed(x) and x["observation"]["mappedBackingVerified"] is True for x in own),
            "directBaselineTrustCoherent":direct_complete and all(coherent_signature(x["observation"]["signature"]) and x["observation"]["restrictedAccess"]["readOnlyCandidate"] is True for x in direct.values()),
            "restrictedHelperStaticCoherent":derive_helper_scope(r)["restrictedHelperStaticCoherent"]}

def identity(env):
    need(env.get("RF_NATIVE_HOST_0111")=="true" and env.get("RF_NATIVE_0111")=="false" and env.get("RF_NATIVE_BASELINE_0111","false")=="false","host-only mutually exclusive option")
    head=OBS["run"](["git","rev-parse","HEAD"]);tree=OBS["run"](["git","rev-parse","HEAD^{tree}"])
    return OBS["hosted_identity"](env,head,tree)
def observe():
    ident=identity(os.environ);OBS["attest_source_paths"]();prior=baseline()
    runner=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True);work=runner/("nsh-0111-native-host-"+str(ident["runId"]))
    work.mkdir(exist_ok=False)
    result={"schema":"windows-0111-native-host-preflight-v3","recipeHead":ident["recipeHeadSha"],"recipeTree":ident["recipeTree"],"runId":ident["runId"],"runAttempt":1,"priorReceiptSha256":PRIOR_SHA,"status":"REVIEW_REQUIRED","stage":"toolchain","toolchainObservation":None,"toolchainObservationSha256":None,"tools":{},"modules":[],"ownMappedCount":None,"unknownMapped":0,"unknownMappedRows":[],"virtualImports":[n for n in prior["directImports"] if n.startswith("api-ms-")],"comparison":{},"bannerObservation":None,"helperScope":None,"setupActionProbeScope":SETUP_PROBE_SCOPE,"nativeCandidateLoaded":False,"cargoInvoked":False,"hardwareAcceptance":False,"nativeLoadAuthorized":False,"releaseAuthorized":False,"retentionAuthorized":False,"moduleInventoryComplete":False,"d3dCapability":"NOT_RUN_STATIC_FILE_ONLY"}
    try:
        paths,toolchain=TOOL["discover"](work,dict(os.environ))
        result["toolchainObservation"]=toolchain_projection(toolchain)
        result["toolchainObservationSha256"]=sha(canonical(toolchain))
        result["stage"]="held-host-identity"
        api=ACCESS["APIs"]();trust=TRUST["APIs"]();system=api.system_root();python=ordinary_path(sys.executable);pyroot=python.parent
        cargo=ordinary_path(shutil.which("cargo",path=os.environ["PATH"]))
        rustc=ordinary_path(os.environ["RUSTC"])
        # No cargo even --version. Existing exact toolchain setup supplies rustc.
        with api.create_candidate_tokens() as tokens:
            primary,impersonation,*_=tokens
            for name,path in (("cargoProxy",cargo),("cargoActual",rustc.parent/"cargo.exe"),("python",python),("rustc",rustc),*sorted(paths.items())):
                result["tools"][name]=held_observe(path,api,trust,impersonation,sign=True,system=False)
            result["stage"]="held-module-baseline"
            mapped=current_mapped_paths(api)
            # Direct PE names (not virtual API-set contracts), plus own mapped baseline only.
            selected={system/n for n in prior["directImports"] if not n.startswith("api-ms-")}
            selected|={p for p in mapped if role_for(p,system,pyroot) is not None}
            need(len(selected)<=MAX_ROWS,"module inventory cap")
            unknown=[]
            for p,nt in mapped.items():
                if role_for(p,system,pyroot) is None:
                    name=p.name.lower()
                    unknown.append({"basename":name if re.fullmatch(r"[a-z0-9_.-]{1,100}\.(dll|exe|pyd)",name) else None,"pathSha256":sha(str(p).casefold().encode("utf8")),"mappedNtPathSha256":sha(nt.casefold().encode("utf8"))})
            result["unknownMappedRows"]=sorted(unknown,key=lambda r:r["pathSha256"])
            result["unknownMapped"]=len(unknown)
            result["ownMappedCount"]=len(mapped)
            deadline=time.monotonic()+160
            for path in sorted(selected,key=lambda p:str(p).casefold()):
                need(time.monotonic()<deadline,"module observation deadline")
                role=role_for(path,system,pyroot);need(role is not None,"selected role")
                row={"base":role[0],"relative":role[1],"status":"OBSERVED","directImport":role[0]=="system32" and role[1] in prior["directImports"],"ownMapped":path in mapped}
                if not path.is_file():row["status"]="MISSING"
                else:
                    try:row["observation"]=held_observe(path,api,trust,impersonation,mapped_nt=mapped.get(path),sign=True,system=role[0]=="system32")
                    except (ACCESS["Stop"],OSError,ValueError,RuntimeError):row["status"]="NONPASS"
                result["modules"].append(row)
        result["stage"]="complete"
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,ACCESS["Stop"],TRUST["Stop"]):result["stage"]="NONPASS_"+result["stage"]
    result["comparison"]=derive_comparison(result,prior)
    result["bannerObservation"]=derive_banner_observation(result,prior)
    result["helperScope"]=derive_helper_scope(result)
    validate(result,prior)
    out=work/"evidence";out.mkdir(exist_ok=False);dest=out/"host-pins.json"
    with dest.open("xb") as f:f.write(canonical(result))
    paths=runpy.run_path(str(HERE/"windows-desktop-source-paths.py"));paths["require_no_private_paths"](dest.read_bytes())
    with Path(os.environ["GITHUB_OUTPUT"]).open("a",encoding="ascii",newline="\n") as f:f.write("host_pins_ready=true\nrun_id="+str(ident["runId"])+"\n")
    # This is review-required observation, not eligibility. Nonpass stays nonzero.
    if result["stage"]!="complete" or not all(result["comparison"].values()):raise ValueError("HOST_PINS_NONPASS")
def validate(r,prior):
    need(set(r)=={"schema","recipeHead","recipeTree","runId","runAttempt","priorReceiptSha256","status","stage","toolchainObservation","toolchainObservationSha256","tools","modules","ownMappedCount","unknownMapped","unknownMappedRows","virtualImports","comparison","bannerObservation","helperScope","setupActionProbeScope","nativeCandidateLoaded","cargoInvoked","hardwareAcceptance","nativeLoadAuthorized","releaseAuthorized","retentionAuthorized","moduleInventoryComplete","d3dCapability"} and r["d3dCapability"]=="NOT_RUN_STATIC_FILE_ONLY" and re.fullmatch("[0-9a-f]{40}",r["recipeHead"]) and re.fullmatch("[0-9a-f]{40}",r["recipeTree"]) and type(r["runId"]) is int and r["runId"]>0 and type(r["unknownMapped"]) is int and 0<=r["unknownMapped"]<=MAX_ROWS and r["stage"] in ("toolchain","held-host-identity","held-module-baseline","complete","NONPASS_toolchain","NONPASS_held-host-identity","NONPASS_held-module-baseline"),"host receipt shape")
    need(r["schema"]=="windows-0111-native-host-preflight-v3" and r["priorReceiptSha256"]==PRIOR_SHA and r["status"]=="REVIEW_REQUIRED" and type(r["runAttempt"]) is int and r["runAttempt"]==1 and all(r[k] is False for k in ("nativeCandidateLoaded","cargoInvoked","hardwareAcceptance","nativeLoadAuthorized","releaseAuthorized","retentionAuthorized","moduleInventoryComplete")),"host evidence authority")
    need(type(r["unknownMappedRows"]) is list and len(r["unknownMappedRows"])==r["unknownMapped"] and len({x["pathSha256"] for x in r["unknownMappedRows"]})==r["unknownMapped"] and all(set(x)=={"basename","pathSha256","mappedNtPathSha256"} and (x["basename"] is None or re.fullmatch(r"[a-z0-9_.-]{1,100}\.(dll|exe|pyd)",x["basename"])) and digest(x["pathSha256"]) and digest(x["mappedNtPathSha256"]) for x in r["unknownMappedRows"]),"unknown own mapped observation")
    tc=r["toolchainObservation"]
    if tc is None:
        need(r["toolchainObservationSha256"] is None and not r["tools"] and r["stage"] in ("toolchain","NONPASS_toolchain"),"toolchain absent outside initial stage")
    else:
        toolchain_projection(tc);need(r["toolchainObservationSha256"]==sha(canonical(tc)),"exact toolchain projection digest")
    need(type(r["modules"]) is list and len(r["modules"])<=MAX_ROWS and len({(x["base"],x["relative"]) for x in r["modules"]})==len(r["modules"]) and r["virtualImports"]==[n for n in prior["directImports"] if n.startswith("api-ms-")],"module inventory")
    def held(z,mapped):
        need(set(z)=={"sha256","identitySha256","size","machine","restrictedAccess","signature","mappedBackingVerified"} and digest(z["sha256"]) and digest(z["identitySha256"]) and type(z["size"]) is int and 0<z["size"]<=128<<20 and z["machine"]=="AMD64" and z["mappedBackingVerified"] is mapped,"held file shape")
        a=z["restrictedAccess"];need(set(a)=={"securityDescriptorSha256","accessCheckApiSuccess","accessStatus","maximumAllowedMappedAccess","readOnlyCandidate"} and digest(a["securityDescriptorSha256"]) and all(type(a[k]) is bool for k in ("accessCheckApiSuccess","accessStatus","readOnlyCandidate")) and type(a["maximumAllowedMappedAccess"]) is int and 0<=a["maximumAllowedMappedAccess"]<=0xffffffff,"held access shape")
        need((a["accessCheckApiSuccess"] or (a["accessStatus"] is False and a["maximumAllowedMappedAccess"]==0)) and a["readOnlyCandidate"]==bool(a["accessCheckApiSuccess"] and a["accessStatus"] and ACCESS["mapped_readonly"](a["maximumAllowedMappedAccess"])),"held access result not derived")
        sig=z["signature"]
        if sig["status"]=="OBSERVED":
            need(set(sig)=={"status","winVerifyTrustStatus","subjectMode","wholeChainRevocationRequested","noUI","signer","timestamps","catalog"} and sig["winVerifyTrustStatus"]==0 and sig["subjectMode"] in ("embedded","catalog") and sig["wholeChainRevocationRequested"] is True and sig["noUI"] is True and type(sig["timestamps"]) is list and len(sig["timestamps"])<=4,"signature projection")
            for chain in [sig["signer"],*sig["timestamps"]]:
                need(set(chain)=={"derSha256","trustedRoot","chainErrorStatus","policyError","providerError","policyApiSuccess","elementErrors"} and type(chain["derSha256"]) is list and 1<=len(chain["derSha256"])<=8 and len(chain["derSha256"])==len(set(chain["derSha256"])) and all(digest(v) for v in chain["derSha256"]) and len(chain["elementErrors"])==len(chain["derSha256"]) and all(type(row) is list and len(row)==3 and all(type(v) is int and 0<=v<=0xffffffff for v in row) for row in chain["elementErrors"]) and type(chain["trustedRoot"]) is bool and type(chain["policyApiSuccess"]) is bool and all(type(chain[k]) is int and 0<=chain[k]<=0xffffffff for k in ("chainErrorStatus","policyError","providerError")),"signature chain shape")
            cat=sig["catalog"]
            if sig["subjectMode"]=="catalog":need(set(cat)=={"sha256","memberHashSha256","memberTag","firstCatalogOnly"} and digest(cat["sha256"]) and digest(cat["memberHashSha256"]) and cat["memberTag"]==cat["memberHashSha256"].upper() and cat["firstCatalogOnly"] is True,"catalog metadata")
            else:need(cat is None,"embedded signature catalog")
        elif sig["status"]=="NONPASS":need(set(sig)=={"status","winVerifyTrustStatus"} and type(sig["winVerifyTrustStatus"]) is int and 0<sig["winVerifyTrustStatus"]<=0xffffffff,"signature nonpass")
        else:need(sig in ({"status":"NOT_RUN"},{"status":"NONPASS_UNAVAILABLE"}),"unknown signature status")
    need(type(r["tools"]) is dict and set(r["tools"])<=HELD_TOOL_NAMES and type(r["comparison"]) is dict and set(r["comparison"])==COMPARISON_NAMES and all(type(v) is bool for v in r["comparison"].values()),"host tool/comparison inventory")
    direct_names=set(prior["directImports"])-set(r["virtualImports"])
    for z in r["tools"].values():held(z,False)
    for x in r["modules"]:
        parts=x["relative"].split("/")
        need(x["base"] in ("system32","python") and 1<=len(parts)<=4 and all(re.fullmatch(r"[a-z0-9_.-]{1,100}",p) and p not in (".","..") for p in parts) and re.fullmatch(r"[a-z0-9_.-]{1,100}\.(dll|exe|pyd)",parts[-1]) and (x["base"]=="python" or (len(parts)==1 and parts[0].endswith((".dll",".exe")))) and x["status"] in ("OBSERVED","MISSING","NONPASS") and type(x["directImport"]) is bool and type(x["ownMapped"]) is bool,"module row shape")
        need(x["directImport"] is (x["base"]=="system32" and x["relative"] in direct_names) and (x["directImport"] or x["ownMapped"]),"module role identity")
        if x["status"]=="OBSERVED":
            need(set(x)=={"base","relative","status","directImport","ownMapped","observation"},"module row fields");held(x["observation"],x["ownMapped"])
        else:need(set(x)=={"base","relative","status","directImport","ownMapped"},"false module metadata")
    own_count=r["ownMappedCount"]
    own_rows=sum(x["ownMapped"] for x in r["modules"])
    if own_count is None:
        need(not r["modules"] and r["unknownMapped"]==0 and r["stage"]!="complete","module inventory absent outside initial stage")
    else:
        need(type(own_count) is int and 0<own_count<=MAX_ROWS and own_rows+r["unknownMapped"]<=own_count and len({x["mappedNtPathSha256"] for x in r["unknownMappedRows"]})==r["unknownMapped"],"bounded actual own mapped inventory")
    if r["stage"]=="complete":
        need(tc is not None and set(r["tools"])==HELD_TOOL_NAMES and {x["relative"] for x in r["modules"] if x["directImport"]}==direct_names and own_rows+r["unknownMapped"]==own_count,"complete direct and mapped baseline inventory")
    need(r["comparison"]==derive_comparison(r,prior),"host comparisons do not derive from evidence")
    need(canonical(r["bannerObservation"])==canonical(derive_banner_observation(r,prior)),"raw banner comparison does not derive from evidence")
    need(canonical(r["helperScope"])==canonical(derive_helper_scope(r)) and r["setupActionProbeScope"]==SETUP_PROBE_SCOPE,"exact helper and setup action scope")
    return r
if __name__=="__main__":
    try:observe()
    except Exception:
        print("HOST_PINS_NONPASS",file=sys.stderr);sys.exit(2)
