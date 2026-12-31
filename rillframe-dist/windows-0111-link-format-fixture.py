"""Dormant bounded MSVC format-only fixture; no Cargo, candidate or DLL load."""
import hashlib,json,os,re,runpy,struct,subprocess,sys
from contextlib import ExitStack
from pathlib import Path
HERE=Path(__file__).resolve().parent;ROOT=HERE.parent
G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
T=runpy.run_path(str(HERE/"windows-0111-toolchain-observation.py"))
F=runpy.run_path(str(HERE/"windows-0111-final-link-proof.py"));L=runpy.run_path(str(HERE/"windows-0111-linked-material-observation.py"))
POLICY_SHA256="2b1a1efeace41b7ace5c9c017b332bb79de483cd9de2d79e4e92b2597ad19c2b"
# No compile authority follows from coherent signing or matching a different tool.
# A later independently reviewed exact observation digest is the only compile gate.
REVIEWED_LIBRARY_MANAGER_PIN="904af5efc998fc1d9f0bcdb028dc4c9d727c2c41df7f24d50f037c6c7dd4154f"
REVIEWED_LIBRARY_MANAGER_RECEIPT_SHA256="19293999dc811770bd33da4a401d4f9f7cf8cd632778bac497651676769c631b"
RESIDUAL_OBSERVATION_ONLY=False
REVIEWED_RESIDUAL_CONTROL_PIN="44ca2186268acc6cc224f3617117015f8c9d60f0294ff24d873d20638edd8fca"
REVIEWED_RESIDUAL_CONTROL_RECEIPT_SHA256="d34572da4ae10243c5c51e8ee672775757e386575b6a77de589e077b931d10d2"
RESIDUAL_RECEIPT_SHA256="d9f5754b57d4aef9ed08ea7b072ced7eba86bb498a789e8ff03ce28eff586ee7"
RESIDUAL_IMAGE_SHA256="726bdba9ae9c4de7a1085825bed6bdb6daee5d41e117059d634cecd5da0839db"
RESIDUAL_IMAGE_SIZE=521696
RESIDUAL_CANDIDATE_NAMES=("vctip.exe","mspdbsrv.exe","mspdbcmf.exe","c1.exe","c1xx.exe","c2.exe","cl.exe","link.exe","lib.exe","dumpbin.exe")
UCRT_POLICY={"sdkVersion":"10.0.26100.0","imageVersion":"20261213.340.1","runnerManifestCommit":"e0e698c0069024388ecf0f892e63270d337dc4ca","runnerManifestBlob":"f323ae11dc12da17d98245bad897ad977790cc93","archiveSha256":"7ef4eac926bf597d2f243f16cdfed7e0db22cb3ca34a1d7e088a84c994a03d66","archiveSize":285588,"freeMemberSha256":"4e2c510aa4e43c38f3512d6926c048329393e3214b9ce47e02b7554dbd5d4bea","freeMemberSize":56,"freeMemberOffset":137658,"freeImportDll":"api-ms-win-crt-heap-l1-1-0.dll","previousFailedLinkReceiptSha256":"c01886f63b955550b2d2838e32cf8ee6e37dc43b929d77b4d2aeb16f3f457c63"}
FULLPATH_TINY_POLICY_SHA256="65b017fe822f9338de6f2469186aae9666cc9a312e9b3f2b554cf3231c89d702"
GUARD_SHA="80ef189f8abea60b17d2bcea028ce9a49a7e23584466f26555d89061a214c666"
ENTRY=b'extern "C" int nsh_cxx_guard(void (*body)(void*), void* context);\nextern "C" __declspec(dllexport) int rf_fixture_entry(void (*body)(void*), void* context) { return nsh_cxx_guard(body, context); }\n'
MAX_TEXT=256<<10;MAX_LINES=128;MAX_SHAPE=512
MODES=("RF_NATIVE_0111","RF_NATIVE_HOST_0111","RF_NATIVE_BASELINE_0111","RF_STANDARD_USER_PREFLIGHT_0111","RF_STANDARD_USER_CPWL_0111","RF_STANDARD_USER_NATIVE_0111")
# Only exact public synthetic names and documented structural words survive.
# All other text becomes an opaque placeholder, including arbitrary paths,
# object/symbol spellings, usernames, addresses and unknown encodings.
SAFE=frozenset("Searching Loaded Found Referenced in Finished searching library libraries Publics by Value Lib Object Static symbols Address Rva Base f i fixture_guard lib ucrt free fixture_entry obj fixture o cxx_guard fixture elf dll vcruntime msvcrt vcruntime140_1 vcruntime140 nsh_cxx_guard nsh_cxx_guard_test_throw rf_fixture_entry __CxxFrameHandler4 __imp___CxxFrameHandler4".casefold().split())
RELEVANT=re.compile(rb"(?:\b(?:Loaded|Found|Referenced)\b|fixture_guard|fixture_entry|nsh_cxx_guard|__CxxFrameHandler4|vcruntime|Publics by Value|Static symbols)",re.I)
WORD=re.compile(r"[A-Za-z_0-9]+")
def need(ok):G["need"](ok,"LINK_FORMAT_FIXTURE_NONPASS")
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(x):return G["canonical"](x)
def projection(raw):
    need(type(raw) is bytes and 0<len(raw)<=MAX_TEXT)
    rows=[];matched=0;counts={k:0 for k in ("Searching","Loaded","Found","Referenced")}
    for line in raw.splitlines():
        for tag in counts:
            if re.match(rb"^\s*"+tag.encode()+rb"\b",line,re.I):counts[tag]+=1
        if not RELEVANT.search(line):continue
        matched+=1
        if len(rows)>=MAX_LINES:continue
        # The output is a *shape*, not reconstruction of an unobserved log.
        # Preserve punctuation needed to distinguish colon/member and
        # parentheses; all other tokens are fixed-safe words or opaque.
        txt=line.decode("ascii",errors="replace");txt=WORD.sub(lambda m:m.group(0) if m.group(0).casefold() in SAFE else "#" if m.group(0).isdigit() else "~",txt)
        txt=re.sub(r"[^A-Za-z_0-9~# ./\\:()\[\]-]","?",txt)
        rows.append({"rawSha256":sha(line),"bytes":len(line),"shape":txt[:MAX_SHAPE],"shapeTruncated":len(txt)>MAX_SHAPE})
    return {"rawSha256":sha(raw),"bytes":len(raw),"lineFormats":rows,"relevantLines":matched,"truncated":matched>len(rows),"recognizedVerbCounts":counts}
def validate_projection(row):
    need(G["exact"](row,"rawSha256 bytes lineFormats relevantLines truncated recognizedVerbCounts") and G["digest"](row["rawSha256"]) and G["uint"](row["bytes"],MAX_TEXT) and row["bytes"]>0 and type(row["lineFormats"]) is list and len(row["lineFormats"])<=MAX_LINES and G["uint"](row["relevantLines"],MAX_TEXT) and row["relevantLines"]>=len(row["lineFormats"]) and row["truncated"] is (row["relevantLines"]>len(row["lineFormats"])) and G["exact"](row["recognizedVerbCounts"],"Searching Loaded Found Referenced"))
    need(all(G["uint"](v,MAX_TEXT) for v in row["recognizedVerbCounts"].values()))
    for line in row["lineFormats"]:
        need(G["exact"](line,"rawSha256 bytes shape shapeTruncated") and G["digest"](line["rawSha256"]) and G["uint"](line["bytes"],MAX_TEXT) and type(line["shape"]) is str and len(line["shape"])<=MAX_SHAPE and type(line["shapeTruncated"]) is bool and all(m.group(0).casefold() in SAFE for m in WORD.finditer(line["shape"])))
    return row
TOOL_SUBSTAGES=("environment","discover","stable-projection","lib-canonical","vc-dir-canonical","access-api","signature-api","capture-helper","residual-source","residual-identity","residual-signature","residual-observation-stop","ucrt-prior-failure","ucrt-sdk","ucrt-hold","ucrt-symbol",*(n+"-"+phase for n in ("cl.exe","link.exe","dumpbin.exe","lib.exe") for phase in (("hold","identity","signature","signature-pin") if n in ("link.exe","lib.exe") else ("hold","identity"))),*(n+"-"+phase for n in ("vcruntime.lib","msvcrt.lib") for phase in ("canonical","hold","identity")))
TOOL_REASONS=("DISCOVERY_NONPASS","PATH_NOT_FOUND","OS_ERROR","VALIDATION_FAILED","UNEXPECTED_ERROR")
MAX_FAILED_LINK_ROWS=32
MAX_SYMBOL_TOKENS=16
# Exact public runtime/compiler and fixture symbol vocabulary only. All
# other tokens/fields are represented by digest and length, not raw text.
RUNTIME_SYMBOLS=frozenset(("__CxxFrameHandler4","__CxxFrameHandler3","_CxxThrowException","__CxxThrowException","__std_terminate","__CxxExceptionFilter","__std_exception_copy","__std_exception_destroy","__std_type_info_destroy_list","__std_type_info_compare","__std_type_info_hash","__std_type_info_name","__current_exception","__current_exception_context","__C_specific_handler","__GSHandlerCheck","__GSHandlerCheck_EH","__GSHandlerCheck_EH4","__security_cookie","__security_check_cookie","_purecall","_fltused","memcpy","memmove","memset","memcmp","free","_except_handler4_common","__CxxRegisterExceptionObject","__CxxUnregisterExceptionObject","__CxxDetectRethrow","_invoke_watson","abort","terminate","_invalid_parameter_noinfo_noreturn","_invalid_parameter","__acrt_iob_func","__stdio_common_vfprintf","_Init_thread_header","_Init_thread_footer","_Init_thread_abort","??_7type_info@@6B@","??_R0H@8","_TI1H","__type_info_vftable","nsh_cxx_guard","nsh_cxx_guard_test_throw","rf_fixture_entry"))
RUNTIME_SYMBOLS=RUNTIME_SYMBOLS|frozenset("__imp_"+name for name in RUNTIME_SYMBOLS)
FIXTURE_FUNCTIONS=frozenset(("nsh_cxx_guard","nsh_cxx_guard_test_throw","rf_fixture_entry"))
FAILED_LINK_CODE=re.compile(rb"\b(?:fatal\s+)?error\s+(LNK(?:2001|2019|1120))\b",re.I)
FAILED_LINK_SYMBOL=re.compile(rb"^\s*:\s*unresolved external symbol\s+(.{1,512}?)(?:\s+referenced in function\s+(.{1,512}))?\s*$",re.I)
FAILED_LINK_COUNT=re.compile(rb"^\s*:\s*([0-9]{1,5})\s+unresolved externals?\s*$",re.I)
SYMBOL_TOKEN=re.compile(rb"[A-Za-z_?@$][A-Za-z0-9_?@$]*")
def symbol_field(raw,known):
    tokens=SYMBOL_TOKEN.findall(raw);hits=[];opaque=[]
    for tok in tokens:
        value=tok.decode("ascii")
        if value in known:
            if value not in hits:hits.append(value)
        else:
            row={"sha256":sha(tok),"bytes":len(tok)}
            if row not in opaque:opaque.append(row)
    return {"sha256":sha(raw),"bytes":len(raw),"known":hits[:MAX_SYMBOL_TOKENS],"opaqueTokens":opaque[:MAX_SYMBOL_TOKENS],"truncated":len(hits)>MAX_SYMBOL_TOKENS or len(opaque)>MAX_SYMBOL_TOKENS}
def validate_symbol_field(row,known):
    need(G["exact"](row,"sha256 bytes known opaqueTokens truncated") and G["digest"](row["sha256"]) and type(row["bytes"]) is int and 0<row["bytes"]<=512 and type(row["known"]) is list and len(row["known"])<=MAX_SYMBOL_TOKENS and all(type(v) is str and v in known for v in row["known"]) and len(set(row["known"]))==len(row["known"]) and type(row["opaqueTokens"]) is list and len(row["opaqueTokens"])<=MAX_SYMBOL_TOKENS and type(row["truncated"]) is bool and (not row["truncated"] or len(row["known"])==MAX_SYMBOL_TOKENS or len(row["opaqueTokens"])==MAX_SYMBOL_TOKENS))
    for v in row["opaqueTokens"]:need(G["exact"](v,"sha256 bytes") and G["digest"](v["sha256"]) and type(v["bytes"]) is int and 0<v["bytes"]<=512)
    need(len({(v["sha256"],v["bytes"]) for v in row["opaqueTokens"]})==len(row["opaqueTokens"]))
def failed_link_diagnostic(raw,root_exit):
    need(type(raw) is bytes and 0<len(raw)<=MAX_TEXT and G["uint"](root_exit) and root_exit!=0)
    rows=[];total=0;unparsed=0
    for line in raw.splitlines():
        match=FAILED_LINK_CODE.search(line)
        if not match:continue
        code=match.group(1).decode("ascii").upper();total+=1;tail=line[match.end():]
        role="GUARD_ARCHIVE" if b"fixture_guard.lib" in line[:match.start()].lower() else "ENTRY_OBJECT" if b"fixture_entry.obj" in line[:match.start()].lower() else "UNKNOWN"
        item={"code":code,"lineSha256":sha(line),"lineBytes":len(line),"referencingRole":role,"symbol":None,"function":None,"unresolvedCount":None}
        if code=="LNK1120":
            count=FAILED_LINK_COUNT.fullmatch(tail)
            if count and 0<int(count.group(1))<=65535:item["unresolvedCount"]=int(count.group(1))
            else:unparsed+=1
        else:
            sym=FAILED_LINK_SYMBOL.fullmatch(tail)
            if sym and (code=="LNK2001" or sym.group(2) is not None):
                item["symbol"]=symbol_field(sym.group(1),RUNTIME_SYMBOLS)
                if sym.group(2) is not None:item["function"]=symbol_field(sym.group(2),FIXTURE_FUNCTIONS)
            else:unparsed+=1
        if len(rows)<MAX_FAILED_LINK_ROWS:rows.append(item)
    return {"scope":"FAILED_LINK_DIAGNOSTIC_ONLY","rootExitCode":root_exit,"rawSha256":sha(raw),"bytes":len(raw),"totalDiagnosticRows":total,"unparsedRows":unparsed,"truncated":total>len(rows),"rows":rows,"formatProof":False,"causalProof":False}
def validate_failed_link_diagnostic(row,command):
    need(G["exact"](row,"scope rootExitCode rawSha256 bytes totalDiagnosticRows unparsedRows truncated rows formatProof causalProof") and row["scope"]=="FAILED_LINK_DIAGNOSTIC_ONLY" and G["uint"](row["rootExitCode"]) and row["rootExitCode"]==command["rootExitCode"] and row["rootExitCode"]!=0 and row["rawSha256"]==command["stdoutSha256"] and G["digest"](row["rawSha256"]) and row["bytes"]==command["stdoutBytes"] and type(row["bytes"]) is int and 0<row["bytes"]<=MAX_TEXT and G["uint"](row["totalDiagnosticRows"],MAX_TEXT) and G["uint"](row["unparsedRows"],row["totalDiagnosticRows"]) and type(row["rows"]) is list and len(row["rows"])==min(row["totalDiagnosticRows"],MAX_FAILED_LINK_ROWS) and row["truncated"] is (row["totalDiagnosticRows"]>len(row["rows"])) and row["formatProof"] is row["causalProof"] is False)
    unparsed=0
    for item in row["rows"]:
        need(G["exact"](item,"code lineSha256 lineBytes referencingRole symbol function unresolvedCount") and item["code"] in ("LNK1120","LNK2001","LNK2019") and G["digest"](item["lineSha256"]) and type(item["lineBytes"]) is int and 0<item["lineBytes"]<=row["bytes"] and item["referencingRole"] in ("GUARD_ARCHIVE","ENTRY_OBJECT","UNKNOWN"))
        if item["code"]=="LNK1120":
            need(item["symbol"] is item["function"] is None and (item["unresolvedCount"] is None or G["uint"](item["unresolvedCount"],65535) and item["unresolvedCount"]>0))
            if item["unresolvedCount"] is None:unparsed+=1
        else:
            need(item["unresolvedCount"] is None)
            if item["symbol"] is None:need(item["function"] is None);unparsed+=1
            else:
                validate_symbol_field(item["symbol"],RUNTIME_SYMBOLS)
                if item["function"] is not None:validate_symbol_field(item["function"],FIXTURE_FUNCTIONS)
                else:need(item["code"]=="LNK2001")
    need(unparsed<=row["unparsedRows"]<=unparsed+row["totalDiagnosticRows"]-len(row["rows"]))
    return row
def tool_failure(substage, problem):
    need(substage in TOOL_SUBSTAGES)
    if substage=="discover" and isinstance(problem,T["PreflightFailure"]):
        value=problem.observation;T["validate_failure"](value)
        return {"substage":substage,"reason":"DISCOVERY_NONPASS","discovery":value}
    reason="PATH_NOT_FOUND" if isinstance(problem,FileNotFoundError) else "OS_ERROR" if isinstance(problem,OSError) else "VALIDATION_FAILED" if isinstance(problem,ValueError) else "UNEXPECTED_ERROR"
    return {"substage":substage,"reason":reason,"discovery":None}
def validate_tool_failure(row):
    need(G["exact"](row,"substage reason discovery") and row["substage"] in TOOL_SUBSTAGES and row["reason"] in TOOL_REASONS)
    if row["reason"]=="DISCOVERY_NONPASS":
        need(row["substage"]=="discover");T["validate_failure"](row["discovery"])
    else:need(row["discovery"] is None)
    return row
def stable_comparison(tc,expected,H):
    observed=H["stable_toolchain_projection"](tc)
    return {"observedSha256":sha(canonical(observed)),"expectedSha256":sha(canonical(expected)),"matches":observed==expected}
def validate_stable_comparison(row):
    need(G["exact"](row,"observedSha256 expectedSha256 matches") and G["digest"](row["observedSha256"]) and G["digest"](row["expectedSha256"]) and row["matches"] is (row["observedSha256"]==row["expectedSha256"]))
    return row
def validate_library_manager(row):
    need(G["exact"](row,"role sha256 size signatureSha256 signerDerSha256 heldLinkSignerDerSha256 sameExactHeldLinkSigner") and row["role"]=="same-toolset-lib.exe" and G["digest"](row["sha256"]) and type(row["size"]) is int and 0<row["size"]<=T["MAX_TOOL"] and G["digest"](row["signatureSha256"]))
    for key in ("signerDerSha256","heldLinkSignerDerSha256"):
        need(type(row[key]) is list and 1<=len(row[key])<=32 and all(G["digest"](v) for v in row[key]))
    need(row["sameExactHeldLinkSigner"] is (row["signerDerSha256"]==row["heldLinkSignerDerSha256"]))
    return row
def observe_library_manager(meta,sig,link_signer,H):
    # The actual caller has already held/canonicalized the exact sibling file,
    # rehashed its bytes, and independently pinned the current link signer.
    need(H["coherent_signature"](sig) and G["exact"](meta,"sha256 size"))
    signer=sig["signer"]["derSha256"]
    return validate_library_manager({"role":"same-toolset-lib.exe",**meta,"signatureSha256":sha(canonical(sig)),"signerDerSha256":signer,"heldLinkSignerDerSha256":link_signer,"sameExactHeldLinkSigner":signer==link_signer})
def reviewed_library_manager_observation(raw):
    need(type(raw) is bytes and len(raw)==3047 and sha(raw)==REVIEWED_LIBRARY_MANAGER_RECEIPT_SHA256)
    r=json.loads(raw)
    need(canonical(r)==raw and r["schema"]==1 and r["scope"]=="TINY_HOSTED_MSVC_LINK_FORMAT_ONLY" and r["repository"]==G["REPO"] and r["recipeRef"]==G["REF"] and r["workflowPath"]==G["WORKFLOW"].removeprefix(G["REPO"]+"/").removesuffix("@"+G["REF"]) and r["recipeHeadSha"]=="469a458262654477588c424bad967a284e232d28" and r["recipeTree"]=="90e23eec5991311aa83eff7a04d3fa14026dc8b5" and r["runId"]==52782743722 and r["runAttempt"]==1 and r["policySha256"]=="6f3d331791b9da90b2550bbb6807aab58c337995f9eede1b4ae7871c00caaf2d" and r["status"]=="NONPASS" and r["failedStage"]=="tools" and all(r[k] is False for k in ("candidateLoaded","cargoInvoked","fixtureExecuted","linkedClosureVerified","releaseAuthorized")))
    o=r["observations"];need(G["exact"](o,"toolchain stableToolchainComparison toolFailure libraryManager") and validate_tool_failure(o["toolFailure"])=={"substage":"lib.exe-signature-pin","reason":"VALIDATION_FAILED","discovery":None})
    need(validate_stable_comparison(o["stableToolchainComparison"])=={"observedSha256":"649d919634f193a247bd7e1653e0929f73b95b0c97d45d5f5e49fd1946e16474","expectedSha256":"649d919634f193a247bd7e1653e0929f73b95b0c97d45d5f5e49fd1946e16474","matches":True})
    return validate_library_manager(o["libraryManager"])
def require_library_manager_pin(row):
    validate_library_manager(row)
    G["need"](G["digest"](REVIEWED_LIBRARY_MANAGER_PIN) and sha(canonical(row))==REVIEWED_LIBRARY_MANAGER_PIN,"LINK_FORMAT_LIBRARY_MANAGER_NOT_ADMITTED")
    expected=reviewed_library_manager_observation((HERE/"windows-0111-link-format-actual-nonpass-52782743722.json").read_bytes())
    need(row==expected and sha(canonical(expected))==REVIEWED_LIBRARY_MANAGER_PIN)
    return row
def reviewed_residual_failure(raw,C):
    need(type(raw) is bytes and len(raw)==4342 and sha(raw)==RESIDUAL_RECEIPT_SHA256)
    r=json.loads(raw)
    need(canonical(r)==raw and r["schema"]==1 and r["scope"]=="TINY_HOSTED_MSVC_LINK_FORMAT_ONLY" and r["repository"]==G["REPO"] and r["recipeRef"]==G["REF"] and r["workflowPath"]==G["WORKFLOW"].removeprefix(G["REPO"]+"/").removesuffix("@"+G["REF"]) and r["recipeHeadSha"]=="ffff751b9c3e01dd3ebafd8757fca1e62890c16e" and r["recipeTree"]=="ffaa77fd01367298d2f49a3c448b1fb269e4746a" and r["runId"]==52790499373 and r["runAttempt"]==1 and r["policySha256"]=="275d5aa74763846a060d4c5049f3bb497115798f07752e704662ecf4538fa23c" and r["status"]=="NONPASS" and r["failedStage"]=="guard" and all(r[k] is False for k in ("candidateLoaded","cargoInvoked","fixtureExecuted","linkedClosureVerified","releaseAuthorized")))
    o=r["observations"];need(o["commands"]=={} and o["stableToolchainComparison"]["matches"] is True)
    need("controlledAttempt" not in o["commandFailure"]);f=validate_capture_failure({**o["commandFailure"],"controlledAttempt":None},"guard",C)
    need(f["substage"]=="deadline" and f["rootExitCode"]==0 and f["jobTotalProcesses"]==3 and f["jobActiveProcesses"]==1 and f["stdoutEof"] is f["stderrEof"] is f["jobAssigned"] is f["terminationRequired"] is True and f["stderrBytes"]==0 and f["stderrClass"]=="EMPTY" and f["naturalDrain"] is False)
    j=validate_job_observation(f["jobObservation"],o["toolchain"]["tools"]["cl.exe"]["sha256"])
    need(j["invalidIdentity"] is False and j["latestUnknownCount"]==0 and len(j["residualMembers"])==len(j["latestActiveIdentitySha256"])==1)
    member=j["residualMembers"][0]
    need(member["role"]=="TOOLSET_SIBLING" and member["identitySha256"]==j["latestActiveIdentitySha256"][0] and member["imageSha256"]==RESIDUAL_IMAGE_SHA256 and member["size"]==RESIDUAL_IMAGE_SIZE)
    return member
def validate_residual_candidate(row):
    need(G["exact"](row,"basename role sha256 size heldIdentitySha256 signatureSha256 signerDerSha256 previousReceiptSha256") and row["basename"] in RESIDUAL_CANDIDATE_NAMES and row["role"]=="OBSERVED_EXACT_TOOLSET_SIBLING" and row["sha256"]==RESIDUAL_IMAGE_SHA256 and type(row["size"]) is int and row["size"]==RESIDUAL_IMAGE_SIZE and G["digest"](row["heldIdentitySha256"]) and G["digest"](row["signatureSha256"]) and row["previousReceiptSha256"]==RESIDUAL_RECEIPT_SHA256 and type(row["signerDerSha256"]) is list and 1<=len(row["signerDerSha256"])<=32 and all(G["digest"](v) for v in row["signerDerSha256"]))
    return row
def exact_residual_file(tool_dir,api,stack):
    # Fixed names only. No glob, PATH search, arbitrary filesystem walk or
    # executable invocation. Match exact previously observed bytes and size.
    need(tool_dir==F["canonical"](tool_dir))
    hits=[]
    for name in RESIDUAL_CANDIDATE_NAMES:
        p=tool_dir/name
        try:st=p.lstat()
        except FileNotFoundError:continue
        need(p==F["canonical"](p) and p.parent==tool_dir and p.is_file())
        if st.st_size!=RESIDUAL_IMAGE_SIZE:continue
        h=stack.enter_context(api.held(p,False));meta=T["public_file"](p,T["MAX_TOOL"]);need(meta["sha256"]==h[2] and meta["size"]==st.st_size)
        if meta["sha256"]==RESIDUAL_IMAGE_SHA256:hits.append((name,p,h))
    need(len(hits)==1)
    return hits[0]
def observe_residual_signature(name,held,sig,H):
    need(H["coherent_signature"](sig))
    return validate_residual_candidate({"basename":name,"role":"OBSERVED_EXACT_TOOLSET_SIBLING","sha256":held[2],"size":RESIDUAL_IMAGE_SIZE,"heldIdentitySha256":held[1],"signatureSha256":sha(canonical(sig)),"signerDerSha256":sig["signer"]["derSha256"],"previousReceiptSha256":RESIDUAL_RECEIPT_SHA256})
def stable_residual_candidate(row):
    validate_residual_candidate(row)
    return {k:v for k,v in row.items() if k!="heldIdentitySha256"}
def reviewed_residual_control(raw):
    need(type(raw) is bytes and len(raw)==3715 and sha(raw)==REVIEWED_RESIDUAL_CONTROL_RECEIPT_SHA256)
    r=json.loads(raw)
    need(canonical(r)==raw and r["schema"]==1 and r["scope"]=="TINY_HOSTED_MSVC_LINK_FORMAT_ONLY" and r["repository"]==G["REPO"] and r["recipeRef"]==G["REF"] and r["workflowPath"]==G["WORKFLOW"].removeprefix(G["REPO"]+"/").removesuffix("@"+G["REF"]) and r["recipeHeadSha"]=="51bf5bf90d4def2113470f27d0affdd5296bde89" and r["recipeTree"]=="0be882033d376b1d6d41024b78c39d5686ac2990" and r["runId"]==52792781786 and r["runAttempt"]==1 and r["policySha256"]=="25bca0fa252d012834dc617d07aef6116b5ffdd35a2332224a7a31c0a22dec5f" and r["status"]=="NONPASS" and r["failedStage"]=="tools" and all(r[k] is False for k in ("candidateLoaded","cargoInvoked","fixtureExecuted","linkedClosureVerified","releaseAuthorized")))
    o=r["observations"];need(G["exact"](o,"libraryManager residualToolCandidate stableToolchainComparison toolFailure toolchain") and validate_tool_failure(o["toolFailure"])=={"substage":"residual-observation-stop","reason":"VALIDATION_FAILED","discovery":None} and o["stableToolchainComparison"]["matches"] is True)
    row=stable_residual_candidate(o["residualToolCandidate"]);need(row["basename"]=="vctip.exe")
    return row
def require_residual_control(row):
    stable=stable_residual_candidate(row)
    G["need"](RESIDUAL_OBSERVATION_ONLY is False and G["digest"](REVIEWED_RESIDUAL_CONTROL_PIN) and sha(canonical(stable))==REVIEWED_RESIDUAL_CONTROL_PIN,"TINY_RESIDUAL_CONTROL_NOT_ADMITTED")
    need(stable==reviewed_residual_control((HERE/"windows-0111-link-format-actual-nonpass-52792781786.json").read_bytes()))
    return row
def reviewed_free_failure(raw):
    need(type(raw) is bytes and len(raw)==12875 and sha(raw)==UCRT_POLICY["previousFailedLinkReceiptSha256"])
    r=json.loads(raw)
    need(canonical(r)==raw and r["schema"]==1 and r["scope"]=="TINY_HOSTED_MSVC_LINK_FORMAT_ONLY" and r["repository"]==G["REPO"] and r["recipeRef"]==G["REF"] and r["recipeHeadSha"]=="3e862c00ee41fd22bb809747b730f8975e558e51" and r["recipeTree"]=="95049ea72501b78bbd406b722df53ed2394c547e" and r["runId"]==52797701250 and r["runAttempt"]==1 and r["status"]=="NONPASS" and r["failedStage"]=="link" and all(r[k] is False for k in ("candidateLoaded","cargoInvoked","fixtureExecuted","linkedClosureVerified","releaseAuthorized")))
    o=r["observations"];d=validate_failed_link_diagnostic(o["failedLinkDiagnostic"],o["commands"]["link"])
    need(d["rootExitCode"]==1120 and d["totalDiagnosticRows"]==2 and d["unparsedRows"]==0 and d["truncated"] is False)
    error,summary=d["rows"];sym=error["symbol"]
    need(error["code"]=="LNK2019" and sym["bytes"]==4 and sym["sha256"]==sha(b"free") and sym["known"]==[] and sym["opaqueTokens"]==[{"sha256":sha(b"free"),"bytes":4}] and summary["code"]=="LNK1120" and summary["unresolvedCount"]==1)
    return {"symbol":"free","bytes":4,"sha256":sha(b"free"),"unresolvedCount":1}
def exact_ucrt_sdk_path(env,roots):
    # Actual prior runner-image official manifest lists only SDK10.0.26100.0.
    # Current image identity and both read-only registry root views must agree;
    # there is no directory scan, PATH lookup or other SDK fallback.
    need(T["env_exact"](env,"ImageVersion")==UCRT_POLICY["imageVersion"] and type(roots) is list and len(roots)==2)
    kits=F["canonical"](Path(T["env_exact"](env,"ProgramFiles(x86)"))/"Windows Kits/10")
    need(all(type(value) is str and Path(value)==kits and typ==1 and type(typ) is int for value,typ in roots))
    p=F["canonical"](kits/"Lib"/UCRT_POLICY["sdkVersion"]/"ucrt/x64/ucrt.lib")
    need(p.parent==kits/"Lib"/UCRT_POLICY["sdkVersion"]/"ucrt/x64")
    return p
def current_ucrt_sdk_path(env):
    import winreg as R
    roots=[]
    for view in (R.KEY_WOW64_32KEY,R.KEY_WOW64_64KEY):
        with R.OpenKey(R.HKEY_LOCAL_MACHINE,r"SOFTWARE\Microsoft\Windows Kits\Installed Roots",0,R.KEY_READ|view) as k:
            roots.append(R.QueryValueEx(k,"KitsRoot10"))
    return exact_ucrt_sdk_path(env,roots)
def verify_ucrt_free(raw):
    # Official Microsoft COFF archive first and second linker indexes, then
    # exact AMD64 short import member, not a string-substring hit.
    need(type(raw) is bytes and 8<len(raw)<=16<<20 and raw.startswith(b"!<arch>\n"))
    at=8;members={};names=[]
    while at<len(raw):
        need(len(members)<10000 and at+60<=len(raw) and raw[at+58:at+60]==b"`\n")
        field=raw[at+48:at+58].strip();need(field.isdigit());n=int(field);end=at+60+n;next_at=end+(n&1)
        # Microsoft specification describes LF alignment. The exact reviewed
        # SDK import archive uses NUL for odd members; both are bounded here,
        # while the independent whole-archive pin still must match before use.
        need(end<=len(raw) and next_at<=len(raw) and (n%2==0 or raw[end:next_at] in (b"\n",b"\0")))
        members[at]=raw[at+60:end];names.append((at,raw[at:at+16].strip()));at=next_at
    need(at==len(raw) and len(names)>=3 and names[0][1]==names[1][1]==b"/")
    a=members[names[0][0]];b=members[names[1][0]]
    need(len(a)>=4 and len(b)>=8)
    n=struct.unpack_from(">I",a)[0];need(0<n<=65535 and 4+4*n<len(a));off1=struct.unpack_from(">"+str(n)+"I",a,4);sym1=a[4+4*n:].split(b"\0")
    need(len(sym1)==n+1 and sym1[-1]==b"" and all(sym1[:-1]) and tuple(sorted(off1))==off1)
    m=struct.unpack_from("<I",b)[0];need(0<m<=10000 and 8+4*m<len(b));off2=struct.unpack_from("<"+str(m)+"I",b,4)
    n2=struct.unpack_from("<I",b,4+4*m)[0];need(0<n2<=65535 and 8+4*m+2*n2<len(b));idx=struct.unpack_from("<"+str(n2)+"H",b,8+4*m);sym2=b[8+4*m+2*n2:].split(b"\0")
    object_offsets={p for p,name in names if name not in (b"/",b"//")}
    need(set(off1)<=object_offsets and tuple(sorted(off2))==off2 and len(set(off2))==m and set(off2)==object_offsets and all(1<=v<=m for v in idx) and len(sym2)==n2+1 and sym2[-1]==b"" and all(sym2[:-1]) and sym2[:-1]==sorted(sym2[:-1]))
    found=[]
    for symbol in (b"free",b"__imp_free"):
        one=[off1[i] for i,v in enumerate(sym1[:-1]) if v==symbol];two=[off2[idx[i]-1] for i,v in enumerate(sym2[:-1]) if v==symbol]
        need(len(one)==len(two)==1 and one==two);found.append(one[0])
    need(found[0]==found[1]);member=members[found[0]];need(len(member)>=20)
    sig1,sig2,version,machine,_,size,_,flags=struct.unpack_from("<HHHHIIHH",member)
    need((sig1,sig2,version,machine,flags)==(0,0xffff,0,0x8664,4) and size==len(member)-20 and member[20:]==b"free\0api-ms-win-crt-heap-l1-1-0.dll\0")
    return {"symbols":["free","__imp_free"],"bothIndexesUniqueSameMember":True,"machine":"AMD64","memberSha256":sha(member),"memberSize":len(member),"memberOffset":found[0],"importDll":UCRT_POLICY["freeImportDll"]}
LINK_RESIDUAL_RECEIPT_SHA256="786759a205158cd46d868b4992c06c14e8da5b1c21b86ae6f89b1d6fe86a7ce4"
def reviewed_link_residual(raw,C):
    need(sha(raw)==LINK_RESIDUAL_RECEIPT_SHA256)
    d=json.loads(raw);need(d["runId"]==52800826278 and d["recipeHeadSha"]=="ba531d2ef099ca90eabc9735c8c958b8c88d70a3" and d["status"]=="NONPASS" and d["failedStage"]=="link")
    o=d["observations"];r=validate_capture_failure(o["commandFailure"],"link",C);j=r["jobObservation"]
    need(r["rootExitCode"]==0 and r["stdoutEof"] is r["stderrEof"] is True and r["stderrBytes"]==0 and r["jobTotalProcesses"]==3 and r["jobActiveProcesses"]==1 and r["substage"]=="deadline" and r["controlledAttempt"] is None and j["latestUnknownCount"]==0 and not j["invalidIdentity"] and len(j["latestActiveIdentitySha256"])==1)
    hits=[m for m in j["residualMembers"] if m["identitySha256"]==j["latestActiveIdentitySha256"][0]]
    need(len(hits)==1 and hits[0]["role"]=="TOOLSET_SIBLING" and hits[0]["imageSha256"]==RESIDUAL_IMAGE_SHA256 and hits[0]["size"]==RESIDUAL_IMAGE_SIZE)
    need(o["ucrt.lib"]["sha256"]==UCRT_POLICY["archiveSha256"] and o["ucrt.lib"]["freeMember"]["memberSha256"]==UCRT_POLICY["freeMemberSha256"])
    return True
def policy():
    return {"schema":1,"scope":"TINY_HOSTED_MSVC_LINK_FORMAT_ONLY","guardSha256":GUARD_SHA,"entrySha256":sha(ENTRY),"maxTextBytes":MAX_TEXT,"maxLineFormats":MAX_LINES,"compilerCommands":4,"dumpbinCommands":3,"libraryManagerPinRequired":True,"libraryManagerPin":REVIEWED_LIBRARY_MANAGER_PIN,"libraryManagerReceiptSha256":REVIEWED_LIBRARY_MANAGER_RECEIPT_SHA256,"fixtureCaptureSchema":5,"failedLinkDiagnosticSchema":1,"ucrtPolicy":UCRT_POLICY,"residualObservationOnly":RESIDUAL_OBSERVATION_ONLY,"residualControlPin":REVIEWED_RESIDUAL_CONTROL_PIN,"residualControlReceiptSha256":REVIEWED_RESIDUAL_CONTROL_RECEIPT_SHA256,"controlledAuxiliaryPolicy":{"commands":["guard","entry","link"],"role":"TINY_CL_EXACT_VCTIP_ONLY","linkRole":"TINY_LINK_EXACT_VCTIP_ONLY","linkResidualReceiptSha256":LINK_RESIDUAL_RECEIPT_SHA256,"linkRequiresHeldPeAndMap":True,"jobTotal":3,"soleActive":1,"naturalGraceSeconds":5,"cleanupSeconds":5,"controlledExitCode":0xe0000111},"residualReceiptSha256":RESIDUAL_RECEIPT_SHA256,"residualImageSha256":RESIDUAL_IMAGE_SHA256,"residualImageSize":RESIDUAL_IMAGE_SIZE,"residualCandidateNames":list(RESIDUAL_CANDIDATE_NAMES),"candidateLoaded":False,"cargoInvoked":False,"releaseAuthorized":False}
def require_admission(env):
    G["need"](POLICY_SHA256 is not None,"LINK_FORMAT_FIXTURE_NOT_ADMITTED")
    need(sha(canonical(policy()))==POLICY_SHA256 and env.get("RF_LINK_FORMAT_FIXTURE_0111")=="true" and all(env.get(k,"false")=="false" for k in MODES))
    if FULLPATH_TINY_POLICY_SHA256 is not None:
        need(all(env.get(k,"false")=="false" for k in ("RF_COMPOSITE_LAYOUT_PROBE_0111","RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","RF_SOURCE_COMPILE_DIAGNOSTIC_0111")))
    need(env.get("GITHUB_ACTIONS")=="true" and env.get("RUNNER_ENVIRONMENT")=="github-hosted" and env.get("RUNNER_OS")=="Windows" and env.get("GITHUB_REPOSITORY")==G["REPO"] and env.get("GITHUB_REF")==G["REF"] and env.get("GITHUB_WORKFLOW_REF")==G["WORKFLOW"] and env.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and env.get("GITHUB_RUN_ATTEMPT")=="1")
    return policy()
def commands(paths,lib,work,vc_lib,ucrt):
    # All inputs are exact owned paths or independently held installed tools
    # and import library. No user source, Rust, Cargo, PATH fallback or run.
    cl,link,dump=(paths[n] for n in T["TOOLS"])
    guard=work/"0000000000000000-cxx_guard.o";entry=work/"fixture_entry.obj";archive=work/"fixture_guard.lib";out=work/"fixture.dll";mapped=work/"fixture.map"
    flags=["/nologo","/c","/MD","/EHs","/EHc-","/Gy","/GS-","/Zl","/Od"]
    return [("guard",[cl,*flags,"/Fo"+str(guard),work/"fixture_guard.cpp"]),("entry",[cl,*flags,"/Fo"+str(entry),work/"fixture_entry.cpp"]),("archive",[lib,"/MACHINE:X64","/OUT:"+str(archive),guard]),("link",[link,"/DLL","/NOENTRY","/MACHINE:X64","/NODEFAULTLIB","/INCREMENTAL:NO","/OPT:REF","/VERBOSE:LIB","/MAP:"+str(mapped),"/OUT:"+str(out),entry,archive,vc_lib/"vcruntime.lib",vc_lib/"msvcrt.lib",ucrt]),("object-symbols",[dump,"/SYMBOLS",guard]),("archive-symbols",[dump,"/SYMBOLS",archive]),("imports",[dump,"/IMPORTS",out])]
def verify_fixture_object(raw):
    need(type(raw) is bytes and 20<=len(raw)<=16<<20)
    machine,sections=struct.unpack_from("<HH",raw)
    header=20
    if (machine,sections)==(0,0xffff):
        need(len(raw)>=56 and struct.unpack_from("<H",raw,4)[0]>=2 and raw[12:28]==bytes.fromhex("c7a1bad1eebaa94baf20faf66aa4dcb8"))
        machine=struct.unpack_from("<H",raw,6)[0];sections=struct.unpack_from("<I",raw,44)[0];header=56
    else:need(struct.unpack_from("<H",raw,16)[0]==0)
    need(machine==0x8664 and 0<sections and header+40*sections<=len(raw))
    return True
def verify_fixture_dll(raw):
    need(type(raw) is bytes and 64<=len(raw)<=16<<20 and raw[:2]==b"MZ")
    off=struct.unpack_from("<I",raw,0x3c)[0];need(64<=off<=len(raw)-44 and raw[off:off+4]==b"PE\0\0")
    machine,sections,_,_,_,optional,chars=struct.unpack_from("<HHIIIHH",raw,off+4)
    need(machine==0x8664 and sections>0 and chars&0x2000 and optional>=112 and off+24+optional+sections*40<=len(raw) and struct.unpack_from("<H",raw,off+24)[0]==0x20b and struct.unpack_from("<I",raw,off+40)[0]==0)
    return True
def verify_fixture_link_outputs(dll,mapped):
    # A control decision requires an actual nonempty no-entry AMD64 PE with
    # backed sections and an MSVC MAP for its exact exported fixture symbol.
    verify_fixture_dll(dll)
    pe=struct.unpack_from("<I",dll,0x3c)[0];o=pe+24
    sections=struct.unpack_from("<H",dll,pe+6)[0];opts=struct.unpack_from("<H",dll,pe+20)[0]
    base=struct.unpack_from("<Q",dll,o+24)[0];image=struct.unpack_from("<I",dll,o+56)[0]
    need(base>0 and image>0 and opts>=120 and struct.unpack_from("<I",dll,o+108)[0]>=1)
    export_rva,export_size=struct.unpack_from("<II",dll,o+112);need(0<export_rva<image and 40<=export_size<=image-export_rva)
    backed=[]
    for i in range(sections):
        h=o+opts+i*40;vsize,rva,size,ptr=struct.unpack_from("<IIII",dll,h+8);flags=struct.unpack_from("<I",dll,h+36)[0]
        need(rva<image and vsize<=image-rva and (not size or 0<ptr<=len(dll) and size<=len(dll)-ptr and size<=image-rva))
        if size:backed.append((rva,rva+size,ptr,flags))
    def locate(rva,count,executable=False):
        hits=[ptr+rva-a for a,b,ptr,flags in backed if a<=rva and 0<count<=b-rva and (not executable or flags&0x20000000)]
        need(len(hits)==1);return hits[0]
    ep=locate(export_rva,export_size)
    _,_,_,_,name,ordinal_base,nfunc,nname,funcs,names,ords=struct.unpack_from("<IIHHIIIIIII",dll,ep)
    need(name>0 and ordinal_base>0 and nfunc==nname==1 and funcs>0 and names>0 and ords>0)
    name_ptr=locate(name,len(b"fixture.dll\0"));need(dll[name_ptr:name_ptr+len(b"fixture.dll\0")].lower()==b"fixture.dll\0")
    func_rva=struct.unpack_from("<I",dll,locate(funcs,4))[0];symbol_rva=struct.unpack_from("<I",dll,locate(names,4))[0];ordinal=struct.unpack_from("<H",dll,locate(ords,2))[0]
    need(ordinal==0 and 0<func_rva<image and not export_rva<=func_rva<export_rva+export_size and symbol_rva>0)
    symbol=locate(symbol_rva,len(b"rf_fixture_entry\0"));need(dll[symbol:symbol+len(b"rf_fixture_entry\0")]==b"rf_fixture_entry\0")
    locate(func_rva,1,True)
    need(type(mapped) is bytes and 0<len(mapped)<=MAX_TEXT and b"\0" not in mapped)
    summary=F["project_map"](mapped);need(summary["publicSectionObserved"] and summary["addressRows"]>0)
    bases=re.findall(rb"(?mi)^\s*Preferred load address is ([0-9a-f]+)\s*$",mapped)
    rows=re.findall(rb"(?mi)^\s*[0-9a-f]{4}:[0-9a-f]{8}\s+rf_fixture_entry\s+([0-9a-f]+)[ \t]+f[ \t]+(?:i[ \t]+)?fixture_entry\.obj[ \t]*\r?$",mapped)
    need(len(bases)==len(rows)==1 and int(bases[0],16)==base and int(rows[0],16)==base+func_rva)
    return {"sha256":sha(dll),"size":len(dll),"map":{"sha256":sha(mapped),"size":len(mapped)}}
def validate_diagnostic_codes(row):
    need(G["exact"](row,"codes truncated") and type(row["codes"]) is list and len(row["codes"])<=16 and all(type(v) is str and re.fullmatch("(?:LNK|C|D)[0-9]{4}",v) for v in row["codes"]) and row["codes"]==sorted(set(row["codes"])) and type(row["truncated"]) is bool and (not row["truncated"] or len(row["codes"])==16))
    return row
def validate_job_observation(row,expected_root=None):
    need(G["exact"](row,"root residualMembers latestActiveIdentitySha256 latestUnknownCount unavailableIdentityCount sampleCount invalidIdentity allLifetimeMembersObserved") and type(row["residualMembers"]) is list and len(row["residualMembers"])<=8 and type(row["latestActiveIdentitySha256"]) is list and len(row["latestActiveIdentitySha256"])<=8 and G["uint"](row["latestUnknownCount"],8) and G["uint"](row["unavailableIdentityCount"],8) and row["latestUnknownCount"]<=row["unavailableIdentityCount"] and G["uint"](row["sampleCount"],512) and type(row["invalidIdentity"]) is bool and row["allLifetimeMembersObserved"] is False)
    def member(m,root):
        need(G["exact"](m,"identitySha256 role imageSha256 size") and G["digest"](m["identitySha256"]) and G["digest"](m["imageSha256"]) and type(m["size"]) is int and 0<m["size"]<=128<<20 and m["role"] in (("ROOT",) if root else ("TOOLSET_SIBLING","OTHER_OWNED_IMAGE")))
    if row["root"] is not None:
        member(row["root"],True)
        if expected_root is not None:need(row["root"]["imageSha256"]==expected_root)
    ids=[]
    for m in row["residualMembers"]:member(m,False);ids.append(m["identitySha256"])
    need(len(set(ids))==len(ids) and len(ids)+row["unavailableIdentityCount"]<=8 and (row["root"] is None or row["root"]["identitySha256"] not in ids))
    need(all(G["digest"](v) for v in row["latestActiveIdentitySha256"]) and row["latestActiveIdentitySha256"]==sorted(set(row["latestActiveIdentitySha256"])) and set(row["latestActiveIdentitySha256"])<=set(ids))
    need(row["root"] is not None or not ids and row["sampleCount"]==0)
    return row
def validate_control_output(row,tag=None):
    need(G["exact"](row,"sha256 size map" if tag=="link" else "sha256 size") and G["digest"](row["sha256"]) and type(row["size"]) is int and 0<row["size"]<=16<<20)
    if tag=="link":need(G["exact"](row["map"],"sha256 size") and G["digest"](row["map"]["sha256"]) and type(row["map"]["size"]) is int and 0<row["map"]["size"]<=MAX_TEXT)
    return row
def validate_controlled_auxiliary(row,job,tag):
    need(tag in ("guard","entry","link") and G["exact"](row,"scope identitySha256 imageSha256 basename size signatureSha256 exitCode output jobTotalProcesses jobActiveProcesses") and row["scope"]==("TINY_LINK_EXACT_VCTIP_ONLY" if tag=="link" else "TINY_CL_EXACT_VCTIP_ONLY") and G["digest"](row["identitySha256"]) and row["imageSha256"]==RESIDUAL_IMAGE_SHA256 and row["basename"]=="vctip.exe" and type(row["size"]) is int and row["size"]==RESIDUAL_IMAGE_SIZE and row["signatureSha256"]=="6924ceb7bf428a0c0a6eb018c13f5e6010ecbfa72fa59deb9a5d7ebf9c6ac895" and type(row["exitCode"]) is int and row["exitCode"]==0xe0000111 and row["jobTotalProcesses"]==3 and type(row["jobActiveProcesses"]) is int and row["jobActiveProcesses"]==0)
    validate_control_output(row["output"],tag)
    hits=[m for m in job["residualMembers"] if m["identitySha256"]==row["identitySha256"]]
    need(len(hits)==1 and hits[0]["role"]=="TOOLSET_SIBLING" and hits[0]["imageSha256"]==row["imageSha256"] and hits[0]["size"]==row["size"] and not job["latestActiveIdentitySha256"] and job["latestUnknownCount"]==0 and job["invalidIdentity"] is False)
    return row
def validate_capture_failure(row,tag,C):
    need(G["exact"](row,"command substage rootExitCode jobTotalProcesses jobActiveProcesses stdoutBytes stdoutSha256 stderrBytes stderrSha256 diagnosticCodes stderrClass jobObservation controlledAttempt stdoutEof stderrEof jobAssigned naturalDrain terminationRequired") and row["command"]==tag and row["substage"] in C["FIXTURE_FAILURE_STAGES"] and row["naturalDrain"] is False)
    if row["substage"]=="setup-or-cleanup-unavailable":
        need(all(row[k] is None for k in set(row)-{"command","substage","naturalDrain"}))
        return row
    for key in ("rootExitCode","jobTotalProcesses","jobActiveProcesses"):
        need(row[key] is None or G["uint"](row[key],0xffffffff))
    for key in ("stdout","stderr"):
        need(G["uint"](row[key+"Bytes"],65537) and G["digest"](row[key+"Sha256"]))
    need(all(type(row[k]) is bool for k in ("stdoutEof","stderrEof","jobAssigned","terminationRequired")));validate_diagnostic_codes(row["diagnosticCodes"]);need(row["stderrClass"] in ("EMPTY","MSVC_DIAGNOSTIC_CODE","UNCLASSIFIED"))
    if row["jobObservation"] is not None:validate_job_observation(row["jobObservation"])
    if row["controlledAttempt"] is not None:
        a=row["controlledAttempt"];need(tag in ("guard","entry","link") and G["exact"](a,"identitySha256 requestedExitCode signalAttempted signalSucceeded output") and G["digest"](a["identitySha256"]) and type(a["requestedExitCode"]) is int and a["requestedExitCode"]==0xe0000111 and a["signalAttempted"] is True and type(a["signalSucceeded"]) is bool and row["jobObservation"] is not None)
        validate_control_output(a["output"],tag);need(any(m["identitySha256"]==a["identitySha256"] and m["imageSha256"]==RESIDUAL_IMAGE_SHA256 and m["size"]==RESIDUAL_IMAGE_SIZE for m in row["jobObservation"]["residualMembers"]))
    return row
def validate_command_capture(obs,body,expected_root,tag=None):
    need(G["exact"](obs,"stdoutSha256 stdoutBytes stderrSha256 stderrBytes diagnosticCodes stderrClass jobObservation rootPid rootCreation rootExitCode jobTotalProcesses jobActiveProcesses stdoutEof stderrEof naturalDrain forcedTermination controlledAuxiliaryDrain controlledAuxiliary") and type(body) is bytes and G["uint"](obs["stdoutBytes"],65536) and len(body)==obs["stdoutBytes"] and sha(body)==obs["stdoutSha256"] and G["uint"](obs["stderrBytes"],65536) and G["digest"](obs["stderrSha256"]) and (obs["stderrBytes"]!=0 or obs["stderrSha256"]==sha(b"")) and G["uint"](obs["rootExitCode"]) and G["uint"](obs["jobTotalProcesses"],4096) and obs["jobTotalProcesses"]>0 and G["uint"](obs["jobActiveProcesses"],obs["jobTotalProcesses"]) and all(type(obs[k]) is bool for k in ("stdoutEof","stderrEof","naturalDrain","forcedTermination","controlledAuxiliaryDrain")) and type(obs["rootPid"]) is int and 0<obs["rootPid"]<=0xffffffff and type(obs["rootCreation"]) is str and 0<len(obs["rootCreation"])<=20 and obs["rootCreation"].isascii() and obs["rootCreation"].isdecimal() and 0<int(obs["rootCreation"])<1<<64)
    validate_diagnostic_codes(obs["diagnosticCodes"]);need(obs["stderrClass"] in ("EMPTY","MSVC_DIAGNOSTIC_CODE","UNCLASSIFIED"));validate_job_observation(obs["jobObservation"],expected_root);need(obs["jobObservation"]["root"] is not None and obs["jobObservation"]["root"]["identitySha256"]==sha(f'{obs["rootPid"]}:{int(obs["rootCreation"])}'.encode("ascii")))
    if obs["controlledAuxiliaryDrain"]:
        need(obs["naturalDrain"] is False and obs["forcedTermination"] is True and obs["jobTotalProcesses"]==3);validate_controlled_auxiliary(obs["controlledAuxiliary"],obs["jobObservation"],tag)
    else:need(obs["controlledAuxiliary"] is None)
    return {k:v for k,v in obs.items() if k not in ("rootPid","rootCreation")}
def qualified_command_capture(tag,obs,body,expected_root):
    validate_command_capture(obs,body,expected_root,tag)
    need(obs["rootExitCode"]==0 and obs["stderrBytes"]==0 and obs["stderrSha256"]==sha(b"") and obs["jobActiveProcesses"]==0 and obs["stdoutEof"] is obs["stderrEof"] is True and obs["stderrClass"]=="EMPTY" and obs["jobObservation"]["root"] is not None and obs["jobObservation"]["sampleCount"]>0 and not obs["jobObservation"]["invalidIdentity"] and not obs["jobObservation"]["latestActiveIdentitySha256"] and obs["jobObservation"]["latestUnknownCount"]==0)
    if obs["controlledAuxiliaryDrain"]:
        need(obs["naturalDrain"] is False and obs["forcedTermination"] is True and obs["jobTotalProcesses"]==3)
        validate_controlled_auxiliary(obs["controlledAuxiliary"],obs["jobObservation"],tag)
    else:need(obs["naturalDrain"] is True and obs["forcedTermination"] is False and obs["controlledAuxiliary"] is None)
    # Silence does not establish format grammar, and the exact output must be
    # structurally checked under a held identity before the next command.
    need(bool(body) or tag in ("guard","entry","archive"))
    return True
def file_raw(p,cap):
    meta=T["public_file"](p,cap);raw=p.read_bytes();need(meta=={"sha256":sha(raw),"size":len(raw)});return raw

def finalize_success(result,attest):
    # Nothing positive can precede the mandatory final source attestation.
    need(result["status"]=="NONPASS")
    attest()
    result["status"]="ACTUAL_FORMAT_OBSERVED_REVIEW_REQUIRED"

def evidence_raw(result):
    for key in ("verboseShape","mapShape"):
        if key in result["observations"]:validate_projection(result["observations"][key])
    need(result["status"] in ("NONPASS","ACTUAL_FORMAT_OBSERVED_REVIEW_REQUIRED") and all(result[k] is False for k in ("candidateLoaded","cargoInvoked","fixtureExecuted","releaseAuthorized","linkedClosureVerified")))
    raw=canonical(result);need(0<len(raw)<=256<<10);runpy.run_path(str(HERE/"windows-desktop-source-paths.py"))["require_no_private_paths"](raw)
    return raw

def mark_evidence_ready(runner,run_id,kind="legacy"):
    markers={"legacy":"format_evidence_ready","pending":"format_evidence_pending_ready","final":"format_evidence_final_ready"};need(kind in markers)
    out=F["canonical"](Path(os.environ["GITHUB_OUTPUT"]));need(out.is_relative_to(runner) and out.parent.name=="_runner_file_commands")
    with out.open("a",encoding="ascii",newline="\n") as f:f.write(markers[kind]+"=true\nrun_id="+str(run_id)+"\n")

def exclusive_evidence(path,raw):
    path=F["exact_new_path"](path);need(type(raw) is bytes and 0<len(raw)<=256<<10)
    with path.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    need(file_raw(path,256<<10)==raw)
    return F["named_id"](path)

def finalize_fullpath_evidence(result,work,runner,run_id,api,readiness):
    # Only the currently admitted fullpath tiny role can leave a bounded
    # NONPASS after completed observations but before final source proof.
    require_admission(os.environ)
    O=runpy.run_path(str(HERE/"observe-windows-0111-producer.py"));head=O["run"](["git","rev-parse","HEAD"]);tree=O["run"](["git","rev-parse","HEAD^{tree}"]);identity=O["hosted_identity"](os.environ,head,tree)
    need(FULLPATH_TINY_POLICY_SHA256 is not None and all(result[k]==v and type(result[k]) is type(v) for k,v in identity.items()) and runner==F["canonical"](Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)) and work==runner/("nsh-0111-link-format-"+str(run_id)) and result["scope"]=="TINY_HOSTED_MSVC_LINK_FORMAT_ONLY" and result["runId"]==run_id and result["status"]=="NONPASS" and result["failedStage"] is None and "fullpathProbe" in result["observations"] and "postSourcePending" not in result["observations"] and readiness=={"published":False})
    pending={**result,"status":"NONPASS","failedStage":"post-source","fixtureExecuted":False,"observations":{**result["observations"],"postSourcePending":{"status":"POST_SOURCE_PENDING","finalAttestationVerified":False,"authority":False}}}
    pending_raw=evidence_raw(pending);pending_path=work/"format-evidence-pending.json";final_path=work/"format-evidence.json"
    # Separate immutable pending and positive candidate paths. No positive
    # file may ever replace pending. The workflow uploads final only on
    # exact successful outcome AND final-ready after all context exits.
    with F["held_identity"](api,work,True):
        pending_named=exclusive_evidence(pending_path,pending_raw)
        with F["held_identity"](api,pending_path,limit=256<<10) as held:
            need(held["meta"]=={"bytes":len(pending_raw),"sha256":sha(pending_raw)} and F["named_id"](pending_path)==pending_named)
            mark_evidence_ready(runner,run_id,"pending");readiness["published"]=True
            finalize_success(result,O["attest_source_paths"])
            final_raw=evidence_raw(result)
            final_named=exclusive_evidence(final_path,final_raw)
            with F["held_identity"](api,final_path,limit=256<<10) as final:
                need(final["meta"]=={"bytes":len(final_raw),"sha256":sha(final_raw)} and F["named_id"](final_path)==final_named)
        need(F["named_id"](pending_path)==pending_named and file_raw(pending_path,256<<10)==pending_raw and F["named_id"](final_path)==final_named and file_raw(final_path,256<<10)==final_raw)
    # The outer no-delete directory context has also closed/rechecked.
    need(F["named_id"](pending_path)==pending_named and file_raw(pending_path,256<<10)==pending_raw and F["named_id"](final_path)==final_named and file_raw(final_path,256<<10)==final_raw)
    mark_evidence_ready(runner,run_id,"final")

def main():
    require_admission(os.environ);need(os.name=="nt")
    probe=None
    if FULLPATH_TINY_POLICY_SHA256 is not None:
        probe=runpy.run_path(str(HERE/"windows_0111_tiny_fullpath_probe.py"));need(probe["admitted"](FULLPATH_TINY_POLICY_SHA256,POLICY_SHA256))
    O=runpy.run_path(str(HERE/"observe-windows-0111-producer.py"));head=O["run"](["git","rev-parse","HEAD"]);tree=O["run"](["git","rev-parse","HEAD^{tree}"]);identity=O["hosted_identity"](os.environ,head,tree);O["attest_source_paths"]()
    runner=F["canonical"](Path(os.environ["RUNNER_TEMP"]).resolve(strict=True));work=runner/("nsh-0111-link-format-"+str(identity["runId"]));need(not work.exists() and not (runner/"nsh-desktop-cargo").exists());work.mkdir(exist_ok=False)
    pending_readiness={"published":False}
    stage="tools";tool_substage="environment";result={"schema":1,"scope":"TINY_HOSTED_MSVC_LINK_FORMAT_ONLY",**identity,"status":"NONPASS","failedStage":None,"candidateLoaded":False,"cargoInvoked":False,"fixtureExecuted":False,"releaseAuthorized":False,"linkedClosureVerified":False,"policySha256":POLICY_SHA256,"observations":{}}
    try:
        env={k:v for k,v in os.environ.items() if k.casefold() not in {"cl","_cl_","link","_link_","lib","libpath","include"}};env.update(TEMP=str(work),TMP=str(work))
        tool_substage="discover";paths,tc=T["discover"](work,env)
        tool_substage="stable-projection";H=runpy.run_path(str(HERE/"windows-0111-native-host-preflight.py"));N=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"));native=N["native_policy"]()
        comparison=validate_stable_comparison(stable_comparison(tc,native["stableToolchain"],H))
        result["observations"]["toolchain"]=tc;result["observations"]["stableToolchainComparison"]=comparison;need(comparison["matches"])
        if probe is not None:probe["preflight"](FULLPATH_TINY_POLICY_SHA256,POLICY_SHA256,tc["tools"]["link.exe"])
        tool_substage="lib-canonical";link=paths["link.exe"];lib=F["canonical"](link.parent/"lib.exe");need(lib.parent==link.parent)
        tool_substage="vc-dir-canonical";vc_lib=F["canonical"](link.parents[3]/"lib/x64")
        tool_substage="access-api";api=F["api_scope"]()
        tool_substage="signature-api";S=runpy.run_path(str(HERE/"windows-0111-held-signature-observation.py"));trust=S["APIs"]()
        tool_substage="capture-helper";C=runpy.run_path(str(HERE/"windows-0111-owned-fixture-capture.py"));capture=C["capture_fixture_proof"];need(reviewed_link_residual((HERE/"windows-0111-link-format-actual-nonpass-52800826278.json").read_bytes(),C))
        probe_result=None
        with ExitStack() as stack:
            try:
                held={};link_signer=None
                for n,p in {**paths,"lib.exe":lib}.items():
                    tool_substage=n+"-hold";h=stack.enter_context(api.held(p,False))
                    tool_substage=n+"-identity";meta=T["public_file"](p,T["MAX_TOOL"]);need(h[2]==meta["sha256"])
                    if n in paths:need(meta=={k:tc["tools"][n][k] for k in ("sha256","size")})
                    if n in ("link.exe","lib.exe"):
                        tool_substage=n+"-signature";info=S["FILE_INFO"](__import__("ctypes").sizeof(S["FILE_INFO"]),str(p),h[0],None);sig=H["signature_projection"](trust.verify(1,info));need(H["coherent_signature"](sig))
                        tool_substage=n+"-signature-pin"
                        if n=="link.exe":
                            need(sha(canonical(sig))==native["tools"][n]["signatureSha256"]);link_signer=sig["signer"]["derSha256"]
                        else:
                            row=observe_library_manager(meta,sig,link_signer,H)
                            result["observations"]["libraryManager"]=row
                            require_library_manager_pin(row)
                    held[n]=h
                tool_substage="residual-source";reviewed_residual_failure((HERE/"windows-0111-link-format-actual-nonpass-52790499373.json").read_bytes(),C);need(RESIDUAL_OBSERVATION_ONLY is False and G["digest"](REVIEWED_RESIDUAL_CONTROL_PIN))
                tool_substage="residual-identity";name,p,h=exact_residual_file(link.parent,api,stack)
                tool_substage="residual-signature";info=S["FILE_INFO"](__import__("ctypes").sizeof(S["FILE_INFO"]),str(p),h[0],None);sig=H["signature_projection"](trust.verify(1,info))
                row=observe_residual_signature(name,h,sig,H);result["observations"]["residualToolCandidate"]=row
                tool_substage="residual-observation-stop";require_residual_control(row)
                residual_path=p;residual_held=h;residual_row=row
                def recheck_residual_signature():
                    info=S["FILE_INFO"](__import__("ctypes").sizeof(S["FILE_INFO"]),str(residual_path),residual_held[0],None)
                    actual=observe_residual_signature(residual_row["basename"],residual_held,H["signature_projection"](trust.verify(1,info)),H)
                    need(actual==residual_row);return require_residual_control(actual)
                for name in ("vcruntime.lib","msvcrt.lib"):
                    tool_substage=name+"-canonical";p=F["canonical"](vc_lib/name)
                    tool_substage=name+"-hold";h=stack.enter_context(api.held(p,False))
                    tool_substage=name+"-identity";meta=T["public_file"](p,64<<20);need(h[2]==meta["sha256"]);result["observations"][name]=meta
                tool_substage="ucrt-prior-failure";result["observations"]["reviewedFreeFailure"]=reviewed_free_failure((HERE/"windows-0111-link-format-actual-nonpass-52797701250.json").read_bytes())
                tool_substage="ucrt-sdk";ucrt=current_ucrt_sdk_path(env)
                tool_substage="ucrt-hold";h=stack.enter_context(api.held(ucrt,False));meta=T["public_file"](ucrt,16<<20);need(meta["sha256"]==h[2]);result["observations"]["ucrt.lib"]={"sdkVersion":UCRT_POLICY["sdkVersion"],"imageVersion":UCRT_POLICY["imageVersion"],"registryRootsVerified":True,**meta}
                tool_substage="ucrt-symbol";ucrt_raw=file_raw(ucrt,16<<20);need(sha(ucrt_raw)==h[2]);member=verify_ucrt_free(ucrt_raw);result["observations"]["ucrt.lib"]["freeMember"]=member
                need(meta=={"sha256":UCRT_POLICY["archiveSha256"],"size":UCRT_POLICY["archiveSize"]} and member["memberSha256"]==UCRT_POLICY["freeMemberSha256"] and member["memberSize"]==UCRT_POLICY["freeMemberSize"] and member["memberOffset"]==UCRT_POLICY["freeMemberOffset"])
                stage="source";source=F["canonical"](ROOT/"crates/nsh-platform-windows/src/cxx_guard.cpp");h=stack.enter_context(api.held(source,False));raw=file_raw(source,4096);need(h[2]==sha(raw)==GUARD_SHA)
                for name,b in (("fixture_guard.cpp",raw),("fixture_entry.cpp",ENTRY)):
                    with (work/name).open("xb") as f:f.write(b)
                    h=stack.enter_context(api.held(work/name,False));need(h[2]==sha(b))
                # Subsequent exact outputs are held before use. All commands are
                # bounded owned Job children; no invocation of the resulting DLL.
                outputs={"guard":"0000000000000000-cxx_guard.o","entry":"fixture_entry.obj","archive":"fixture_guard.lib","link":"fixture.dll"};observations={};raws={};result["observations"]["commands"]=observations
                probe_rsp_handle=None;probe_held={};probe_expected={};probe_meta={};probe_rsp=work/"root-link-inputs.rsp"
                def observe_tiny_response():
                    nonlocal probe_rsp_handle,probe_result
                    try:
                        if probe_rsp_handle is None:
                            actual=F["canonical"](probe_rsp);need(actual==probe_rsp)
                            probe_rsp_handle=stack.enter_context(F["held_identity"](api,actual,limit=probe["MAX_RSP"]))
                        raw=b"".join(probe_rsp_handle["chunks"]());need(probe_rsp_handle["meta"]=={"bytes":len(raw),"sha256":sha(raw)})
                    except (OSError,ValueError):
                        result["observations"]["fullpathProbeFailure"]={"status":"TINY_RESPONSE_ABSENT_OR_UNREADABLE","response":None,"physicalLineCount":None,"parsedInputCount":None,"rawPathsIncluded":False,"release":False};raise
                    try:current=probe["evaluate"](raw,probe_expected,probe_meta,probe_held)
                    except ValueError:
                        result["observations"]["fullpathProbeFailure"]=probe["failure"](raw);raise
                    if probe_result is not None and probe_result!=current:
                        result["observations"]["fullpathProbeFailure"]=probe["failure"](raw);need(False)
                    probe_result=current
                    return current
                for tag,argv in commands(paths,lib,work,vc_lib,ucrt):
                    stage=tag
                    fullpath=None
                    if tag=="link" and probe is not None:
                        probe_stage="exact-output"
                        try:
                            expected_paths=[work/"fixture_entry.obj",work/"fixture_guard.lib",vc_lib/"vcruntime.lib",vc_lib/"msvcrt.lib",ucrt]
                            originals=[observations["entry"]["output"],observations["archive"]["output"],result["observations"]["vcruntime.lib"],result["observations"]["msvcrt.lib"],result["observations"]["ucrt.lib"]]
                            F["exact_new_path"](probe_rsp)
                            probe_stage="held-ancestors"
                            stack.enter_context(F["held_parents"](api,[*expected_paths,probe_rsp]))
                            probe_stage="held-inputs"
                            for role,path,previous in zip(probe["ROLES"],expected_paths,originals):
                                need(F["canonical"](path)==path)
                                probe_expected[role]=str(path);probe_meta[role]={"bytes":previous["size"],"sha256":previous["sha256"]}
                                h=stack.enter_context(F["held_identity"](api,path,limit=probe_meta[role]["bytes"]));need(h["meta"]==probe_meta[role]);probe_held[role]=h
                            probe_stage="exact-argv"
                            argv=probe["prepare"](FULLPATH_TINY_POLICY_SHA256,[str(x) for x in argv],str(probe_rsp),probe_expected,env)
                            fullpath={"scope":probe["CAPTURE_SCOPE"],"policySha256":FULLPATH_TINY_POLICY_SHA256,
                                "responsePath":str(probe_rsp),"inputMetadataSha256":probe["sha"](probe["canonical"](probe_meta)),
                                "verifyResponse":observe_tiny_response}
                        except Exception:
                            result["observations"]["fullpathProbePrelaunchFailure"]=probe["prelaunch_failure"](probe_stage);raise
                    expected_root=held[Path(argv[0]).name][2]
                    control=None;verified_control_output=None
                    if tag in ("guard","entry","link"):
                        def verify_control_output():
                            nonlocal verified_control_output
                            out=F["canonical"](work/outputs[tag]);h=stack.enter_context(api.held(out,False));data=file_raw(out,16<<20);need(h[2]==sha(data))
                            if tag=="link":
                                mp=F["canonical"](work/"fixture.map");mh=stack.enter_context(api.held(mp,False));mr=file_raw(mp,MAX_TEXT);need(mh[2]==sha(mr))
                                proof=verify_fixture_link_outputs(data,mr)
                            else:
                                verify_fixture_object(data);proof={"sha256":h[2],"size":len(data)}
                            if verified_control_output is not None:need(proof==verified_control_output)
                            verified_control_output=proof
                            return verified_control_output
                        control={"path":residual_path,"row":residual_row,"recheckSignature":recheck_residual_signature,"verifyOutput":verify_control_output}
                    try:
                        if fullpath is None:obs=capture(tag,[str(x) for x in argv],work,env,api,expected_root,control)
                        else:obs=capture(tag,[str(x) for x in argv],work,env,api,expected_root,control,fullpath=fullpath)
                    except C["FullpathPrelaunchFailure"] as problem:
                        need(probe is not None);result["observations"]["fullpathProbePrelaunchFailure"]=probe["prelaunch_failure"](problem.stage);raise
                    except C["FixtureCaptureFailure"] as problem:
                        result["observations"]["commandFailure"]=validate_capture_failure(problem.receipt,tag,C);raise
                    body=obs.pop("stdout")
                    observations[tag]=validate_command_capture(obs,body,expected_root,tag)
                    if tag=="link" and obs["rootExitCode"]!=0 and body:
                        result["observations"]["failedLinkDiagnostic"]=validate_failed_link_diagnostic(failed_link_diagnostic(body,obs["rootExitCode"]),observations[tag])
                        # Explicitly a failed-stream shape, never the successful
                        # link/map format or direct causality observation.
                        result["observations"]["failedLinkVerboseShape"]=validate_projection(projection(body))
                    qualified_command_capture(tag,obs,body,expected_root);raws[tag]=body
                    if tag in outputs:
                        p=F["canonical"](work/outputs[tag]);h=stack.enter_context(api.held(p,False));meta=T["public_file"](p,16<<20);need(h[2]==meta["sha256"])
                        data=file_raw(p,16<<20);need(sha(data)==h[2])
                        if tag in ("guard","entry"):verify_fixture_object(data)
                        elif tag=="archive":T["verify_coff_archive_member"](file_raw(work/outputs["guard"],16<<20),data,outputs["guard"])
                        else:verify_fixture_dll(data)
                        if obs["controlledAuxiliaryDrain"] and tag!="link":
                            need(verified_control_output==meta==obs["controlledAuxiliary"]["output"])
                        observations[tag]["output"]=meta
                    if tag=="link":
                        mp=F["canonical"](work/"fixture.map");h=stack.enter_context(api.held(mp,False));map_raw=file_raw(mp,MAX_TEXT);need(h[2]==sha(map_raw))
                        if obs["controlledAuxiliaryDrain"]:need(verified_control_output==verify_fixture_link_outputs(data,map_raw)==obs["controlledAuxiliary"]["output"])
                        if probe is not None:observe_tiny_response()
                result["observations"]["commands"]=observations
                stage="projection";obj=file_raw(work/"0000000000000000-cxx_guard.o",16<<20);archive=file_raw(work/"fixture_guard.lib",16<<20)
                result["observations"]["archiveMember"]=T["verify_coff_archive_member"](obj,archive,"0000000000000000-cxx_guard.o")
                result["observations"]["verboseShape"]=projection(raws["link"]);result["observations"]["mapShape"]=projection(map_raw)
                result["observations"]["existingVerboseProjection"]=F["project_verbose"](raws["link"]);result["observations"]["existingMapProjection"]=F["project_map"](map_raw)
                allowed={work/"fixture_guard.lib",vc_lib/"vcruntime.lib",vc_lib/"msvcrt.lib",ucrt}
                def read_archive(path,limit):
                    need(path in allowed);return L["archive_hash"](path,min(limit,64<<20))
                result["observations"]["existingLinkedProjection"]=L["observation"](raws["link"],map_raw,observations["link"]["output"]["sha256"],[],{"build-target":work,"msvc-x64-libraries":vc_lib},archive_reader=read_archive)
                result["observations"]["fh4"]=T["parse_outputs"](raws["object-symbols"],raws["archive-symbols"],raws["imports"],raws["link"],link)
                result["observations"]["fh4"]["actualLinkerInvocationObserved"]=False # rustc log predicate has no scope in this direct fixture
                result["observations"]["directOwnedLinkInvocationObserved"]=True
                projected=result["observations"]["existingLinkedProjection"];known=observations["archive"]["output"]["sha256"]
                result["observations"]["existingParserMatchedKnownArchive"]=any(row["status"]=="ARCHIVE_BYTES_OBSERVED" and row["archive"]["sha256"]==known for row in projected["records"])
                result["observations"]["existingParserFh4CausalRows"]=result["observations"]["existingVerboseProjection"]["fh4AdjacentCausalCandidates"]
                need(result["observations"]["fh4"]["objectUndefinedFh4"] and result["observations"]["fh4"]["archiveUndefinedFh4"] and result["observations"]["fh4"]["finalDumpbinFh4"])
            except Exception as problem:
                if stage=="tools":result["observations"]["toolFailure"]=validate_tool_failure(tool_failure(tool_substage,problem))
                raise
        if probe is not None:
            need(probe_result is not None);result["observations"]["fullpathProbe"]=probe_result
        stage="post-source"
        if probe is not None:
            finalize_fullpath_evidence(result,work,runner,identity["runId"],api,pending_readiness)
            return 0
        finalize_success(result,O["attest_source_paths"]);code=0
    except Exception as problem:
        result["failedStage"]=stage;code=2
        if stage=="tools" and "toolFailure" not in result["observations"]:result["observations"]["toolFailure"]=validate_tool_failure(tool_failure(tool_substage,problem))
    # A failed/interruptible finalizer cannot overwrite the already bounded
    # NONPASS pending receipt. Legacy tiny and earlier errors retain exactly
    # the existing single-write behavior.
    if pending_readiness["published"]:return 2
    raw=evidence_raw(result)
    with (work/"format-evidence.json").open("xb") as f:f.write(raw)
    mark_evidence_ready(runner,identity["runId"])
    return code
if __name__=="__main__":
    try:code=main()
    except Exception:print("LINK_FORMAT_FIXTURE_NOT_ADMITTED_OR_NONPASS");code=2
    raise SystemExit(code)
