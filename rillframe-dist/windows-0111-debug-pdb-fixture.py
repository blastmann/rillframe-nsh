"""Exact two-link tiny debug fixture only. Never a product replay or rights proof."""
import hashlib,itertools,json,os,re,struct,subprocess,time,unicodedata
from contextlib import ExitStack
from pathlib import Path
HERE=Path(__file__).resolve().parent
RECEIPT="windows-0111-root-linker-profile-actual-53020011732.json"
RECEIPT_SHA="329146df495ed31a50604366f7f74ece0babac3aaf5eb0368dc47ae22af785aa"
PRIOR_NONPASS="windows-0111-debug-pdb-fixture-actual-nonpass-53023783115.json"
PRIOR_NONPASS_SHA="852bd3f1d11ff87de8c061b011f0d7e6c5047297f5d666844f159cc874b75373"
PRIOR_RSP_NONPASS="windows-0111-debug-pdb-rsp-nonpass-53025883414.json"
PRIOR_RSP_NONPASS_SHA="6f5c10db4c2308da47282bb5521d8e29543f194d20e433cea84a7f0b3d3a1fd6"
PRIOR_GRAMMAR_NONPASS="windows-0111-debug-pdb-rsp-grammar-actual-53028175869.json"
PRIOR_GRAMMAR_NONPASS_SHA="4918633fc96684ecb79898f0f3b41102e4b3349ce7f66766c78a189d0e22ebe7"
PROFILE_SOURCE="windows-0111-root-linker-env-probe.py"
PROFILE_SHA="b05ec13917012a038391fd2521aee83e8cf04e558553734a0a2e537ed0d18fb2"
IDENTITY_SOURCE="windows_0111_debug_pdb_identity.py"
IDENTITY_SHA="428e52574671a6a95e85a17c3175798ca9c43da73043e358d4d4a6e357e7de8e"
MANAGED_SOURCE="windows-0111-product-managed-probe.py"
RSP_SOURCE="windows_0111_fullpath_rsp.py"
RSP_SHA="1202f7dd20ef668da3f121c9302b5ca37669deae202cec2325c73f1370fcb2be"
REVIEWED_RECIPE="eefd357a7514268ca9d080f64ac51b0e34bf5861"
REVIEWED_TREE="f54da50a6e09bf17d92d75cf6ee3db9c1d34ced2"
REVIEWED_RUN=53020011732
MODE="RF_PRODUCT_MANAGED_LINK_PROBE_0111"
ROLE="debug-pdb"
BASE="nsh_platform_windows"
DEF=b"EXPORTS\r\n    rf_fixture_entry\r\n"
FILES={"dll":BASE+".dll","map":BASE+".map","rsp":"root-link-inputs.rsp","implib":BASE+".dll.lib","exp":BASE+".dll.exp","pdb":BASE+".pdb"}
CAPS={"dll":16<<20,"map":256<<10,"rsp":256<<10,"implib":16<<20,"exp":16<<20,"pdb":16<<20}
PDBALT=["/PDBALTPATH:%_PDB%","/PDBALTPATH:"+BASE+".pdb"]
NATVIS=("intrinsic.natvis","liballoc.natvis","libcore.natvis","libstd.natvis")
TYPED_INPUTS=tuple(("DEBUGGER_"+n.split(".")[0].upper(),"/NATVIS:",n) for n in NATVIS)+(("FIXTURE_DEF","/DEF:","fixture.def"),("FIXTURE_OBJ","","fixture_entry.obj"))
TYPED_ARG_INDICES=(9,10,11,12,18,19)
STAGES=("ADMISSION","HELD_TOOLCHAIN","HELD_INPUTS","FIRST_JOB","FIRST_OUTPUTS","REPLAY_ARGUMENTS","SECOND_JOB","SECOND_OUTPUTS","FINAL_HELD_CHECK","OWNED_CLOSE")

def need(ok,why="EXACT_DEBUG_FIXTURE_PROOF"):
    if not ok:raise ValueError(why)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def meta(raw):return {"bytes":len(raw),"sha256":sha(raw)}
def canonical(row):return json.dumps(row,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")+b"\n"

def basis(raw,profile,current_run):
    need(type(raw) is bytes and sha(raw)==RECEIPT_SHA,"EXACT_V2_RECEIPT")
    row=json.loads(raw);need(raw==canonical(row),"EXACT_V2_CANONICAL")
    need(row["recipe"]==REVIEWED_RECIPE and row["tree"]==REVIEWED_TREE and row["runId"]==REVIEWED_RUN!=current_run and row["runAttempt"]==1,"EXACT_V2_ORIGIN")
    profile["validate_row"](row,{"RF_EXPECTED_RECIPE_SHA":REVIEWED_RECIPE,"RF_EXPECTED_RECIPE_TREE":REVIEWED_TREE,"GITHUB_RUN_ID":str(REVIEWED_RUN),"GITHUB_RUN_ATTEMPT":"1"})
    need(row["scope"]=="EXACT_PROFILE_ROOT_LINKER_ENV_V2_ONLY" and row["locatorEvidence"]["stage"]=="COMPLETE" and row["rootSearch"]["status"]=="ACTUAL_PROFILE_ROOT_SEARCH_HELD" and row["rootSearch"]["exactLinkerBytesMatched"] is True,"EXACT_V2_ROOT_SEARCH")
    need(row["pdbAltPathRoles"]==["RUST_DEFAULT_EXACT","PRODUCER_EXACT"] and row["optionClasses"]=={"DEBUG_BARE":1,"NATVIS_EXACT_TOOLCHAIN":4,"NATVIS_OTHER":0,"OTHER":0} and row["breproCount"]==1 and [n["role"] for n in row["natvisHeld"]]==list(NATVIS),"EXACT_V2_DEBUG_OPTIONS")
    need(row["rootLinkIntentionallyRefused"] is True and row["probeRootLinkInvoked"] is row["productBuildAuthorized"] is row["releaseAuthorized"] is False,"V2_NOT_ACTUAL_LINK")
    return row

def prior_nonpass(raw,current_run):
    need(type(raw) is bytes and sha(raw)==PRIOR_NONPASS_SHA,"EXACT_PRIOR_FIXTURE_NONPASS")
    row=json.loads(raw)
    need(raw==canonical(row) and row["recipeHead"]=="20a92c17143bd21253246e85d4326b4106a3147c" and row["recipeTree"]=="8e166fcc56674e2df869ea7f037979feb2d1bd50" and row["runId"]==53023783115!=current_run and row["runAttempt"]==1 and row["profileReceiptSha256"]==RECEIPT_SHA,"EXACT_PRIOR_NONPASS_ORIGIN")
    need(row["status"]=="NONPASS" and row["stage"]=="FIRST_JOB" and row["failureClass"]=="EXACT_PROBE_STAGE_NONPASS" and row["diagnostic"]=={"presentOutputRoles":sorted(FILES),"unknownOutputCount":0} and "jobs" not in row and all(row[k] is False for k in ("actualFixtureComplete","actualProductProofVerified","candidateLoaded","cargoInvoked","productInputsUsed","productReplayQualified","publicationAllowed","releaseAuthorized","rightsApproved")),"EXACT_PRIOR_SIX_NAMES_NOT_HELD_PROOF")
    return row

def prior_rsp_nonpass(raw,current_run):
    need(type(raw) is bytes and sha(raw)==PRIOR_RSP_NONPASS_SHA,"EXACT_PRIOR_RSP_NONPASS")
    row=json.loads(raw)
    need(raw==canonical(row) and row["recipeHead"]=="d68c357e56af8c347bad17add0082437b1e688bb" and row["recipeTree"]=="bcef4fbe8f7909d25e76624ae3be182c8435619a" and row["runId"]==53025883414!=current_run and row["runAttempt"]==1 and row["profileReceiptSha256"]==RECEIPT_SHA and row["priorFixtureNonpassSha256"]==PRIOR_NONPASS_SHA,"EXACT_PRIOR_RSP_NONPASS_ORIGIN")
    diag=row["diagnostic"]
    need(row["status"]=="NONPASS" and row["stage"]=="FIRST_JOB" and row["failureClass"]=="EXACT_PROBE_STAGE_NONPASS" and diag["outputCheckpoint"]=="RSP_PARSE" and diag["outputReason"]=="noncanonical linker path" and diag["presentOutputRoles"]==sorted(FILES) and diag["unknownOutputCount"]==0 and set(diag["observedHeldByteDigests"])==set(FILES) and row["outputCallbackFailureCleanup"]=="OWNED_FAILURE_TERMINATION_AND_DRAIN_VERIFIED" and "jobs" not in row and all(row[k] is False for k in ("actualFixtureComplete","actualProductProofVerified","candidateLoaded","cargoInvoked","productInputsUsed","productReplayQualified","publicationAllowed","releaseAuthorized","rightsApproved")),"EXACT_PRIOR_RSP_FAILURE_NOT_PRODUCT_PROOF")
    return row

def prior_grammar_nonpass(raw,current_run):
    need(type(raw) is bytes and sha(raw)==PRIOR_GRAMMAR_NONPASS_SHA,"EXACT_PRIOR_GRAMMAR_NONPASS")
    row=json.loads(raw)
    need(raw==canonical(row) and row["recipeHead"]=="8da395f29d9d4713836a1e476b65f960cd942fbe" and row["recipeTree"]=="a8d59d249e210894691b13606984f0fee08ced4c" and row["runId"]==53028175869!=current_run and row["runAttempt"]==1 and row["profileReceiptSha256"]==RECEIPT_SHA and row["priorFixtureNonpassSha256"]==PRIOR_NONPASS_SHA and row["priorRspNonpassSha256"]==PRIOR_RSP_NONPASS_SHA,"EXACT_PRIOR_GRAMMAR_NONPASS_ORIGIN")
    d=row["diagnostic"];g=d["rspGrammarProjection"]
    need(row["status"]=="NONPASS" and row["stage"]=="FIRST_JOB" and d["outputCheckpoint"]=="RSP_PARSE" and d["outputReason"]=="noncanonical linker path" and d["presentOutputRoles"]==sorted(FILES) and d["unknownOutputCount"]==0 and set(d["observedHeldByteDigests"])==set(FILES) and row["outputCallbackFailureCleanup"]=="OWNED_FAILURE_TERMINATION_AND_DRAIN_VERIFIED" and "jobs" not in row and all(row[k] is False for k in ("actualFixtureComplete","actualProductProofVerified","candidateLoaded","cargoInvoked","productInputsUsed","productReplayQualified","publicationAllowed","releaseAuthorized","rightsApproved")),"EXACT_PRIOR_GRAMMAR_NO_PRODUCT_PROOF")
    need(g["authority"] is g["truncated"] is False and g["encoding"]=="UTF16_LE_BOM" and g["rowCount"]==len(g["rows"])==6 and g["status"]=="LEXICAL_ROWS_OBSERVED","EXACT_PRIOR_SIX_TYPED_ROWS")
    for i,(got,(role,prefix,leaf)) in enumerate(zip(g["rows"],TYPED_INPUTS)):
        need(got["index"]==i and got["quoteShape"]=="PAIRED" and got["knownRole"]==role and got["knownMatch"]=="EXACT_LEXICAL" and got["optionRole"]==(prefix[1:-1] if prefix else "NONE") and got["pathShape"]=="DRIVE_ABSOLUTE" and got["failedChecks"]==[],"EXACT_PRIOR_TYPED_ROLE_ORDER")
    return row

def require(O,M,env):
    need(os.name=="nt" and "RF_PRODUCT_LINK_JOB_POLICY_JSON" not in env and env.get(MODE)==ROLE and all(env.get(k,"false")=="false" for k in ("RF_PRODUCT_FULLPATH_REPLAY_0111","RF_STANDARD_USER_NATIVE_0111","RF_EXACT_SOURCE_FIRST_LAYOUT_0111","RF_NATIVE_0111","RF_NATIVE_HOST_0111","RF_NATIVE_BASELINE_0111","RF_STANDARD_USER_PREFLIGHT_0111","RF_STANDARD_USER_CPWL_0111","RF_LINK_FORMAT_FIXTURE_0111","RF_COMPOSITE_LAYOUT_PROBE_0111","RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","RF_SOURCE_COMPILE_DIAGNOSTIC_0111")),"EXCLUSIVE_DEBUG_FIXTURE_ROLE")
    need(all(env.get(k)==v for k,v in {"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_REF":"refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_WORKFLOW_REF":"blastmann/rillframe-nsh/.github/workflows/rillframe-windows-desktop-release-r2.yml@refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1"}.items()),"EXACT_HOSTED_DEBUG_FIXTURE")
    h,t,run=env.get("RF_EXPECTED_RECIPE_SHA"),env.get("RF_EXPECTED_RECIPE_TREE"),env.get("GITHUB_RUN_ID")
    need(type(h) is type(t) is type(run) is str and re.fullmatch("[0-9a-f]{40}",h) and re.fullmatch("[0-9a-f]{40}",t) and env.get("GITHUB_SHA")==h and re.fullmatch("[1-9][0-9]{0,18}",run),"EXACT_DEBUG_RECIPE")
    material=M["FIXTURE_MATERIAL"]
    need(sha(canonical(material))==M["FIXTURE_POLICY_SHA256"] and material["scope"]=="EXACT_NATURAL_TINY_MANAGED_JOB_ONLY" and material["maxMembers"]==3 and material["maxSeconds"]==90 and material["fixtureObjectSha256"]==sha(M["fixture_object"]()) and material["imagePins"]==M["historical_image_pins"](),"EXACT_EXISTING_FIXTURE_MATERIAL")
    O["exact_host_git_pin"](material["gitExecutable"])
    git=O["exact_git"](HERE.parent,env,material["gitExecutable"])
    need(git("rev-parse","HEAD")==h and git("rev-parse","HEAD^{tree}")==t,"EXACT_DEBUG_CHECKOUT")
    O["immutable_git_object"](git,"commit",h);O["immutable_git_object"](git,"tree",t)
    Ctl=O["load_exact"]("windows-0111-product-controlled-evidence.py",O["CONTROLLED_LEAF_SHA"])
    tracked=("windows-0111-product-controlled-evidence.py",Ctl["RECEIPT"],PRIOR_NONPASS,PRIOR_RSP_NONPASS,PRIOR_GRAMMAR_NONPASS,Path(__file__).name,MANAGED_SOURCE,M["OWNER"],RECEIPT,PROFILE_SOURCE,IDENTITY_SOURCE,RSP_SOURCE,M["CALLER"],M["FORMAT_SOURCE"],M["TINY"],M["NATIVE_POLICY_FILE"],O["HOST_RECEIPT"],M["CONHOST_PRIOR"],M["CONHOST_MISMATCH"],M["CONHOST_SIGNED"],M["CONTROLLED_DEADLINE_RECEIPT"])
    for name in tracked:
        need((HERE/name).read_bytes()==O["immutable_git_object"](git,"blob",git("rev-parse",h+":rillframe-dist/"+name)),"EXACT_TRACKED_DEBUG_SOURCE")
    P=O["load_exact"](PROFILE_SOURCE,PROFILE_SHA)
    row=basis((HERE/RECEIPT).read_bytes(),P,int(run));prior_nonpass((HERE/PRIOR_NONPASS).read_bytes(),int(run));prior_rsp_nonpass((HERE/PRIOR_RSP_NONPASS).read_bytes(),int(run));prior_grammar_nonpass((HERE/PRIOR_GRAMMAR_NONPASS).read_bytes(),int(run))
    need(row["locatorEvidence"]["linker"]=={k:material["linker"][k] for k in ("bytes","sha256")} and row["locatorEvidence"]["configSha256"]==M["tiny_reference"]()["toolsetConfigSha256"],"EXACT_CURRENT_TOOLCHAIN_BASIS")
    M["signed_console_evidence"](O,material);M["require_controlled_deadline"](material,int(run))
    expected_images={**material["imagePins"],"conhost.exe":{k:material["systemConsole"][k] for k in ("bytes","sha256","signatureSha256")}}
    need(Ctl["actual_basis"](int(run))==expected_images,"EXACT_ACTUAL_CONTROLLED_TINY_BASIS")
    return material,P,row,{"recipeHead":h,"recipeTree":t,"runId":int(run),"runAttempt":1}

def args_for(directory,obj,definition,natvis):
    need(directory.name in ("first","second") and obj.name=="fixture_entry.obj" and definition.name=="fixture.def" and len(natvis)==4 and tuple(p.name for p in natvis)==NATVIS,"EXACT_FIXTURE_PATH_ROLES")
    names={k:directory/n for k,n in FILES.items()}
    need(all(p.is_absolute() and len(str(p))<260 for p in [*names.values(),obj,definition,*natvis]),"EXACT_BOUNDED_FIXTURE_PATHS")
    return ["/DLL","/NOENTRY","/NODEFAULTLIB","/MACHINE:X64","/INCREMENTAL:NO","/OPT:REF,ICF","/VERBOSE:LIB","/DEBUG",PDBALT[0],*("/NATVIS:"+str(p) for p in natvis),PDBALT[1],"/Brepro","/OUT:"+str(names["dll"]),"/MAP:"+str(names["map"]),"/IMPLIB:"+str(names["implib"]),"/DEF:"+str(definition),str(obj),"/LINKREPROFULLPATHRSP:"+str(names["rsp"])]

def response_bytes(args):
    need(type(args) is list and 0<len(args)<=64 and all(type(a) is str and a and not any(c in a for c in ('"',"\r","\n","\0")) and not a.startswith("@") for a in args),"EXACT_FIXTURE_ARGS")
    return b"\xff\xfe"+("\r\n".join('"'+a+'"' for a in args)+"\r\n").encode("utf-16-le")

def known_rsp_roles(obj,definition,natvis,directory):
    return {"FIXTURE_OBJ":str(obj),"FIXTURE_DEF":str(definition),**{"DEBUGGER_"+p.name.split(".")[0].upper():str(p) for p in natvis},**{"OUTPUT_"+k.upper():str(directory/n) for k,n in FILES.items()}}

def typed_debug_rsp(raw,R,known):
    # Fixture only: the actual hosted 8da395 response contained six known
    # ordered quoted UTF16 rows. LINK options are case-insensitive, but we
    # keep exact ordinary path spelling and original direct option spelling.
    # https://learn.microsoft.com/en-us/cpp/build/reference/linking
    need(type(raw) is bytes and 2<len(raw)<=CAPS["rsp"] and raw.startswith(b"\xff\xfe"),"EXACT_TYPED_RSP_ENCODING")
    try:text=raw[2:].decode("utf-16-le","strict")
    except UnicodeError:raise ValueError("EXACT_TYPED_RSP_ENCODING") from None
    need("\0" not in text and "\r" not in text.replace("\r\n",""),"EXACT_TYPED_RSP_CONTROL")
    lines=text.replace("\r\n","\n").split("\n")
    if lines and lines[-1]=="":lines.pop()
    need(len(lines)==len(TYPED_INPUTS),"EXACT_TYPED_RSP_COUNT")
    roles=[r for r,_,_ in TYPED_INPUTS]
    need(type(known) is dict and set(roles)<=set(known)<=RSP_KNOWN_ROLES and all(type(known[r]) is str for r in roles) and len({known[r].casefold() for r in roles})==len(roles),"EXACT_TYPED_RSP_KNOWN_ROLES")
    result=[]
    for line,(role,prefix,leaf) in zip(lines,TYPED_INPUTS):
        need(len(line)>=2 and line[0]==line[-1]=='"' and '"' not in line[1:-1],"EXACT_TYPED_RSP_QUOTE")
        token=line[1:-1]
        need(not prefix or token[:len(prefix)].isascii() and token[:len(prefix)].upper()==prefix,"EXACT_TYPED_RSP_PREFIX")
        operand=token[len(prefix):]
        need(operand==known[role],"EXACT_TYPED_RSP_OPERAND_ORDER")
        path=R["path_literal"](operand)
        need(str(path)==operand and path.name==leaf,"EXACT_TYPED_RSP_PATH")
        result.append({"role":role,"prefix":prefix,"operand":operand})
    return result

def replay_arguments(first,second_dir,raw,R,obj,definition,natvis):
    known=known_rsp_roles(obj,definition,natvis,second_dir);recovered=typed_debug_rsp(raw,R,known)
    second=args_for(second_dir,obj,definition,natvis)
    need(len(first)==len(second)==21 and len(recovered)==len(TYPED_ARG_INDICES),"EXACT_TYPED_REPLAY_ARGUMENT_COUNT")
    for i,row in zip(TYPED_ARG_INDICES,recovered):
        token=row["prefix"]+row["operand"]
        need(first[i]==second[i]==token,"EXACT_TYPED_REPLAY_ORIGINAL_INPUT")
        second[i]=token
    need([i for i,(a,b) in enumerate(zip(first,second)) if a!=b]==[15,16,17,20],"EXACT_RELOCATED_OUTPUTS_ONLY")
    need(sum(a.startswith("/NATVIS:") for a in second)==4 and sum(a.startswith("/DEF:") for a in second)==1 and second.count(str(obj))==1,"EXACT_TYPED_REPLAY_INPUTS_ONCE")
    return second

def output_names(path,diagnostic=None):
    rows=list(itertools.islice(path.iterdir(),33))
    need(len(rows)<=32,"EXACT_OUTPUT_CLOSURE_BOUND")
    names={p.name for p in rows}
    if diagnostic is not None:diagnostic.update(presentOutputRoles=sorted(k for k,n in FILES.items() if n in names),unknownOutputCount=len(names-set(FILES.values())))
    need(names==set(FILES.values()),"EXACT_OUTPUT_CLOSURE")
    return names

def verify_dll_map(dll,mapped,Fmt):
    # A control decision requires an actual nonempty no-entry AMD64 PE with
    # backed sections and an MSVC MAP for its exact exported fixture symbol.
    Fmt["verify_fixture_dll"](dll)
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
    name_ptr=locate(name,len(b"nsh_platform_windows.dll\0"));need(dll[name_ptr:name_ptr+len(b"nsh_platform_windows.dll\0")].lower()==b"nsh_platform_windows.dll\0")
    func_rva=struct.unpack_from("<I",dll,locate(funcs,4))[0];symbol_rva=struct.unpack_from("<I",dll,locate(names,4))[0];ordinal=struct.unpack_from("<H",dll,locate(ords,2))[0]
    need(ordinal==0 and 0<func_rva<image and not export_rva<=func_rva<export_rva+export_size and symbol_rva>0)
    symbol=locate(symbol_rva,len(b"rf_fixture_entry\0"));need(dll[symbol:symbol+len(b"rf_fixture_entry\0")]==b"rf_fixture_entry\0")
    locate(func_rva,1,True)
    need(type(mapped) is bytes and 0<len(mapped)<=CAPS["map"] and b"\0" not in mapped)
    summary=Fmt["F"]["project_map"](mapped);need(summary["publicSectionObserved"] and summary["addressRows"]>0)
    bases=re.findall(rb"(?mi)^\s*Preferred load address is ([0-9a-f]+)\s*$",mapped)
    rows=re.findall(rb"(?mi)^\s*[0-9a-f]{4}:[0-9a-f]{8}\s+rf_fixture_entry\s+([0-9a-f]+)[ \t]+f[ \t]+(?:i[ \t]+)?fixture_entry\.obj[ \t]*\r?$",mapped)
    need(len(bases)==len(rows)==1 and int(bases[0],16)==base and int(rows[0],16)==base+func_rva)
    return {"sha256":sha(dll),"size":len(dll),"map":{"sha256":sha(mapped),"size":len(mapped)}}
def controlled_scope(O,M,result,members,material,console):
    # Same exact controlled lifetime rule, all six physical sidecars.
    need(result["naturalDrain"] is False and result["forcedTermination"] is result["controlledAuxiliaryDrain"] is result["allLifetimeMembersObserved"] is True and result["jobTotal"]==3 and result["jobActive"]==0 and result["assignedBeforeResume"] is True,"EXACT_DEBUG_CONTROLLED_LIFETIME")
    aux=[r for r in members if r["role"]=="TOOLSET_SIBLING"]
    need(len(aux)==1 and aux[0]["exitCode"]==O["CONTROLLED_EXIT"],"EXACT_DEBUG_AUXILIARY")
    proof=result["controlledAuxiliaryProof"]
    need(M["exact"](proof,"identitySha256 signalExitCode preJobTotal preJobActive postJobTotal postJobActive terminationHandleRebound exitEventObserved zeroObserved preOutput postOutput") and proof["identitySha256"]==aux[0]["identitySha256"] and proof["signalExitCode"]==O["CONTROLLED_EXIT"] and (proof["preJobTotal"],proof["preJobActive"],proof["postJobTotal"],proof["postJobActive"])==(3,1,3,0) and all(proof[k] is True for k in ("terminationHandleRebound","exitEventObserved","zeroObserved")),"EXACT_DEBUG_CONTROLLED_PROOF")
    need(proof["preOutput"]==proof["postOutput"] and set(proof["preOutput"])==set(FILES),"EXACT_DEBUG_CONTROLLED_CLOSURE")
    for k,x in proof["preOutput"].items():
        need(M["exact"](x,"bytes sha256") and type(x["bytes"]) is int and 0<x["bytes"]<=CAPS[k] and M["digest"](x["sha256"]),"EXACT_DEBUG_CONTROLLED_BYTES")
    return M["member_scope"](result,members,material["imagePins"],console,auxiliary_exit=O["CONTROLLED_EXIT"])

OUTPUT_CHECKPOINTS=frozenset(("CHECK_INPUTS","OUTPUT_CLOSURE","HOLD_OUTPUT","READ_OUTPUT","HELD_OUTPUT_BYTES","IMPLIB_ARCHIVE","EXP_COFF","PE_CODEVIEW","PDB_MSF_INFO","PDB_IDENTITY_MATCH","DLL_EXPORT_MAP","RSP_PARSE","RECOVERED_ORDER","HELD_OUTPUT_STABILITY","COMPLETE"))
OUTPUT_REASONS=frozenset(("TRUNCATED","EXTENT","PE_HEADER","PE_SIGNATURE","PE_ROLE","PE_OPTION","PE_DIRECTORY_EXTENT","PE_HEADER_EXTENT","PE_SECTION_RVA_RANGE","PE_SECTION_HEADER_OVERLAP","PE_SECTION_RVA_OVERLAP","PE_SECTION_PHYSICAL_OVERLAP","PE_RVA","PE_RVA_FILE","DEBUG_DIRECTORY","DEBUG_ZERO_PAYLOAD","DEBUG_POINTER","CODEVIEW_EXACT_BASENAME","CODEVIEW_ID","REPRO_BOUND","REPRO_PAYLOAD_LENGTH","DEBUG_DUPLICATE","MSF_HEADER","MSF_SIZE","MSF_BLOCK_MAP","MSF_DIRECTORY_BOUND","MSF_DIRECTORY_BLOCKS","MSF_STREAM_COUNT","MSF_STREAM_SIZE","MSF_STREAM_BLOCK_COUNT","MSF_STREAM_BLOCKS","MSF_INFO_SIZE","MSF_DIRECTORY_COMPLETE","PDB_INFO_ID","PDB_CODEVIEW_MISMATCH","EXACT_OUTPUT_CLOSURE","EXACT_OUTPUT_CLOSURE_BOUND","EXACT_HELD_OUTPUT","EXACT_IMPLIB_ARCHIVE","EXACT_EXP_COFF","EXACT_DEBUG_FIXTURE_PROOF","EXACT_FIXTURE_RECOVERED_INPUTS","EXACT_TYPED_RSP_ENCODING","EXACT_TYPED_RSP_CONTROL","EXACT_TYPED_RSP_COUNT","EXACT_TYPED_RSP_KNOWN_ROLES","EXACT_TYPED_RSP_QUOTE","EXACT_TYPED_RSP_PREFIX","EXACT_TYPED_RSP_OPERAND_ORDER","EXACT_TYPED_RSP_PATH","EXACT_HELD_OUTPUT_CHANGED","HELD_INPUT_CHANGED","held-open","held-path-changed","held-file-size","held-file-read","held-identity-changed","held-close","noncanonical-path","response byte bound","unknown response encoding","response control","response row bound","unrecognized input response row","noncanonical linker path","unrecognized input suffix","linker path segment alias","linker device alias","product owned cleanup unverified"))
def output_checkpoint(diag,checkpoint,role=None):
    need(type(checkpoint) is str and checkpoint in OUTPUT_CHECKPOINTS and (role is None or type(role) is str and role in FILES) and ((checkpoint in ("HOLD_OUTPUT","READ_OUTPUT"))==(role is not None)),"EXACT_DIAGNOSTIC_CHECKPOINT")
    diag["outputCheckpoint"]=checkpoint
    diag["sidecarRole"]=role
def output_reason(error):
    reason=str(error)
    if reason in OUTPUT_REASONS:return reason
    if isinstance(error,OSError):return "OS_FAILURE"
    if isinstance(error,struct.error):return "STRUCTURE_FAILURE"
    return "UNCLASSIFIED_CHECK_FAILURE"

def collect_outputs(directory,key,outputs,F,api,stack,diagnostic):
    output_checkpoint(diagnostic,"OUTPUT_CLOSURE");output_names(directory,diagnostic)
    if key not in outputs:
        outputs[key]={}
        for role,name in FILES.items():
            output_checkpoint(diagnostic,"HOLD_OUTPUT",role)
            path=F["canonical"](directory/name)
            outputs[key][role]=stack.enter_context(F["held_identity"](api,path,limit=CAPS[role]))
    files={};observed={}
    for role,h in outputs[key].items():
        output_checkpoint(diagnostic,"READ_OUTPUT",role)
        raw=b"".join(h["chunks"]());files[role]=raw
        need(raw and h["meta"]==meta(raw),"EXACT_HELD_OUTPUT")
        observed[role]=h["meta"];diagnostic["observedHeldByteDigests"]=dict(observed)
    output_checkpoint(diagnostic,"HELD_OUTPUT_BYTES")
    need(set(files)==set(FILES) and len(observed)==len(FILES),"EXACT_HELD_OUTPUT")
    return files

RSP_PROJECTION_ROWS=32
RSP_KNOWN_ROLES=frozenset(("FIXTURE_OBJ","FIXTURE_DEF","DEBUGGER_INTRINSIC","DEBUGGER_LIBALLOC","DEBUGGER_LIBCORE","DEBUGGER_LIBSTD","OUTPUT_DLL","OUTPUT_MAP","OUTPUT_RSP","OUTPUT_IMPLIB","OUTPUT_EXP","OUTPUT_PDB"))
RSP_OPTION_ROLES=("/NATVIS:","/DEF:","/PDB:","/PDBALTPATH:","/OUT:","/IMPLIB:","/MAP:","/LIBPATH:","/LINKREPROFULLPATHRSP:")
RSP_SUFFIX_ROLES={".obj":"OBJ",".o":"OBJ",".lib":"LIB",".rlib":"RLIB",".def":"DEF",".exp":"EXP",".natvis":"NATVIS",".pdb":"PDB",".dll":"DLL",".map":"MAP",".rsp":"RSP",".res":"RES"}

def rsp_lexical_shape(value):
    # Mirror only the existing strict path-literal predicates as a diagnostic
    # projection. No normalization, path access or new parser admission.
    checks=[]
    if not 4<=len(value)<=32760:checks.append("LENGTH")
    if re.fullmatch(r"[A-Za-z]:\\[^\\]+(?:\\[^\\]+)*",value) is None:checks.append("DRIVE_FORM")
    if any(ord(c)<32 or ord(c)==127 or unicodedata.category(c).startswith("C") for c in value):checks.append("CONTROL")
    if any(c in '/"<>|?*' for c in value):checks.append("FORBIDDEN_CHARACTER")
    if ":" in value[2:]:checks.append("EXTRA_COLON")
    if any(p in (".","..") for p in value.split("\\")):checks.append("DOT_SEGMENT")
    if any(p.endswith(("."," ")) and p not in (".","..") for p in value[3:].split("\\")):checks.append("AMBIGUOUS_END")
    if value.upper().startswith("\\\\?\\UNC\\"):shape="EXTENDED_UNC"
    elif value.startswith("\\\\?\\"):shape="EXTENDED_PREFIX"
    elif value.startswith(("\\\\.\\","\\??\\")):shape="DEVICE"
    elif value.startswith("\\\\"):shape="UNC"
    elif re.match(r"^[A-Za-z]:\\",value):shape="DRIVE_ABSOLUTE"
    elif re.match(r"^[A-Za-z]:/",value):shape="FORWARD_SLASH_DRIVE"
    elif re.match(r"^[A-Za-z]:",value):shape="DRIVE_RELATIVE"
    elif value.startswith(("/","-")):shape="OPTION_OR_ABSOLUTE_SLASH"
    elif value.startswith("\\"):shape="ROOT_RELATIVE"
    else:shape="RELATIVE_OR_OTHER"
    if any(p.split(".",1)[0].upper() in {"CON","PRN","AUX","NUL","CLOCK$","CONIN$","CONOUT$"} or re.fullmatch(r"(?:COM|LPT)[1-9¹²³]",p.split(".",1)[0].upper()) for p in value[3:].split("\\")):checks.append("DEVICE_STEM")
    return shape,checks

def rsp_grammar_projection(raw,known):
    # Known is a fixed typed role -> exact string of an already-held fixture
    # input or output. No file is opened or resolved by this projection.
    need(type(known) is dict and set(known)<=RSP_KNOWN_ROLES and all(type(v) is str and 4<=len(v)<=32760 for v in known.values()) and len({v.casefold() for v in known.values()})==len(known),"EXACT_TYPED_RSP_PROJECTION")
    base={"authority":False,"encoding":"NOT_DECODED","rowCount":0,"rows":[],"truncated":False,"status":"DECODE_REFUSED"}
    if type(raw) is not bytes or not 0<len(raw)<=CAPS["rsp"]:return base
    try:
        if raw.startswith(b"\xff\xfe"):encoding="UTF16_LE_BOM";value=raw[2:].decode("utf-16-le","strict")
        elif raw.startswith(b"\xef\xbb\xbf"):encoding="UTF8_BOM";value=raw[3:].decode("utf-8","strict")
        else:encoding="ASCII";value=raw.decode("ascii","strict")
    except UnicodeError:return base
    base["encoding"]=encoding
    lines=value.replace("\r\n","\n").split("\n")
    if lines and lines[-1]=="":lines.pop()
    base.update(rowCount=len(lines),truncated=len(lines)>RSP_PROJECTION_ROWS,status="LEXICAL_ROWS_OBSERVED")
    for i,line in enumerate(lines[:RSP_PROJECTION_ROWS]):
        quoted=len(line)>=2 and line.startswith('"') and line.endswith('"')
        quote="PAIRED" if quoted and '"' not in line[1:-1] else "PAIRED_WITH_INTERNAL_QUOTE" if quoted else "INCOMPLETE_OR_NONE"
        raw_token=line[1:-1] if quoted else line
        raw_shape,raw_checks=rsp_lexical_shape(raw_token)
        operand=raw_token
        option="NONE"
        for prefix in RSP_OPTION_ROLES:
            if operand.upper().startswith(prefix):
                option=prefix[1:-1];operand=operand[len(prefix):];break
            if operand.upper().startswith("-"+prefix[1:]):
                option=prefix[1:-1]+"_DASH";operand=operand[len(prefix):];break
        if option=="NONE" and operand.startswith(("/","-")):option="OTHER"
        shape,checks=rsp_lexical_shape(operand)
        role="OTHER";match="NONE"
        for key,exact in known.items():
            if operand==exact:role,match=key,"EXACT_LEXICAL";break
            if operand.casefold()==exact.casefold():role,match=key,"CASE_ONLY_LEXICAL";break
            if operand=="\\\\?\\"+exact:role,match=key,"EXTENDED_PREFIX_LEXICAL";break
            if operand==exact.replace("\\","/"):role,match=key,"FORWARD_SLASH_LEXICAL";break
            if operand=='"'+exact+'"':role,match=key,"QUOTED_OPERAND_LEXICAL";break
            if operand==exact.rsplit("\\",1)[-1]:role,match=key,"BASENAME_ONLY_NOT_IDENTITY";break
            if operand==".\\"+exact.rsplit("\\",1)[-1]:role,match=key,"DOT_LEAF_NOT_IDENTITY";break
        suffix=next((label for tail,label in RSP_SUFFIX_ROLES.items() if operand.casefold().endswith(tail)),"OTHER")
        base["rows"].append({"index":i,"quoteShape":quote,"optionRole":option,"rawTokenShape":raw_shape,"rawTokenFailedChecks":raw_checks,"pathShape":shape,"failedChecks":checks,"knownRole":role,"knownMatch":match,"suffixRole":suffix,"characterCount":min(len(operand),32761)})
    return base

def verify_payloads(files,D,R,Fmt,obj,definition,diagnostic,known):
    output_checkpoint(diagnostic,"IMPLIB_ARCHIVE")
    need(files["implib"].startswith(b"!<arch>\n"),"EXACT_IMPLIB_ARCHIVE")
    output_checkpoint(diagnostic,"EXP_COFF")
    need(len(files["exp"])>=20 and files["exp"][:2]==b"d\x86","EXACT_EXP_COFF")
    output_checkpoint(diagnostic,"PE_CODEVIEW");pe,_=D["pe_identity"](files["dll"])
    output_checkpoint(diagnostic,"PDB_MSF_INFO");pdb=D["pdb_identity"](files["pdb"])
    output_checkpoint(diagnostic,"PDB_IDENTITY_MATCH");need(pe==pdb,"PDB_CODEVIEW_MISMATCH")
    output_checkpoint(diagnostic,"DLL_EXPORT_MAP");verify_dll_map(files["dll"],files["map"],Fmt)
    output_checkpoint(diagnostic,"RSP_PARSE")
    diagnostic["rspGrammarProjection"]=rsp_grammar_projection(files["rsp"],known)
    rows=typed_debug_rsp(files["rsp"],R,known)
    output_checkpoint(diagnostic,"RECOVERED_ORDER")
    roles=[r["role"] for r in rows];need(roles==[r for r,_,_ in TYPED_INPUTS],"EXACT_TYPED_RSP_OPERAND_ORDER")
    diagnostic.update(responseInputCount=len(roles),responseRoles=roles,responseRolesTruncated=False)
    return rows

def callback_cleanup_projection(mismatch):
    if mismatch.get("outputCallbackFailure") is not True:return None
    cleanup=mismatch.get("cleanup")
    return cleanup if cleanup in ("OWNED_FAILURE_TERMINATION_AND_DRAIN_VERIFIED","OWNED_FAILURE_CLEANUP_UNVERIFIED") else "OWNED_FAILURE_CLEANUP_UNVERIFIED"

def run_fixture(O,env,*,capture_owned):
    M=O["load_exact"](MANAGED_SOURCE,O["MANAGED_PROBE_SOURCE_SHA"])
    material,P,prior,ident=require(O,M,env)
    need(callable(capture_owned),"EXACT_INTERNAL_FIXTURE_CAPTURE")
    F,T,W,H=M["source_deps"](O);api=F["api_scope"]();D=O["load_exact"](IDENTITY_SOURCE,IDENTITY_SHA);R=O["load_exact"](RSP_SOURCE,RSP_SHA)
    work=M["create_work"](F,env,ident);run_env=dict(env);Fmt=O["load_exact"](M["FORMAT_SOURCE"],M["FORMAT_SHA256"])
    need(all(k.upper() not in ("LINK","_LINK_","CL","_CL_") for k in run_env),"NO_AMBIENT_LINK_OPTIONS")
    first=work/"first";second=work/"second";first.mkdir();second.mkdir()
    obj=work/"fixture_entry.obj";definition=work/"fixture.def";argument=work/"second-link-arguments.rsp"
    for path,raw in ((obj,M["fixture_object"]()),(definition,DEF)):
        with path.open("xb") as out:out.write(raw)
    row={"schema":1,"scope":"EXACT_TINY_DEBUG_PDB_TWO_LINK_OBSERVATION_ONLY",**ident,"status":"NONPASS","stage":"HELD_TOOLCHAIN","profileReceiptSha256":RECEIPT_SHA,"priorFixtureNonpassSha256":PRIOR_NONPASS_SHA,"priorRspNonpassSha256":PRIOR_RSP_NONPASS_SHA,"priorGrammarNonpassSha256":PRIOR_GRAMMAR_NONPASS_SHA,**dict.fromkeys(M["NEGATIVE"],False),"productReplayQualified":False,"publicationAllowed":False,"actualFixtureComplete":False}
    mismatch={};phase="FIRST_JOB";diagnostic={}
    try:
        with ExitStack() as stack:
            # Hold both distinct relocation roots against rename/delete.
            stack.enter_context(F["held_identity"](api,first,True));stack.enter_context(F["held_identity"](api,second,True))
            # Exact VS18 + config/locator, all held through both link lifetimes.
            trace=P["empty_locator_evidence"]();root=P["selected_msvc_root"](F,run_env,work,stack,api,trace)
            linker=F["canonical"](root/"bin"/"Hostx64"/"x64"/"link.exe")
            stack.enter_context(F["held_parents"](api,[linker]))
            current_images,helds=M["hold_images"](F,W,H,api,stack,linker,material)
            row["currentToolchain"]={"vsRole":trace["vsRole"],"locatorSha256":trace["locatorSha256"],"configSha256":trace["configSha256"],"toolsetVersion":material["toolsetVersion"],"images":current_images}
            console=material["systemConsole"]
            cp,ci,cs=stack.enter_context(M["held_system_console"](F,W,H,api,console))
            need(ci==console["heldIdentitySha256"] and cs["subjectMode"]=="catalog" and sha(canonical(cs))==console["signatureSha256"],"EXACT_SIGNED_CONSOLE")
            helds["conhost.exe"]=(cp,ci,{k:console[k] for k in ("bytes","sha256","signatureSha256")})
            rustc=F["canonical"](Path(run_env["RUSTC"]))
            need(rustc.name=="rustc.exe","EXACT_RUSTC_ROLE")
            stack.enter_context(F["held_parents"](api,[rustc]))
            stack.enter_context(F["held_identity"](api,rustc,limit=64<<20))
            version=subprocess.check_output([str(rustc),"-vV"],timeout=20,stderr=subprocess.DEVNULL)
            need(b"commit-hash: 58cf8f9c35b355199727627d07ae34a4e2846d67" in version.splitlines(),"EXACT_RUSTC_VERSION")
            root_out=subprocess.check_output([str(rustc),"--print","sysroot"],timeout=20,stderr=subprocess.DEVNULL).decode("utf-8").strip()
            sysroot=F["canonical"](rustc.parent.parent);need(root_out==str(sysroot),"EXACT_RUST_SYSROOT")
            natvis=[F["canonical"](sysroot/"lib"/"rustlib"/"etc"/name) for name in NATVIS]
            stack.enter_context(F["held_parents"](api,[obj,definition,*natvis]))
            # Keep physical input files and exact debugger files separate.
            inputs={};debuggers={}
            def hold(path,expected,cap):
                h=stack.enter_context(F["held_identity"](api,path,limit=cap))
                need(str(h["path"])==str(path) and h["meta"]==expected and h["meta"]==meta(b"".join(h["chunks"]())),"EXACT_HELD_INPUT")
                return h
            for key,path,raw in (("object",obj,M["fixture_object"]()),("def",definition,DEF)):
                inputs[key]=hold(path,meta(raw),256<<10)
            for path,expected in zip(natvis,prior["natvisHeld"]):
                debuggers[path.name]=hold(path,{k:expected[k] for k in ("bytes","sha256")},256<<10)
            held_obj=inputs["object"]["path"];held_definition=inputs["def"]["path"];held_natvis=[debuggers[n]["path"] for n in NATVIS]
            need(str(held_obj)==str(obj) and str(held_definition)==str(definition) and list(map(str,held_natvis))==list(map(str,natvis)),"EXACT_HELD_TYPED_OPERAND_PATHS")
            def check_inputs():
                for h in [*inputs.values(),*debuggers.values()]:
                    need(h["meta"]==meta(b"".join(h["chunks"]())),"HELD_INPUT_CHANGED")
            def signature():
                with ExitStack() as stk:
                    _,fresh=M["hold_images"](F,W,H,api,stk,linker,material)
                    need(fresh["vctip.exe"]==helds["vctip.exe"],"EXACT_AUXILIARY_RECHECK")
                    return fresh["vctip.exe"]
            outputs={};jobs={};raws={}
            def verify(directory,key):
                for field in ("observedHeldByteDigests","outputReason","presentOutputRoles","unknownOutputCount","responseInputCount","responseRoles","responseRolesTruncated","rspGrammarProjection"):
                    diagnostic.pop(field,None)
                output_checkpoint(diagnostic,"CHECK_INPUTS");check_inputs()
                files=collect_outputs(directory,key,outputs,F,api,stack,diagnostic)
                known=known_rsp_roles(held_obj,held_definition,held_natvis,directory)
                verify_payloads(files,D,R,Fmt,obj,definition,diagnostic,known)
                output_checkpoint(diagnostic,"HELD_OUTPUT_STABILITY")
                if key in raws:need(raws[key]==files,"EXACT_HELD_OUTPUT_CHANGED")
                raws[key]=files;output_checkpoint(diagnostic,"COMPLETE")
                return {role:meta(data) for role,data in files.items()}
            def launch(key,directory,argv):
                nonlocal mismatch,phase,diagnostic
                need(not list(directory.iterdir()),"EXACT_FRESH_OUTPUT_DIRECTORY")
                mismatch={};diagnostic={};phase=key.upper()+"_JOB";row["stage"]=phase
                deadline=time.monotonic()+material["maxSeconds"]
                def checked_callback():
                    try:return verify(directory,key)
                    except (OSError,ValueError,RuntimeError,KeyError,TypeError,struct.error) as problem:
                        diagnostic["outputReason"]=output_reason(problem)
                        mismatch["outputCallbackFailure"]=True
                        raise
                result,out,err,members=capture_owned(material,run_env,argv,work,helds,api,T,linker,deadline,mismatch=mismatch,fixture_output=checked_callback,fixture_signature=signature)
                codes=sorted(set(re.findall(rb"(?<![A-Z0-9])LNK[0-9]{4}(?![0-9])",out+err)))
                diagnostic["linkerCodes"]=[c.decode("ascii") for c in codes[:16]];diagnostic["linkerCodesTruncated"]=len(codes)>16
                need(result["rootExitCode"]==0 and result["allLifetimeMembersObserved"] is result["stdoutEof"] is result["stderrEof"] is True and not err,"EXACT_FIXTURE_LIFETIME")
                if result["controlledAuxiliaryDrain"]:scope=controlled_scope(O,M,result,members,material,console)
                else:
                    need(result["naturalDrain"] is True and result["forcedTermination"] is result["controlledAuxiliaryDrain"] is False and result["jobActive"]==0 and result["assignedBeforeResume"] is True,"EXACT_DEBUG_NATURAL_LIFETIME")
                    scope=M["natural_member_scope"](result,members,material["imagePins"],console)
                row["stage"]=key.upper()+"_OUTPUTS";final=verify(directory,key)
                if result["controlledAuxiliaryDrain"]:need(final==result["controlledAuxiliaryProof"]["postOutput"],"CONTROLLED_OUTPUTS_CHANGED")
                jobs[key]={"memberScope":scope,"job":result,"members":members,"outputs":final}
            argv1=args_for(first,obj,definition,natvis)
            launch("first",first,argv1)
            row["stage"]="REPLAY_ARGUMENTS"
            argv2=replay_arguments(argv1,second,raws["first"]["rsp"],R,held_obj,held_definition,held_natvis)
            replay=response_bytes(argv2)
            with argument.open("xb") as out:out.write(replay)
            arg=hold(argument,meta(replay),256<<10)
            S=O["load_exact"]("windows-0111-product-fullpath-seam.py",O["SEAM_SHA"])
            need(S["response_parser"]()(replay)==argv2,"EXACT_UTF16_RESPONSE_ROUNDTRIP")
            launch("second",second,["@"+str(argument)])
            row["stage"]="FINAL_HELD_CHECK"
            recovered1=typed_debug_rsp(raws["first"]["rsp"],R,known_rsp_roles(held_obj,held_definition,held_natvis,first))
            recovered2=typed_debug_rsp(raws["second"]["rsp"],R,known_rsp_roles(held_obj,held_definition,held_natvis,second))
            need(arg["meta"]==meta(b"".join(arg["chunks"]())) and recovered1==recovered2,"EXACT_REPLAY_RECOVERED_ORDER")
            recovered_roles=[r["role"] for r in recovered1]
            need(verify(first,"first")==jobs["first"]["outputs"] and verify(second,"second")==jobs["second"]["outputs"],"EXACT_FINAL_HELD_OUTPUTS")
            observation=D["compare_pairs"](raws["first"]["dll"],raws["first"]["pdb"],raws["second"]["dll"],raws["second"]["pdb"])
            row.update(stage="OWNED_CLOSE",jobs=jobs,observation=observation,argumentResponse=arg["meta"],recoveredRoles=recovered_roles,recoveredDebuggerRoles=recovered_roles[:4],recoveredDirectRoles=recovered_roles[4:],debuggerInputs={k:{**v["meta"],"heldIdentitySha256":sha(canonical(list(v["identity"])))} for k,v in debuggers.items()},fixtureInputs={k:{**v["meta"],"heldIdentitySha256":sha(canonical(list(v["identity"])))} for k,v in inputs.items()})
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,struct.error,subprocess.SubprocessError) as error:
        for k in ("jobs","observation","argumentResponse","recoveredRoles","recoveredDebuggerRoles","recoveredDirectRoles","debuggerInputs","fixtureInputs"):row.pop(k,None)
        row.update(status="NONPASS",actualFixtureComplete=False,failureClass=M["failure_class"](error) if str(error) not in ("EXACT_OUTPUT_CLOSURE","EXACT_FIXTURE_RECOVERED_INPUTS","PDB_CODEVIEW_MISMATCH","EXACT_DEBUG_CONTROLLED_CLOSURE","EXACT_HELD_OUTPUT_CHANGED") else str(error))
        if diagnostic:
            if "outputCheckpoint" in diagnostic and "outputReason" not in diagnostic:diagnostic["outputReason"]=output_reason(error)
            row["diagnostic"]=diagnostic
        cleanup=callback_cleanup_projection(mismatch)
        if cleanup is not None:row["outputCallbackFailureCleanup"]=cleanup
        if mismatch and "member" in mismatch:
            try:row["heldMemberMismatch"]=M["mismatch_receipt"](O,mismatch,error)
            except (ValueError,KeyError,TypeError):pass
        M["publish"](O,work,row,env);raise ValueError("tiny debug PDB fixture NONPASS") from None
    row.update(stage=None,status="ACTUAL_TINY_DEBUG_PDB_OBSERVATION_REVIEW_REQUIRED",actualFixtureComplete=True)
    M["publish"](O,work,row,env)
    return row
