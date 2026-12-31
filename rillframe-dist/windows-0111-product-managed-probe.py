"""DORMANT proposal: exact read-only image metadata, then separate tiny natural Job.
No Rust/Cargo/product inputs/native load/rights/release. Source-only until independent pins.
"""
import ctypes as C,hashlib,json,os,re,runpy,struct,time,subprocess
from contextlib import ExitStack,contextmanager
from pathlib import Path
HERE=Path(__file__).resolve().parent
MODE="RF_PRODUCT_MANAGED_LINK_PROBE_0111"
METADATA_MATERIAL={'schema': 1, 'scope': 'EXACT_SYSTEM32_CONHOST_METADATA_ONLY', 'gitExecutable': {'bytes': 5374808, 'role': 'ucrt64/bin/git.exe', 'sha256': 'e7a4965b06aa75ac8f1ed6799e19567c30a268e4f12412e748d162c04414d0f0', 'signatureSha256': '5b8b2da088c9900b3dc9699bf33dc5c611ad11774b1489936811c96bc7463198'}, 'conhost': {'role': 'SYSTEM32_CONHOST', 'bytes': 1015808, 'sha256': 'baba49309239d69742d8c7508d21ae2141761b4c194049e42b31c27259b5eb6b'}, 'priorRoleReceiptSha256': '9106b80ce4cdd4d5540021e178430ad459f3b0f73b2bccd0d955c6d1492e1ed3', 'mismatchReceiptSha256': '9940c34b5bc27e30be682f945780f8fdfdf84d5a4444b86bd74e3cb6459635d9', 'priorRoleRunId': 52885954049, 'mismatchRunId': 52980101423}
METADATA_POLICY_SHA256='7be94c92f1169381394302d0941182a2ca517a0b81cc0a563028427f77505ec7'
FIXTURE_MATERIAL={'basisSha256': '3a1e69b9567fb506d14d31c1fe9eb2f141b097653871de2a482c1c5d828c44e9', 'evidenceBasis': 'EXACT_ADMITTED_NATIVE_LINK_PIN_AND_ACTUAL_TINY_VCTIP', 'fixtureObjectSha256': '66cbb06c7abc1c3044f585205437ebf19220227e1e4be8a4fb3d2d5ad4da9b72', 'gitExecutable': {'bytes': 5374808, 'role': 'ucrt64/bin/git.exe', 'sha256': 'e7a4965b06aa75ac8f1ed6799e19567c30a268e4f12412e748d162c04414d0f0', 'signatureSha256': '5b8b2da088c9900b3dc9699bf33dc5c611ad11774b1489936811c96bc7463198'}, 'historicalTinySha256': '6e01f7828774fde461a1aa62b6d053e4b15a71ff807d09084a4d5bfba9f88a09', 'imagePins': {'link.exe': {'bytes': 3592544, 'sha256': '5aaf9365fabd86eb2a7f3fccd85c835e1453c462a93d44270058ba583414c276', 'signatureSha256': 'bbcdb87d89ee70d405a1d27651f4e37ee3429412e65423d585d048d4e071a09c'}, 'vctip.exe': {'bytes': 521696, 'sha256': '726bdba9ae9c4de7a1085825bed6bdb6daee5d41e117059d634cecd5da0839db', 'signatureSha256': '6924ceb7bf428a0c0a6eb018c13f5e6010ecbfa72fa59deb9a5d7ebf9c6ac895'}}, 'linker': {'bytes': 3592544, 'sha256': '5aaf9365fabd86eb2a7f3fccd85c835e1453c462a93d44270058ba583414c276', 'version': '14.52.37032.0'}, 'maxMembers': 3, 'maxSeconds': 90, 'schema': 1, 'scope': 'EXACT_NATURAL_TINY_MANAGED_JOB_ONLY', 'toolsetVersion': '14.52.37025', 'systemConsole': {'bytes': 1015808, 'heldIdentitySha256': '6b182e17a4bec5e7e720ee76dbca22993a7cdcbadda07537b15f47ac7d2e0840', 'role': 'SYSTEM32_CONHOST', 'sha256': 'baba49309239d69742d8c7508d21ae2141761b4c194049e42b31c27259b5eb6b', 'signatureSha256': 'f818f7740f0c7e55147147091a3f27318e8deeac898410a68f75b1b384f3cf58', 'metadataReceiptSha256': '0edd9797f21386f78e64e369023853b2a7ea08c2e7a3ceb4fc841abf227a9ba7', 'metadataRunId': 52982183757}, 'controlledDeadlineSha256': 'f3b5c3e2c070bc7b6f755a8b9ca44147f5c71550af8d3d42e3d48c9d2356456b'}
CONTROLLED_DEADLINE_RECEIPT="windows-0111-product-managed-deadline-52986315059.json"
CONTROLLED_DEADLINE_SHA256="f3b5c3e2c070bc7b6f755a8b9ca44147f5c71550af8d3d42e3d48c9d2356456b"
# Microsoft BuildXL identifies VCTIP as a surviving telemetry uploader and excludes meaningful-output writers: https://github.com/microsoft/BuildXL/blob/831a2470a80cf7cd5c5d229d4de6e5c9dec922e5/Public/Sdk/Experimental/Msvc/VisualCpp/visualCpp.dsc
FIXTURE_POLICY_SHA256='1a7107844f76f4cb562637788d4a85f1144658b6b969bf1778968690908a729f'
METADATA_RECEIPT_FILE="windows-0111-product-managed-image-actual.json"
CONHOST_PRIOR="windows-0111-locale-loader-actual-pass-52885954049.json"
CONHOST_MISMATCH="windows-0111-product-managed-conhost-actual-52980101423.json"
CONHOST_SIGNED="windows-0111-system32-conhost-signed-metadata-52982183757.json"
OWNER="windows-0111-product-owned-link.py"
CALLER="windows-0111-standard-user-native-caller.py"
CALLER_SOURCE_SHA256="5a143f7d4a2160ae20d9a93de28faf92dc88570b31768092b75ad2907905145e"
TINY="windows-0111-tiny-fullpath-actual-pass-52907964478.json"
TINY_SHA256="6e01f7828774fde461a1aa62b6d053e4b15a71ff807d09084a4d5bfba9f88a09"
FORMAT_SOURCE="windows-0111-link-format-fixture.py"
NATIVE_POLICY_FILE="windows-0111-standard-user-native-policy.json"
NATIVE_POLICY_SHA256="3a1e69b9567fb506d14d31c1fe9eb2f141b097653871de2a482c1c5d828c44e9"
HISTORICAL_BASIS="EXACT_ADMITTED_NATIVE_LINK_PIN_AND_ACTUAL_TINY_VCTIP"
FRESH_BASIS="EXACT_SEPARATELY_REVIEWED_CURRENT_IMAGE_METADATA"
# Freeze the existing exact verifier source; generated object itself is pure data.
FORMAT_SHA256="0df7b4deedb04d6f21285f524c6337ac24f059676d439feaaed8494c3b68e5fd"
NEGATIVE=("cargoInvoked","productInputsUsed","candidateLoaded","actualProductProofVerified","rightsApproved","releaseAuthorized")
def need(ok,why):
    if not ok:raise ValueError(why)
def canonical(row):return json.dumps(row,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")+b"\n"
def sha(raw):return hashlib.sha256(raw).hexdigest()
def digest(x):return type(x) is str and re.fullmatch("[0-9a-f]{64}",x) is not None
def exact(x,keys):return type(x) is dict and set(x)==set(keys.split())
def meta(raw):return {"bytes":len(raw),"sha256":sha(raw)}
def fixture_object():
    # Minimal AMD64 COFF, one backed .text and one public function. Not executable
    # by itself. The linker emits a no-entry fixture DLL which is never loaded.
    code=b"\xc3"+b"\xcc"*15
    name=b"rf_fixture_entry\0"
    header=struct.pack("<HHIIIHH",0x8664,1,0,60+len(code),1,0,0)
    section=struct.pack("<8sIIIIIIHHI",b".text",0,0,len(code),60,0,0,0,0,0x60500020)
    symbol=struct.pack("<II IhHBB".replace(" ",""),0,4,0,1,0x20,2,0)
    return header+section+code+symbol+struct.pack("<I",4+len(name))+name
def tiny_reference():
    raw=(HERE/TINY).read_bytes();need(sha(raw)==TINY_SHA256,"exact historical tiny metadata")
    row=json.loads(raw);o=row["observations"];l=o["toolchain"]["tools"]["link.exe"];v=o["residualToolCandidate"]
    need(row["runId"]==52907964478 and v["basename"]=="vctip.exe" and o["commands"]["link"]["controlledAuxiliaryDrain"] is True and o["commands"]["link"]["jobObservation"]["allLifetimeMembersObserved"] is not True,"historical tiny not natural product proof")
    return {"toolsetVersion":o["toolchain"]["toolsetVersion"],"locatorSha256":o["toolchain"]["locatorSha256"],"toolsetConfigSha256":o["toolchain"]["toolsetConfigSha256"],"linker":{"bytes":l["size"],"sha256":l["sha256"],"version":l["version"]},"vctip":{"bytes":v["size"],"sha256":v["sha256"],"signatureSha256":v["signatureSha256"]}}
def historical_image_pins():
    hist=tiny_reference();raw=(HERE/NATIVE_POLICY_FILE).read_bytes()
    need(sha(raw)==NATIVE_POLICY_SHA256,"exact already-admitted native link policy bytes")
    native=json.loads(raw);link=native["tools"]["link.exe"]
    need(link["scope"]=="OUTER_BUILD_ONLY" and link["size"]==hist["linker"]["bytes"] and link["sha256"]==hist["linker"]["sha256"] and digest(link["signatureSha256"]),"same actual previously reviewed linker role")
    return {"link.exe":{"bytes":link["size"],"sha256":link["sha256"],"signatureSha256":link["signatureSha256"]},"vctip.exe":hist["vctip"]}
def validate_prior_metadata(raw,material,current_run):
    need(type(raw) is bytes and 0<len(raw)<=256<<10 and sha(raw)==material["basisSha256"],"exact reviewed metadata receipt bytes")
    row=json.loads(raw);need(raw==canonical(row) and exact(row,"schema scope recipeHead recipeTree runId runAttempt status images toolsetVersion linker matchesHistorical toolsetLocatorExecuted linkerExecuted "+" ".join(NEGATIVE)),"exact metadata receipt shape")
    need(row["schema"]==1 and row["scope"]=="EXACT_LINK_VCTIP_IMAGE_METADATA_ONLY" and row["status"]=="OBSERVED_REVIEW_REQUIRED" and type(row["runId"]) is int and 0<row["runId"]!=current_run and row["runAttempt"]==1 and all(type(row[k]) is str and re.fullmatch("[0-9a-f]{40}",row[k]) for k in ("recipeHead","recipeTree")),"distinct actual reviewed metadata identity")
    need(type(row["matchesHistorical"]) is bool and row["toolsetLocatorExecuted"] is True and row["linkerExecuted"] is False and all(row[k] is False for k in NEGATIVE) and row["images"]==material["imagePins"] and row["toolsetVersion"]==material["toolsetVersion"] and row["linker"]==material["linker"],"actual prior reviewed image metadata not authority")
    return row
def conhost_evidence(material):
    need(exact(material,"schema scope gitExecutable conhost priorRoleReceiptSha256 mismatchReceiptSha256 priorRoleRunId mismatchRunId")
         and material["schema"]==1 and material["scope"]=="EXACT_SYSTEM32_CONHOST_METADATA_ONLY","exact System32 metadata scope")
    prior_raw=(HERE/CONHOST_PRIOR).read_bytes();mismatch_raw=(HERE/CONHOST_MISMATCH).read_bytes()
    need(sha(prior_raw)==material["priorRoleReceiptSha256"] and sha(mismatch_raw)==material["mismatchReceiptSha256"],"exact historical conhost receipts")
    prior=json.loads(prior_raw);old=json.loads(mismatch_raw)
    need(canonical(prior)==prior_raw and canonical(old)==mismatch_raw,"canonical prior conhost receipts")
    owned=prior["owned"];job=owned["memberDiagnostic"]
    need(owned["runId"]==material["priorRoleRunId"]==52885954049 and job["coverageComplete"] is True and job["active"]==0 and job["total"]==2 and job["authority"] is False and job["reasons"]==[]
         and all(owned[k] is False for k in ("candidateLoaded","cargoInvoked","nativeLoadAuthorized","releaseAuthorized")),"prior ordinary System32 role observation only")
    members=[x for x in job["members"] if x["role"]=="SYSTEM32_CONHOST"];need(len(members)==1,"exact prior conhost role")
    known=members[0];need(known["newObserved"] is known["ownerTokenMatched"] is True and known["adminEnabled"] is known["restricted"] is False and known["exitCode"]==0,"prior observed exact console helper")
    got=old["heldMemberMismatch"];member=got["member"]
    need(old["runId"]==material["mismatchRunId"]==52980101423 and old["runAttempt"]==1 and old["recipeHead"]=="917bc51e844be5f77b25281caac52b444158241a" and old["recipeTree"]=="dab38c1c21a218748e7ab3216c51185f41cb6a87"
         and old["status"]=="NONPASS" and old["failureClass"]=="UNKNOWN_MEMBER_IMAGE" and old["actualNaturalComplete"] is False and all(old[k] is False for k in NEGATIVE)
         and got["cleanup"]=="OWNED_FAILURE_TERMINATION_AND_DRAIN_VERIFIED" and got["naturalComplete"] is got["imageAdmissionAuthorized"] is False
         and member["role"]=="OTHER_OWNED_IMAGE" and member["publicBasename"]=="conhost.exe" and all(b is False for b in member["checks"].values()),"exact rejected current console observation only")
    pin=material["conhost"]
    need(pin=={"role":"SYSTEM32_CONHOST","bytes":known["size"],"sha256":known["executableSha256"]} and pin["bytes"]==member["size"]==1015808 and pin["sha256"]==member["imageSha256"]=="baba49309239d69742d8c7508d21ae2141761b4c194049e42b31c27259b5eb6b","same exact prior/current console bytes")
    return pin
def signed_console_evidence(O,material):
    pin=material["systemConsole"];raw=(HERE/CONHOST_SIGNED).read_bytes()
    need(exact(pin,"role bytes sha256 heldIdentitySha256 signatureSha256 metadataReceiptSha256 metadataRunId") and sha(raw)==pin["metadataReceiptSha256"],"exact actual signed console receipt")
    row=json.loads(raw);need(canonical(row)==raw and row["scope"]=="EXACT_SYSTEM32_CONHOST_METADATA_ONLY" and row["schema"]==1
         and row["runId"]==pin["metadataRunId"]==52982183757 and row["runAttempt"]==1 and row["recipeHead"]=="e77624ca6f28f97a7f20b896adc99f810c17ec3f" and row["recipeTree"]=="a84e4dc23939a0a56dd1cb4d2c76784ae2bf0eb8"
         and row["status"]=="OBSERVED_REVIEW_REQUIRED" and row["stage"] is None
         and row["systemRoleVerified"] is row["nativeBackingVerified"] is row["heldCloseVerified"] is True
         and all(row[k] is False for k in (*NEGATIVE,"consoleExecuted","jobCreated","linkerExecuted","imageAdmissionAuthorized")),"signed console metadata only, no prior authority")
    known=conhost_evidence(METADATA_MATERIAL)
    need(row["priorRoleReceiptSha256"]==METADATA_MATERIAL["priorRoleReceiptSha256"] and row["mismatchReceiptSha256"]==METADATA_MATERIAL["mismatchReceiptSha256"]
         and row["image"]=={**known,"heldIdentitySha256":pin["heldIdentitySha256"]}=={k:pin[k] for k in ("role","bytes","sha256","heldIdentitySha256")}
         and digest(pin["heldIdentitySha256"]),"exact actual held System32 console identity")
    rejected=json.loads((HERE/CONHOST_MISMATCH).read_bytes())["heldMemberMismatch"]["member"]
    need(rejected["heldIdentitySha256"]==pin["heldIdentitySha256"],"same actual rejected held console identity")
    H=O["load_exact"]("windows-0111-native-host-preflight.py",O["DEPENDENCIES"]["windows-0111-native-host-preflight.py"])
    sig=row["signature"];need(sig["subjectMode"]=="catalog" and valid_console_signature(sig,H)
         and sha(canonical(sig))==row["signatureSha256"]==pin["signatureSha256"],"exact reviewed catalog console signature")
    return pin
def require_controlled_deadline(material,current_run):
    raw=(HERE/CONTROLLED_DEADLINE_RECEIPT).read_bytes();row=json.loads(raw)
    need(sha(raw)==material["controlledDeadlineSha256"]==CONTROLLED_DEADLINE_SHA256 and canonical(row)==raw and row["runId"]==52986315059!=current_run and row["runAttempt"]==1
         and row["recipeHead"]=="7d426a972bbfea99c37da65974e2cb5a7a9611f6" and row["recipeTree"]=="1e225975b3349f9581d22410986d1119a7552097"
         and row["status"]=="NONPASS" and row["failureClass"]=="NATURAL_DRAIN_DEADLINE" and all(row[k] is False for k in (*NEGATIVE,"actualNaturalComplete","failedOwnedCleanupAuthority")),"exact historical auxiliary-only deadline evidence")
    diag=row["deadlineDiagnostic"];snap=diag["preCleanup"];roles=snap["roles"]
    need(diag["cleanup"]=="OWNED_FAILURE_TERMINATION_AND_DRAIN_VERIFIED" and diag["naturalComplete"] is diag["imageAdmissionAuthorized"] is False
         and snap["accounting"]=={"total":3,"active":1} and snap["eventLedger"]=={"eventCount":5,"exitCount":2,"lastDrainComplete":True,"newCount":3,"unrecognizedExitCount":0,"unrecognizedNewCount":0,"zeroObserved":False}
         and all(roles[k]=={"observed":True,"newObserved":True,"exitObserved":True,"waitState":"EXITED","exitCode":0} for k in ("ROOT","SYSTEM32_CONHOST"))
         and roles["TOOLSET_SIBLING"]=={"observed":True,"newObserved":True,"exitObserved":False,"waitState":"ACTIVE","exitCode":None}
         and snap["stdout"]["eof"] is snap["stderr"]["eof"] is True and snap["stderr"]["bytes"]==0
         and all(v["state"]=="NONEMPTY" for v in snap["outputs"].values()),"exact sole auxiliary historical observation")
    return True

def require(O,env,role):
    material,pin=(METADATA_MATERIAL,METADATA_POLICY_SHA256) if role=="metadata" else (FIXTURE_MATERIAL,FIXTURE_POLICY_SHA256)
    need(role in ("metadata","fixture") and type(material) is dict and pin is not None and sha(canonical(material))==pin,"MANAGED_PROBE_DORMANT")
    console_only=role=="metadata" and material.get("scope")=="EXACT_SYSTEM32_CONHOST_METADATA_ONLY"
    if console_only:conhost_evidence(material)
    else:
        common="schema scope gitExecutable toolsetVersion linker historicalTinySha256"
        keys=common if role=="metadata" else common+" imagePins evidenceBasis basisSha256 fixtureObjectSha256 maxSeconds maxMembers systemConsole controlledDeadlineSha256"
        need(exact(material,keys) and material["schema"]==1 and material["scope"]=="EXACT_READONLY_LINK_IMAGE_METADATA" if role=="metadata" else exact(material,keys) and material["schema"]==1 and material["scope"]=="EXACT_NATURAL_TINY_MANAGED_JOB_ONLY","exact separate managed probe policy")
        need(material["historicalTinySha256"]==TINY_SHA256,"exact tiny source reference")
        hist=tiny_reference();need(material["toolsetVersion"]==hist["toolsetVersion"] and material["linker"]==hist["linker"],"exact prior linker byte identity")
    need(all(env.get(k,"false")=="false" for k in ("RF_PRODUCT_FULLPATH_REPLAY_0111","RF_STANDARD_USER_NATIVE_0111","RF_EXACT_SOURCE_FIRST_LAYOUT_0111","RF_NATIVE_0111","RF_NATIVE_HOST_0111","RF_NATIVE_BASELINE_0111","RF_STANDARD_USER_PREFLIGHT_0111","RF_STANDARD_USER_CPWL_0111","RF_LINK_FORMAT_FIXTURE_0111","RF_COMPOSITE_LAYOUT_PROBE_0111","RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","RF_SOURCE_COMPILE_DIAGNOSTIC_0111")),"separate cheap role")
    need(env.get(MODE)==role and all(env.get(k)==v for k,v in {"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_REF":"refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_WORKFLOW_REF":"blastmann/rillframe-nsh/.github/workflows/rillframe-windows-desktop-release-r2.yml@refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1"}.items()),"exact hosted metadata/fixture role")
    head=env.get("RF_EXPECTED_RECIPE_SHA");tree=env.get("RF_EXPECTED_RECIPE_TREE");run=env.get("GITHUB_RUN_ID")
    need(type(head) is type(tree) is str and re.fullmatch("[0-9a-f]{40}",head) and re.fullmatch("[0-9a-f]{40}",tree) and env.get("GITHUB_SHA")==head and type(run) is str and re.fullmatch("[1-9][0-9]{0,18}",run),"exact independently reviewed probe recipe")
    need(O["APPROVED_PRODUCT_JOB_SHA256"] is None,"product job must stay parked")
    O["exact_host_git_pin"](material["gitExecutable"])
    git=O["exact_git"](HERE.parent,env,material["gitExecutable"])
    need(git("rev-parse","HEAD")==head and git("rev-parse","HEAD^{tree}")==tree,"exact checked-out probe recipe")
    O["immutable_git_object"](git,"commit",head);O["immutable_git_object"](git,"tree",tree)
    tracked=(OWNER,Path(__file__).name,CALLER,FORMAT_SOURCE,TINY,NATIVE_POLICY_FILE,O["HOST_RECEIPT"],"windows-0111-host-git-core-validation.py","windows-0111-host-git-core-observation.py")
    if console_only:tracked+=(CONHOST_PRIOR,CONHOST_MISMATCH)
    if role=="fixture":tracked+=(CONHOST_PRIOR,CONHOST_MISMATCH,CONHOST_SIGNED,CONTROLLED_DEADLINE_RECEIPT)
    for name in tracked:
        path=HERE/name;need(path.read_bytes()==O["immutable_git_object"](git,"blob",git("rev-parse",head+":rillframe-dist/"+name)),"tracked managed probe source bytes")
    if role=="fixture":
        pins=material["imagePins"]
        need(type(pins) is dict and set(pins)=={"link.exe","vctip.exe"} and {k:pins["link.exe"][k] for k in ("bytes","sha256")}=={k:material["linker"][k] for k in ("bytes","sha256")} and all(exact(p,"bytes sha256 signatureSha256") and type(p["bytes"]) is int and 0<p["bytes"]<=128<<20 and digest(p["sha256"]) and digest(p["signatureSha256"]) for p in pins.values()),"exact independently reviewed image pins")
        need(digest(material["basisSha256"]) and material["fixtureObjectSha256"]==sha(fixture_object()) and type(material["maxSeconds"]) is int and 1<=material["maxSeconds"]<=90 and type(material["maxMembers"]) is int and material["maxMembers"]==3,"exact independently reviewed tiny limits")
        signed_console_evidence(O,material)
        require_controlled_deadline(material,int(run))
        if material["evidenceBasis"]==HISTORICAL_BASIS:
            need(material["basisSha256"]==NATIVE_POLICY_SHA256 and pins==historical_image_pins(),"exact already-admitted signed linker and actual historical signed VCTIP")
        else:
            need(material["evidenceBasis"]==FRESH_BASIS,"explicit reviewed metadata basis")
            prior=(HERE/METADATA_RECEIPT_FILE).read_bytes()
            need(prior==O["immutable_git_object"](git,"blob",git("rev-parse",head+":rillframe-dist/"+METADATA_RECEIPT_FILE)),"exact tracked actual metadata receipt")
            validate_prior_metadata(prior,material,int(run))
    return material,{"recipeHead":head,"recipeTree":tree,"runId":int(run),"runAttempt":1}
def source_deps(O):
    load=O["load_exact"];pins=O["DEPENDENCIES"]
    return (load("windows-0111-final-link-proof.py",pins["windows-0111-final-link-proof.py"]),
            load("windows-0111-owned-fixture-capture.py",pins["windows-0111-owned-fixture-capture.py"]),
            load("windows-0111-held-signature-observation.py",pins["windows-0111-held-signature-observation.py"]),
            load("windows-0111-native-host-preflight.py",pins["windows-0111-native-host-preflight.py"]))
def locate_linker(F,api,env,material):
    # Same exact read-only vswhere command/config as prior tiny producer.
    # Hosted workflow has no guaranteed VCToolsInstallDir. Do not rely on it.
    hist=tiny_reference();program=env.get("ProgramFiles(x86)")
    need(type(program) is str and program,"ordinary installed VS locator root")
    locator=F["canonical"](Path(program)/"Microsoft Visual Studio/Installer/vswhere.exe")
    with api.held(locator,False) as h:
        need(h[2]==hist["locatorSha256"],"exact known installed locator bytes")
        output=subprocess.check_output([str(locator),"-latest","-products","*","-requires","Microsoft.VisualStudio.Component.VC.Tools.x86.x64","-property","installationPath"],env=dict(env),timeout=30,stderr=subprocess.DEVNULL)
        need(0<len(output)<=1<<20,"bounded locator output")
        rows=output.decode("utf-8-sig").strip().splitlines();need(len(rows)==1,"exact locator installation role")
        vs=F["canonical"](Path(rows[0]))
    config=F["canonical"](vs/"VC/Auxiliary/Build/Microsoft.VCToolsVersion.default.txt")
    with api.held(config,False) as h:
        need(h[2]==hist["toolsetConfigSha256"] and 0<api.file_identity(h[0],False)[3]<=4096,"exact current toolset config identity")
        raw=config.read_bytes();need(sha(raw)==h[2],"held toolset config changed")
        version=raw.decode("utf-8-sig").strip();need(version==material["toolsetVersion"],"exact known toolset version")
    base=F["canonical"](vs/"VC/Tools/MSVC"/version)
    return F["canonical"](base/"bin"/"Hostx64"/"x64"/"link.exe")
def hold_images(F,W,H,api,stack,linker,material):
    trust=W["APIs"]();rows={};helds={}
    for name in ("link.exe","vctip.exe"):
        path=F["canonical"](linker.parent/name);need(path==linker.parent/name,"exact named image only")
        held=stack.enter_context(api.held(path,False))
        row={"bytes":api.file_identity(held[0],False)[3],"sha256":held[2]};need(type(row["bytes"]) is int and 0<row["bytes"]<=128<<20 and digest(row["sha256"]),"bounded exact held current image bytes")
        info=W["FILE_INFO"](C.sizeof(W["FILE_INFO"]),str(path),held[0],None)
        sig=H["signature_projection"](trust.verify(1,info));need(H["coherent_signature"](sig),"exact held image trust nonpass")
        row["signatureSha256"]=sha(canonical(sig))
        if "imagePins" in material:need(row==material["imagePins"][name],"reviewed actual held image signature drift")
        rows[name]=row;helds[name]=(path,held[1],row)
    return rows,helds
def create_work(F,env,ident):
    p=F["canonical"](Path(env["RUNNER_TEMP"]).resolve(strict=True))/f"nsh-0111-product-managed-probe-{ident['runId']}"
    p.mkdir(exist_ok=False);return F["canonical"](p)
def publish(O,work,row,env):
    raw=canonical(row);need(0<len(raw)<=256<<10 and all(row[k] is False for k in NEGATIVE),"bounded observation-only receipt")
    F=O["load_exact"]("windows-0111-final-link-proof.py",O["DEPENDENCIES"]["windows-0111-final-link-proof.py"])
    C=O["load_exact"](CALLER,CALLER_SOURCE_SHA256)
    runner=F["canonical"](Path(env["RUNNER_TEMP"]).resolve(strict=True))
    need(row["runId"]==int(env["GITHUB_RUN_ID"]) and work==runner/f"nsh-0111-product-managed-probe-{row['runId']}" and F["canonical"](work)==work,"exact managed receipt destination")
    paths=runpy.run_path(str(HERE/"windows-desktop-source-paths.py"));paths["require_no_private_paths"](raw,env)
    # Canonical runner-owned output must be rechecked before the existing
    # reviewed fsync/exact-readback and workflow-output helpers publish readiness.
    out=F["canonical"](Path(env["GITHUB_OUTPUT"]));need(str(out)==env["GITHUB_OUTPUT"]==os.environ.get("GITHUB_OUTPUT") and out.is_relative_to(runner) and out.parent.name=="_runner_file_commands","exact workflow-output path")
    path=F["exact_new_path"](work/"probe.json")
    need(C["save"](path,row)==sha(raw) and path.read_bytes()==raw,"exact managed durable receipt readback")
    C["workflow_output"](runner,{"run_id":row["runId"],"managed_probe_ready":"true","managed_probe_receipt_sha":sha(raw)})
def valid_console_signature(sig,H):
    if not (exact(sig,"status winVerifyTrustStatus subjectMode wholeChainRevocationRequested noUI signer timestamps catalog")
            and sig["status"]=="OBSERVED" and type(sig["winVerifyTrustStatus"]) is int and sig["winVerifyTrustStatus"]==0
            and sig["subjectMode"] in ("embedded","catalog") and sig["wholeChainRevocationRequested"] is sig["noUI"] is True
            and type(sig["timestamps"]) is list and len(sig["timestamps"])<=4):return False
    for chain in [sig["signer"],*sig["timestamps"]]:
        if not (exact(chain,"derSha256 trustedRoot chainErrorStatus policyError providerError policyApiSuccess elementErrors")
                and type(chain["derSha256"]) is list and 1<=len(chain["derSha256"])<=8 and all(digest(x) for x in chain["derSha256"])
                and len(set(chain["derSha256"]))==len(chain["derSha256"]) and chain["trustedRoot"] is chain["policyApiSuccess"] is True
                and all(type(chain[k]) is int and chain[k]==0 for k in ("chainErrorStatus","policyError","providerError"))
                and type(chain["elementErrors"]) is list and len(chain["elementErrors"])==len(chain["derSha256"])
                and all(type(v) is list and len(v)==3 and all(type(n) is int and n==0 for n in v) for v in chain["elementErrors"])):return False
    cat=sig["catalog"]
    if sig["subjectMode"]=="embedded":
        if cat is not None:return False
    elif not (exact(cat,"sha256 memberHashSha256 memberTag firstCatalogOnly") and digest(cat["sha256"]) and digest(cat["memberHashSha256"])
              and cat["memberTag"]==cat["memberHashSha256"].upper() and cat["firstCatalogOnly"] is True):return False
    return H["coherent_signature"](sig)
@contextmanager
def held_system_console(F,W,H,api,pin):
    system=api.system_root();need(system==F["canonical"](system) and system.name.casefold()=="system32","exact GetSystemDirectory role")
    path=F["canonical"](system/"conhost.exe");need(path==system/"conhost.exe","exact canonical System32 console role")
    with F["held_parents"](api,[system]),F["held_identity"](api,system,True) as directory,api.held(path,False) as held:
        need(digest(held[1]) and held[2]==pin["sha256"] and api.file_identity(held[0],False)[3]==pin["bytes"],"exact observed System32 console bytes")
        def backing(handle):
            buf=C.create_unicode_buffer(32768);n=api.final(handle,buf,len(buf),2)
            need(0<n<len(buf)-1 and n==len(buf.value),"bounded native backing")
            return buf.value.casefold()
        def role_check():
            need(api.system_root()==system and F["canonical"](path)==path and backing(held[0])==backing(directory["handle"])+"\\conhost.exe","native System32 console backing")
        role_check()
        trust=W["APIs"]();info=W["FILE_INFO"](C.sizeof(W["FILE_INFO"]),str(path),held[0],None)
        result=trust.verify(1,info)
        if result["winVerifyTrustStatus"]==W["NOSIG"]:result=trust.catalog(path,held[0])
        sig=H["signature_projection"](result);need(valid_console_signature(sig,H),"strict held System32 Authenticode")
        role_check()
        yield path,held[1],sig
        role_check()
def observe_console_metadata(O,env,material,ident):
    # No locator, linker, console, child process or private Job is launched.
    pin=conhost_evidence(material);F,T,W,H=source_deps(O);api=F["api_scope"]();work=create_work(F,env,ident)
    row={"schema":1,"scope":"EXACT_SYSTEM32_CONHOST_METADATA_ONLY",**ident,"status":"NONPASS","stage":"held-system32-console",
         "priorRoleReceiptSha256":material["priorRoleReceiptSha256"],"mismatchReceiptSha256":material["mismatchReceiptSha256"],
         "systemRoleVerified":False,"nativeBackingVerified":False,"heldCloseVerified":False,"consoleExecuted":False,"jobCreated":False,
         "linkerExecuted":False,"imageAdmissionAuthorized":False,**dict.fromkeys(NEGATIVE,False)}
    try:
        with held_system_console(F,W,H,api,pin) as (_,identity,sig):
            row.update(systemRoleVerified=True,nativeBackingVerified=True,image={**pin,"heldIdentitySha256":identity},signature=sig,signatureSha256=sha(canonical(sig)),stage="held-close")
        row.update(status="OBSERVED_REVIEW_REQUIRED",stage=None,heldCloseVerified=True)
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,W["Stop"]):
        row.pop("signature",None);row.pop("signatureSha256",None)
        publish(O,work,row,env);raise ValueError("System32 console metadata NONPASS") from None
    publish(O,work,row,env);return row
def observe_metadata(O,env):
    material,ident=require(O,env,"metadata")
    if material["scope"]=="EXACT_SYSTEM32_CONHOST_METADATA_ONLY":return observe_console_metadata(O,env,material,ident)
    F,T,W,H=source_deps(O);api=F["api_scope"]();linker=locate_linker(F,api,env,material);work=create_work(F,env,ident)
    with ExitStack() as stack:rows,_=hold_images(F,W,H,api,stack,linker,material)
    row={"schema":1,"scope":"EXACT_LINK_VCTIP_IMAGE_METADATA_ONLY",**ident,"status":"OBSERVED_REVIEW_REQUIRED","images":rows,"toolsetVersion":material["toolsetVersion"],"linker":material["linker"],"matchesHistorical":rows==historical_image_pins(),"toolsetLocatorExecuted":True,"linkerExecuted":False,**dict.fromkeys(NEGATIVE,False)}
    publish(O,work,row,env);return row
def fixture_args(work):
    return ["/DLL","/NOENTRY","/NODEFAULTLIB","/MACHINE:X64","/INCREMENTAL:NO","/EXPORT:rf_fixture_entry","/VERBOSE:LIB","/OUT:"+str(work/"fixture.dll"),"/MAP:"+str(work/"fixture.map"),str(work/"fixture_entry.obj")]
def member_scope(result,members,pins,console=None,*,auxiliary_exit=0):
    roles=("ROOT","TOOLSET_SIBLING","SYSTEM32_CONHOST") if console is not None else ("ROOT","TOOLSET_SIBLING")
    need(type(members) is list and type(result["jobTotal"]) is int and len(members)==result["jobTotal"] and len(members)>0,"exact tiny lifetime member count")
    need(all(exact(row,"role identitySha256 imageSha256 size signatureSha256 exitCode newObserved") and row["role"] in roles and type(row["exitCode"]) is int and row["exitCode"]==(auxiliary_exit if row["role"]=="TOOLSET_SIBLING" else 0) and row["newObserved"] is True and digest(row["identitySha256"]) for row in members),"exact observed natural member rows")
    roots=[row for row in members if row["role"]=="ROOT"];siblings=[row for row in members if row["role"]=="TOOLSET_SIBLING"];consoles=[row for row in members if row["role"]=="SYSTEM32_CONHOST"]
    need(len(roots)==1 and roots[0]["identitySha256"]==result["rootIdentitySha256"] and len({row["identitySha256"] for row in members})==len(members),"exact one natural root and distinct lifetime identities")
    need(len(siblings)<=1 and len(consoles)==(1 if console is not None else 0),"exact one observed console and at most one VCTIP")
    for row in members:
        pin={k:console[k] for k in ("bytes","sha256","signatureSha256")} if row["role"]=="SYSTEM32_CONHOST" else pins["link.exe" if row["role"]=="ROOT" else "vctip.exe"]
        need({"bytes":row["size"],"sha256":row["imageSha256"],"signatureSha256":row["signatureSha256"]}==pin,"exact actual observed natural image pin")
    if console is not None:return {"scope":"CONTROLLED_TINY_ROOT_CONSOLE_AND_EXACT_VCTIP" if auxiliary_exit else "NATURAL_TINY_ROOT_CONSOLE_AND_EXACT_VCTIP" if siblings else "NATURAL_TINY_ROOT_CONSOLE_NO_VCTIP_OBSERVED","rootObserved":True,"consoleObserved":True,"consoleMemberCount":1,"vctipObserved":bool(siblings),"vctipMemberCount":len(siblings),"actualProductLifecycleVerified":False}
    return {"scope":"NATURAL_TINY_ROOT_AND_EXACT_VCTIP" if siblings else "NATURAL_TINY_ROOT_ONLY_NO_SIBLING_OBSERVED","rootObserved":True,"vctipObserved":bool(siblings),"vctipMemberCount":len(siblings),"actualProductLifecycleVerified":False}
def natural_member_scope(result,members,pins,console=None):
    return member_scope(result,members,pins,console)
def controlled_member_scope(O,result,members,pins,console):
    need(result["naturalDrain"] is False and result["forcedTermination"] is result["controlledAuxiliaryDrain"] is result["allLifetimeMembersObserved"] is True
         and result["jobTotal"]==3 and result["jobActive"]==0 and result["assignedBeforeResume"] is True,"distinct controlled auxiliary result")
    aux=[r for r in members if r["role"]=="TOOLSET_SIBLING"]
    need(len(aux)==1 and aux[0]["exitCode"]==O["CONTROLLED_EXIT"],"exact auxiliary forced exit code")
    proof=result["controlledAuxiliaryProof"]
    need(exact(proof,"identitySha256 signalExitCode preJobTotal preJobActive postJobTotal postJobActive terminationHandleRebound exitEventObserved zeroObserved preOutput postOutput")
         and proof["identitySha256"]==aux[0]["identitySha256"] and proof["signalExitCode"]==O["CONTROLLED_EXIT"]
         and (proof["preJobTotal"],proof["preJobActive"],proof["postJobTotal"],proof["postJobActive"])==(3,1,3,0)
         and all(proof[k] is True for k in ("terminationHandleRebound","exitEventObserved","zeroObserved"))
         and proof["preOutput"]==proof["postOutput"] and exact(proof["preOutput"],"dll map"),"exact controlled auxiliary proof")
    for role,cap in (("dll",16<<20),("map",256<<10)):
        x=proof["preOutput"][role];need(exact(x,"bytes sha256") and type(x["bytes"]) is int and 0<x["bytes"]<=cap and digest(x["sha256"]),"bounded controlled held output")
    return member_scope(result,members,pins,console,auxiliary_exit=O["CONTROLLED_EXIT"])

FAILURE_CLASSES={
    "product root deadline":"NATURAL_DRAIN_DEADLINE",
    "unknown product member image":"UNKNOWN_MEMBER_IMAGE",
    "product observed child unavailable":"MEMBER_UNAVAILABLE",
    "product child exited before exact observation":"MEMBER_EXITED_BEFORE_OBSERVATION",
    "product Job event outside scope":"UNEXPECTED_JOB_EVENT",
    "complete natural Job coverage":"INCOMPLETE_LIFETIME_LEDGER",
    "product member nonzero exit":"MEMBER_NONZERO_EXIT",
    "product owned cleanup unverified":"OWNED_FAILURE_CLEANUP_UNVERIFIED",
    "reviewed actual held image signature drift":"CURRENT_IMAGE_SIGNATURE_OR_BYTE_DRIFT"
}
def failure_class(problem):
    # Finite reviewed labels; never export arbitrary exception text or raw paths.
    return FAILURE_CLASSES.get(str(problem),"EXACT_PROBE_STAGE_NONPASS")
def mismatch_receipt(O,mismatch,problem):
    # First held mismatch only. Finite schema; no expansion of image admission.
    need(exact(mismatch,"member cleanup"),"exact mismatch diagnostic")
    row=mismatch["member"];checks=row["checks"]
    need(exact(row,"role publicBasename basenameSha256 identitySha256 heldIdentitySha256 imageSha256 size checks")
         and row["role"] in ("ROOT","TOOLSET_SIBLING","OTHER_OWNED_IMAGE")
         and (row["publicBasename"] is None or row["publicBasename"] in O["PUBLIC_DIAGNOSTIC_BASENAMES"])
         and all(digest(row[k]) for k in ("basenameSha256","identitySha256","heldIdentitySha256","imageSha256"))
         and type(row["size"]) is int and 0<row["size"]<=128<<20
         and exact(checks,"namePinned pathMatches heldIdentityMatches imageShaMatches sizeMatches")
         and all(type(b) is bool for b in checks.values()) and not all(checks.values()),"bounded held mismatch fields")
    need(row["publicBasename"] is None or sha(row["publicBasename"].encode("utf-8"))==row["basenameSha256"],"exact public basename digest")
    need(checks["namePinned"] or not any(checks.values()),"unknown name cannot match a pinned predicate")
    cleanup=mismatch["cleanup"]
    need(cleanup in ("OWNED_FAILURE_TERMINATION_AND_DRAIN_VERIFIED","OWNED_FAILURE_CLEANUP_UNVERIFIED"),"finite cleanup state")
    need((cleanup=="OWNED_FAILURE_TERMINATION_AND_DRAIN_VERIFIED" and failure_class(problem)=="UNKNOWN_MEMBER_IMAGE")
         or (cleanup=="OWNED_FAILURE_CLEANUP_UNVERIFIED" and failure_class(problem)=="OWNED_FAILURE_CLEANUP_UNVERIFIED"),"exact mismatch failure class")
    result={"member":row,"cleanup":cleanup,"naturalComplete":False,"imageAdmissionAuthorized":False}
    need(len(canonical(result))<=2048,"bounded mismatch report")
    return result
def deadline_receipt(mismatch,problem):
    need(exact(mismatch,"deadline cleanup"),"exact deadline diagnostic")
    row=mismatch["deadline"]
    need(exact(row,"roles recognizedCount accounting eventLedger rootExitState rootExitCode stdout stderr outputs elapsedMs deadlineMs") and row["deadlineMs"]==90000
         and (row["elapsedMs"] is None or type(row["elapsedMs"]) is int and 0<=row["elapsedMs"]<=600000),"bounded deadline observation")
    roles=row["roles"];need(exact(roles,"ROOT SYSTEM32_CONHOST TOOLSET_SIBLING"),"exact deadline roles")
    for role,member in roles.items():
        need(exact(member,"observed newObserved exitObserved waitState exitCode") and all(type(member[k]) is bool for k in ("observed","newObserved","exitObserved"))
             and member["waitState"] in ("ACTIVE","EXITED","UNAVAILABLE","NOT_OBSERVED"),"bounded admitted role observation")
        need(member["observed"] is (member["waitState"]!="NOT_OBSERVED")
             and (member["observed"] or not member["newObserved"] and not member["exitObserved"])
             and (not member["exitObserved"] or member["newObserved"])
             and (type(member["exitCode"]) is int and 0<=member["exitCode"]<=0xffffffff if member["waitState"]=="EXITED" else member["exitCode"] is None),"exact retained role state")
    need(type(row["recognizedCount"]) is int and row["recognizedCount"]==sum(v["observed"] for v in roles.values()) and row["rootExitState"]==roles["ROOT"]["waitState"] and row["rootExitCode"]==roles["ROOT"]["exitCode"],"exact deadline root state")
    a=row["accounting"];need(exact(a,"total active") and (a["total"] is a["active"] is None or type(a["total"]) is type(a["active"]) is int and 0<=a["active"]<=a["total"]<=64),"bounded deadline accounting")
    e=row["eventLedger"];need(exact(e,"newCount exitCount unrecognizedNewCount unrecognizedExitCount zeroObserved eventCount lastDrainComplete") and all(type(e[k]) is bool for k in ("zeroObserved","lastDrainComplete"))
        and all(type(e[k]) is int and 0<=e[k]<=3 for k in ("newCount","exitCount","unrecognizedNewCount","unrecognizedExitCount")) and type(e["eventCount"]) is int and 0<=e["eventCount"]<=256
        and e["newCount"]==e["unrecognizedNewCount"]+sum(v["newObserved"] for v in roles.values()) and e["exitCount"]==e["unrecognizedExitCount"]+sum(v["exitObserved"] for v in roles.values()) and e["unrecognizedExitCount"]<=e["unrecognizedNewCount"],"exact event ledger counts")
    for key in ("stdout","stderr"):
        x=row[key];need(exact(x,"eof bytes") and type(x["eof"]) is bool and type(x["bytes"]) is int and 0<=x["bytes"]<=16<<20,"bounded deadline pipe state")
    out=row["outputs"];need(exact(out,"dll map object"),"exact known fixture outputs only")
    for role,cap in (("dll",16<<20),("map",256<<10),("object",4096)):
        x=out[role];need(exact(x,"state bytes") and x["state"] in ("NONORDINARY","OUTSIDE_BOUND","EMPTY","NONEMPTY","MISSING","UNAVAILABLE")
             and (x["bytes"] is None if x["state"] not in ("EMPTY","NONEMPTY") else type(x["bytes"]) is int and 0<=x["bytes"]<=cap and (x["bytes"]==0)==(x["state"]=="EMPTY")),"bounded output presence only")
    cleanup=mismatch["cleanup"];need((cleanup=="OWNED_FAILURE_TERMINATION_AND_DRAIN_VERIFIED" and failure_class(problem)=="NATURAL_DRAIN_DEADLINE") or (cleanup=="OWNED_FAILURE_CLEANUP_UNVERIFIED" and failure_class(problem)=="OWNED_FAILURE_CLEANUP_UNVERIFIED"),"separate forced deadline cleanup")
    result={"preCleanup":row,"cleanup":cleanup,"naturalComplete":False,"imageAdmissionAuthorized":False}
    need(len(canonical(result))<=4096,"bounded deadline report")
    return result
def run_fixture(O,env,*,capture_owned):
    # The private capture closure is created only inside owner dispatcher.
    # All material/role/recipe/source checks precede any Win32 API.
    material,ident=require(O,env,"fixture");need(callable(capture_owned),"internal exact managed fixture route")
    F,T,W,H=source_deps(O);api=F["api_scope"]();linker=locate_linker(F,api,env,material);work=create_work(F,env,ident)
    need(all(k.upper() not in ("LINK","_LINK_","CL","_CL_") for k in env),"ambient linker/compiler arguments")
    fixture=fixture_object();obj=work/"fixture_entry.obj"
    with obj.open("xb") as f:f.write(fixture)
    row={"schema":1,"scope":"EXACT_TINY_PRODUCT_MANAGED_JOB_ONLY",**ident,"status":"NONPASS","stage":"held-input-and-images","evidenceBasis":material["evidenceBasis"],"basisSha256":material["basisSha256"],"actualNaturalComplete":False,**dict.fromkeys(NEGATIVE,False)}
    mismatch={}
    try:
        with ExitStack() as stack:
            images,helds=hold_images(F,W,H,api,stack,linker,material)
            console=material["systemConsole"]
            cp,ci,cs=stack.enter_context(held_system_console(F,W,H,api,console))
            need(ci==console["heldIdentitySha256"] and cs["subjectMode"]=="catalog" and sha(canonical(cs))==console["signatureSha256"],"exact current signed console pin")
            helds["conhost.exe"]=(cp,ci,{k:console[k] for k in ("bytes","sha256","signatureSha256")})
            ob=stack.enter_context(api.held(F["canonical"](obj),False));need(ob[2]==sha(fixture),"fixture held object identity")
            args=fixture_args(work)
            # Only fixture supplies the controlled callbacks; product is strict natural.
            output_handles={}
            def verify_output():
                Fmt=O["load_exact"](FORMAT_SOURCE,FORMAT_SHA256)
                rows={}
                for role,name,cap in (("dll","fixture.dll",16<<20),("map","fixture.map",256<<10)):
                    path=F["canonical"](work/name)
                    if role not in output_handles:output_handles[role]=stack.enter_context(api.held(path,False))
                    h=output_handles[role]
                    need(0<api.file_identity(h[0],False)[3]<=cap,"bounded held outputs")
                    raw=path.read_bytes();need(h[2]==sha(raw),"held fixture outputs changed");rows[role]=raw
                need(obj.read_bytes()==fixture,"held fixture object changed")
                Fmt["verify_fixture_link_outputs"](rows["dll"],rows["map"])
                return {role:meta(raw) for role,raw in rows.items()}
            def verify_signature():
                with ExitStack() as recheck:
                    _,fresh=hold_images(F,W,H,api,recheck,linker,material)
                    need(fresh["vctip.exe"]==helds["vctip.exe"],"held auxiliary signature or identity changed")
                    return fresh["vctip.exe"]
            row["stage"]="natural-managed-job";row["commandDigest"]=sha(canonical(args))
            result,stdout,stderr,members=capture_owned(material,dict(env),args,work,helds,api,T,linker,time.monotonic()+material["maxSeconds"],mismatch=mismatch,fixture_output=verify_output,fixture_signature=verify_signature)
            need(result["allLifetimeMembersObserved"] is result["stdoutEof"] is result["stderrEof"] is True and not stderr and result["rootExitCode"]==0,"strict actual fixture Job nonpass")
            controlled=result["controlledAuxiliaryDrain"] is True
            if controlled:row["memberScope"]=controlled_member_scope(O,result,members,material["imagePins"],console)
            else:
                need(result["naturalDrain"] is True and result["forcedTermination"] is result["controlledAuxiliaryDrain"] is False,"strict actual natural Job nonpass")
                row["memberScope"]=natural_member_scope(result,members,material["imagePins"],console)
            row["stage"]="held-output-proof"
            outputs=verify_output()
            if controlled:need(outputs==result["controlledAuxiliaryProof"]["postOutput"],"exact final held controlled output")
            row.update(stage="owned-handle-close",status="NONPASS",actualNaturalComplete=False,generatedObject=meta(fixture),outputs=outputs,job=result,members=members)
    except (OSError,ValueError,RuntimeError,KeyError) as problem:
        # A finite NONPASS is not a claim that any output or child is trusted.
        row.pop("job",None);row.pop("members",None);row.pop("outputs",None);row.pop("generatedObject",None);row.pop("memberScope",None)
        row.update(status="NONPASS",actualNaturalComplete=False,actualControlledAuxiliaryComplete=False,failureClass=failure_class(problem),failedOwnedCleanupAuthority=False)
        if mismatch:
            # A malformed/incomplete diagnostic never replaces the original
            # finite NONPASS. It also never creates any acceptance authority.
            try:
                if "deadline" in mismatch:row["deadlineDiagnostic"]=deadline_receipt(mismatch,problem)
                else:row["heldMemberMismatch"]=mismatch_receipt(O,mismatch,problem)
            except (ValueError,KeyError,TypeError):pass
        publish(O,work,row,env);raise ValueError("managed natural fixture NONPASS") from None
    row.update(stage=None,status="ACTUAL_CONTROLLED_AUXILIARY_TINY_REVIEW_REQUIRED" if controlled else "ACTUAL_NATURAL_TINY_REVIEW_REQUIRED",actualNaturalComplete=not controlled,actualControlledAuxiliaryComplete=controlled)
    publish(O,work,row,env);return row
if __name__=="__main__":
    owner=runpy.run_path(str(HERE/OWNER));role=os.environ.get(MODE)
    if role=="metadata":observe_metadata(owner,os.environ)
    elif role=="fixture":owner["capture_probe_fixture"](os.environ)
    else:raise ValueError("explicit managed probe role required")
