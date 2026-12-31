"""Pure exact observed tiny basis and separate product controlled projection.
No native call, launch, policy admission or rights authority.
"""
import hashlib,json,re
from pathlib import Path
HERE=Path(__file__).resolve().parent
RECEIPT="windows-0111-product-controlled-tiny-52988818175.json"
RECEIPT_SHA="1cdf4bec85d287809d974801bd7fe594383833d00e0e9cd163f7ac20e0c39a6e"
HEAD="f52cb116f6f27d262198096c3c608a6f058584a1";TREE="79b9d502a0121c23e943497058f3a46fcd4494be"
EXIT=0xe0000111
ROLES={"ROOT":"link.exe","TOOLSET_SIBLING":"vctip.exe","SYSTEM32_CONHOST":"conhost.exe"}
def need(ok,msg):
    if not ok:raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")+b"\n"
def digest(v):return type(v) is str and re.fullmatch("[0-9a-f]{64}",v) is not None
def exact(v,keys):return type(v) is dict and set(v)==set(keys.split())
def meta(v,cap):return exact(v,"bytes sha256") and type(v["bytes"]) is int and 0<v["bytes"]<=cap and digest(v["sha256"])
def checked_proof(proof,identity,*,product,debug=False):
    need(type(debug) is bool and (not debug or product),"exact controlled debug output role")
    need(exact(proof,"identitySha256 signalExitCode preJobTotal preJobActive postJobTotal postJobActive terminationHandleRebound exitEventObserved zeroObserved preOutput postOutput")
         and digest(identity) and proof["identitySha256"]==identity and proof["signalExitCode"]==EXIT
         and (proof["preJobTotal"],proof["preJobActive"],proof["postJobTotal"],proof["postJobActive"])==(3,1,3,0)
         and all(proof[k] is True for k in ("terminationHandleRebound","exitEventObserved","zeroObserved"))
         and proof["preOutput"]==proof["postOutput"],"distinct exact controlled auxiliary proof")
    out=proof["preOutput"]
    caps={"dll":128<<20,"map":64<<20,"rsp":16<<20,"implib":128<<20} if product else {"dll":16<<20,"map":256<<10}
    if debug:caps.update(exp=128<<20,pdb=512<<20)
    need(type(out) is dict and set(out) in ((set(caps),) if debug else (({"dll","map","rsp"},{"dll","map","rsp","implib"}) if product else ({"dll","map"},)))
         and all(meta(v,caps[k]) for k,v in out.items()),"bounded exact controlled output roles")
    return out
def actual_basis(current_run=None):
    raw=(HERE/RECEIPT).read_bytes();row=json.loads(raw)
    need(sha(raw)==RECEIPT_SHA and raw==canonical(row) and row["recipeHead"]==HEAD and row["recipeTree"]==TREE
         and row["runId"]==52988818175!=current_run and row["runAttempt"]==1 and row["stage"] is None
         and row["status"]=="ACTUAL_CONTROLLED_AUXILIARY_TINY_REVIEW_REQUIRED" and row["actualControlledAuxiliaryComplete"] is True
         and all(row[k] is False for k in ("actualNaturalComplete","actualProductProofVerified","candidateLoaded","cargoInvoked","productInputsUsed","releaseAuthorized","rightsApproved")),"exact actual tiny controlled evidence only")
    j=row["job"];members=row["members"];by={m["role"]:m for m in members}
    need(len(members)==len(by)==3 and set(by)==set(ROLES) and len({m["identitySha256"] for m in members})==3
         and j["jobTotal"]==3 and j["jobActive"]==0 and j["rootExitCode"]==0 and j["rootIdentitySha256"]==by["ROOT"]["identitySha256"]
         and all(j[k] is True for k in ("allLifetimeMembersObserved","assignedBeforeResume","controlledAuxiliaryDrain","forcedTermination","stdoutEof","stderrEof"))
         and j["naturalDrain"] is False and j["stderr"]["bytes"]==0
         and all(m["newObserved"] is True and digest(m["identitySha256"]) and m["exitCode"]==(EXIT if k=="TOOLSET_SIBLING" else 0) for k,m in by.items())
         and checked_proof(j["controlledAuxiliaryProof"],by["TOOLSET_SIBLING"]["identitySha256"],product=False)==row["outputs"]
         and row["memberScope"]["actualProductLifecycleVerified"] is False,"exact historical controlled-only result")
    return {ROLES[k]:{"bytes":m["size"],"sha256":m["imageSha256"],"signatureSha256":m["signatureSha256"]} for k,m in by.items()}
def product_members(j,members,linker,*,debug=False):
    pins=actual_basis()
    need(type(members) is list and len(members)==j["jobTotal"]==3 and j["jobActive"]==0,"exact controlled product members")
    by={m["role"]:m for m in members}
    need(len(by)==3 and set(by)==set(ROLES) and len({m["identitySha256"] for m in members})==3
         and by["ROOT"]["identitySha256"]==j["rootIdentitySha256"] and {"bytes":by["ROOT"]["size"],"sha256":by["ROOT"]["imageSha256"]}=={k:linker[k] for k in ("bytes","sha256")},"exact product role identities")
    for role,m in by.items():
        need(exact(m,"identitySha256 role imageSha256 size signatureSha256 exitCode newObserved") and digest(m["identitySha256"]) and m["newObserved"] is True
             and type(m["exitCode"]) is int and m["exitCode"]==(EXIT if role=="TOOLSET_SIBLING" else 0)
             and {"bytes":m["size"],"sha256":m["imageSha256"],"signatureSha256":m["signatureSha256"]}==pins[ROLES[role]],"exact product controlled member pin/exit")
    return checked_proof(j["controlledAuxiliaryProof"],by["TOOLSET_SIBLING"]["identitySha256"],product=True,debug=debug)
