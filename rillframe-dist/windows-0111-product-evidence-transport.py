"""Dormant explicit product evidence lane; no caller-submitted policy or authority."""
import hashlib,json,re,runpy,stat
from pathlib import Path
HERE=Path(__file__).resolve().parent
MODE="RF_PRODUCT_FULLPATH_REPLAY_0111"
POLICY="RF_PRODUCT_LINK_JOB_POLICY_JSON"
MATERIAL_FILE="windows-0111-product-debug-job-material.json"
DEBUG_PLAN_SHA="c339da90611b9f9975528432586b025448d3772f6e83c618e96aa8d99c8de1f1"
MAX=4<<20
def need(ok,why):
    if not ok:raise ValueError(why)
def body(row):return json.dumps(row,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
def sha(raw):return hashlib.sha256(raw).hexdigest()
def ordinary(path,limit):
    info=path.lstat()
    need(stat.S_ISREG(info.st_mode) and not getattr(info,"st_file_attributes",0)&0x400 and 0<info.st_size<=limit and not path.is_symlink(),"bounded product evidence file")
    raw=path.read_bytes();need(len(raw)==info.st_size,"product evidence byte count changed");return raw
def selected(env):
    flag=env.get(MODE,"false");need(flag in ("true","false"),"exact product mode")
    return flag=="true"
def _policy_from_tracked(raw,head,tree):
    need(type(raw) is bytes and 0<len(raw)<=32768,"bounded tracked product material policy")
    material=json.loads(raw)
    need(raw==body(material)+b"\n","canonical tracked product material policy")
    need(type(material) is dict,"PRODUCT_JOB_MATERIAL_DORMANT")
    keys="schema scope linker gitExecutable imagePins maxSeconds maxMembers controlledAuxiliaryAllowed releaseAuthorized"
    if material.get("controlledAuxiliaryAllowed") is True:keys+=" systemConsole controlledReceiptSha256"
    if material.get("schema")==2:
        need(material.get("debugPlanSha256")==DEBUG_PLAN_SHA and material.get("controlledAuxiliaryAllowed") is True,"exact debug product material")
        keys+=" debugPlanSha256"
    need(set(material)==set(keys.split()),"tracked material policy has exact shape, no dynamic recipe")
    need(all(type(v) is str and re.fullmatch("[0-9a-f]{40}",v) is not None for v in (head,tree)),"exact reviewed product recipe identity")
    return body({**material,"recipe":head,"tree":tree}).decode("ascii")
def workflow_policy(env,head,tree):
    # The only JSON injection comes from exactly checked-out tracked material
    # and current independently reviewed head/tree. Never accept caller JSON.
    need(POLICY not in env,"caller product policy is prohibited")
    if not selected(env):return None
    need(env.get("RF_STANDARD_USER_NATIVE_0111")=="true","separate standard-native product mode")
    raw=ordinary(HERE/MATERIAL_FILE,32768)
    policy=_policy_from_tracked(raw,head,tree)
    need(json.loads(policy).get("schema")==2,"no fallback to old product policy")
    return policy
def evidence_inputs(work,graph_raw,layout_raw,step_raw):
    return (ordinary(work/"final-link-proxy"/"product-fullpath-replay.json",MAX),
            ordinary(work/"standard-source-first.json",256<<10),graph_raw,layout_raw,step_raw,
            ordinary(work/"product-replay-structural-review.json",256<<10))
def _verify(receipt,*,product,inputs,validation,reviewer):
    need(type(product) is bool,"explicit product verifier mode")
    if not product:
        need(inputs is None,"legacy observation cannot accept product evidence")
        validation["validate_v6"](receipt);return None
    need(type(inputs) is tuple and len(inputs)==6,"exact same-job product evidence required")
    sidecar,source,graph,layout,step,review=inputs
    validation["validate_product_v6"](receipt)
    recomputed=reviewer["verify"](receipt,sidecar,source,graph,layout,step)
    need(review==reviewer["body"](recomputed)+b"\n","stored product structural review differs")
    return sha(review)
def verify(receipt,*,product,inputs=None):
    v=runpy.run_path(str(HERE/"windows-0111-v6-validation.py"))
    r=runpy.run_path(str(HERE/"windows-0111-product-replay-validation.py")) if product else None
    return _verify(receipt,product=product,inputs=inputs,validation=v,reviewer=r)
def publish_metadata(work,inputs,paths,env):
    # Exactly bounded sanitized metadata; never logs, source, DLL, raw
    # response, link map or raw material paths.
    side,source,graph,layout,step,review=inputs
    for raw in inputs:paths["require_no_private_paths"](raw,env)
    for name,raw in (("product-layout-step.json",step),("product-layout.json",layout)):
        with (work/name).open("xb") as f:f.write(raw)
