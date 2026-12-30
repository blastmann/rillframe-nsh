"""Separate immutable hosted restricted helper baseline-only owner gate.

No Cargo, candidate DLL load, release, retention or full native fixture
authority is granted by this policy; this exact pin is baseline-only.
"""
import hashlib,json,re
from pathlib import Path
HERE=Path(__file__).resolve().parent
POLICY_SHA256='c6ffd65d36d1c9c8aef76edca52592529930e5eebe381701d913ee42a7ea977e'
PROPOSED_POLICY_SHA256='c6ffd65d36d1c9c8aef76edca52592529930e5eebe381701d913ee42a7ea977e'
REVIEWED_PLAN_BASE="a94199c8c5f7492a59a5646fc0ed2df3f279a25f"
REVIEWED_PLAN_TREE="e0210076dc8c0c64ee3e116ad27f567db2f40938"
PROPOSAL_SHA256="39d0e8c4b1df67e4ef11391ea1187233a7d1d8bb1cb51d544a2b63d0cc879a51"
SOURCE="fdb1e991146ce5cd8cdb0c43b82997183abb104a"
TREE="0ac582c5ae91db5cd29ac6fc92043eeb9ca89f7c"
LOCK="4417a2b850fec4fea659715cbe6a492040fde86a2d882fb7d459cb4b383f9a9f"
POLICY_FILE="windows-0111-baseline-owner-policy-proposal.json"
SOURCE_NAMES={"windows-0111-restricted-native-candidate.py","windows-0111-restricted-access-observation.py","windows-0111-pe-review.py","test-desktop-embed.py","test-desktop-host-r2.py","test-desktop-host-r3.py"}
REPO="blastmann/rillframe-nsh"
REF="refs/heads/dot/windows-0111-notice-candidate-intake"
WORKFLOW=REPO+"/.github/workflows/rillframe-windows-desktop-release-r2.yml@"+REF
def need(ok,reason):
    if not ok:raise ValueError(reason)
def digest(v):return type(v) is str and re.fullmatch("[0-9a-f]{64}",v) is not None
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")+b"\n"
def sha(raw):return hashlib.sha256(raw).hexdigest()
def ordinary(name):
    path=HERE/name
    need(path.resolve(strict=True)==path and path.is_file() and not any(p.is_symlink() or getattr(p.lstat(),"st_file_attributes",0)&0x400 for p in (path,*path.parents)),"ordinary baseline policy/source path")
    with path.open("rb") as f:raw=f.read((1<<20)+1)
    need(0<len(raw)<=1<<20,"bounded baseline policy/source")
    return raw
def verify_policy(raw):
    need(type(raw) is bytes and 0<len(raw)<=128<<10,"bounded baseline policy")
    value=json.loads(raw)
    expected={"schema":1,"scope":"windows-0111-hosted-restricted-helper-baseline-only","reviewedPlanBase":REVIEWED_PLAN_BASE,"reviewedPlanTree":REVIEWED_PLAN_TREE,"proposalSha256":PROPOSAL_SHA256,"source":SOURCE,"tree":TREE,"lockSha256":LOCK,"baselineProofOnly":True,"cargoAuthorized":False,"nativeLoadAuthorized":False,"releaseAuthorized":False,"retentionAuthorized":False}
    need(type(value) is dict and set(value)==set(expected)|{"restrictedSourcePins"} and raw==canonical(value) and type(value["schema"]) is int and all(type(value[k]) is type(v) and value[k]==v for k,v in expected.items()),"exact baseline-only scope/authority")
    pins=value["restrictedSourcePins"]
    need(type(pins) is dict and set(pins)==SOURCE_NAMES and all(digest(h) and sha(ordinary(n))==h for n,h in pins.items()),"exact baseline helper source pins")
    need(sha(ordinary("windows-0111-native-owner-policy-proposal.json"))==PROPOSAL_SHA256,"exact static baseline proposal bytes")
    return value
def load_policy():
    need(POLICY_SHA256 is not None,"BASELINE_ONLY_OWNER_POLICY_NOT_ADMITTED")
    raw=ordinary(POLICY_FILE)
    need(digest(POLICY_SHA256) and POLICY_SHA256==PROPOSED_POLICY_SHA256 and sha(raw)==POLICY_SHA256,"exact independently admitted baseline-only policy hash")
    return verify_policy(raw)
def require_hosted(env):
    expect={"RF_NATIVE_BASELINE_0111":"true","RF_NATIVE_0111":"false","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":REPO,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_REF":REF,"GITHUB_WORKFLOW_REF":WORKFLOW}
    need(all(env.get(k)==v for k,v in expect.items()) and env.get("RF_NATIVE_HOST_0111","false")=="false" and re.fullmatch("[0-9a-f]{40}",env.get("RF_EXPECTED_RECIPE_SHA","")) and env.get("RF_EXPECTED_RECIPE_SHA")==env.get("GITHUB_SHA") and re.fullmatch("[0-9a-f]{40}",env.get("RF_EXPECTED_RECIPE_TREE","")) and re.fullmatch("[1-9][0-9]{0,18}",env.get("GITHUB_RUN_ID","")),"exact hosted baseline-only opt-in")
    return load_policy()
