"""Default-off immutable same-run owner policy. No dynamic authorization."""
import hashlib,json,os,re
from pathlib import Path
POLICY_SHA256=None
REVIEWED_PLAN_BASE=None
HERE=Path(__file__).resolve().parent
def need(v,msg):
    if not v:raise ValueError(msg)
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")+b"\n"
def load_policy():
    need(POLICY_SHA256 is not None and REVIEWED_PLAN_BASE is not None,"SAME_RUN_NATIVE_OWNER_POLICY_NOT_ADMITTED")
    p=HERE/"windows-0111-native-owner-policy.json"
    need(p.resolve()==p and p.is_file() and not any(x.is_symlink() or getattr(x.lstat(),"st_file_attributes",0)&0x400 for x in (p,*p.parents)),"owner policy path")
    with p.open("rb") as f:raw=f.read((1<<20)+1)
    need(0<len(raw)<=1<<20 and hashlib.sha256(raw).hexdigest()==POLICY_SHA256,"immutable owner policy bytes")
    value=json.loads(raw)
    need(raw==canonical(value) and value["reviewedPlanBase"]==REVIEWED_PLAN_BASE and value["scope"]=="windows-0111-hosted-synthetic-native-only" and value["releaseAuthorized"] is False and value["retentionAuthorized"] is False,"owner policy identity/scope")
    return value
def require_hosted(env):
    need(env.get("RF_NATIVE_0111")=="true" and env.get("RF_NATIVE_BASELINE_0111","false")=="false" and env.get("RF_NATIVE_HOST_0111","false")=="false" and env.get("GITHUB_ACTIONS")=="true" and env.get("RUNNER_ENVIRONMENT")=="github-hosted" and env.get("RUNNER_OS")=="Windows" and env.get("GITHUB_REPOSITORY")=="blastmann/rillframe-nsh" and env.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and env.get("GITHUB_RUN_ATTEMPT")=="1" and env.get("GITHUB_REF")=="refs/heads/dot/windows-0111-notice-candidate-intake" and env.get("GITHUB_WORKFLOW_REF")=="blastmann/rillframe-nsh/.github/workflows/rillframe-windows-desktop-release-r2.yml@refs/heads/dot/windows-0111-notice-candidate-intake" and re.fullmatch("[0-9a-f]{40}",env.get("RF_EXPECTED_RECIPE_SHA","")) and env.get("RF_EXPECTED_RECIPE_SHA")==env.get("GITHUB_SHA") and re.fullmatch("[0-9a-f]{40}",env.get("RF_EXPECTED_RECIPE_TREE","")) and re.fullmatch("[1-9][0-9]{0,18}",env.get("GITHUB_RUN_ID","")),"exact hosted native opt-in")
    return load_policy()
