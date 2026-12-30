"""Bounded same-host evidence-only helper. Explicitly does not launch a
restricted child or load any candidate DLL. Outer observer verifies JSON,
exact runtime/candidate hashes and receipt provenance before retaining.
"""
import json,os,re,runpy,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
MAX=128<<10

def prepare(args):
    if len(args) not in (3,5):raise ValueError("arguments")
    mode,recipe,runid=args[:3]
    if (mode not in ("signature","access","access-stage") or len(args)!=(3 if mode=="signature" else 5)
        or not re.fullmatch("[0-9a-f]{40}",recipe) or not re.fullmatch("[1-9][0-9]{0,18}",runid)
        or os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("RUNNER_OS")!="Windows"
        or os.environ.get("GITHUB_EVENT_NAME")!="workflow_dispatch"
        or os.environ.get("RF_EXPECTED_RECIPE_SHA")!=recipe or not re.fullmatch("[0-9a-f]{40}",os.environ.get("RF_EXPECTED_RECIPE_TREE",""))
        or os.environ.get("GITHUB_WORKFLOW_REF")!="blastmann/rillframe-nsh/.github/workflows/rillframe-windows-desktop-release-r2.yml@refs/heads/dot/windows-0111-notice-candidate-intake"
        or os.environ.get("GITHUB_SHA")!=recipe or os.environ.get("GITHUB_RUN_ID")!=runid
        or os.environ.get("GITHUB_REPOSITORY")!="blastmann/rillframe-nsh"
        or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted" or os.environ.get("GITHUB_RUN_ATTEMPT")!="1"
        or os.environ.get("GITHUB_REF")!="refs/heads/dot/windows-0111-notice-candidate-intake"):
        raise ValueError("hosted identity")
    if mode in ("access","access-stage") and (not re.fullmatch("[0-9a-f]{64}",args[4]) or not Path(args[3]).is_absolute()):
        raise ValueError("candidate identity")
    if mode=="access-stage":
        work=Path.cwd().resolve(strict=True);candidate=Path(args[3])
        if work.name!=f"nsh-0111-producer-{runid}" or candidate!=work/"restricted-candidate"/"nsh_platform_windows.dll":raise ValueError("candidate stage scope")
    return mode,recipe,runid

def main(args):
    try:
        mode,recipe,runid=prepare(args)
        if mode=="signature":
            runtime=runpy.run_path(str(HERE/"windows-0111-runtime-observation.py"))
            helper=runpy.run_path(str(HERE/"windows-0111-held-signature-observation.py"))
            result=[]
            def collect(path,handle,raw):
                result.append(helper["observe_held"](path,handle,raw,recipe,runid))
            # Existing system observer continues its canonical held bytes + identity
            # verification after callback, before the helper may emit any receipt.
            sysr=runtime["system_observation"]([],held_callback=collect)
            if len(result)!=1:raise ValueError("missing receipt")
            helper["validate_observation"](result[0],recipe,runid,sysr["sha256"],sysr["size"])
            data=result[0]
        else:
            helper=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"))
            if mode=="access-stage":
                proof=runpy.run_path(str(HERE/"windows-0111-final-link-proof.py"));collected=[]
                access=helper["observe_access"](args[3],args[4],recipe,runid,parent_observer=lambda *a:collected.append(proof["observe_stage_parents"](*a)))
                helper["validate_access_observation"](access,recipe,runid,args[4])
                # Parent callback and held-role cleanup must both have completed.
                parent=collected[0] if access["stage"]=="complete" and len(collected)==1 else None
                data={"access":access,"stageParents":parent}
                runpy.run_path(str(HERE/"windows-0111-v6-validation.py"))["validate_stage_access"](data,recipe,runid,args[4])
            else:
                data=helper["observe_access"](args[3],args[4],recipe,runid)
                helper["validate_access_observation"](data,recipe,runid,args[4])
        raw=json.dumps(data,ensure_ascii=True,sort_keys=True,separators=(",",":")).encode("ascii")
        if not 0<len(raw)<=MAX:raise ValueError("bounded receipt")
        sys.stdout.buffer.write(raw+b"\n")
        return 0
    except Exception:
        # No raw paths, stack, certificate name, tokens or tool output retained.
        print("CANDIDATE_OBSERVATION_UNAVAILABLE",file=sys.stderr)
        return 2
if __name__=="__main__":raise SystemExit(main(sys.argv[1:]))
