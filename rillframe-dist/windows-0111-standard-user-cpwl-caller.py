"""Exact separate hosted CPWL harmless caller, no legacy CPAS route."""
import os,runpy,secrets,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
C=runpy.run_path(str(HERE/"windows-0111-standard-user-caller.py"))
need=C["need"];ordinary=C["ordinary"];sha=C["sha"]
def main():
    policy=G["require_cpwl_admission"](os.environ)
    need(os.name=="nt")
    obs=runpy.run_path(str(HERE/"observe-windows-0111-producer.py"))
    head=obs["run"](["git","rev-parse","HEAD"]);tree=obs["run"](["git","rev-parse","HEAD^{tree}"])
    obs["hosted_identity"](os.environ,head,tree);obs["attest_source_paths"]()
    runner=ordinary(Path(os.environ["RUNNER_TEMP"]).resolve(strict=True),True)
    runid=int(os.environ["GITHUB_RUN_ID"]);dest=runner/f"nsh-0111-cpwl-preflight-{runid}"
    need(not dest.exists() and not dest.is_symlink() and not (runner/"nsh-desktop-cargo").exists())
    expected={"recipeHead":head,"recipeTree":tree,"runId":runid,"nonce":secrets.token_hex(16),"policySha256":sha(G["canonical"](policy))}
    dest.mkdir(exist_ok=False)
    P=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl.py"))
    try:
        effective=C["runtime_policy"](policy,head);row=P["run_preflight"](effective,expected)
        P["validate_pending"](row,expected);obs["attest_source_paths"]()
        need(not (runner/"nsh-desktop-cargo").exists() and not (runner/("rf-standard-preflight-"+expected["nonce"])).exists())
        code=0
    except Exception as problem:
        row=P["failure"](expected,problem);P["validate_failure"](row,expected);code=2
    raw=G["canonical"](row);need(0<len(raw)<=192<<10)
    paths=runpy.run_path(str(HERE/"windows-desktop-source-paths.py"));paths["require_no_private_paths"](raw)
    with (dest/"standard-user-cpwl-preflight.json").open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    output=ordinary(Path(os.environ["GITHUB_OUTPUT"]),False)
    need(output.is_relative_to(runner) and output.parent.name=="_runner_file_commands")
    with output.open("a",encoding="ascii",newline="\n") as f:f.write("cpwl_preflight_ready=true\nrun_id="+str(runid)+"\n")
    return code
if __name__=="__main__":
    try:code=main()
    except Exception:
        print("STANDARD_USER_CPWL_NOT_ADMITTED_OR_NONPASS");code=2
    raise SystemExit(code)
