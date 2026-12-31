"""Dormant typed CPWL native-layout child, no arbitrary executable or case.
Pre-Cargo layout proof and later one exact foreign fixture are distinct.
"""
import json,os,runpy,sys
from contextlib import contextmanager
from pathlib import Path
HERE=Path(__file__).resolve().parent
N=runpy.run_path(str(HERE/"windows-0111-standard-user-native-runtime.py"))
G=N["G"];need=N["need"]
def main():
    N["require_admission"]()
    C=runpy.run_path(str(HERE/"windows-0111-standard-user-cpwl-child.py"))
    P=C["P"];P["require_admission"]()
    need(len(sys.argv)==3 and sys.argv[1] in ("baseline","foreign","locale") and G["nonce"](sys.argv[2]))
    case,nonce=sys.argv[1:]
    if case=="foreign":N["require_self_foreign"]()
    work=Path.cwd();U=N["U"]
    need(HERE==work/"runtime"/"source" and Path(sys.executable)==work/"runtime"/"python"/"python.exe")
    R=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"));api=R["APIs"]()
    locale=os.environ.get("RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","false")=="true";need((case=="locale") is locale)
    if locale:L=runpy.run_path(str(HERE/"windows-0111-source-locale-loader-probe.py"));L["require_admission"](os.environ,internal=True)
    else:N["preload_fixture_source"]()
    collect=runpy.run_path(str(HERE/"windows-0111-standard-user-child.py"))["collect_proof"]
    claim=U["canonical"](work/"cpwl-claim.json");result=U["canonical"](work/"cpwl-result.json")
    with contextmanager(C["read_claim"])(api,claim) as env:
        if case=="locale":
            composite=os.environ.get("RF_EXACT_SOURCE_FIRST_LAYOUT_0111","false")=="true"
            child_env=env;F=None
            if composite:
                F=runpy.run_path(str(HERE/"windows-0111-source-first-composite.py"));F["require"](os.environ,internal=True)
                need(G["exact"](env["claim"],"harmlessClaim directClaim"));child_env={**env,"claim":env["claim"]["harmlessClaim"]}
            raw,failed=C["collect_bound"](child_env,nonce,lambda raw,n,**kw:collect(raw,n,native_layout=True,**kw))
            if not failed:
                harmless=json.loads(raw)
                try:
                    if composite:probe,direct=F["self_child"](api,child_env["claim"],env["claim"]["directClaim"],harmless)
                    else:probe=L["actual_child"](api,child_env["claim"],harmless)
                except L["ProbeFailure"] as problem:raise SystemExit(problem.code) from None
                except Exception as problem:
                    if composite and isinstance(problem,F["CompositeLocaleBoundaryFailure"]):
                        code=F["emit_locale_boundary"](problem,lambda:F["read_binding"](child_env["claim"],env["claim"]["directClaim"]),lambda raw:C["write_owned_result"](api,result,raw,env))
                        raise SystemExit(code) from None
                    if composite and isinstance(problem,(F["SelfFailure"],F["CompositeLocaleFailure"])):
                        if isinstance(problem,F["SelfFailure"]) and problem.code==154:
                            code=F["emit_read_failure"](problem,lambda:F["read_binding"](child_env["claim"],env["claim"]["directClaim"]),lambda raw:C["write_owned_result"](api,result,raw,env))
                            raise SystemExit(code) from None
                        raise SystemExit(problem.code) from None
                    raise SystemExit(L["EXIT_CODES"]["pre-probe"]) from None
                raw=G["canonical"]({"baselineProof":harmless,"localeLoader":probe,**({"directChildProof":direct} if composite else {})})
        elif case=="baseline":
            raw,failed=C["collect_bound"](env,nonce,lambda raw,n,**kw:collect(raw,n,native_layout=True,**kw))
        else:
            typed=env["claim"];need(G["exact"](typed,"harmlessClaim nativeClaim") and typed["nativeClaim"]["schema"]==3)
            native=typed["nativeClaim"];harmless=typed["harmlessClaim"]
            need(native["nonce"]==harmless["nonce"]==nonce and native["childToken"]==harmless["token"])
            preflight=collect(G["canonical"](harmless),nonce,verify_profile=True,native_layout=True);proof=json.loads(preflight);need(preflight==G["canonical"](proof))
            # Fixed plan/manifest, never an arbitrary external path.
            def read_held(path,digest,cap):
                path=U["canonical"](path)
                with api.held(path,False) as h:
                    size=api.file_identity(h[0],False)[3];need(0<size<=cap and h[2]==digest)
                    raw=path.read_bytes();need(len(raw)==size and N["sha"](raw)==digest)
                    row=json.loads(raw);need(raw==G["canonical"](row));return row
            plan=read_held(work/"native"/"source"/"native-plan.json",native["nativePlanSha256"],128<<10)
            manifest=read_held(work/"runtime-manifest.json",native["manifestSha256"],128<<10)
            source=read_held(work/"native"/"source"/"source-observation.json",native["sourceObservationSha256"],128<<10)
            need(source["status"]=="SOURCE_FIXTURES_PENDING_EXTERNAL_CALLER" and source["planSha256"]==native["nativePlanSha256"] and source["externalCallerVerified"] is False and source["source"]["nativeCandidateDllUsedBySourceTests"] is False)
            expected={"recipeHead":os.environ["GITHUB_SHA"],"recipeTree":os.environ["RF_EXPECTED_RECIPE_TREE"],"runId":int(os.environ["GITHUB_RUN_ID"]),"nonce":nonce}
            actual=N["actual_foreign_case"](native,expected,plan,work,proof,manifest,api)
            raw=G["canonical"](actual);failed=False
        C["write_owned_result"](api,result,raw,env,**({"self_foreign":True} if case=="foreign" else {}))
    if failed:raise SystemExit(2)
if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit(2) from None
