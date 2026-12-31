"""Dormant composite-only finite locale boundary diagnostics; standalone unchanged."""
import hashlib,json,os,time,runpy
from pathlib import Path
APPROVED_COMPOSITE_BOUNDARY_SHA256="88ba26ebb7966527a3a1eaab3a70c579a97a73b25bb4b0c64a566606d952aacf"
PHASES=("admission","claim","layout-pin","system-path","win-bind","host-handle","runtime-bind","held-open","held-pre-meta","initial-inventory-observe","initial-inventory-mismatch","loader-envelope","held-post-meta","held-close","result-assembly","result-validation")
CODES={phase:158+i for i,phase in enumerate(PHASES)}
def canonical(o):return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
def sha(raw):return hashlib.sha256(raw).hexdigest()
def need(ok):
    if not ok:raise ValueError("COMPOSITE_LOCALE_BOUNDARY_NONPASS")
def policy():
    return {"schema":1,"scope":"COMPOSITE_LOCALE_BOUNDARY_FAILURE_ONLY","codes":CODES,"inventoryDeltaOnlyOnValidatedSubsetMismatch":True,"standaloneUnchanged":True,"exactCompositeInternalAdmissionRequired":True,"candidateLoaded":False,"nativeAuthorized":False,"releaseAuthorized":False}
def admit():
    need(APPROVED_COMPOSITE_BOUNDARY_SHA256 is not None and sha(canonical(policy()))==APPROVED_COMPOSITE_BOUNDARY_SHA256)
def require_composite():
    # Own admission alone must not admit the standalone locale route. The
    # exact composite source's internal role gate must also pass before APIs.
    need(os.environ.get("RF_COMPOSITE_LAYOUT_PROBE_0111")=="true" and os.environ.get("RF_EXACT_SOURCE_FIRST_LAYOUT_0111")=="true" and os.environ.get("RF_STANDARD_USER_NATIVE_0111")=="true" and os.environ.get("RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111")=="true")
    F=runpy.run_path(str(Path(__file__).resolve().parent/"windows-0111-source-first-composite.py"))
    F["require"](os.environ,internal=True)
def decode(code):
    return next((p for p,c in CODES.items() if type(code) is int and c==code),None)
class BoundaryFailure(ValueError):
    def __init__(self,phase,delta=None):
        need(phase in CODES and (delta is None or phase=="initial-inventory-mismatch"))
        self.phase=phase;self.code=CODES[phase];self.delta=delta
        super().__init__("COMPOSITE_LOCALE_BOUNDARY_NONPASS")
def subset_delta(N,pins,expected,observed):
    # Both exact already observed subsets validated against the same existing
    # pinned inventory. No new module query or subprocess, no raw paths.
    a=N["selected_rows"](pins,expected);b=N["selected_rows"](pins,observed)
    need(a!=b)
    ai=set(expected["indexes"]);bi=set(observed["indexes"])
    def projection(ix):
        rows=[pins[i] for i in sorted(ix)]
        return {"count":len(rows),"sha256":sha(N["G"]["canonical"](rows))}
    return {"expected":expected,"observed":observed,"added":projection(bi-ai),"removed":projection(ai-bi),"knownPolicyMembership":True,"childReportedSubsetOnly":True,"baselineIndependentlyVerified":False,"observedIndependentlyVerified":False}
def validate_delta(N,pins,row):
    need(type(row) is dict and set(row)=={"expected","observed","added","removed","knownPolicyMembership","childReportedSubsetOnly","baselineIndependentlyVerified","observedIndependentlyVerified"} and row["knownPolicyMembership"] is row["childReportedSubsetOnly"] is True and row["baselineIndependentlyVerified"] is row["observedIndependentlyVerified"] is False)
    need(row==subset_delta(N,pins,row["expected"],row["observed"]));return row
def actual_child(L,api,claim,baseline):
    """Same original predicate order; only composite caller after own pre-read.
    Existing ProbeFailure140–148 retained; no new acceptance or loader action."""
    admit();require_composite()
    N=L["N"];G=L["G"];need0=L["need"];phase="admission";delta=None
    try:
        L["require_admission"](os.environ,internal=True)
        phase="claim"
        need0(G["nonce"](claim["nonce"]) and baseline["nonce"]==claim["nonce"] and baseline["token"]==claim["token"]);G["validate_token"](baseline["token"],claim["token"]["userSidSha256"])
        phase="layout-pin"
        pins=N["layout_pins"]();pin=L["policy"]()["expectedExistingSystemHost"]
        need0(pin in N["selected_rows"](pins,baseline["moduleSubset"]))
        phase="system-path"
        system=N["U"]["canonical"](api.system_root());path=N["U"]["canonical"](system/L["HOST"]);need0(path.parent==system and path.name.casefold()==L["HOST"])
        phase="win-bind";win=L["Win"](api)
        phase="host-handle";host=win.get(L["HOST"]);need0(type(host) is int and host>0)
        phase="runtime-bind";runtime=N["runtime"]()
        def observe_inventory():return runtime["module_subset"](api,Path(os.sys.executable).parent,system,pins,native_layout=True)
        def inventory():return L["exact_inventory"](baseline["moduleSubset"],observe_inventory())
        def token_check():return L["current_token_matches"](api,claim)
        phase="held-open"
        with api.held(path,False) as held:
            phase="held-pre-meta"
            need0(held[2]==pin["sha256"] and api.file_identity(held[0],False)[3]==pin["size"])
            phase="initial-inventory-observe";observed=observe_inventory()
            # Only if a complete exact pinned inventory returned, distinguish
            # a genuine strict mismatch. Never accept or retry with new baseline.
            phase="initial-inventory-mismatch"
            if observed!=baseline["moduleSubset"]:
                try:delta=subset_delta(N,pins,baseline["moduleSubset"],observed)
                except Exception:delta=None
            need0(L["exact_inventory"](baseline["moduleSubset"],observed)==baseline["moduleSubset"])
            phase="loader-envelope"
            row=L["observe_exact"](win,path,held,host,inventory,token_check,time.monotonic,os.environ)
            phase="held-post-meta"
            need0(held[2]==pin["sha256"] and api.file_identity(held[0],False)[3]==pin["size"] and G["digest"](held[1]));host_identity=held[1]
            phase="held-close"
        phase="result-assembly"
        row.update(hostIdentitySha256=host_identity,nonce=claim["nonce"],baselineSha256=L["sha"](L["canonical"](baseline)),hostPinSha256=L["sha"](L["canonical"](pin)),moduleSubsetSha256=baseline["moduleSubset"]["sha256"],tokenSha256=L["sha"](L["canonical"](baseline["token"])))
        phase="result-validation";return L["validate_result"](row,claim,baseline)
    except L["ProbeFailure"]:raise
    except Exception:raise BoundaryFailure(phase,delta) from None
def failure_payload(problem,binding,N,pins):
    # Existing result writer may add this *only* in exact composite child.
    # Failure code separately survives missing/failed write.
    p={"schema":1,"scope":"COMPOSITE_LOCALE_BOUNDARY_FAILURE_ONLY","phase":problem.phase,"rootExit":problem.code,"binding":binding,"inventoryDelta":problem.delta,"authority":False}
    validate_payload(p,binding,problem.code,N,pins)
    need(len(canonical(p))<=4096)
    return p
def validate_payload(p,binding,code,N,pins):
    need(type(p) is dict and set(p)=={"schema","scope","phase","rootExit","binding","inventoryDelta","authority"} and type(p["schema"]) is int and p["schema"]==1 and p["scope"]=="COMPOSITE_LOCALE_BOUNDARY_FAILURE_ONLY" and p["authority"] is False and p["binding"]==binding and type(code) is int and p["rootExit"]==code and decode(code) is not None and decode(code)==p["phase"])
    if p["inventoryDelta"] is not None:
        need(p["phase"]=="initial-inventory-mismatch")
        validate_delta(N,pins,p["inventoryDelta"])
    return p

def emit_failure(problem,binding,writer,N,pins):
    code=problem.code
    need(decode(code)==problem.phase)
    try:
        raw=N["G"]["canonical"](failure_payload(problem,binding(),N,pins))
        need(type(raw) is bytes and 0<len(raw)<=4096)
        writer(raw)
    except Exception:pass # finite root exit independent of writer
    return code

def parent_capture(code,raw,held_claim,expected_claim,binding,job,member,F,M,N,pins):
    """Exact existing natural drain/held claim; read-only failure observation.
    raw is None when optional owned result unavailable, never infer its bytes."""
    G=N["G"];phase=decode(code)
    need(phase is not None and type(held_claim) is type(expected_claim) is bytes and 0<len(held_claim)<=4096 and held_claim==expected_claim)
    env=json.loads(held_claim)
    need(held_claim==G["canonical"](env) and G["exact"](env,"schema claim claimIdentitySha256 resultIdentitySha256") and type(env["schema"]) is int and env["schema"]==1 and G["exact"](env["claim"],"harmlessClaim directClaim") and all(G["digest"](env[k]) for k in ("claimIdentitySha256","resultIdentitySha256")) and env["claimIdentitySha256"]!=env["resultIdentitySha256"])
    need(F["read_binding"](env["claim"]["harmlessClaim"],env["claim"]["directClaim"])==binding)
    need(job["rootSignaled"] is True and job["assigned"] is True and job["resumed"] is True and job["rootExit"]==code and job["totalProcesses"]==2 and job["activeProcesses"]==0)
    M["exact_two_drained"](member,code)
    root=next(r for r in member["members"] if r["role"]=="ROOT")
    need(root["identitySha256"]==binding["rootIdentitySha256"])
    payload=None
    if raw is not None:
        need(type(raw) is bytes and 0<len(raw)<=4096)
        payload=json.loads(raw);need(raw==G["canonical"](payload));validate_payload(payload,binding,code,N,pins)
    return {"phase":phase,"rootExit":code,"binding":binding,"claimBytes":len(held_claim),"claimSha256":sha(held_claim),"claimIdentitySha256":env["claimIdentitySha256"],"resultIdentitySha256":env["resultIdentitySha256"],"heldClaimUnchanged":True,"ownedResult":None if raw is None else {"bytes":len(raw),"sha256":sha(raw),"proof":payload},"authority":False}

def validate_parent_projection(row,binding,job,member,M,N,pins):
    G=N["G"]
    need(G["exact"](row,"phase rootExit binding claimBytes claimSha256 claimIdentitySha256 resultIdentitySha256 heldClaimUnchanged ownedResult authority") and row["authority"] is False and row["heldClaimUnchanged"] is True and row["binding"]==binding and decode(row["rootExit"]) is not None and row["phase"]==decode(row["rootExit"]))
    code=row["rootExit"]
    need(type(row["claimBytes"]) is int and 0<row["claimBytes"]<=4096 and all(G["digest"](row[k]) for k in ("claimSha256","claimIdentitySha256","resultIdentitySha256")) and row["claimIdentitySha256"]!=row["resultIdentitySha256"])
    need(job["rootSignaled"] is True and job["assigned"] is True and job["resumed"] is True and job["rootExit"]==code and job["totalProcesses"]==2 and job["activeProcesses"]==0)
    M["exact_two_drained"](member,code);root=next(r for r in member["members"] if r["role"]=="ROOT");need(root["identitySha256"]==binding["rootIdentitySha256"])
    observed=row["ownedResult"]
    if observed is not None:
        need(G["exact"](observed,"bytes sha256 proof"));proof=validate_payload(observed["proof"],binding,code,N,pins);raw=G["canonical"](proof)
        need(type(observed["bytes"]) is int and 0<observed["bytes"]==len(raw)<=4096 and observed["sha256"]==sha(raw))
    return row
