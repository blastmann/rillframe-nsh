"""Dormant composite-only finite locale boundary diagnostics; standalone unchanged."""
import hashlib,json,os,time,runpy
from pathlib import Path
APPROVED_COMPOSITE_BOUNDARY_SHA256="f2efa4eb9935891f160e620cad031ce8204252e1bc5074397c960f5f12be9461" # separate ordinary/probe internal role review
PHASES=("admission","claim","layout-pin","system-path","win-bind","host-handle","runtime-bind","held-open","held-pre-meta","initial-inventory-observe","initial-inventory-mismatch","loader-envelope","held-post-meta","held-close","result-assembly","result-validation")
CODES={phase:158+i for i,phase in enumerate(PHASES)}
ALLOWED_ADDITION_INDEX=48
ALLOWED_ADDITION_PIN={"base":"system32","relative":"ntmarta.dll","sha256":"f2bfd7121052ddfa5affae30efa070ac98052d76e6a5723f31ff75171c561974","signatureSha256":"0b13e3bd7119b9382267c8b6892134f9929fcfa8d09e266429391a7e56e94347","size":224584}
def canonical(o):return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
def sha(raw):return hashlib.sha256(raw).hexdigest()
def need(ok):
    if not ok:raise ValueError("COMPOSITE_LOCALE_BOUNDARY_NONPASS")
def policy():
    return {"schema":1,"scope":"COMPOSITE_LOCALE_BOUNDARY_FAILURE_ONLY","codes":CODES,"inventoryDeltaOnlyOnValidatedSubsetMismatch":True,"standaloneUnchanged":True,"exactCompositeInternalAdmissionRequired":True,"compositeProbeFlags":["false","true"],"missingProbeFlagMeansOrdinary":True,"localeBaselineAfterDirectPreRead":{"allowEqual":True,"soleAddedIndex":ALLOWED_ADDITION_INDEX,"soleAddedPin":ALLOWED_ADDITION_PIN,"removedAllowed":False,"unknownAllowed":False},"candidateLoaded":False,"nativeAuthorized":False,"releaseAuthorized":False}
def admit():
    need(APPROVED_COMPOSITE_BOUNDARY_SHA256 is not None and sha(canonical(policy()))==APPROVED_COMPOSITE_BOUNDARY_SHA256)
def require_composite():
    # Own admission alone must not admit the standalone locale route. The
    # exact composite source's internal role gate must also pass before APIs.
    need(os.environ.get("RF_EXACT_SOURCE_FIRST_LAYOUT_0111")=="true" and os.environ.get("RF_STANDARD_USER_NATIVE_0111")=="true" and os.environ.get("RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111")=="true" and os.environ.get("RF_COMPOSITE_LAYOUT_PROBE_0111","false") in ("true","false"))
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
def locale_baseline(N,pins,baseline,observed):
    # No replacement of harmless childProof. Derive a locale-only snapshot
    # after the same child's actual direct pre-read, from its held verified
    # mapped module inventory and the parent's still-held exact signed pins.
    G=N["G"];need(type(baseline) is dict and len(pins)==78 and pins==N["layout_pins"]() and pins[ALLOWED_ADDITION_INDEX]==ALLOWED_ADDITION_PIN)
    before=baseline["moduleSubset"];N["selected_rows"](pins,before);N["selected_rows"](pins,observed)
    old=set(before["indexes"]);new=set(observed["indexes"]);added=sorted(new-old)
    need(old<=new and added in ([],[ALLOWED_ADDITION_INDEX]))
    current=json.loads(G["canonical"](baseline));current["moduleSubset"]=json.loads(G["canonical"](observed))
    # Compact marker only; exact original childProof plus this marker
    # deterministically reconstruct the full derived baseline. Its hashes
    # are already present in the existing localeLoader record.
    return current,(ALLOWED_ADDITION_INDEX if added else None)
def validate_locale_baseline(N,pins,baseline,added_index):
    need(added_index is None or type(added_index) is int and added_index==ALLOWED_ADDITION_INDEX)
    G=N["G"];before=baseline["moduleSubset"];N["selected_rows"](pins,before)
    ix=before["indexes"]
    if added_index is not None:need(added_index not in ix);ix=sorted([*ix,added_index])
    subset={"indexes":ix,"count":len(ix),"sha256":sha(G["canonical"]([pins[i] for i in ix]))}
    current,expected=locale_baseline(N,pins,baseline,subset)
    need(expected==added_index and type(expected) is type(added_index));return current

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
        current=baseline
        def inventory():return L["exact_inventory"](current["moduleSubset"],observe_inventory())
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
            current,transition=locale_baseline(N,pins,baseline,observed)
            # Only the derived locale baseline is used from this point. All
            # subsequent existing before/during/after comparisons stay exact.
            delta=None
            phase="loader-envelope"
            row=L["observe_exact"](win,path,held,host,inventory,token_check,time.monotonic,os.environ)
            phase="held-post-meta"
            need0(held[2]==pin["sha256"] and api.file_identity(held[0],False)[3]==pin["size"] and G["digest"](held[1]));host_identity=held[1]
            phase="held-close"
        phase="result-assembly"
        row.update(hostIdentitySha256=host_identity,nonce=claim["nonce"],baselineSha256=L["sha"](L["canonical"](current)),hostPinSha256=L["sha"](L["canonical"](pin)),moduleSubsetSha256=current["moduleSubset"]["sha256"],tokenSha256=L["sha"](L["canonical"](current["token"])))
        phase="result-validation";return L["validate_result"](row,claim,current),transition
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
