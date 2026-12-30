"""Future hosted-only tiny root object grammar probe; stops before real link."""
import hashlib,json,os,re,subprocess,sys
from pathlib import Path

import android_0111_root_driver_pins as sdk
import android_0111_root_link_witness as witness

TARGET="aarch64-linux-android"
MANIFEST=b"""[package]
name = "nsh-platform-android"
version = "0.11.1"
edition = "2024"
[workspace]
[lib]
name = "nsh"
crate-type = ["cdylib", "rlib"]
[profile.release]
opt-level = 3
lto = "fat"
codegen-units = 1
"""
LOCK=b"""version = 4

[[package]]
name = "nsh-platform-android"
version = "0.11.1"
"""
LIB=b'#[unsafe(no_mangle)]\npub extern "C" fn nsh_probe(x: u32) -> u32 { x.wrapping_add(1) }\n'
BUILD=b'''fn main() {
    println!("cargo:rustc-link-arg-cdylib=-Wl,-z,max-page-size=16384");
    println!("cargo:rustc-link-arg-cdylib=-Wl,-z,common-page-size=16384");
    println!("cargo:rustc-link-arg-cdylib=-Wl,--pack-dyn-relocs=android");
}
'''
FILES={"Cargo.toml":MANIFEST,"Cargo.lock":LOCK,"src/lib.rs":LIB,"build.rs":BUILD}

def need(ok,label):
    if not ok:raise ValueError(label)

def sha(raw):return hashlib.sha256(raw).hexdigest()

def unique(pairs):
    out={}
    for k,v in pairs:
        need(k not in out,"PREFLIGHT_DUPLICATE_KEY");out[k]=v
    return out

def digest(value):return type(value) is str and re.fullmatch("[0-9a-f]{64}",value) is not None

def validate_receipt(row,pin):
    need(type(row) is dict and set(row)=={"schema","scope","target","driver","argumentCount","argvSha256","objectObservations","sentinelExit","realLinkerInvoked","productBuilt","objectBytesRetained","releaseAuthorized"},"PREFLIGHT_RECEIPT_SHAPE")
    need(type(row["schema"]) is int and row["schema"]==1 and row["scope"]=="SYNTHETIC_ROOT_SCOPE_PREFLIGHT_NOT_PRODUCT" and row["target"]==TARGET and row["driver"]==pin and type(row["argumentCount"]) is int and 0<row["argumentCount"]<=100000 and digest(row["argvSha256"]) and type(row["sentinelExit"]) is int and row["sentinelExit"]==86 and all(row[k] is False for k in ("realLinkerInvoked","productBuilt","objectBytesRetained","releaseAuthorized")),"PREFLIGHT_RECEIPT_SCOPE")
    rows=row["objectObservations"];need(type(rows) is list and 0<len(rows)<=8,"PREFLIGHT_RECEIPT_OBJECTS")
    fields={"target","ordinal","expectedCount","pathTokenSha256","basenameSha256","parentRelation","parentMatches","nameGrammarMatches"}
    relations={"EXPECTED_DEPS_DIRECT","EXPECTED_DEPS_RUSTC_TEMP_CHILD","OTHER_EXPECTED_DEPS_DESCENDANT","OTHER_OWNED_SOURCE","OUTSIDE_OWNED_SOURCE"}
    tokens=set()
    for i,x in enumerate(rows,1):
        need(type(x) is dict and set(x) in (fields,fields|{"basename"}) and x["target"]==TARGET and type(x["ordinal"]) is int and x["ordinal"]==i and type(x["expectedCount"]) is int and x["expectedCount"]==2 and digest(x["pathTokenSha256"]) and digest(x["basenameSha256"]) and x["pathTokenSha256"] not in tokens and x["parentRelation"] in relations and type(x["parentMatches"]) is bool and x["parentMatches"]==(x["parentRelation"]=="EXPECTED_DEPS_DIRECT") and type(x["nameGrammarMatches"]) is bool,"PREFLIGHT_OBJECT_ROW")
        if "basename" in x:
            n=x["basename"];need(x["parentRelation"] in ("EXPECTED_DEPS_DIRECT","EXPECTED_DEPS_RUSTC_TEMP_CHILD") and type(n) is str and re.fullmatch(r"[A-Za-z0-9_.+-]{1,160}\.rcgu\.o",n) and sha(n.encode())==x["basenameSha256"] and bool(witness.RNAME.fullmatch(n))==x["nameGrammarMatches"],"PREFLIGHT_BASENAME")
        tokens.add(x["pathTokenSha256"])
    return row

def main():
    env=dict(os.environ)
    required={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REF":"refs/heads/dot/android-0111-release-graph","GITHUB_RUN_ATTEMPT":"1","NSH_ROOT_SCOPE_PREFLIGHT_ONLY":"true"}
    need(all(env.get(k)==v for k,v in required.items()),"PREFLIGHT_HOSTED_GATE")
    workspace=Path(env["GITHUB_WORKSPACE"]).resolve(strict=True)
    head,tree=env["EXPECTED_HEAD"],env["EXPECTED_TREE"]
    need(bool(re.fullmatch("[0-9a-f]{40}",head)) and bool(re.fullmatch("[0-9a-f]{40}",tree)) and env["GITHUB_SHA"]==head and subprocess.check_output(["git","show","-s","--format=%H:%T","HEAD"],cwd=workspace,timeout=20).strip()==(head+":"+tree).encode(),"PREFLIGHT_RECIPE_IDENTITY")
    runner=Path(env["RUNNER_TEMP"]).resolve(strict=True)
    fixture=runner/"nsh-root-scope-preflight-fixture";audit=runner/"nsh-root-scope-preflight-audit"
    fixture.mkdir(mode=0o700,exist_ok=False);audit.mkdir(mode=0o700,exist_ok=False)
    (fixture/"src").mkdir()
    for name,raw in FILES.items():
        with (fixture/name).open("xb") as f:f.write(raw)
    sdk_file=workspace/"evidence/preinstalled-sdk.json"
    need(sdk_file.is_file() and not sdk_file.is_symlink() and sdk_file.stat().st_size==sdk.PRIOR_SDK_BYTES,"PREFLIGHT_SDK_RECEIPT_PATH")
    sdk_raw=sdk_file.read_bytes()
    pins=sdk.derive(sdk_raw)
    wrapper=(workspace/"rillframe-dist/android_0111_link_observer.py").resolve(strict=True)
    driver=sdk.SDK+"/"+sdk.DRIVERS[TARGET]["name"]
    for key in ("RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS","RUSTC_WORKSPACE_WRAPPER"):
        env.pop(key,None)
    env.update(RUSTC_WRAPPER=str(wrapper),CARGO_HOME=str(fixture/"cargo-home"),
               CARGO_TARGET_DIR=str(fixture/"target"),CARGO_INCREMENTAL="0",CARGO_NET_OFFLINE="true",
               CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=driver,NSH_AUDIT_DIR=str(audit),
               NSH_AUDIT_SOURCE=str(fixture),NSH_AUDIT_PART="android",NSH_AUDIT_ROOT_WITNESS="1",
               NSH_AUDIT_ROOT_DRIVER_PINS=json.dumps(pins,sort_keys=True,separators=(",",":")),
               NSH_ROOT_SCOPE_PREFLIGHT="1")
    need(subprocess.check_output(["rustc","--version"],cwd=fixture,env=env,timeout=20).startswith(b"rustc 1.99.1 "),"PREFLIGHT_RUST_VERSION")
    # No dependencies, no registry/network, exact synthetic locked profile.
    result=subprocess.run(["cargo","build","--locked","--offline","--release","--target",TARGET],
                          cwd=fixture,env=env,timeout=180,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    need(result.returncode==101 and len(result.stdout)+len(result.stderr)<=2<<20 and b"ROOT_SCOPE_PREFLIGHT_SENTINEL_EXIT_86" in result.stderr,"PREFLIGHT_EXPECTED_SENTINEL")
    path=audit/(TARGET+".scope-preflight.json");need(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<=16384,"PREFLIGHT_RECEIPT_PATH")
    row=validate_receipt(json.loads(path.read_bytes(),object_pairs_hook=unique),pins[TARGET])
    need(not (audit/(TARGET+".map")).exists() and not list((fixture/"target"/TARGET/"release").rglob("libnsh*.so")),"PREFLIGHT_LINK_OUTPUT_UNEXPECTED")
    for name,raw in FILES.items():need((fixture/name).read_bytes()==raw,"PREFLIGHT_FIXTURE_CHANGED")
    report={"schema":1,"scope":"SYNTHETIC_ROOT_SCOPE_PREFLIGHT_NOT_PRODUCT","recipe":head,"recipeTree":tree,"run":env["GITHUB_RUN_ID"],"attempt":1,"sdkReceiptSha256":sha(sdk_raw),"fixtureHashes":{name:sha(raw) for name,raw in FILES.items()},"cargoExit":result.returncode,"observation":row,"releaseAuthorized":False}
    out=workspace/"evidence/root-scope-preflight.json"
    with out.open("xb") as f:f.write(json.dumps(report,sort_keys=True,separators=(",",":")).encode()+b"\n")
    print("SYNTHETIC_ROOT_SCOPE_PREFLIGHT_COMPLETE_NO_LINK",flush=True)

if __name__=="__main__":
    try:main()
    except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError) as exc:
        label=str(exc) if isinstance(exc,ValueError) and re.fullmatch(r"[A-Z_]{1,64}",str(exc)) else type(exc).__name__
        print("ROOT_SCOPE_PREFLIGHT_BLOCKED",label,file=sys.stderr,flush=True)
        raise SystemExit(2)
