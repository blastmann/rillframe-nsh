"""Frozen Linux CLI candidate gate. Exact driver and harmless trace preflight.

Historical Linux proof used an implicit driver. The separate actual hosted
discovery now identifies the exact explicit cc driver; never use PATH/which
or substitute an ambient driver. Effective subprocess linker must be proved by the sole actual Linux root callback,
not inferred from read-only discovery or the harmless trace preflight.
"""
import contextlib
import hashlib
import json
from pathlib import Path, PurePosixPath
import platform
import re
import sys

import android_0111_four_patch_resolver as resolver
import android_0111_frozen_four_patch_lock as frozen
from android_0111_producer_lock import hosted_stage_gate,selected_profile
from android_0111_root_link_witness import (
    Held, actual_driver_pin, expected_driver_pin, lexical_driver, validate_driver_pin,
)

TARGET="x86_64-unknown-linux-gnu"
# Exact actual hosted read-only driver discovery, run52739664297/job163229424847.
# This pin identifies the driver only; GCC returned bare ld. Exact subsequent
# Rust/strace harmless preflight is separately pinned; actual effective
# subprocess linker remains unproven until the root callback succeeds.
REVIEWED_LINUX_DRIVER={'path': '/usr/bin/cc', 'pin': {'bytes': 1023032, 'name': 'cc', 'pathTokenSha256': 'cb4aa367d4edfbc27b77eba9c551fb7aa7a4ac28c1cce753a8cf1a394db32e0f', 'resolvedPathTokenSha256': 'fb1a3790b7c50ccd050931ec0b071a38094000f715758cabbaa28142e37fed73', 'sha256': '1b99826121ae6682a634e5efe09bd3e3df58ce58e0b28f849114ab5b89139c26'}, 'observationReceiptSha256': '5ce636be7ffe6a4a89175efa88e37aa4f6db3829896f9b20b97fcd15be32ed38'}
OBSERVATION=Path(__file__).resolve().parent/"candidates/android-cli-0111-four-patches/linux-driver-observation.json"
REVIEWED_EFFECTIVE_LINKER_AUDIT="558061caf11fe1afaf0f940bed9a0989743bdcbe86444d962c1d0bf49d9b9716"

def reviewed_spec():
    row=REVIEWED_LINUX_DRIVER
    resolver.require(type(row) is dict and set(row)=={"path","pin","observationReceiptSha256"},
                     "LINUX_DRIVER_PIN_NOT_REVIEWED")
    path=row["path"]
    resolver.require(isinstance(path,str) and path.startswith("/") and "//" not in path and
                     not any(ord(c)<32 or ord(c)==127 for c in path) and
                     str(PurePosixPath(path))==path and
                     all(x not in (".","..") for x in PurePosixPath(path).parts) and
                     bool(re.fullmatch("[0-9a-f]{64}",row["observationReceiptSha256"])),
                     "LINUX_DRIVER_SPEC_IDENTITY")
    pin=validate_driver_pin(row["pin"])
    resolver.require(pin["name"]==PurePosixPath(path).name and
                     pin["pathTokenSha256"]==hashlib.sha256(path.encode()).hexdigest(),
                     "LINUX_DRIVER_SPEC_PIN")
    return row

def reviewed_observation(spec, path=OBSERVATION):
    raw=resolver.bounded(path,32<<10)
    resolver.require(len(raw)==5304 and resolver.sha(raw)==spec["observationReceiptSha256"]
                     =="5ce636be7ffe6a4a89175efa88e37aa4f6db3829896f9b20b97fcd15be32ed38",
                     "LINUX_DRIVER_OBSERVATION_BYTES")
    row=json.loads(raw,object_pairs_hook=resolver.unique)
    resolver.require(row["scope"]=="FROZEN_LINUX_EXPLICIT_DRIVER_DISCOVERY_ONLY" and row["candidateOnly"] is True
                     and row["run"]=="52739664297" and row["attempt"]==1 and row["recipe"]=="35b540fde5931ebce556512793e3ecb4749d896d"
                     and row["tree"]=="a7f6dc24e83ceff7c1d9c24a40fba415ed23569b" and row["target"]==TARGET
                     and row["driver"]["path"]==spec["path"] and row["driver"]["pin"]==spec["pin"]
                     and row["driver"]["resolved"]==row["gcc"]["resolved"]=="/usr/bin/x86_64-linux-gnu-gcc-13"
                     and row["driver"]["fullVersion"]==row["gcc"]["fullVersion"]=="13.3.0"
                     and row["driver"]["pin"]["sha256"]==row["gcc"]["pin"]["sha256"]
                     and row["collect2"]["path"]==row["collect2"]["resolved"]=="/usr/libexec/gcc/x86_64-linux-gnu/13/collect2"
                     and row["ld"]["resolved"]==row["ldAlias"]["resolved"]=="/usr/bin/x86_64-linux-gnu-ld.bfd"
                     and row["linkerDiscovery"]["reported"]=="ld" and row["linkerDiscovery"]["effectiveLinkerProven"] is False
                     and row["rustcObservation"]=={"status":"NOT_OBSERVED"}
                     and all(row[k] is False for k in ("compilerBuildInvoked","linkerInvoked","productBuilt","native","relink","rightsApproved","releaseAuthorized","defaultAuthorized")),
                     "LINUX_DRIVER_OBSERVATION_SCOPE")
    for name in ("driver","gcc","collect2","ld","ldAlias","packageQuery"):
        item=row[name];pin=validate_driver_pin(item["pin"])
        resolver.require(pin["name"]==PurePosixPath(item["path"]).name
                         and pin["pathTokenSha256"]==hashlib.sha256(item["path"].encode()).hexdigest()
                         and pin["resolvedPathTokenSha256"]==hashlib.sha256(item["resolved"].encode()).hexdigest(),
                         "LINUX_DRIVER_OBSERVATION_PATH_TOKEN")
    return row

def require_effective_linker_audit(env):
    from linux_0111_actual_link_trace import fixture_receipt,held_tools,PREFLIGHT_SHA
    resolver.require(REVIEWED_EFFECTIVE_LINKER_AUDIT==PREFLIGHT_SHA and env.get("NSH_LINUX_EFFECTIVE_AUDIT")=="1" and env.get("LINUX_FROZEN_CLI_ONLY")=="true" and env.get("NSH_AUDIT_PART")=="linux-cli",
                     "LINUX_EFFECTIVE_LINKER_AUDIT_NOT_ADMITTED")
    path=OBSERVATION.parent/"linux-trace-preflight.json"
    proof=fixture_receipt(path)
    with contextlib.ExitStack() as stack:
        pins,mh=held_tools(stack,proof)
        for p,h,item in pins.values():h.recheck()
        mh.recheck()
    return proof

def require_reviewed_linux_driver(root,env,*,quickjs_path=False):
    # Source/recipe/run identity and exact opt-in, like Android. No actual
    # compiler invocation here. The missing reviewed pin fails before probing
    # files or running a build, even on a genuine hosted runner.
    spec=reviewed_spec()
    resolver.require(sys.platform=="linux" and platform.machine().lower() in ("x86_64","amd64"),
                     "LINUX_CANDIDATE_PLATFORM")
    resolver.require(env.get("NSH_USE_QUICKJS_PATH_LOCK","false")==("true" if quickjs_path else "false"),"LINUX_QUICKJS_MODE")
    if quickjs_path:
        hosted_stage_gate(root,selected_profile(True).CANDIDATE_LOCK,env,quickjs_path=True)
    else:
        hosted_stage_gate(root,frozen.CANDIDATE_LOCK,env)
    pins=json.loads(env.get("NSH_AUDIT_ROOT_DRIVER_PINS","{}"),object_pairs_hook=resolver.unique)
    resolver.require(env.get("NSH_AUDIT_ROOT_WITNESS")=="1"
                     and type(pins) is dict and set(pins)=={TARGET}
                     and expected_driver_pin(env,TARGET)==spec["pin"],
                     "LINUX_CANDIDATE_ROOT_WITNESS_REQUIRED")
    observation=reviewed_observation(spec)
    resolver.require(env.get("ImageOS")==observation["image"] and env.get("ImageVersion")==observation["imageVersion"],
                     "LINUX_DRIVER_IMAGE_DRIFT")
    require_effective_linker_audit(env)
    # Current complete discovered tool set must match before/after product.
    with contextlib.ExitStack() as stack:
        for name in ("driver","gcc","collect2","ld","ldAlias","packageQuery"):
            row=observation[name];path=lexical_driver(row["path"]);resolved=path.resolve(strict=True)
            resolver.require(str(resolved)==row["resolved"],"LINUX_DRIVER_CURRENT_IDENTITY")
            held=Held(stack,resolved,256<<20)
            resolver.require(actual_driver_pin(path,held)==row["pin"],"LINUX_DRIVER_CURRENT_IDENTITY")
            held.recheck()
    # The real final-root witness holds actual bytes through the real driver.
    # The source gate above is only a preflight; no native/relink authority.
    return spec

def verify_cli_receipt(path,cli_sha,proof,spec,env,*,quickjs_path=False):
    data=resolver.bounded(path,4<<20)
    row=json.loads(data,object_pairs_hook=resolver.unique)
    profile=selected_profile(quickjs_path)
    resolver.require(proof.get("mode")==("FROZEN_QUICKJS_PATH_CANDIDATE_ONLY" if quickjs_path else "FROZEN_CANDIDATE_ONLY")
                     and proof.get("lockSha256")==profile.CANDIDATE_LOCK
                     and proof.get("receiptSha256")==profile.RECEIPT_SHA
                     and proof.get("releaseAuthorized") is False
                     and isinstance(cli_sha,str) and bool(re.fullmatch("[0-9a-f]{64}",cli_sha))
                     and bool(re.fullmatch("[0-9a-f]{40}",env.get("GITHUB_SHA","")))
                     and bool(re.fullmatch("[1-9][0-9]{1,19}",env.get("GITHUB_RUN_ID","")))
                     and env.get("GITHUB_RUN_ATTEMPT")=="1"
                     and row.get("commit")==resolver.SOURCE and row.get("tree")==resolver.TREE
                     and row.get("cargoLockSha256")==profile.CANDIDATE_LOCK
                     and row.get("cliSha256")==cli_sha and row.get("lockSelection")==proof
                     and row.get("linuxDriverPin")==spec["pin"]
                     and row.get("linuxDriverObservationReceiptSha256")==spec["observationReceiptSha256"]
                     and row.get("cliVersion")=="nsh 0.11.1 (9b9260c)"
                     and row.get("target")=="linux" and
                     isinstance(row.get("rustc"),str) and row["rustc"].startswith("rustc 1.99.1 ")
                     and row.get("recipe")==env.get("GITHUB_SHA") and row.get("run")==env.get("GITHUB_RUN_ID")
                     and row.get("attempt")=="1" and row.get("candidateOnly") is True,
                     "FROZEN_LINUX_CLI_RECEIPT_IDENTITY")
    return resolver.sha(data)
