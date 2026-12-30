"""Frozen Linux CLI candidate gate. No reviewed effective driver yet.

Historical Linux proof used an implicit driver. Never infer an exact current
driver from it, never use PATH/which("cc"), and never substitute an ambient
driver. Future actual hosted source-only pin observation requires separate
review; this file intentionally blocks the frozen CLI build until then.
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
from android_0111_producer_lock import hosted_stage_gate
from android_0111_root_link_witness import (
    Held, actual_driver_pin, expected_driver_pin, lexical_driver, validate_driver_pin,
)

TARGET="x86_64-unknown-linux-gnu"
# Do not populate from an assumed compiler, package version or historic implicit
# link. Replace only through independently reviewed actual same-scope evidence.
REVIEWED_LINUX_DRIVER=None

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

def require_reviewed_linux_driver(root,env):
    # Source/recipe/run identity and exact opt-in, like Android. No actual
    # compiler invocation here. The missing reviewed pin fails before probing
    # files or running a build, even on a genuine hosted runner.
    spec=reviewed_spec()
    resolver.require(sys.platform=="linux" and platform.machine().lower() in ("x86_64","amd64"),
                     "LINUX_CANDIDATE_PLATFORM")
    hosted_stage_gate(root,frozen.CANDIDATE_LOCK,env)
    pins=json.loads(env.get("NSH_AUDIT_ROOT_DRIVER_PINS","{}"),object_pairs_hook=resolver.unique)
    resolver.require(env.get("NSH_AUDIT_ROOT_WITNESS")=="1"
                     and type(pins) is dict and set(pins)=={TARGET}
                     and expected_driver_pin(env,TARGET)==spec["pin"],
                     "LINUX_CANDIDATE_ROOT_WITNESS_REQUIRED")
    path=lexical_driver(spec["path"])
    with contextlib.ExitStack() as stack:
        held=Held(stack,path.resolve(strict=True),256<<20)
        resolver.require(actual_driver_pin(path,held)==spec["pin"],"LINUX_DRIVER_CURRENT_IDENTITY")
        held.recheck()
    # The real final-root witness holds actual bytes through the real driver.
    # The source gate above is only a preflight; no native/relink authority.
    return spec

def verify_cli_receipt(path,cli_sha,proof,spec,env):
    data=resolver.bounded(path,4<<20)
    row=json.loads(data,object_pairs_hook=resolver.unique)
    resolver.require(proof.get("mode")=="FROZEN_CANDIDATE_ONLY"
                     and proof.get("lockSha256")==frozen.CANDIDATE_LOCK
                     and proof.get("receiptSha256")==frozen.RECEIPT_SHA
                     and proof.get("releaseAuthorized") is False
                     and isinstance(cli_sha,str) and bool(re.fullmatch("[0-9a-f]{64}",cli_sha))
                     and bool(re.fullmatch("[0-9a-f]{40}",env.get("GITHUB_SHA","")))
                     and bool(re.fullmatch("[1-9][0-9]{1,19}",env.get("GITHUB_RUN_ID","")))
                     and env.get("GITHUB_RUN_ATTEMPT")=="1"
                     and row.get("commit")==resolver.SOURCE and row.get("tree")==resolver.TREE
                     and row.get("cargoLockSha256")==frozen.CANDIDATE_LOCK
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
