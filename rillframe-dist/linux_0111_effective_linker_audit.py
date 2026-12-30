"""Pure prospective root effective-linker exec-trace oracle. No execution."""
import hashlib
import re

MAX_TRACE=8<<20
# strace -f -qq -e trace=execve,execveat, explicit -o file.
# Reject unhandled/unfinished rows: no false proof from ambiguous trace.
ROW=re.compile(rb'([1-9][0-9]{0,9})[ \t]+execve\("(/[A-Za-z0-9_./+-]{1,4095})",.*\)[ \t]+=[ \t]+(0|-1 (?:ENOENT|EACCES) \([^\r\n]{1,120}\))')
HEX=re.compile(r"[0-9a-f]{64}")
def need(ok,label):
    if not ok:raise ValueError(label)
def sha(data):return hashlib.sha256(data).hexdigest()
def parse_trace(raw,expected):
    need(type(raw) is bytes and 0<len(raw)<=MAX_TRACE and raw.endswith(b"\n"),"LINUX_EXEC_TRACE_BOUND")
    need(type(expected) is dict and bool(expected),"LINUX_EXEC_TRACE_EXPECTED")
    # Caller must supply held actual executable identities, not ambient path
    # discovery. Each key is an exact admitted exec spelling.
    for path,row in expected.items():
        need(type(path) is str and re.fullmatch(r"/[A-Za-z0-9_./+-]{1,4095}",path) is not None
             and "//" not in path and all(x not in (".","..") for x in path.split("/")),"LINUX_EXEC_TRACE_PATH")
        need(type(row) is dict and set(row)=={"role","sha256","resolvedPathTokenSha256","bytes"}
             and row["role"] in ("driver","collect2","gnu-linker","rust-lld-wrapper","rust-lld")
             and type(row["bytes"]) is int and 0<row["bytes"]<=256<<20
             and all(type(row[k]) is str and HEX.fullmatch(row[k]) for k in ("sha256","resolvedPathTokenSha256")),
             "LINUX_EXEC_TRACE_PIN")
    observed=[];failed=0
    for line in raw.splitlines():
        need(0<len(line)<=1<<20,"LINUX_EXEC_TRACE_LINE")
        m=ROW.fullmatch(line)
        need(m is not None,"LINUX_EXEC_TRACE_GRAMMAR")
        path=m.group(2).decode("ascii")
        if m.group(3)!=b"0":
            failed+=1;need(failed<=128,"LINUX_EXEC_TRACE_FAILED_CAP");continue
        need(path in expected,"LINUX_EXEC_TRACE_UNKNOWN_EXEC")
        row=expected[path]
        observed.append({"role":row["role"],"pathTokenSha256":sha(path.encode()),**{k:row[k] for k in ("sha256","resolvedPathTokenSha256","bytes")}})
        need(len(observed)<=8,"LINUX_EXEC_TRACE_SUCCESS_CAP")
    roles=tuple(x["role"] for x in observed)
    need(roles in (("driver","collect2","gnu-linker"),("driver","collect2","rust-lld"),
                   ("driver","collect2","rust-lld-wrapper","rust-lld")),"LINUX_EXEC_TRACE_CHAIN")
    # A successful root driver invocation and exact held checks before/after
    # remain external mandatory prerequisites. This parser is not authority.
    return {"scope":"OBSERVED_EXEC_TRACE_CANDIDATE_ONLY","rawBytes":len(raw),"rawSha256":sha(raw),
            "failedExecCount":failed,"successfulExecs":observed,"terminalRole":roles[-1],
            "rootDriverExitVerified":False,"heldPreAndPostVerified":False,"releaseAuthorized":False}
