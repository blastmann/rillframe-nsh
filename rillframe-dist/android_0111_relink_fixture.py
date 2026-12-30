"""Exact owned tiny NDK fixture only -- never product Cargo or release."""
import contextlib,hashlib,json,os,re,sys
from pathlib import Path,PurePosixPath
import android_0111_actual_relink_capture as C
from android_0111_root_link_witness import Held,actual_driver_pin,exactpath,need,pack,sha,validate_driver_pin
from android_0111_root_driver_pins import SDK,DRIVERS,PINS,TOOLCHAIN
from android_0111_relink_trusted_caller import effective_linker

TARGET="aarch64-linux-android"
NDK=SDK+"/ndk/30.0.16248370"
BIN=NDK+"/toolchains/llvm/prebuilt/linux-x86_64/bin"
SOURCE=b"int nsh_owned_fixture(void) { return 7; }\n"
ROLES={"search-directory","direct-input","library-candidate","direct"}

def scope_shape(value,roots,role):
    # Only finite labels and hashed identities, not the actual names.
    need(role in ROLES,"FIXTURE_SCOPE_ROLE")
    raw=str(value);p=Path(raw);absolute=p.is_absolute();resolved=None
    try:resolved=p.resolve(strict=True)
    except OSError:pass
    canonical=resolved is not None and str(p)==str(resolved)
    def roles(q):
        return sorted({name for name,r in roots if q is not None and q.is_relative_to(r)})
    return {"role":role,"pathTokenSha256":sha(raw.encode()),"pathBytes":len(raw.encode()),"absolute":absolute,"resolved":resolved is not None,"canonical":canonical,"lexicalScopes":roles(p),"resolvedScopes":roles(resolved),"knownNdkBinParentSysroot":raw.startswith(BIN+"/../sysroot/") or raw==BIN+"/../sysroot","knownNdkBinParentLib":raw.startswith(BIN+"/../lib/"),"reason":"NOT_ABSOLUTE" if not absolute else "NOT_RESOLVED" if resolved is None else "NONCANONICAL" if not canonical else "OUTSIDE_SCOPE" if not roles(p) else "OTHER"}

class DiagnosticCapture(C.RootCapture):
    def admit(self,p,role="direct"):
        try:return super().admit(p,role)
        except (ValueError,OSError) as exc:
            if not self.failure:self.failure=scope_shape(p,self.roots,role)
            raise

def trace_line_shape(line,allowed):
    # Classify only exact syscall names and finite output-shape features.
    known=(b"openat",b"openat2",b"execve",b"execveat",b"clone",b"clone3",b"fork",b"vfork",b"wait4",b"waitid",b"exit",b"exit_group")
    syscall=next((n.decode() for n in known if line.startswith(n+b"(")),"OTHER")
    success_open=C.OPEN.fullmatch(line) is not None
    success_exec=C.EXEC.fullmatch(line)
    refused=re.search(rb"\s+=\s+-1 [A-Z0-9]+ \([^\r\n]{1,160}\)$",line) is not None
    role="UNKNOWN"
    if success_exec:
        try:role=allowed.get(success_exec.group(1).decode("ascii"),"UNKNOWN")
        except UnicodeError:pass
    need(role in {"driver","clang","lld","env","shell","dirname","readlink","realpath","UNKNOWN"},"FIXTURE_TRACE_ROLE")
    return {"syscall":syscall,"rowSha256":sha(line),"rowBytes":len(line),"unfinished":b"<unfinished ...>" in line,"resumed":line.startswith(b"<... "),"successOpenGrammar":success_open,"successExecGrammar":bool(success_exec),"failedErrnoGrammar":refused,"positiveResult":re.search(rb"\s+=\s+[0-9]+",line) is not None,"fdAnnotation":re.search(rb"[0-9]+<[^>]+>",line) is not None,"absoluteFdAnnotation":re.search(rb"[0-9]+</",line) is not None,"ellipsis":b"..." in line,"knownExecRole":role}

def trace_diagnostic(rows,allowed,entropy_cwd=None):
    # Retain only a bounded set of novel trace shapes; never raw rows.
    need(type(rows) is dict and 0<len(rows)<=C.MAX_PIDS and sum(map(len,rows.values()))<=C.TRACE_CAP,"FIXTURE_TRACE_BOUND")
    counts={};examples={};entropy_rows=[];exec_rows=[];parents={};lineage=[]
    for pid,raw in sorted(rows.items()):
        lines=raw.splitlines();lineage.append({"pid":pid,"bytes":len(raw),"sha256":sha(raw),"terminalExitZero":bool(lines and lines[-1]==b"+++ exited with 0 +++")})
        for ordinal,line in enumerate(lines):
            if line==b"+++ exited with 0 +++":continue
            e=C.EXEC.fullmatch(line)
            if e:
                need(len(exec_rows)<128,"FIXTURE_EXEC_DIAGNOSTIC_CAP");path=e.group(1).decode("ascii")
                role=allowed.get(path,"UNKNOWN");need(role in {"driver","clang","lld","env","shell","dirname","readlink","realpath","UNKNOWN"},"FIXTURE_EXEC_ROLE")
                exec_rows.append({"pid":pid,"ordinal":ordinal,"role":role,"pathTokenSha256":sha(path.encode()),"rowSha256":sha(line),"rowBytes":len(line)})
            f=C.FORK.fullmatch(line)
            if f:
                child=int(f.group(1));need(child!=pid and child not in parents and len(parents)<C.MAX_PIDS,"FIXTURE_PARENT_DIAGNOSTIC");parents[child]=pid
            if entropy_cwd is not None and C.entropy_event(line,entropy_cwd) is not None:
                need(len(entropy_rows)<32,"FIXTURE_ENTROPY_DIAGNOSTIC_CAP")
                entropy_rows.append(sha(line));continue
            q=trace_line_shape(line,allowed);name=q["syscall"]
            bad=(name in {"openat","openat2","execve","execveat"} and not(q["successOpenGrammar"] or q["successExecGrammar"] or q["failedErrnoGrammar"])) or (name=="OTHER") or (q["successExecGrammar"] and q["knownExecRole"]=="UNKNOWN")
            if not bad:continue
            key=tuple((k,v) for k,v in sorted(q.items()) if k not in {"rowSha256","rowBytes"})
            counts[key]=counts.get(key,0)+1
            if key not in examples and len(examples)<32:examples[key]=q
    for q in lineage:q["parent"]=parents.get(q["pid"])
    roots=sorted(set(rows)-set(parents));complete=len(roots)==1 and set(parents)<=set(rows) and all(q["terminalExitZero"] for q in lineage)
    if complete:
        for pid in parents:
            seen=set();p=pid
            while p!=roots[0]:
                if p in seen or p not in parents:complete=False;break
                seen.add(p);p=parents[p]
    return {"execLineageDiagnostic":{"rootPids":roots,"lineage":lineage,"successfulExecs":exec_rows,"structuralLineageComplete":complete,"admitted":False},"traceFileCount":len(rows),"traceBytes":sum(map(len,rows.values())),"traceFileSha256SetSha256":sha(pack(sorted(sha(x) for x in rows.values()))),"knownEntropyEventCount":len(entropy_rows),"knownEntropyEventRowsSha256":sha(pack(sorted(entropy_rows))),"unknownRowCount":sum(counts.values()),"unknownShapeCount":len(counts),"examples":[dict(q,count=counts[k]) for k,q in examples.items()]}

def fixture_gate(env):
    need(env.get("ANDROID_RELINK_FIXTURE_ONLY")=="true" and env.get("NSH_AUDIT_PART")=="android" and env.get("ImageOS")=="ubuntu24" and env.get("ImageVersion")=="20261129.29.1","FIXTURE_MODE")
    return C.gate(env)

def run_fixture(env):
    runner=fixture_gate(env);pf,pfsha=C.read_preflight(env);root=runner/"nsh-0111-android-relink-fixture-private";root.mkdir(mode=0o700,exist_ok=False)
    home=root/"home";tmp=root/"tmp";home.mkdir(mode=0o700);tmp.mkdir(mode=0o700)
    controlled={"PATH":"/usr/bin","LANG":"C","LC_ALL":"C","HOME":str(home),"TMPDIR":str(tmp)}
    src=root/"fixture.c";obj=root/"fixture.o";out=root/"fixture.so";mapfile=root/"fixture.map";dep=root/"fixture.inputs.d"
    with src.open("xb") as f:f.write(SOURCE)
    driver=Path(SDK)/DRIVERS[TARGET]["name"]
    row={"schema":1,"scope":"ACTUAL_OWNED_TINY_ANDROID_ROOT_DIAGNOSTIC_NOT_PRODUCT","recipe":env["GITHUB_SHA"],"tree":env["EXPECTED_TREE"],"run":env["GITHUB_RUN_ID"],"attempt":"1","target":TARGET,"preflightSha256":pfsha,"sourceSha256":sha(SOURCE),"productCargoInvoked":False,"secondLinkInvoked":False,"releaseAuthorized":False,"rightsApproved":False}
    with contextlib.ExitStack() as stack:
        _,tools=C.tool_holds(stack,pf);C.check_tools(tools);held=Held(stack,driver,4096);need(actual_driver_pin(driver,held)==PINS[TARGET],"FIXTURE_DRIVER");row["driverPin"]=actual_driver_pin(driver,held)
        shold=Held(stack,src,4096);need(shold.digest==sha(SOURCE),"FIXTURE_SOURCE")
        rc,o,e=C.bounded_run([str(driver),"--no-default-config","-fPIC","-c",str(src),"-o",str(obj)],controlled,root/"compile",cap=1<<20,seconds=30)
        shold.recheck();held.recheck();C.check_tools(tools)
        row["compile"]={"exit":rc,"stdoutSha256":sha(o),"stderrSha256":sha(e),"stdoutBytes":len(o),"stderrBytes":len(e)}
        need(rc==0,"FIXTURE_COMPILE_EXIT");ohold=Held(stack,obj,1<<20);row["object"]={"bytes":ohold.size,"sha256":ohold.digest}
        argv=[str(driver),"--no-default-config","-shared",str(obj),"-o",str(out),"-Wl,--build-id=sha1","-Wl,-z,max-page-size=16384","-Wl,-Map,"+str(mapfile),"-Wl,--dependency-file="+str(dep),"-Wl,--no-as-needed","-llog","-ljnigraphics","-landroid","-ldl","-lm","-lc"]
        row["driverArgvSha256"]=sha(pack(argv))
        rc,o,e=C.bounded_run([*argv,"-###"],controlled,root/"probe",cap=1<<20,seconds=30);need(rc==0 and not o,"FIXTURE_PROBE")
        eff=effective_linker(e,tools["lld"][0]);row["effectiveProbeSha256"]=sha(e);row["effectiveArgvSha256"]=sha(pack(eff))
        capture=DiagnosticCapture.__new__(DiagnosticCapture);capture.stack=stack;capture.preheld={str(obj):ohold};capture.dirs={};capture.failure=None;capture.target=TARGET;capture.effective_aliases={}
        capture.roots=[("runner-temp",root),("android-ndk",exactpath(Path(NDK)))];capture.first_effective=eff;capture.output=out;capture.mapfile=mapfile;capture.first_dep=dep
        try:
            capture.prehold_candidates();row["prehold"]={"status":"OBSERVED","heldCount":len(capture.preheld)}
        except (ValueError,OSError,UnicodeError) as exc:
            row["prehold"]={"status":"NONPASS","reason":C.safe_code(exc),"scopeDiagnostic":capture.failure,"heldCount":len(capture.preheld)}
        allowed={str(driver):"driver",str(held.path):"driver"};diagnostic_allowed=dict(allowed)
        for role,(p,h) in tools.items():
            if role=="tracer":continue
            for q in (p,h.path):
                diagnostic_allowed[str(q)]=role
                if role!="env":allowed[str(q)]=role
        lld={str(tools["lld"][0]),str(tools["lld"][1].path)}
        # One tiny real first link even if prehold failed: diagnostic only.
        capture.recheck_aliases()
        rc,access,trace=C.trace_run(argv,controlled,root/"trace",tools["tracer"][0],allowed,driver,lld)
        capture.recheck_aliases();row["effectiveAliasBindings"]=capture.alias_observations()
        row["firstTrace"]=trace
        tracefiles=root/"trace"/"trace-files"
        try:row["traceDiagnostic"]=trace_diagnostic(C.trace_rows(tracefiles,read=True),diagnostic_allowed,str(exactpath(Path.cwd())))
        except (ValueError,OSError,UnicodeError) as exc:row["traceDiagnostic"]={"status":"NONPASS","reason":C.safe_code(exc)}
        for h in (*capture.preheld.values(),*capture.dirs.values()):h.recheck()
        shold.recheck();ohold.recheck();held.recheck();C.check_tools(tools)
        row["firstExit"]=rc
        if rc==0:
            held_outputs={}
            for name,p,cap in (("output",out,4<<20),("map",mapfile,8<<20),("depfile",dep,1<<20)):
                h=Held(stack,p,cap);held_outputs[name]=h;row[name]={"bytes":h.size,"sha256":h.digest};h.recheck()
            try:row["depfileCount"]=len(C.parse_depfile(held_outputs["depfile"].read(),out,[x[1] for x in capture.roots]))
            except (ValueError,OSError,UnicodeError) as exc:row["depfileParseReason"]=C.safe_code(exc)
    row["status"]="DIAGNOSTIC_CAPTURED_NOT_PRODUCT_PROOF"
    return row

def main():
    need(len(sys.argv)==1,"FIXTURE_ARGS");row=run_fixture(os.environ);raw=pack(row);need(len(raw)<=65536,"FIXTURE_RECEIPT_CAP")
    out=Path("evidence/android-relink-fixture.json");workspace=exactpath(os.environ["GITHUB_WORKSPACE"]);need(Path.cwd()==workspace and exactpath(workspace/out.parent)==workspace/out.parent and out.parent.is_dir() and not out.parent.is_symlink(),"FIXTURE_EVIDENCE_SCOPE")
    with out.open("xb") as f:f.write(raw)
    print("ANDROID_RELINK_TINY_FIXTURE_OBSERVED "+sha(raw),flush=True)
if __name__=="__main__":main()
