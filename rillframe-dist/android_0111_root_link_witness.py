#!/usr/bin/env python3
"""Opt-in exact final-root GNU-driver witness. Source candidate; no release authority."""
import contextlib, hashlib, json, os, re, shlex, stat, struct, subprocess, sys
from pathlib import Path

ROOTS={"aarch64-linux-android":(2,183,2),"armv7-linux-androideabi":(1,40,2),"x86_64-linux-android":(2,62,2),"x86_64-unknown-linux-gnu":(2,62,17)}
RNAME=re.compile(r"nsh(?:-[0-9a-f]{16})?\.(?:nsh\.(?:[0-9a-f]{8}|[1-9a-f][0-9a-f]{8,15})-cgu\.[0-9]{1,3}|[0-9a-z]{10,80})\.rcgu\.o")
TOK=re.compile(r"(?P<path>/[^\s()<>]+?\.(?:rlib|a|o|so(?:\.[0-9]+)*))(?=\(|[\s:]|$)(?:\((?P<member>[^\r\n()]{1,4096})\))?")
def need(ok,label):
    if not ok:raise ValueError(label)
def sha(data):return hashlib.sha256(data).hexdigest()
def pack(data):return json.dumps(data,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")+b"\n"
def hosted(e):
    need(e.get("GITHUB_ACTIONS")=="true" and e.get("RUNNER_ENVIRONMENT")=="github-hosted" and e.get("GITHUB_REPOSITORY")=="blastmann/rillframe-nsh" and e.get("NSH_AUDIT_ROOT_WITNESS")=="1","ROOT_GATE")
def exactpath(path):
    p=Path(path)
    need(p.is_absolute() and p==p.resolve(strict=True) and not p.is_symlink(),"NONCANONICAL_PATH")
    return p
def identity(st):
    return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
class Held:
    # Hosted isolated build: descriptors bind the file contents observed
    # before/after the real driver. This is not a mandatory write/share lock.
    def __init__(self,stack,path,max_bytes):
        self.path=exactpath(path)
        fd=os.open(self.path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
        self.file=stack.enter_context(os.fdopen(fd,"rb"))
        st=os.fstat(self.file.fileno());need(stat.S_ISREG(st.st_mode) and 0<st.st_size<=max_bytes,"INPUT_FILE")
        self.key=identity(st);self.size=st.st_size;self.digest=self.hash()
        self.recheck()
    def hash(self):
        self.file.seek(0);h=hashlib.file_digest(self.file,"sha256").hexdigest();self.file.seek(0);return h
    def recheck(self):
        need(exactpath(self.path)==self.path and identity(self.path.stat())==identity(os.fstat(self.file.fileno()))==self.key and self.hash()==self.digest,"INPUT_CHANGED")
    def read(self):
        self.file.seek(0);b=self.file.read(self.size+1);self.file.seek(0);need(len(b)==self.size and sha(b)==self.digest,"INPUT_CHANGED");return b
def elf(rel,target):
    cls,machine,_=ROOTS[target];h=rel.file.read(64);rel.file.seek(0)
    need(len(h)>=52 and h[:4]==b"\x7fELF" and h[4]==cls and h[5]==1 and struct.unpack_from("<HH",h,16)==(1,machine),"OBJECT_ELF")
def flatten(argv,stack,source,outdir,audit):
    # GNU driver response files are supported only one level deep and under
    # the actual owned build/audit roots. The real driver receives original argv.
    expanded=[];responses=[]
    for a in argv:
        need(type(a) is str and "\0" not in a and "\r" not in a and "\n" not in a,"ARGV_CONTROL")
        if a.startswith("@"):
            p=exactpath(a[1:]);need(p.is_relative_to(source) or p.is_relative_to(audit),"RESPONSE_SCOPE")
            q=Held(stack,p,4<<20); tokens=shlex.split(q.read().decode("utf8",errors="strict"),posix=True)
            need(tokens and all(not x.startswith("@") and not any(c in x for c in "\r\n\0") for x in tokens),"RESPONSE_NESTED")
            responses.append(q);need(len(responses)<=100,"RESPONSE_COUNT_CAP");expanded.extend(tokens)
        else:expanded.append(a)
    need(len(expanded)<=100000 and len(pack(expanded))<=8<<20,"ARGV_CAP")
    return expanded,responses
def expected_outdir(source,target):
    need(target in ROOTS,"ROOT_TARGET")
    # Exact prior hosted map evidence: three explicit Android ABI targets,
    # one Linux HOST target (no target triple subdirectory).
    return source/"target"/"release"/"deps" if target=="x86_64-unknown-linux-gnu" else source/"target"/target/"release"/"deps"

def scope_observation(p,source,outdir,target,ordinal):
    # Lexical diagnostic only. Never resolve/open a rejected path, never
    # publish its directory, and do not broaden the production acceptance gate.
    need(target in ROOTS and type(ordinal) is int and 1<=ordinal<=100000,"SCOPE_DIAGNOSTIC_IDENTITY")
    name_ok=RNAME.fullmatch(p.name) is not None
    direct=p.parent==outdir
    if direct:relation="EXPECTED_DEPS_DIRECT"
    elif p.parent.parent==outdir and re.fullmatch(r"rustc[A-Za-z0-9]{6,32}",p.parent.name):
        relation="EXPECTED_DEPS_RUSTC_TEMP_CHILD"
    elif p.parent.is_relative_to(outdir):relation="OTHER_EXPECTED_DEPS_DESCENDANT"
    elif p.parent.is_relative_to(source):relation="OTHER_OWNED_SOURCE"
    else:relation="OUTSIDE_OWNED_SOURCE"
    row={"target":target,"ordinal":ordinal,"expectedCount":ROOTS[target][2],
         "pathTokenSha256":sha(str(p).encode()),"basenameSha256":sha(p.name.encode()),
         "parentRelation":relation,"parentMatches":direct,"nameGrammarMatches":name_ok}
    # Public crate-generated basename only, from exact intended directory or
    # its immediate rustc-shaped child. No arbitrary external filename/path.
    if relation in ("EXPECTED_DEPS_DIRECT","EXPECTED_DEPS_RUSTC_TEMP_CHILD") and re.fullmatch(r"[A-Za-z0-9_.+-]{1,160}\.rcgu\.o",p.name):
        row["basename"]=p.name
    return row

def binding(argv,stack,source,outdir,audit,target,mapfile):
    source=exactpath(source);outdir=exactpath(outdir);audit=exactpath(audit)
    need(outdir==expected_outdir(source,target),"ROOT_OUTDIR")
    need(mapfile.parent==audit and mapfile.name==target+".map" and not mapfile.exists() and not mapfile.is_symlink(),"ROOT_MAP")
    values,rsp=flatten(argv,stack,source,outdir,audit)
    need(values.count("-Wl,-Map,"+str(mapfile))==1 and sum(x.startswith("-Wl,-Map") for x in values)==1,"MAP_ARG")
    outputs=[values[i+1] for i,a in enumerate(values[:-1]) if a=="-o"]
    need(len(outputs)==1,"OUTPUT_ARG")
    output=Path(outputs[0]);need(output.is_absolute() and output.parent==outdir and re.fullmatch(r"(?:libnsh(?:-[0-9a-f]{16})?\.so|nsh(?:-[0-9a-f]{16})?)",output.name),"OUTPUT_SCOPE")
    need((target=="x86_64-unknown-linux-gnu")==not_so(output),"OUTPUT_TARGET")
    need(not output.is_symlink() and not output.exists(),"OUTPUT_NOT_FRESH")
    root=[]
    for val in values:
        if val.endswith(".rcgu.o"):
            p=lexical_path(val,True,"ROOT_OBJECT_LEXICAL")
            if not (p.parent==outdir and RNAME.fullmatch(p.name) is not None):
                print("ROOT_OBJECT_SCOPE_OBSERVATION "+json.dumps(scope_observation(p,source,outdir,target,len(root)+1),sort_keys=True,separators=(",",":")),file=sys.stderr,flush=True)
                raise ValueError("ROOT_OBJECT_SCOPE")
            q=Held(stack,p,128<<20);elf(q,target);root.append(q)
    need(len(root)==ROOTS[target][2] and len({x.path for x in root})==len(root) and sum(x.size for x in root)<=512<<20,"ROOT_OBJECT_INVENTORY")
    return root,rsp,output
def not_so(output):return not output.name.endswith(".so")
def map_binding(mapfile,objects,source,outdir):
    need(mapfile.is_file() and not mapfile.is_symlink() and 0<mapfile.stat().st_size<=256<<20,"MAP_MISSING")
    b=mapfile.read_bytes();need(0<len(b)<=256<<20,"MAP_CAP")
    roots=set();expected={str(q.path) for q in objects}
    for line in b.decode("utf8",errors="strict").splitlines():
        for tok in TOK.finditer(line):
            p=tok.group("path")
            if p.endswith(".rcgu.o"):
                need(Path(p).parent==outdir and RNAME.fullmatch(Path(p).name) is not None,"MAP_FOREIGN_ROOT")
                roots.add(p)
    need(roots==expected,"MAP_ROOT_SET")
    return {"bytes":len(b),"sha256":sha(b)}
def validate_driver_pin(pin):
    need(type(pin) is dict and set(pin)=={"name","bytes","sha256","pathTokenSha256","resolvedPathTokenSha256"} and type(pin["name"]) is str and re.fullmatch(r"[A-Za-z0-9_.+-]+",pin["name"]) is not None and type(pin["bytes"]) is int and 0<pin["bytes"]<=256<<20 and all(type(pin[k]) is str and re.fullmatch(r"[0-9a-f]{64}",pin[k]) is not None for k in ("sha256","pathTokenSha256","resolvedPathTokenSha256")),"DRIVER_PIN")
    return pin

def expected_driver_pin(env,target):
    raw=env.get("NSH_AUDIT_ROOT_DRIVER_PINS","")
    need(type(raw) is str and 0<len(raw)<=65536,"DRIVER_PINS_REQUIRED")
    def unique(pairs):
        result={}
        for k,v in pairs:
            need(k not in result,"DUPLICATE_DRIVER_PIN");result[k]=v
        return result
    pins=json.loads(raw,object_pairs_hook=unique)
    need(type(pins) is dict and target in pins and set(pins)<=set(ROOTS),"DRIVER_PIN_TARGET")
    return validate_driver_pin(pins[target])

def lexical_path(value,absolute,label):
    need(type(value) is str and value and not any(ord(c)<32 or ord(c)==127 for c in value) and "//" not in value,label)
    p=Path(value)
    need(p.is_absolute()==absolute and str(p)==value and ".." not in p.parts,label)
    return p

def lexical_driver(value):
    return lexical_path(value,True,"DRIVER_LEXICAL_PATH")

def actual_driver_pin(driver,held):
    return {"name":driver.name,"bytes":held.size,"sha256":held.digest,"pathTokenSha256":sha(str(driver).encode()),"resolvedPathTokenSha256":sha(str(held.path).encode())}

def witness(argv,source,outdir,audit,target,mapfile,real_driver,expected_driver,run,relink=None):
    # The real argv is unchanged. In particular no save-temps or LTO flags.
    source=exactpath(source);outdir=exactpath(outdir);audit=exactpath(audit)
    driver=lexical_driver(str(real_driver))
    driver_target=driver.resolve(strict=True)
    with contextlib.ExitStack() as stack:
        held_driver=Held(stack,driver_target,256<<20)
        need(actual_driver_pin(driver,held_driver)==validate_driver_pin(expected_driver),"DRIVER_PIN_MISMATCH")
        objects,responses,output=binding(argv,stack,source,outdir,audit,target,mapfile)
        if relink is not None:relink.before(stack,argv,source,outdir,audit,target,mapfile,driver,held_driver,objects,responses,output)
        rc=(relink.run_first if relink is not None else run)([str(driver),*argv])
        if rc:return rc,None
        need(driver.resolve(strict=True)==driver_target,"DRIVER_CHANGED");held_driver.recheck()
        for q in objects+responses:q.recheck()
        m=map_binding(mapfile,objects,source,outdir)
        linked=Held(stack,output,1<<30)
        receipt={"schema":1,"scope":"ACTUAL_ROOT_CODEGEN_DRIVER_WITNESS_NOT_RELINK","target":target,
                 "argvSha256":sha(pack(argv)),"argumentCount":len(argv),
                 "driver":actual_driver_pin(driver,held_driver),
                 "rootObjects":[{"identity":"workspace/"+q.path.relative_to(source).as_posix(),"pathTokenSha256":sha(str(q.path).encode()),"bytes":q.size,"sha256":q.digest,"heldPreAndPost":True} for q in sorted(objects,key=lambda q:q.path.name)],
                 "responseFiles":[{"pathTokenSha256":sha(str(q.path).encode()),"bytes":q.size,"sha256":q.digest} for q in responses],
                 "map":m,"linkedOutput":{"identity":"workspace/"+output.relative_to(source).as_posix(),"bytes":linked.size,"sha256":linked.digest},
                 "rootExit":0,"objectBytesRetained":False,"linkedClosureApproved":False,"rightsApproved":False,"relinkStatus":"NOT_RUN","releaseAuthorized":False}
        if relink is not None:relink.after(receipt,linked)
        return 0,receipt
def validate_root_receipt(receipt,target,source,linked,expected_driver):
    # Bind the separately collected direct-driver observation to exact final
    # root rustc output and map. Do not turn material candidates into closure.
    def hex64(v):return type(v) is str and re.fullmatch(r"[0-9a-f]{64}",v) is not None
    def bytes_ok(v,cap):return type(v) is int and 0<v<=cap
    need(type(receipt) is dict and set(receipt)=={"schema","scope","target","argvSha256","argumentCount","driver","rootObjects","responseFiles","map","linkedOutput","rootExit","objectBytesRetained","linkedClosureApproved","rightsApproved","relinkStatus","releaseAuthorized"},"RECEIPT_SHAPE")
    need(type(receipt["schema"]) is int and receipt["schema"]==1 and receipt["scope"]=="ACTUAL_ROOT_CODEGEN_DRIVER_WITNESS_NOT_RELINK" and receipt["target"]==target and hex64(receipt["argvSha256"]) and type(receipt["argumentCount"]) is int and 0<receipt["argumentCount"]<=100000 and type(receipt["rootExit"]) is int and receipt["rootExit"]==0 and all(receipt[k] is False for k in ("objectBytesRetained","linkedClosureApproved","rightsApproved","releaseAuthorized")) and receipt["relinkStatus"]=="NOT_RUN","RECEIPT_SCOPE")
    need(receipt["map"]=={"bytes":linked["mapBytes"],"sha256":linked["mapSha256"]} and receipt["linkedOutput"]=={"identity":"workspace/"+linked["linkedOutput"],"bytes":linked["linkedBytes"],"sha256":linked["linkedSha256"]},"RECEIPT_LINK_BINDING")
    rel=Path(linked["linkedOutput"])
    need(not rel.is_absolute() and str(rel)==linked["linkedOutput"] and ".." not in rel.parts and source/rel.parent==expected_outdir(source,target),"RECEIPT_ROOT_OUTDIR")
    rows=receipt["rootObjects"];need(type(rows) is list and len(rows)==ROOTS[target][2],"RECEIPT_OBJECT_COUNT")
    ids=set();tokens=set()
    for row in rows:
        need(type(row) is dict and set(row)=={"identity","pathTokenSha256","bytes","sha256","heldPreAndPost"} and type(row["identity"]) is str and row["identity"].startswith("workspace/") and bytes_ok(row["bytes"],128<<20) and hex64(row["sha256"]) and hex64(row["pathTokenSha256"]) and row["heldPreAndPost"] is True,"RECEIPT_OBJECT")
        p=source/lexical_path(row["identity"].removeprefix("workspace/"),False,"RECEIPT_OBJECT_LEXICAL")
        need(p.is_absolute() and p.parent==source/Path(linked["linkedOutput"]).parent and RNAME.fullmatch(p.name) is not None and sha(str(p).encode())==row["pathTokenSha256"] and row["identity"] not in ids and row["pathTokenSha256"] not in tokens,"RECEIPT_OBJECT_SCOPE")
        ids.add(row["identity"]);tokens.add(row["pathTokenSha256"])
    need(sum(q["bytes"] for q in rows)<=512<<20,"RECEIPT_OBJECT_TOTAL")
    need(validate_driver_pin(receipt["driver"])==validate_driver_pin(expected_driver),"RECEIPT_DRIVER_PIN")
    rsp=receipt["responseFiles"];need(type(rsp) is list and len(rsp)<=100 and all(type(q) is dict and set(q)=={"pathTokenSha256","bytes","sha256"} and hex64(q["pathTokenSha256"]) and bytes_ok(q["bytes"],4<<20) and hex64(q["sha256"]) for q in rsp),"RECEIPT_RESPONSE")
    return tokens

def replace_driver(args,part):
    loc=[]
    for i,a in enumerate(args):
        # Only the two original admitted short spellings are rewritten.
        # Long codegen aliases (including separated) and equals-short alias
        # for the linker key are rejected even if another admitted flag exists.
        if a in ("-C","--codegen") and i+1<len(args):
            option=args[i+1]
            if option.split("=",1)[0].lstrip("=")=="linker":
                need(a=="-C" and option.startswith("linker="),"DRIVER_OPTION_ALIAS")
                loc.append((i+1,"linker="))
        elif a.startswith("-Clinker="):loc.append((i,"-Clinker="))
        elif a.startswith(("--codegen=","-C=")):
            option=a.split("=",1)[1]
            need(option.split("=",1)[0].lstrip("=")!="linker","DRIVER_OPTION_ALIAS")
        elif a=="-Clinker":raise ValueError("DRIVER_OPTION_ALIAS")
    need(len(loc)<=1,"AMBIGUOUS_DRIVER")
    need(len(loc)==1,"MISSING_EXPLICIT_DRIVER")
    i,prefix=loc[0];driver=lexical_driver(args[i][len(prefix):])
    return loc,driver

def prepare(args,part,target,source,outdir,audit,mapfile,env):
    hosted(env)
    need(exactpath(outdir)==expected_outdir(exactpath(source),target),"ROOT_OUTDIR")
    loc,driver=replace_driver(args,part);need(driver.name and re.fullmatch(r"[A-Za-z0-9_.+-]+",driver.name),"DRIVER_NAME")
    pin=expected_driver_pin(env,target)
    with contextlib.ExitStack() as stack:
        held=Held(stack,driver.resolve(strict=True),256<<20)
        need(actual_driver_pin(driver,held)==pin,"DRIVER_PIN_MISMATCH")
    root=audit/(target+"-root-driver");root.mkdir(mode=0o700,exist_ok=False)
    proxy=root/driver.name
    # Same linker basename retains Rust's existing basename-based driver flavor.
    original=Path(__file__).resolve(strict=True)
    with proxy.open("xb") as f:f.write(original.read_bytes())
    proxy.chmod(0o700)
    if target=="x86_64-unknown-linux-gnu" and env.get("NSH_LINUX_EFFECTIVE_AUDIT")=="1":
        # Recipe-owned source and exact independently reviewed actual preflight;
        # copy into this fresh proxy directory only, no ambient import path.
        helper=original.parent/"linux_0111_actual_link_trace.py"
        proof=original.parent/"candidates/android-cli-0111-four-patches/linux-trace-preflight.json"
        raw=proof.read_bytes();need(len(raw)==6754 and sha(raw)=="558061caf11fe1afaf0f940bed9a0989743bdcbe86444d962c1d0bf49d9b9716","ACTUAL_TRACE_PREFLIGHT_SHA")
        helper_bytes=helper.read_bytes();need(sha(helper_bytes)=="dbbd580624c615fe094e1d7c1ac3659785e4b4ac3708765f8a9c2d15e379a920","ACTUAL_TRACE_HELPER_SHA")
        for name,data in (("android_0111_root_link_witness.py",original.read_bytes()),("linux_0111_actual_link_trace.py",helper_bytes),("linux-trace-preflight.json",raw)):
            with (root/name).open("xb") as f:f.write(data)
    if env.get("NSH_AUDIT_ROOT_RELINK")=="1":
        need(part=="android" and target in ROOTS and target!="x86_64-unknown-linux-gnu","RELINK_PROXY_SCOPE")
        # Exact reviewed recipe source modules in this owned fresh proxy dir.
        for name in ("android_0111_root_link_witness.py","android_0111_root_driver_pins.py","android_0111_relink_witness_plan.py","android_0111_relink_trusted_caller.py","android_0111_lld_dependency_capture.py","android_0111_actual_relink_capture.py","android_0111_material_observation.py"):
            module=exactpath(original.parent/name);need(module.is_file() and 0<module.stat().st_size<=256<<10,"RELINK_PROXY_MODULE")
            raw=module.read_bytes()
            with (root/name).open("xb") as f:f.write(raw)
    argv=list(args)
    i,prefix=loc[0];argv[i]=prefix+str(proxy)
    env=dict(env);env.update(NSH_WITNESS_TARGET=target,NSH_WITNESS_SOURCE=str(source),NSH_WITNESS_OUTDIR=str(outdir),NSH_WITNESS_AUDIT=str(audit),NSH_WITNESS_MAP=str(mapfile),NSH_WITNESS_DRIVER=str(driver),NSH_WITNESS_PROXY=str(proxy))
    return argv,env,pin
def preflight_scope(argv,source,outdir,audit,target,mapfile,driver,pin,env):
    # Dedicated tiny synthetic fixture; deliberately stop before linking even
    # if every prior production scope rule would pass.
    runner=exactpath(env["RUNNER_TEMP"])
    need(env.get("NSH_ROOT_SCOPE_PREFLIGHT")=="1" and env.get("NSH_ROOT_SCOPE_PREFLIGHT_ONLY")=="true"
         and env.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and env.get("GITHUB_REF")=="refs/heads/dot/android-0111-release-graph"
         and env.get("GITHUB_RUN_ATTEMPT")=="1" and target=="aarch64-linux-android" and
         exactpath(source)==runner/"nsh-root-scope-preflight-fixture" and
         exactpath(audit)==runner/"nsh-root-scope-preflight-audit","PREFLIGHT_SCOPE")
    need(exactpath(outdir)==expected_outdir(exactpath(source),target) and mapfile==audit/(target+".map"),"PREFLIGHT_OUTDIR")
    driver=lexical_driver(driver)
    with contextlib.ExitStack() as stack:
        held=Held(stack,driver.resolve(strict=True),256<<20)
        need(actual_driver_pin(driver,held)==pin,"PREFLIGHT_DRIVER_PIN")
        values,_=flatten(argv,stack,source,outdir,audit)
        need(values.count("-Wl,-Map,"+str(mapfile))==1 and sum(x.startswith("-Wl,-Map") for x in values)==1,"PREFLIGHT_MAP_ARG")
        outputs=[values[i+1] for i,a in enumerate(values[:-1]) if a=="-o"]
        need(len(outputs)==1 and Path(outputs[0]).parent==outdir and re.fullmatch(r"libnsh(?:-[0-9a-f]{16})?\.so",Path(outputs[0]).name),"PREFLIGHT_OUTPUT")
        rows=[]
        for val in values:
            if val.endswith(".rcgu.o"):
                p=lexical_path(val,True,"ROOT_OBJECT_LEXICAL")
                rows.append(scope_observation(p,source,outdir,target,len(rows)+1))
                need(len(rows)<=8,"PREFLIGHT_OBJECT_BOUND")
        need(bool(rows),"PREFLIGHT_NO_ROOT_OBJECTS")
        held.recheck()
    return {"schema":1,"scope":"SYNTHETIC_ROOT_SCOPE_PREFLIGHT_NOT_PRODUCT",
            "target":target,"driver":pin,"argumentCount":len(argv),"argvSha256":sha(pack(argv)),
            "objectObservations":rows,"sentinelExit":86,"realLinkerInvoked":False,
            "productBuilt":False,"objectBytesRetained":False,"releaseAuthorized":False}

def main():
    hosted(os.environ);target=os.environ["NSH_WITNESS_TARGET"];source=Path(os.environ["NSH_WITNESS_SOURCE"]);outdir=Path(os.environ["NSH_WITNESS_OUTDIR"]);audit=Path(os.environ["NSH_WITNESS_AUDIT"]);m=Path(os.environ["NSH_WITNESS_MAP"]);driver=os.environ["NSH_WITNESS_DRIVER"]
    need(Path(sys.argv[0]).resolve(strict=True)==exactpath(os.environ["NSH_WITNESS_PROXY"]) and exactpath(audit).parent==exactpath(os.environ["RUNNER_TEMP"]),"PROXY_IDENTITY")
    with (audit/(target+".root-link.intent")).open("x",encoding="ascii") as f:f.write(target+"\n")
    if os.environ.get("NSH_ROOT_SCOPE_PREFLIGHT")=="1":
        receipt=preflight_scope(sys.argv[1:],source,outdir,audit,target,m,driver,expected_driver_pin(os.environ,target),os.environ)
        with (audit/(target+".scope-preflight.json")).open("xb") as f:f.write(pack(receipt))
        print("ROOT_SCOPE_PREFLIGHT_SENTINEL_EXIT_86",file=sys.stderr,flush=True)
        return 86
    effective={}
    run=lambda argv:subprocess.run(argv,check=False).returncode
    if target=="x86_64-unknown-linux-gnu" and os.environ.get("NSH_LINUX_EFFECTIVE_AUDIT")=="1":
        from linux_0111_actual_link_trace import run_actual,validate_effective
        def run(argv):
            effective.update(run_actual(argv,audit,Path(sys.argv[0]).resolve(strict=True).parent/"linux-trace-preflight.json"))
            return effective["tracerExit"]
    if os.environ.get("NSH_AUDIT_ROOT_RELINK")=="1":
        need(target!="x86_64-unknown-linux-gnu" and os.environ.get("NSH_LINUX_EFFECTIVE_AUDIT")!="1","RELINK_PROXY_SCOPE")
        from android_0111_actual_relink_capture import RootCapture
        relink=RootCapture(os.environ)
        rc,receipt=witness(sys.argv[1:],source,outdir,audit,target,m,driver,expected_driver_pin(os.environ,target),run,relink=relink)
    else:
        rc,receipt=witness(sys.argv[1:],source,outdir,audit,target,m,driver,expected_driver_pin(os.environ,target),run)
    if rc:return rc
    if target=="x86_64-unknown-linux-gnu" and os.environ.get("NSH_LINUX_EFFECTIVE_AUDIT")=="1":
        effective.update(rootWitnessSha256=sha(pack(receipt)),linkedOutput=receipt["linkedOutput"])
        validate_effective(effective,receipt,Path(sys.argv[0]).resolve(strict=True).parent/"linux-trace-preflight.json")
        with (audit/(target+".effective-linker.json")).open("xb") as f:f.write(pack(effective))
    with (audit/(target+".root-link.json")).open("xb") as f:f.write(pack(receipt))
    return 0
if __name__=="__main__":
    try:raise SystemExit(main())
    except (ValueError,OSError,KeyError,UnicodeError) as e:
        print("ROOT_LINK_WITNESS_BLOCKED",str(e) if isinstance(e,ValueError) and re.fullmatch(r"[A-Z_]{1,64}",str(e)) else type(e).__name__,file=sys.stderr);raise SystemExit(2)
