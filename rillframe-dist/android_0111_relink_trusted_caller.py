"""Dormant trusted-caller boundary for the owned Android root driver proxy.
No CLI, subprocess, workflow wiring or approval. The future caller supplies
actual bounded -### evidence and real Held descriptors in one ExitStack.
"""
import re,shlex
from pathlib import Path,PurePosixPath
from android_0111_root_link_witness import need,pack,sha,exactpath,actual_driver_pin,validate_driver_pin
from android_0111_relink_witness_plan import path,plan
from android_0111_root_driver_pins import SDK,TOOLCHAIN,PINS,DRIVERS

ENV_KEYS={"PATH","HOME","TMPDIR","LANG","LC_ALL"}
OPTIONAL_ENV={"SOURCE_DATE_EPOCH","TZ"}

def effective_environment(actual,reviewed,audit):
    need(type(actual) is dict and type(reviewed) is dict and actual==reviewed and ENV_KEYS<=set(actual)<=ENV_KEYS|OPTIONAL_ENV and all(type(k) is str and type(v) is str and not any(ord(c)<32 or ord(c)==127 for c in v) for k,v in actual.items()),"RELINK_EXPLICIT_ENV")
    need(actual["LANG"]==actual["LC_ALL"]=="C" and actual.get("TZ","UTC")=="UTC","RELINK_ENV_LOCALE")
    if "SOURCE_DATE_EPOCH" in actual:need(actual["SOURCE_DATE_EPOCH"].isdigit(),"RELINK_ENV_EPOCH")
    audit=path(str(audit));entries=[path(x) for x in actual["PATH"].split(":")]
    need(entries and len(set(entries))==len(entries) and all(path(actual[k]).is_relative_to(audit) and path(actual[k])!=audit for k in ("HOME","TMPDIR")),"RELINK_ENV_PATH")
    return dict(actual)

def expand_held(argv,responses,source,audit):
    """Recompute effective outer argv from the exact original Held responses.
    The existing binding()/flatten() has already admitted these response files.
    Never reopen/rewrite raw responses or trust a separately provided expansion.
    """
    source=path(str(source));audit=path(str(audit));out=[];i=0
    need(type(argv) in (list,tuple) and len(argv)<=100000 and len(responses)<=100,"RELINK_HELD_ARGV_CAP")
    for a in argv:
        need(type(a) is str and not any(ord(c)<32 or ord(c)==127 for c in a),"RELINK_HELD_ARGV")
        if not a.startswith("@"):
            out.append(a);continue
        p=path(a[1:]);need(i<len(responses) and p==path(str(responses[i].path)) and (p.is_relative_to(source) or p.is_relative_to(audit)),"RELINK_HELD_RESPONSE_SCOPE")
        q=responses[i];i+=1;q.recheck();raw=q.read()
        need(type(raw) is bytes and 0<len(raw)<=4<<20 and len(raw)==q.size and sha(raw)==q.digest,"RELINK_HELD_RESPONSE_PIN")
        tokens=shlex.split(raw.decode("utf8",errors="strict"),posix=True)
        need(tokens and all(not x.startswith("@") and not any(ord(c)<32 or ord(c)==127 for c in x) for x in tokens),"RELINK_HELD_RESPONSE_NESTED")
        out.extend(tokens);q.recheck()
    need(i==len(responses) and 0<len(out)<=100000 and len(pack(out))<=8<<20,"RELINK_HELD_RESPONSE_INVENTORY")
    return out

def recompute(argv,responses,source,audit,target,output,mapfile,claimed_argv,claimed_plan):
    expanded=expand_held(argv,responses,source,audit)
    # A future exact root-only producer mode must explicitly request this flag
    # on the FIRST and SECOND link. Previously observed binary is not relabeled.
    need(list(argv).count("--no-default-config")==expanded.count("--no-default-config")==1,"RELINK_DEFAULT_CONFIG_NOT_DISABLED")
    actual,receipt=plan(list(argv),expanded,str(source),str(audit),target,str(output),str(mapfile))
    need(actual==claimed_argv and receipt==claimed_plan,"RELINK_RECOMPUTED_PLAN_DIFFERS")
    return actual,receipt,expanded

def effective_linker(raw,expected_linker):
    """Parse a bounded actual Clang -### receipt, never execute it or export raw.
    Only one quoted absolute linker command and known harmless banner lines.
    Unknown driver config/other subprocess/response paths remain blocked.
    """
    need(type(raw) is bytes and 0<len(raw)<=8<<20,"RELINK_EFFECTIVE_PROBE_BOUND")
    text=raw.decode("utf8",errors="strict");commands=[]
    for line in text.splitlines():
        s=line.strip()
        if not s:continue
        need("configuration file" not in s.lower() and "config file" not in s.lower(),"RELINK_EFFECTIVE_CONFIG_OBSERVED")
        if s.startswith('"'):
            args=shlex.split(s,posix=True)
            need(args and path(args[0])==path(str(expected_linker)) and all(not x.startswith("@") and not x.startswith(("--config","-Xlinker")) and not any(ord(c)<32 or ord(c)==127 for c in x) for x in args),"RELINK_EFFECTIVE_COMMAND")
            commands.append(args)
        else:
            need(s.startswith(("Android (","clang version ","Target: ","Thread model: ","InstalledDir: ")),"RELINK_EFFECTIVE_UNKNOWN_LINE")
    need(len(commands)==1 and len(commands[0])<=100000 and len(pack(commands[0]))<=8<<20,"RELINK_EFFECTIVE_COMMAND_COUNT")
    return commands[0]

def linker_slots(argv,output,mapfile):
    output=str(output);mapfile=str(mapfile);out=[];maps=[]
    for i,a in enumerate(argv[1:],1):
        if a=="-o":need(i+1<len(argv) and argv[i+1]==output,"RELINK_EFFECTIVE_OUTPUT");out.append(i+1)
        elif a=="-Map":need(i+1<len(argv) and argv[i+1]==mapfile,"RELINK_EFFECTIVE_MAP");maps.append((i+1,""))
        elif a.startswith("-Map="):need(a=="-Map="+mapfile,"RELINK_EFFECTIVE_MAP");maps.append((i,"-Map="))
        elif a.startswith(("-o","--output","-Map","--Map","@","--config","-Xlinker")):
            raise ValueError("RELINK_EFFECTIVE_OUTPUT_ALIAS")
    need(len(out)==len(maps)==1,"RELINK_EFFECTIVE_OUTPUT_MAP_UNIQUE")
    return out[0],maps[0]

def check_probe(record,raw,driver,argv,env):
    need(type(record) is dict and set(record)=={"argvSha256","envSha256","rawSha256","exitCode"} and record["argvSha256"]==sha(pack([str(driver),*argv,"-###"])) and record["envSha256"]==sha(pack(env)) and record["rawSha256"]==sha(raw) and type(record["exitCode"]) is int and record["exitCode"]==0,"RELINK_EFFECTIVE_PROBE_BINDING")

def effective_pair(first_raw,second_raw,expected_linker,output,mapfile,audit,target):
    first=effective_linker(first_raw,expected_linker);second=effective_linker(second_raw,expected_linker)
    newout=path(str(audit))/(target+".relink.so");newmap=path(str(audit))/(target+".relink.map")
    oi,(mi,prefix)=linker_slots(first,output,mapfile);actual=list(first);actual[oi]=str(newout);actual[mi]=prefix+str(newmap)
    need(actual==second and linker_slots(second,newout,newmap)==(oi,(mi,prefix)),"RELINK_EFFECTIVE_LINKER_DRIFT")
    return first,second,{"firstProbeSha256":sha(first_raw),"secondProbeSha256":sha(second_raw),"firstEffectiveArgvSha256":sha(pack(first)),"secondEffectiveArgvSha256":sha(pack(second)),"effectiveChangedIndexes":[oi,mi],"defaultConfigSuppressedByExplicitFlag":True,"scope":"EFFECTIVE_LINKER_PLAN_NOT_EXECUTED"}

def require_leaf_input(q,role):
    """Do not treat a text linker script or thin archive as a leaf file.
    Only a narrow Rust-style anonymous symbol version script is supported;
    general scripts/includes and thin archive members need actual transitives.
    """
    q.recheck()
    if role=="version-script":
        need(0<q.size<=4<<20,"RELINK_VERSION_SCRIPT_BOUND");raw=q.read()
        need(type(raw) is bytes and len(raw)==q.size and sha(raw)==q.digest,"RELINK_VERSION_SCRIPT_PIN")
        text=raw.decode("ascii",errors="strict")
        symbol=r"[A-Za-z0-9_.$*?@+-]+"
        # No commands, filenames, includes, comments, named nodes, or extra
        # constructs. Any actual broader grammar needs separate review.
        need(re.fullmatch(r"\s*\{\s*(?:(?:global|local)\s*:\s*(?:"+symbol+r"\s*;\s*)+)+\}\s*;\s*",text) is not None and re.search(r"(?:INPUT|INCLUDE|GROUP|SEARCH_DIR|STARTUP|AS_NEEDED)",text) is None,"RELINK_VERSION_SCRIPT_TRANSITIVES_UNPROVEN")
    elif role=="binary":
        q.file.seek(0);header=q.file.read(8);q.file.seek(0)
        need(header.startswith((b"\x7fELF",b"!<arch>\n",b"BC\xc0\xde",b"\xde\xc0\x17\x0b")),"RELINK_TEXT_OR_THIN_INPUT_TRANSITIVES_UNPROVEN")
    else:raise ValueError("RELINK_GENERAL_SCRIPT_TRANSITIVES_UNPROVEN")
    q.recheck()

def verify_effective_inputs(first,output,mapfile,held_files,held_dirs,allowed_roots):
    """Require explicit effective paths accounted for before first link.
    A -l search, relative script/input, or unrecognized path-bearing option is
    intentionally BLOCKED until an actual independently reviewed resolver can
    identify and hold each real input (including implicit NDK/Rust files).
    Merely matching the post-link map is not pre-link input identity proof.
    """
    roots=[path(str(x)) for x in allowed_roots];need(roots and len(set(roots))==len(roots),"RELINK_EFFECTIVE_ROOTS")
    filemap={path(str(q.path)):q for q in held_files};dirmap={path(str(q.path)):q for q in held_dirs}
    need(len(filemap)==len(held_files) and len(dirmap)==len(held_dirs) and not set(filemap)&set(dirmap),"RELINK_EFFECTIVE_HELD_DUPLICATE")
    seen_files=set();seen_dirs=set();special={str(output),str(mapfile)}
    def account(v,directory=False,role="binary"):
        p=path(v);need(any(p.is_relative_to(r) for r in roots),"RELINK_EFFECTIVE_INPUT_SCOPE")
        inventory=dirmap if directory else filemap;seen=seen_dirs if directory else seen_files
        need(p in inventory,"RELINK_EFFECTIVE_INPUT_NOT_HELD");q=inventory[p];q.recheck();seen.add(p)
        if not directory:require_leaf_input(q,role)
    # Executable alias is separately bound to actual reviewed clang/lld pin
    # and held by the caller; never infer implicit library search from a name.
    i=1
    while i<len(first):
        a=first[i]
        if a in ("-o","-Map"):
            need(i+1<len(first) and first[i+1] in special,"RELINK_EFFECTIVE_OUTPUT");i+=2;continue
        if a.startswith("-Map="):
            need(a[5:]==str(mapfile),"RELINK_EFFECTIVE_MAP");i+=1;continue
        if a.startswith("-l"):
            raise ValueError("RELINK_IMPLICIT_LIBRARY_LOOKUP_UNPROVEN")
        if a in ("-L","-B","--sysroot","-isysroot","-rpath-link","--rpath-link"):
            need(i+1<len(first),"RELINK_EFFECTIVE_DIRECTORY_ARG");account(first[i+1],True);i+=2;continue
        if a in ("-T","--script","--version-script","--dynamic-list","--retain-symbols-file"):
            need(i+1<len(first),"RELINK_EFFECTIVE_SCRIPT_ARG");account(first[i+1],role="version-script" if a=="--version-script" else "general-script");i+=2;continue
        handled=False
        for prefix in ("--sysroot=","--rpath-link=","-L/","-B/"):
            if a.startswith(prefix):
                account(a[len(prefix)-(1 if prefix.endswith('/') else 0):],True);handled=True;break
        if handled:i+=1;continue
        for prefix in ("--script=","--version-script=","--dynamic-list=","--retain-symbols-file=","-T/"):
            if a.startswith(prefix):
                account(a[len(prefix)-(1 if prefix.endswith('/') else 0):],role="version-script" if prefix=="--version-script=" else "general-script");handled=True;break
        if handled:i+=1;continue
        if a in ("-m","-z","-soname","--soname"):
            need(i+1<len(first) and first[i+1] and re.fullmatch(r"[A-Za-z0-9_.+-]+(?:=[0-9]+)?",first[i+1]),"RELINK_EFFECTIVE_NONFILE_ARG");i+=2;continue
        if a.startswith("/"):account(a)
        else:
            # Explicit finite non-file linker options only; a relative joined
            # script or unknown option is not an implicitly safe input.
            allowed={"-shared","--shared","-pie","--pie","-Bstatic","-Bdynamic","--as-needed","--no-as-needed","--gc-sections","--no-gc-sections","--eh-frame-hdr","--no-undefined","--fatal-warnings","--no-fatal-warnings","--whole-archive","--no-whole-archive","--start-group","--end-group","--push-state","--pop-state","--no-rosegment","--no-undefined-version","--export-dynamic","--strip-debug","--strip-all"}
            need(a in allowed or re.fullmatch(r"--(?:hash-style=(?:gnu|sysv|both)|build-id=(?:sha1|md5|uuid|none)|icf=(?:none|safe|all)|exclude-libs=ALL|compress-debug-sections=(?:none|zlib|zstd)|soname=[A-Za-z0-9_.+-]+)",a),"RELINK_EFFECTIVE_UNKNOWN_PATH_OR_OPTION")
        i+=1
    need(seen_files and seen_files<=set(filemap) and seen_dirs<=set(dirmap),"RELINK_EFFECTIVE_FILE_INVENTORY")
    return sorted(seen_files),sorted(seen_dirs)

def require_alias(alias,resolved):
    # Check lexical alias target on every recheck, not just original file hash.
    need(Path(str(alias)).resolve(strict=True)==Path(str(resolved)),"RELINK_TOOLCHAIN_ALIAS_CHANGED")

def require_toolchain(target,driver,held,expected_driver,expected_linker):
    need(target in PINS and validate_driver_pin(expected_driver)==PINS[target] and len(held)==3,"RELINK_TOOLCHAIN_PIN_SCOPE")
    need(path(str(driver))==path(SDK+"/"+DRIVERS[target]["name"]) and actual_driver_pin(driver,held[0])==expected_driver,"RELINK_TRUSTED_DRIVER")
    require_alias(driver,held[0].path)
    for q,row in zip(held[1:],TOOLCHAIN):
        need(path(str(q.path))==path(SDK+"/"+row["resolved"]) and q.size==row["bytes"] and q.digest==row["sha256"],"RELINK_TOOLCHAIN_PIN_MISMATCH");require_alias(SDK+"/"+row["name"],q.path);q.recheck()
    need(path(str(expected_linker))==path(SDK+"/"+TOOLCHAIN[1]["name"]),"RELINK_EFFECTIVE_LINKER_PIN")
    held[0].recheck()

def held_environment_dirs(env,dirs):
    d={path(str(q.path)):q for q in dirs}
    expected={path(x) for x in env["PATH"].split(":")}|{path(env[k]) for k in ("HOME","TMPDIR")}
    need(expected<=set(d),"RELINK_ENV_DIRECTORY_NOT_HELD")
    for x in expected:d[x].recheck()

def require_fresh(*values):
    # Future actual caller runs on isolated POSIX hosted scratch. Existing
    # exactpath() checks canonical parent before checking the fresh child.
    for value in values:
        p=Path(str(value));need(p.is_absolute() and exactpath(p.parent)==p.parent and not p.exists() and not p.is_symlink(),"RELINK_OUTPUT_NOT_FRESH")

class TrustedCall:
    """Prospective exact in-process boundary. Caller retains all Holds in the
    same ExitStack; run callback must use explicit environment and no shell.
    No production activation exists in this source candidate.
    """
    def __init__(self,*,argv,responses,source,audit,target,output,mapfile,claimed_argv,claimed_plan,actual_env,reviewed_env,first_probe,second_probe,first_probe_record,second_probe_record,expected_linker,held_files,held_dirs,allowed_roots,retained_toolchain,root_objects,driver,expected_driver):
        self.argv=tuple(argv);self.responses=tuple(responses);self.source=source;self.audit=audit;self.target=target;self.output=path(str(output));self.mapfile=path(str(mapfile));self.env=effective_environment(actual_env,reviewed_env,audit);self.reviewed=dict(reviewed_env)
        self.claimed_argv=list(claimed_argv);self.claimed_plan=claimed_plan.copy();self.claimed_plan["changedArgumentIndexes"]=list(claimed_plan["changedArgumentIndexes"])
        self.relink,self.receipt,_=recompute(self.argv,self.responses,source,audit,target,output,mapfile,self.claimed_argv,self.claimed_plan)
        check_probe(first_probe_record,first_probe,driver,self.argv,self.env);check_probe(second_probe_record,second_probe,driver,self.relink,self.env)
        self.first_effective,self.second_effective,self.effective=effective_pair(first_probe,second_probe,expected_linker,output,mapfile,audit,target)
        self.held_files=tuple(held_files);self.held_dirs=tuple(held_dirs);self.retained_toolchain=tuple(retained_toolchain);self.root_objects=tuple(root_objects);self.driver=driver;self.expected_driver=expected_driver;self.expected_linker=expected_linker
        require_toolchain(target,driver,self.retained_toolchain,expected_driver,expected_linker)
        self.allowed_roots=tuple(allowed_roots);self.seen_files,self.seen_dirs=verify_effective_inputs(self.first_effective,self.output,self.mapfile,self.held_files,self.held_dirs,self.allowed_roots)
        need(len(self.root_objects)==2 and len({path(str(q.path)) for q in self.root_objects})==2 and all(any(q is h for h in self.held_files) and path(str(q.path)) in self.seen_files for q in self.root_objects),"RELINK_ROOTS_NOT_HELD_IN_EFFECTIVE_LINK")
        held_environment_dirs(self.env,self.held_dirs)
        self.state="PREPARED";self.first_output=None;self.first_map=None
    def recheck(self):
        recomputed,receipt,_=recompute(self.argv,self.responses,self.source,self.audit,self.target,self.output,self.mapfile,self.claimed_argv,self.claimed_plan);need(recomputed==self.relink and receipt==self.receipt,"RELINK_TRUSTED_PLAN_CHANGED")
        require_toolchain(self.target,self.driver,self.retained_toolchain,self.expected_driver,self.expected_linker)
        effective_environment(self.env,self.reviewed,self.audit);held_environment_dirs(self.env,self.held_dirs)
        for q in self.retained_toolchain+self.responses+self.held_files+self.held_dirs:q.recheck()
        need(verify_effective_inputs(self.first_effective,self.output,self.mapfile,self.held_files,self.held_dirs,self.allowed_roots)==(self.seen_files,self.seen_dirs),"RELINK_EFFECTIVE_INPUT_DRIFT")
        if self.first_output is not None:self.first_output.recheck();self.first_map.recheck()
    def first(self,run):
        need(self.state=="PREPARED","RELINK_CALL_ORDER");self.recheck();require_fresh(self.output,self.mapfile);self.state="FIRST_STARTED"
        rc=run([str(self.driver),*self.argv],dict(self.env));need(type(rc) is int,"RELINK_DRIVER_EXIT")
        self.recheck();self.state="FIRST_OK" if rc==0 else "FAILED";return rc
    def second(self,run,first_output,first_map):
        need(self.state=="FIRST_OK" and path(str(first_output.path))==self.output and path(str(first_map.path))==self.mapfile,"RELINK_FIRST_OUTPUT_IDENTITY")
        self.first_output=first_output;self.first_map=first_map;self.recheck();self.state="SECOND_STARTED"
        # Immediately before the second real call, never overwrite any first file.
        require_fresh(path(str(self.audit))/(self.target+".relink.so"),path(str(self.audit))/(self.target+".relink.map"))
        rc=run([str(self.driver),*self.relink],dict(self.env));need(type(rc) is int,"RELINK_DRIVER_EXIT")
        self.recheck();self.state="SECOND_OK" if rc==0 else "FAILED";return rc
