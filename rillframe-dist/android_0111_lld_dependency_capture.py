"""Dormant Android LLD dependency-file capture plan, no driver execution.
LLVM ELF 21.1.0 reference source is not verification of the pinned NDK binary.
Actual same-job help, execution and access/identity receipts remain required.
"""
import re
from pathlib import PurePosixPath
from android_0111_relink_witness_plan import path,plan
from android_0111_root_link_witness import need,pack,sha

MAX_FILES=20000
MAX_DEP_BYTES=16<<20

def help_diagnostic(raw):
    """Bounded known-shape observation; never print any actual help text."""
    need(type(raw) is bytes and 0<len(raw)<=4<<20,"DEPFILE_HELP_BOUND")
    lines=raw.decode("utf8",errors="strict").split("\n")
    hits=[i for i,x in enumerate(lines) if "--dependency-file" in x]
    # NDK r30's published LLVM base 2d287f51 OptTable.cpp prints a
    # newline for option names longer than the <=23-column field.
    one=[i for i in hits if re.fullmatch(r"  --dependency-file=<file> +Write a dependency file",lines[i])]
    wrapped=[i for i in hits if lines[i]=="  --dependency-file=<file>" and i+1<len(lines) and re.fullmatch(r" {3,26}Write a dependency file",lines[i+1])]
    return {"helpSha256":sha(raw),"helpBytes":len(raw),"optionSubstringCount":len(hits),"exactSingleLineCount":len(one),"exactWrappedCount":len(wrapped)}

def support_candidate(raw):
    row=help_diagnostic(raw)
    need(row["optionSubstringCount"]==1 and row["exactSingleLineCount"]+row["exactWrappedCount"]==1,"DEPFILE_HELP_UNPROVEN")
    return {"helpSha256":row["helpSha256"],"status":"HELP_FEATURE_OBSERVED_NOT_ACTUAL_LINK"}

def plan_with_depfile(argv,expanded,source,audit,target,output,mapfile):
    """Separate third-output mode; preserve historical two-position plan."""
    root=path(str(audit));first=root/(target+".inputs.d");second=root/(target+".relink.inputs.d")
    arg="-Wl,--dependency-file="+str(first);replacement="-Wl,--dependency-file="+str(second)
    def positions(items):
        need(all(type(x) is str for x in items),"DEPFILE_ARGV")
        locations=[]
        for i,x in enumerate(items):
            if "dependency-file" in x:
                need(x==arg,"DEPFILE_ARG_ALIAS");locations.append(i)
        need(len(locations)==1,"DEPFILE_ARG_COUNT");return locations[0]
    di=positions(argv);positions(expanded)
    relink,base=plan(argv,expanded,str(source),str(audit),target,str(output),str(mapfile));need(di not in base["changedArgumentIndexes"],"DEPFILE_ARG_SLOT")
    relink[di]=replacement
    need({i for i,(a,b) in enumerate(zip(argv,relink)) if a!=b}==set(base["changedArgumentIndexes"]+[di]),"DEPFILE_ARG_DIFF")
    return relink,{"schema":1,"scope":"SAME_ROOT_DRIVER_DEPFILE_PLAN_NOT_EXECUTED","target":target,"basePlan":base,"dependencyArgIndex":di,"firstDependencyIdentity":"audit/"+first.name,"secondDependencyIdentity":"audit/"+second.name,"relinkArgvSha256":sha(pack(relink)),"releaseAuthorized":False}

def plain_path(value):
    # LLVM escapes whitespace/hash/$ for Make and removes dot components.
    # Actual hosted reviewed roots require ordinary unescaped path spelling;
    # do not unescape or reinterpret an unexpected token as another file.
    need(type(value) is str and len(value)<=4096 and re.fullmatch(r"/[A-Za-z0-9_./+@=-]+",value),"DEPFILE_PATH_GRAMMAR")
    return path(value)

def parse_depfile(raw,expected_output,allowed_roots):
    """Exact LLVM21 ELF writeDependencyFile shape: one rule then phony rows.
    The supported pinned NDK's actual output must independently match this.
    """
    need(type(raw) is bytes and 0<len(raw)<=MAX_DEP_BYTES and raw.endswith(b"\n") and b"\r" not in raw and b"\0" not in raw,"DEPFILE_BOUND")
    text=raw.decode("ascii",errors="strict");lines=text.split("\n");out=plain_path(str(expected_output));roots=[plain_path(str(x)) for x in allowed_roots]
    need(roots and len(set(roots))==len(roots) and lines[0]==str(out)+": \\","DEPFILE_TARGET")
    i=1;paths=[]
    while i<len(lines):
        line=lines[i];need(line.startswith(" ") and not line.startswith("  "),"DEPFILE_INPUT_ROW")
        more=line.endswith(" \\");value=line[1:-2] if more else line[1:];p=plain_path(value)
        need(p!=out and any(p.is_relative_to(r) for r in roots),"DEPFILE_INPUT_SCOPE")
        paths.append(p);need(len(paths)<=MAX_FILES,"DEPFILE_FILE_CAP");i+=1
        if not more:break
    need(paths and len(paths)==len(set(paths)),"DEPFILE_DUPLICATE_INPUT")
    tail=[]
    for p in paths:tail.extend(("",str(p)+":"))
    need(lines[i:]==tail+[""],"DEPFILE_PHONY_RULES")
    return paths

def library_candidates(effective_argv,dependency_paths):
    """Resolve finite observed -l selections from actual dependency paths.
    This is source name reconciliation, not proof of search order or a read.
    Ambiguous/unresolved choices remain NONPASS. A future actual access trace
    and held descriptors must corroborate the selected input path/bytes.
    """
    deps=[plain_path(str(x)) for x in dependency_paths];need(len(deps)==len(set(deps))<=MAX_FILES,"DEPFILE_LIBRARY_INVENTORY")
    state="dynamic";stack=[];rows=[];i=1
    while i<len(effective_argv):
        a=effective_argv[i]
        if a in ("-Bstatic","--static","-static"):state="static"
        elif a in ("-Bdynamic","--dynamic"):state="dynamic"
        elif a=="--push-state":stack.append(state);need(len(stack)<=100,"DEPFILE_LIBRARY_STATE_CAP")
        elif a=="--pop-state":need(bool(stack),"DEPFILE_LIBRARY_STATE");state=stack.pop()
        elif a=="-l" or a.startswith("-l"):
            if a=="-l":need(i+1<len(effective_argv),"DEPFILE_LIBRARY_ARG");i+=1;name=effective_argv[i]
            else:name=a[2:]
            need(re.fullmatch(r":?[A-Za-z0-9_.+-]+",name),"DEPFILE_LIBRARY_NAME")
            names={name[1:]} if name.startswith(":") else {"lib"+name+".a"} if state=="static" else {"lib"+name+".a","lib"+name+".so"}
            matches=[p for p in deps if p.name in names]
            need(len(matches)==1,"DEPFILE_LIBRARY_SELECTION_UNPROVEN")
            rows.append({"argumentIndex":i,"name":name,"state":state,"pathTokenSha256":sha(str(matches[0]).encode())});need(len(rows)<=MAX_FILES,"DEPFILE_LIBRARY_QUERY_CAP")
        i+=1
    need(not stack,"DEPFILE_LIBRARY_STATE")
    return rows

SCRIPT_WORDS={"INPUT","GROUP","AS_NEEDED","INCLUDE"}

def absolute_script_transitives(raw):
    """Finite subset of actual text linker scripts, not a general GNU parser.
    Only absolute INPUT/GROUP/AS_NEEDED/INCLUDE references. Relative names,
    SEARCH_DIR, assignments, comments or other grammar are deliberately blocked.
    Actual callers must match every ref to actual depfile and access evidence.
    """
    need(type(raw) is bytes and 0<len(raw)<=1<<20,"DEPFILE_SCRIPT_BOUND")
    text=raw.decode("ascii",errors="strict");tokens=re.findall(r"[()]|[^\s()]+",text)
    need(tokens and len(tokens)<=MAX_FILES,"DEPFILE_SCRIPT_TOKENS")
    i=0;refs=[];stack=[]
    while i<len(tokens):
        v=tokens[i];i+=1
        if v=="INCLUDE":
            need(i<len(tokens),"DEPFILE_SCRIPT_INCLUDE");refs.append(plain_path(tokens[i]));i+=1
        elif v in SCRIPT_WORDS:
            need(i<len(tokens) and tokens[i]=="(","DEPFILE_SCRIPT_GROUP");i+=1;stack.append(v);need(len(stack)<=32,"DEPFILE_SCRIPT_NESTING")
        elif v==")":need(bool(stack),"DEPFILE_SCRIPT_GROUP");stack.pop()
        else:need(bool(stack),"DEPFILE_SCRIPT_UNKNOWN_COMMAND");refs.append(plain_path(v))
    need(not stack and refs and len(refs)<=MAX_FILES,"DEPFILE_SCRIPT_SCOPE")
    return refs

def held_dependency_inventory(dependency_paths,held,roots):
    """All first observed actual dep paths held before possible second link.
    Text scripts use a narrow recursive absolute ref check; thin archive and
    unknown command remain blocked. It cannot prove pre-first bytes for newly
    discovered files or access completeness; keep those gates separate.
    """
    paths=[plain_path(str(p)) for p in dependency_paths];rows={plain_path(str(q.path)):q for q in held}
    need(len(paths)==len(set(paths))<=MAX_FILES and len(rows)==len(held) and set(paths)<=set(rows),"DEPFILE_HELD_COVERAGE")
    bases=[(label,plain_path(str(root))) for label,root in roots];need(bases and all(label in ("workspace","rust","android-ndk","cargo","runner-temp") for label,_ in bases),"DEPFILE_HELD_ROOTS")
    inventory=[];script_edges={}
    for p in paths:
        q=rows[p];q.recheck();need(type(q.size) is int and 0<q.size<=1<<30 and type(q.digest) is str and re.fullmatch(r"[0-9a-f]{64}",q.digest),"DEPFILE_HELD_FILE_PIN")
        q.file.seek(0);head=q.file.read(8);q.file.seek(0)
        if not head.startswith((b"\x7fELF",b"!<arch>\n",b"BC\xc0\xde",b"\xde\xc0\x17\x0b")):
            need(not head.startswith(b"!<thin>\n") and q.size<=1<<20,"DEPFILE_TRANSITIVE_UNKNOWN")
            raw=q.read();need(len(raw)==q.size and sha(raw)==q.digest,"DEPFILE_SCRIPT_PIN")
            # Anonymous Rust version script is a distinct leaf syntax. Reuse
            # the reviewed finite parser, rather than treating it as INPUT.
            if raw.lstrip().startswith(b"{"):
                from android_0111_relink_trusted_caller import require_leaf_input
                require_leaf_input(q,"version-script")
            else:
                refs=absolute_script_transitives(raw);need(set(refs)<=set(paths),"DEPFILE_SCRIPT_TRANSITIVE_UNHELD")
                script_edges[p]=refs
        matching=[(label,root) for label,root in bases if p.is_relative_to(root)]
        need(matching,"DEPFILE_HELD_SCOPE");label,root=max(matching,key=lambda x:len(x[1].parts))
        need(p!=root,"DEPFILE_HELD_ROOT_FILE");inventory.append({"identity":label+"/"+p.relative_to(root).as_posix(),"pathTokenSha256":sha(str(p).encode()),"bytes":q.size,"sha256":q.digest});q.recheck()
    # Reject include cycles rather than pretending bounded recursion covers them.
    def visit(p,active,done):
        need(p not in active,"DEPFILE_SCRIPT_CYCLE");need(len(active)<32,"DEPFILE_SCRIPT_RECURSION_CAP")
        if p in done:return
        active.add(p)
        for q in script_edges.get(p,[]):visit(q,active,done)
        active.remove(p);done.add(p)
    done=set()
    for p in script_edges:visit(p,set(),done)
    need(sum(x["bytes"] for x in inventory)<=2<<30,"DEPFILE_HELD_BYTES_CAP")
    need(len({x["identity"] for x in inventory})==len(inventory),"DEPFILE_HELD_IDENTITY_COLLISION")
    return {"inputs":sorted(inventory,key=lambda x:x["identity"]),"scriptEdgeTokens":{sha(str(p).encode()):sorted(sha(str(q).encode()) for q in refs) for p,refs in script_edges.items()},"scope":"FIRST_OBSERVED_DEPFILE_INPUTS_HELD_NOT_PRE_FIRST_OR_LINKED_CLOSURE","linkedClosureApproved":False,"rightsApproved":False,"releaseAuthorized":False}

def compare_depfiles(first_raw,second_raw,first_output,second_output,roots,held,scope_roots):
    a=parse_depfile(first_raw,first_output,roots);b=parse_depfile(second_raw,second_output,roots)
    need(set(a)==set(b),"DEPFILE_INPUT_SET_CHANGED")
    inv=held_dependency_inventory(a,held,scope_roots)
    return {"firstDependencySha256":sha(first_raw),"secondDependencySha256":sha(second_raw),"heldInventorySha256":sha(pack(inv)),"inputCount":len(a),"scope":"DEPFILE_EQUAL_SET_CANDIDATE_NOT_ACTUAL_RELINK_OR_RIGHTS","releaseAuthorized":False}
