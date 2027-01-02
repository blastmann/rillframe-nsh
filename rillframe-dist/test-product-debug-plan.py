"""Pure source candidate tests; no native API, actual LINK or product claims."""
import hashlib,pathlib,runpy,time,unittest
from contextlib import contextmanager
from unittest.mock import patch
H=pathlib.Path(__file__).resolve().parent
D=runpy.run_path(str(H/"windows-0111-product-debug-plan.py"));P=D["P"];F=D["F"]
WORK=r"C:\owner\work";TARGET=WORK+r"\cargo";OUT=TARGET+r"\x86_64-pc-windows-msvc\release\deps\nsh_platform_windows.dll";MAP=WORK+r"\desktop-link.map";RUST=r"C:\pinned\rust"
ENTRY=WORK+r"\final-link-scratch\root.obj";ARCH=TARGET+r"\libdemo.rlib";SDK=r"C:\sdk\ucrt\ucrt.lib";ATL=r"C:\vs\atlmfc\lib\x64\atl.lib";DEF=WORK+r"\final-link-scratch\exports.def"
ROOTS={"target":TARGET,"owned-root-scratch":WORK+r"\final-link-scratch","sdk-ucrt":r"C:\sdk\ucrt","msvc-atlmfc-lib":r"C:\vs\atlmfc\lib\x64"}
W=D["basis"]((H/D["TINY_FILE"]).read_bytes())
NAMES=[RUST+r"\lib\rustlib\etc"+"\\"+n for n in D["NATVIS"]]
DEBUG={n:{"meta":{k:W["debuggerInputs"][leaf][k] for k in ("bytes","sha256")},"identitySha256":hashlib.sha256(n.encode()).hexdigest()} for n,leaf in zip(NAMES,D["NATVIS"])}
ARGS=["/NOLOGO","/DLL","/MACHINE:X64","/INCREMENTAL:NO","/VERBOSE:LIB","/OPT:REF,ICF","/DEBUG",D["PDBALT"][0],*("/NATVIS:"+n for n in NAMES),"/OUT:"+OUT,"/MAP:"+MAP,"/IMPLIB:"+OUT+".lib","/DEF:"+DEF,ENTRY,ARCH,"ucrt.lib",D["PDBALT"][1],"/Brepro"]
DIRECT={n:F["meta"](n.encode()) for n in (ENTRY,ARCH,DEF)}
TOKENS=[*("/NATVIS:"+n for n in NAMES),"/DEF:"+DEF,ENTRY,ARCH,SDK,ATL,ARCH]
def rsp(tokens):return P["response_bytes"](tokens)
def plan(args=ARGS,debug=DEBUG):return D["debug_plan"](args,WORK,TARGET,OUT,MAP,{},RUST,debug)
def handle(n,raw,i):
    return {"path":n,"meta":F["meta"](raw),"identity":(1,0,i,len(raw),0,1),"chunks":lambda:iter((raw,))}
def sides(p):
    a={k:handle(n,k.encode(),i+1) for i,(k,n) in enumerate(p["firstOutputs"].items())}
    b={k:handle(n,(k+"diff").encode() if k in ("pdb","exp") else k.encode(),i+7) for i,(k,n) in enumerate(p["secondOutputs"].items())}
    return a,b
class DebugPlan(unittest.TestCase):
 def test_actual_basis_and_old_red_new_green(self):
    self.assertFalse(D["ADMITTED"])
    self.assertEqual(W["runId"],53030199545)
    with self.assertRaises(ValueError):P["plan"](ARGS,WORK,TARGET,OUT,MAP,{})
    p=plan();self.assertEqual(p["firstExpandedProjection"],ARGS+[p["firstExtraOption"]])
    self.assertEqual(p["debuggerInputs"],NAMES)
    self.assertEqual(p["explicitInputs"],[DEF,ENTRY,ARCH])
    self.assertEqual(p["firstOutputs"]["exp"],OUT+".exp")
    self.assertEqual(p["firstOutputs"]["pdb"],OUT.removesuffix(".dll")+".pdb")
    self.assertEqual(len(set(p["firstOutputs"].values())|set(p["secondOutputs"].values())),12)
    self.assertFalse(p["actualProductAuthorized"]);self.assertFalse(p["releaseAuthorized"])
    for k in ("dll","map","implib"):
        self.assertEqual(sum(a.startswith("/"+{"dll":"OUT","map":"MAP","implib":"IMPLIB"}[k]+":") for a in p["secondArgs"]),1)
    self.assertEqual([a for a in p["secondArgs"] if a.startswith("/PDBALTPATH")],list(D["PDBALT"]))
    self.assertEqual([a for a in p["secondArgs"] if a.startswith("/NATVIS:")],["/NATVIS:"+n for n in NAMES])
 def test_direct_debug_negative(self):
    for extra in (["/DEBUG"],["/DEBUG:NONE"],["/PDB:"+OUT],["/PDBALTPATH:unknown"],["/NATVIS:"+NAMES[0]],["/NATVIS:C:\\alien.natvis"],["/BREPRO"],["/DEF:"+DEF],["/IMPLIB:"+OUT+".lib"],[OUT+".exp"],[OUT.removesuffix(".dll")+".pdb"],["/UNKNOWN"]):
        with self.subTest(extra=extra),self.assertRaises(ValueError):plan(ARGS+extra)
    for gone in ("/DEBUG",D["PDBALT"][0],D["PDBALT"][1],"/Brepro","/IMPLIB:"+OUT+".lib","/DEF:"+DEF,"/NATVIS:"+NAMES[0]):
        with self.subTest(gone=gone),self.assertRaises(ValueError):plan([a for a in ARGS if a!=gone])
    for args in ([D["PDBALT"][1],*ARGS[:-2],"/Brepro"],[a.replace("/NATVIS:"+NAMES[0],"/NATVIS:"+NAMES[1]) for a in ARGS],[a.replace("/IMPLIB:"+OUT+".lib","/IMPLIB:"+OUT.removesuffix(".dll")+".lib") for a in ARGS]):
        with self.assertRaises(ValueError):plan(args)
    bad={**DEBUG,NAMES[0]:{**DEBUG[NAMES[0]],"meta":F["meta"](b"alien")}}
    with self.assertRaises(ValueError):plan(debug=bad)
 def test_exact_debug_profile_subsequence_and_rust_object_suffix(self):
    for args in ([a for a in ARGS if a!="/DEBUG"]+["/DEBUG"],[a for a in ARGS if a!="/Brepro"][:7]+["/Brepro"]+[a for a in ARGS if a!="/Brepro"][7:]):
        with self.assertRaisesRegex(ValueError,"EXACT_PROFILE_DEBUG_ORDER"):plan(args)
    obj=WORK+r"\final-link-scratch\symbols.o"
    p=plan(ARGS+[obj]);direct={**DIRECT,obj:F["meta"](b"held Rust symbols")}
    rows=D["typed_rsp"](rsp(TOKENS+[obj]),p,ROOTS,direct)
    self.assertEqual(rows[-1],("linked","owned-root-scratch",obj))
    self.assertEqual(p["secondArgs"].count(obj),1)
    with self.assertRaises(ValueError):D["typed_rsp"](rsp(TOKENS+[obj.upper()]),p,ROOTS,direct)
    with self.assertRaises(ValueError):D["typed_rsp"](rsp(TOKENS+[obj]),p,ROOTS,DIRECT)
    with self.assertRaises(ValueError):D["typed_rsp"](rsp(TOKENS+[obj,obj]),p,ROOTS,direct)
    with self.assertRaises(ValueError):plan(ARGS+[obj,obj])
 def test_typed_response_old_red_new_green_order(self):
    raw=rsp(TOKENS)
    with self.assertRaises(ValueError):F["parse_rsp"](raw)
    p=plan();args,rows=D["replay_arguments"](p,raw,ROOTS,DIRECT)
    self.assertEqual(args,p["secondArgs"]);self.assertEqual(len(rows),10)
    self.assertEqual([r[1] for r in rows[:4]],list(D["DEBUG_ROLES"]))
    self.assertEqual([r[2] for r in rows[4:]],[DEF,ENTRY,ARCH,SDK,ATL,ARCH])
    self.assertEqual(rows[-2][1],"msvc-atlmfc-lib")
    self.assertEqual(D["compare_returned_rsp"](p,raw,raw,ROOTS,DIRECT),rows)
    self.assertEqual(D["typed_rsp"](rsp([t.replace("/NATVIS:","/natvis:").replace("/DEF:","/def:") for t in TOKENS]),p,ROOTS,DIRECT),rows)
    self.assertEqual(args.count(ARCH),1);self.assertEqual(args.count("ucrt.lib"),1)
    self.assertNotIn(SDK,args);self.assertNotIn(ATL,args)
 def test_failure_rsp_census_preserves_actual_rejection_and_no_raw(self):
    import json
    final=runpy.run_path(str(H/"windows-0111-final-link-proof.py"))
    p=plan()
    self.assertEqual(D["typed_rsp"](rsp(TOKENS),p,ROOTS,DIRECT)[-1],("linked","target",ARCH))
    bad=["/DEFAULTLIB:"+SDK,"/WHOLEARCHIVE:"+ARCH,r"C:/alien/secretnamed.lib",r"\\?\C:\alien\secretnamed.lib",r"relative\secretnamed.lib",r"C:\alias\..\file.lib",r"C:\CON.lib"]
    try:D["typed_rsp"](rsp(TOKENS+bad*3),p,ROOTS,DIRECT)
    except ValueError as error:
        self.assertEqual(str(error),"noncanonical linker path")
        profile=error.rsp_failure_profile;marker=final["failure_projection"](error)
        # Actual bounded marker writer/reader, with path resolver mocked only
        # to our private synthetic temporary ordinary file (no Win32 scope).
        import tempfile
        env={"RF_EXPECTED_RECIPE_SHA":"a"*40,"RF_EXPECTED_RECIPE_TREE":"b"*40,"GITHUB_RUN_ID":"123","GITHUB_RUN_ATTEMPT":"1"}
        with tempfile.TemporaryDirectory() as temp:
            path=pathlib.Path(temp)/"failure.json"
            with patch.dict(final["write_product_failure"].__globals__,{"failure_marker_path":lambda _:path,"exact_new_path":lambda x:x,"canonical":lambda x:x}):
                final["write_product_failure"](env,error)
                self.assertGreater(path.stat().st_size,2048);self.assertLessEqual(path.stat().st_size,8192)
                self.assertEqual(final["read_product_failure"](env)["failure"],marker)
                self.assertIsNone(final["read_product_failure"]({**env,"GITHUB_RUN_ID":"124"}))
                path.write_bytes(b"x"*8193);self.assertIsNone(final["read_product_failure"](env))
    else:self.fail("existing strict parser admitted known malformed rows")
    self.assertTrue(final["valid_rsp_failure_profile"](profile))
    self.assertEqual(profile["rowCount"],31)
    self.assertEqual(profile["invalidCount"],21)
    self.assertEqual(profile["optionCounts"]["DEFAULTLIB"],3)
    self.assertEqual(profile["optionCounts"]["WHOLEARCHIVE"],3)
    self.assertEqual(profile["shapeCounts"]["DRIVE_FORWARD_SLASH"],3)
    self.assertEqual(profile["shapeCounts"]["EXTENDED"],3)
    self.assertEqual(len(profile["firstMalformed"]),12)
    self.assertEqual(profile["firstMalformed"][1]["match"],"DIRECT_EXACT")
    self.assertEqual(marker["rspFailureProfile"],profile)
    self.assertTrue(final["valid_failure_projection"](marker))
    self.assertNotIn("secretnamed",json.dumps(marker));self.assertNotIn(SDK,json.dumps(marker));self.assertNotIn("sha256",json.dumps(marker))
    import copy
    for change in (lambda q:q["firstMalformed"][0].update(raw="forbidden"),
                   lambda q:q["firstMalformed"][0].update(match="INVENTED"),
                   lambda q:q["firstMalformed"][0].update(ordinal=31),
                   lambda q:q["optionCounts"].update(BARE=0),
                   lambda q:q["matchCounts"].update(OTHER=0),
                   lambda q:q.update(reason="raw path string")):
        q=copy.deepcopy(profile);change(q);self.assertFalse(final["valid_rsp_failure_profile"](q))
    with self.assertRaisesRegex(ValueError,"EXACT_TYPED_COMPLETE_INPUT_SCOPE") as later:
        D["typed_rsp"](rsp(TOKENS[:1]+[TOKENS[2],TOKENS[1]]+TOKENS[3:]),p,ROOTS,DIRECT)
    q=later.exception.rsp_failure_profile
    self.assertTrue(final["valid_rsp_failure_profile"](q));self.assertEqual(q["invalidCount"],0)
    with self.assertRaises(ValueError) as bad_encoding:
        D["typed_rsp"](b"\xff\xfe\x01",p,ROOTS,DIRECT)
    self.assertEqual(bad_encoding.exception.rsp_failure_profile["status"],"DECODE_REFUSED")
    self.assertTrue(final["valid_rsp_failure_profile"](bad_encoding.exception.rsp_failure_profile))
    # Exact Unicode Windows device aliases, ASCII source escapes avoid
    # locale-dependent source encoding. Chinese stem is not a device alias.
    def unicode_rsp(tokens):return b"\xff\xfe"+("\r\n".join('"'+t+'"' for t in tokens)+"\r\n").encode("utf-16-le")
    for name in ("COM\u00b9.lib","LPT\u00b2.lib","COM\u00b3.lib"):
        token="C:\\owner\\"+name
        with self.assertRaisesRegex(ValueError,"linker device alias") as alias:
            D["typed_rsp"](unicode_rsp(TOKENS+[token]),p,ROOTS,DIRECT)
        q=alias.exception.rsp_failure_profile;self.assertTrue(final["valid_rsp_failure_profile"](q))
        self.assertEqual(q["checkCounts"]["DEVICE_STEM"],1)
    for c in ("\u9e7f","\u864f","\u9c81"):
        token="C:\\owner\\COM"+c+".lib"
        q=D["rsp_failure_profile"](unicode_rsp(TOKENS+[token]),p,DIRECT,ValueError("EXACT_RECOVERED_SELECTED_ROLE"))
        self.assertEqual(q["checkCounts"]["DEVICE_STEM"],0)
        self.assertTrue(final["valid_rsp_failure_profile"](q))

 def test_typed_response_negatives(self):
    p=plan();bad=[TOKENS[1:],TOKENS[:4]+[DEF]+TOKENS[5:],TOKENS[:4]+["/DEF:"+DEF.upper()]+TOKENS[5:],TOKENS+[TOKENS[0]],TOKENS+[r"C:\unknown\alien.lib"],TOKENS+[ENTRY.upper()],TOKENS+[ENTRY.replace("\\root.obj","\\.\\root.obj")],TOKENS+[OUT+".exp"],TOKENS+[OUT.removesuffix(".dll")+".pdb"],TOKENS+["/DEFAULTLIB:"+SDK],TOKENS+[r"\\?\C:\foo.lib"],TOKENS+["../foo.lib"],TOKENS[:1]+[TOKENS[2],TOKENS[1]]+TOKENS[3:],TOKENS+[DEF]]
    for a in bad:
        with self.subTest(a=a),self.assertRaises(ValueError):D["typed_rsp"](rsp(a),p,ROOTS,DIRECT)
    for raw in (rsp(TOKENS)[2:],b"\xff\xfe\x01",b"\xff\xfe\0\0"):
        with self.assertRaises(ValueError):D["typed_rsp"](raw,p,ROOTS,DIRECT)
    with self.assertRaises(ValueError):D["typed_rsp"](rsp(TOKENS),p,{k:v for k,v in ROOTS.items() if k!="msvc-atlmfc-lib"},DIRECT)
    with self.assertRaises(ValueError):D["typed_rsp"](rsp(TOKENS),p,{**ROOTS,"rust-target-lib":TARGET},DIRECT)
    with self.assertRaises(ValueError):D["compare_returned_rsp"](p,rsp(TOKENS),rsp(TOKENS[:-3]+list(reversed(TOKENS[-3:]))),ROOTS,DIRECT)
    with self.assertRaises(ValueError):D["compare_returned_rsp"](p,rsp(TOKENS),rsp([t.replace("/NATVIS:","/natvis:") for t in TOKENS]),ROOTS,DIRECT)
 def test_existing_explicit_exp_input_never_generated_sidecar(self):
    exp=TARGET+r"\explicit.exp";p=plan(ARGS+[exp])
    direct={**DIRECT,exp:F["meta"](b"held explicit exp")}
    rows=D["typed_rsp"](rsp(TOKENS+[exp]),p,ROOTS,direct)
    self.assertEqual(rows[-1],("linked","target",exp))
    with self.assertRaises(ValueError):D["typed_rsp"](rsp(TOKENS+[exp]),plan(),ROOTS,DIRECT)
    with self.assertRaises(ValueError):D["typed_rsp"](rsp(TOKENS+[exp.upper()]),p,ROOTS,direct)
    with self.assertRaises(ValueError):plan(ARGS+[OUT+".exp"])
 def test_actual_debugger_pin_rejects_wrong_bytes(self):
    fake={n:handle(n,n.encode(),i+20) for i,n in enumerate(NAMES)}
    with self.assertRaisesRegex(ValueError,"EXACT_CURRENT_NATVIS_BYTES"):
        D["debugger_holds"](RUST,fake,deadline=time.monotonic()+30)
 def test_pure_recovered_hold_scope_and_exact_identity_rechecks(self):
    p=plan();raw=rsp(TOKENS);allnames=[DEF,ENTRY,ARCH,SDK,ATL]
    allheld={n:handle(n,n.encode(),i+1) for i,n in enumerate(allnames)}
    # The implicit SDK RSP spelling differs only in case from its held path.
    allheld[SDK]["path"]=SDK.upper()
    direct={n:allheld[n] for n in DIRECT};debug={n:handle(n,n.encode(),i+20) for i,n in enumerate(NAMES)}
    synthetic_basis={"debuggerInputs":{leaf:debug[n]["meta"] for leaf,n in zip(D["NATVIS"],NAMES)}}
    # Unit stand-in replaces only historical byte basis; actual pin rejection
    # tested separately. Real native owner and package are never invoked.
    opened=[]
    @contextmanager
    def parents(names):
        self.assertEqual(set(names),set(allnames));opened.append("parents")
        try:yield
        finally:opened.pop()
    @contextmanager
    def held(n,root,cap):
        self.assertIn("parents",opened);self.assertTrue(D["path"](n).is_relative_to(D["path"](root)));opened.append(n)
        try:yield allheld[n]
        finally:opened.pop()
    g=D["debugger_holds"].__globals__
    with patch.dict(g,{"basis":lambda raw:synthetic_basis}):
        with D["held_typed_recovered"](p,raw,ROOTS,direct,debug,RUST,{},parents,held,deadline=time.monotonic()+30) as state:
            self.assertFalse(state["closed"]);self.assertEqual(len(state["linkedRows"]),6);self.assertEqual(len(state["handles"]),5);self.assertEqual(len(state["debuggerRows"]),4)
            self.assertFalse(set(state["handles"])&set(debug));self.assertEqual(len(opened),6)
            self.assertEqual(next(r for r in state["linkedRows"] if r["role"]=="sdk-ucrt")["pathSha256"],D["sha"](SDK.encode()))
            self.assertEqual(state["handles"][SDK]["path"],SDK.upper())
        self.assertTrue(state["closed"]);self.assertEqual(state["handles"],{});self.assertEqual(opened,[])
        with self.assertRaises(ValueError):
            with D["held_typed_recovered"](p,raw,ROOTS,direct,debug,RUST,{},parents,held,deadline=time.monotonic()+30) as state:
                state["handles"][ARCH]["identity"]=(1,0,99,len(ARCH.encode()),0,1)
        self.assertEqual(opened,[])
        allheld[ARCH]["identity"]=(1,0,3,len(ARCH.encode()),0,1)
        with self.assertRaisesRegex(ValueError,"EXACT_RECOVERED_CANONICAL_NAME_CHANGED"):
            with D["held_typed_recovered"](p,raw,ROOTS,direct,debug,RUST,{},parents,held,deadline=time.monotonic()+30) as state:
                state["handles"][SDK]["path"]=SDK
        self.assertEqual(opened,[])
 def test_implicit_recovered_case_only_preserves_raw_path_hash(self):
    raw=b"exact held library fixture";deadline=time.monotonic()+30
    original=r"C:\sdk\ucrt\UCRT.LIB";canonical=r"C:\SDK\UCRT\ucrt.lib"
    h=handle(canonical,raw,42)
    with self.assertRaisesRegex(ValueError,"exact held file"):P["observed_row"](original,"sdk-ucrt",h,None,deadline)
    row=D["observed_recovered_row"](original,"sdk-ucrt",h,None,deadline,direct_preheld=False)
    self.assertEqual(row["pathSha256"],D["sha"](original.encode("utf-8")))
    self.assertEqual(row["physicalIdentitySha256"],D["sha"](D["body"](list(h["identity"]))))
    self.assertEqual({k:row[k] for k in ("bytes","sha256")},h["meta"])
    self.assertEqual(h["path"],canonical)
    with self.assertRaises(ValueError):D["observed_recovered_row"](original,"sdk-ucrt",h,None,deadline,direct_preheld=True)
    for bad in (r"C:\sdk\ucrt\other.lib",r"C:\sdk\UCRT~1\ucrt.lib",r"C:\sdk\ucrt\..\ucrt.lib",r"\\?\C:\sdk\ucrt\ucrt.lib",r"C:\sdk\ucrt\ucrt.lib.",r"C:\sdk\ucrt\ucrt.lib "):
        with self.assertRaises(ValueError):D["observed_recovered_row"](original,"sdk-ucrt",handle(bad,raw,42),None,deadline,direct_preheld=False)
    with self.assertRaises(ValueError):D["observed_recovered_row"](r"C:\sdk\ucrt\K.lib","sdk-ucrt",handle(r"C:\sdk\ucrt\K.lib",raw,42),None,deadline,direct_preheld=False)
    with self.assertRaises(ValueError):D["observed_recovered_row"](original,"sdk-ucrt",{**h,"identity":(1,0,42,len(raw)+1,0,1)},None,deadline,direct_preheld=False)
 def test_historical_package_role_policy_is_not_admission(self):
    q=D["output_policy"]()
    self.assertEqual(q["historicalRuntimePackage"]["memberCount"],859)
    self.assertEqual(q["mandatoryRawEquality"],["dll","rsp"])
    self.assertEqual(q["generatedDebugOutputsNotAdmittedAsInputs"],["pdb","exp"])
    self.assertTrue(all(q[k] is False for k in ("shippingAllowlistCurrentVerified","debugSidecarsSemanticEquivalenceVerified","allOutputReproducibilityVerified","actualProductAuthorized","retentionAuthorized","rightsApproved","releaseAuthorized")))
 def test_bare_archive_requires_exact_unique_recovered(self):
    p=plan()
    with self.assertRaises(ValueError):D["replay_arguments"](p,rsp([t for t in TOKENS if t!=SDK]),ROOTS,DIRECT)
    with self.assertRaises(ValueError):D["replay_arguments"](p,rsp(TOKENS+[TARGET+r"\ucrt.lib"]),ROOTS,DIRECT)
 def test_six_held_outputs_raw_differences_observation_only(self):
    p=plan();a,b=sides(p);deadline=time.monotonic()+30
    x=D["output_snapshot"](p,"first",a,deadline=deadline);y=D["output_snapshot"](p,"second",b,deadline=deadline)
    equal=D["compare_output_bytes"](p,a,b,x,y,deadline=deadline)
    self.assertEqual(equal,dict.fromkeys(D["FILE_ROLES"],True)|{"pdb":False,"exp":False})
    r=D["close_output_projection"](x,x,x,y,y,y)
    self.assertEqual(r["rawDigestEquality"],equal);self.assertFalse(r["allOutputDigestEqual"])
    self.assertFalse(r["fullRawByteEqualityVerified"]);self.assertFalse(r["productReplayQualified"]);self.assertFalse(r["releaseAuthorized"])
 def test_pair_adapter_raw_different_sidecars_and_exact_codeview(self):
    T=runpy.run_path(str(H/"test-product-debug-identity.py"));p=plan();a,b=sides(p)
    def pair(h,role,raw,i):
        v=handle(h[role]["path"],raw,i);v["read_at"]=T["reader"](raw);h[role]=v
    firstdll=T["dll"]();firstpdb=T["pdb"]();secondpdb=bytearray(firstpdb);secondpdb[-1]=1
    pair(a,"dll",firstdll,1);pair(b,"dll",firstdll,7);pair(a,"pdb",firstpdb,6);pair(b,"pdb",bytes(secondpdb),12)
    deadline=time.monotonic()+30
    x=D["output_snapshot"](p,"first",a,deadline=deadline);y=D["output_snapshot"](p,"second",b,deadline=deadline)
    r=D["observe_held_pairs"](p,a,b,first_before=x,first_after=x,second_before=y,second_after=y,deadline=deadline)
    self.assertEqual(r["rawByteEquality"],dict.fromkeys(D["FILE_ROLES"],True)|{"pdb":False,"exp":False})
    self.assertTrue(r["codeviewIdentityEqual"]);self.assertTrue(r["reproEqual"])
    self.assertFalse(r["fullRawByteEqualityVerified"]);self.assertFalse(r["fullPairSymbolTrustVerified"]);self.assertFalse(r["productReplayQualified"])
    pair(b,"pdb",T["pdb"](guid=bytes(range(2,18))),12)
    z=D["output_snapshot"](p,"second",b,deadline=deadline)
    with self.assertRaises(ValueError):D["observe_held_pairs"](p,a,b,first_before=x,first_after=x,second_before=z,second_after=z,deadline=deadline)
    no_repro=T["edit"](firstdll,0x98+112+6*8+4,"<I",28)
    pair(a,"dll",no_repro,1);pair(b,"dll",no_repro,7);pair(b,"pdb",bytes(secondpdb),12)
    x2=D["output_snapshot"](p,"first",a,deadline=deadline);y2=D["output_snapshot"](p,"second",b,deadline=deadline)
    with self.assertRaisesRegex(ValueError,"EXACT_ONE_REPRO"):D["observe_held_pairs"](p,a,b,first_before=x2,first_after=x2,second_before=y2,second_after=y2,deadline=deadline)
 def test_same_physical_identity_different_metadata_is_refused(self):
    p=plan();a,b=sides(p);deadline=time.monotonic()+30
    # Same volume/file-index even though bytes, times, names differ.
    h=b["pdb"];h["identity"]=a["dll"]["identity"][:3]+h["identity"][3:]
    with self.assertRaisesRegex(ValueError,"EXACT_DISTINCT_PHYSICAL_ROLES"):D["physical_roles_disjoint"](a,b)
    x=D["output_snapshot"](p,"first",a,deadline=deadline);y=D["output_snapshot"](p,"second",b,deadline=deadline)
    with self.assertRaisesRegex(ValueError,"EXACT_DISTINCT_PHYSICAL_ROLES"):D["compare_output_bytes"](p,a,b,x,y,deadline=deadline)
    a["pdb"]["identity"]=a["dll"]["identity"][:3]+a["pdb"]["identity"][3:]
    with self.assertRaisesRegex(ValueError,"EXACT_DISTINCT_PHYSICAL_ROLES"):D["output_snapshot"](p,"first",a,deadline=deadline)
 def test_six_output_negative(self):
    p=plan();a,b=sides(p);deadline=time.monotonic()+30
    for role in D["FILE_ROLES"]:
        with self.assertRaises(ValueError):D["output_snapshot"](p,"first",{k:v for k,v in a.items() if k!=role},deadline=deadline)
    with self.assertRaises(ValueError):D["output_snapshot"](p,"first",{**a,"pdb":{**a["pdb"],"path":OUT}},deadline=deadline)
    x=D["output_snapshot"](p,"first",a,deadline=deadline);y=D["output_snapshot"](p,"second",b,deadline=deadline)
    with self.assertRaises(ValueError):D["close_output_projection"](x,x,y,y,y,y)
    with self.assertRaises(ValueError):D["close_output_projection"](x,x,x,x,x,x)
    for role in ("dll","rsp"):
        bad={**b,role:handle(b[role]["path"],b"different",100)}
        z=D["output_snapshot"](p,"second",bad,deadline=deadline)
        with self.assertRaises(ValueError):D["compare_output_bytes"](p,a,bad,x,z,deadline=deadline)
        with self.assertRaises(ValueError):D["close_output_projection"](x,x,x,z,z,z)
    bad={**b,"pdb":{**b["pdb"],"chunks":lambda:iter((b"tampered",))}}
    with self.assertRaises(ValueError):D["compare_output_bytes"](p,a,bad,x,y,deadline=deadline)

class ProductVisualizers(unittest.TestCase):
    def profile(self,sysnames=NAMES):
        generated=str(pathlib.PureWindowsPath(OUT).parent/"rustcAb123Z")
        names=list(sysnames)+[generated+"\\nsh_platform_windows-"+str(i)+".natvis" for i in range(3)]
        definition=generated+"\\lib.def"
        args=[a for a in ARGS if not a.startswith("/NATVIS:")]
        at=args.index(D["PDBALT"][0])+1
        args[at:at]=["/NATVIS:"+n for n in names]
        args[args.index("/DEF:"+DEF)]="/DEF:"+definition
        projection={n:DEBUG[n] for n in sysnames}
        projection.update({n:{"meta":{"bytes":x[4],"sha256":x[5]},"identitySha256":D["sha"](n.encode())} for n,x in zip(names[4:],D["DEPENDENCY_VISUALIZERS"])})
        return args,projection,definition
    def test_exact_observed_default_crt_only_preserves_raw_and_recovered(self):
        args,projection,definition=self.profile();token="/defaultlib:msvcrt"
        args.insert(args.index(ENTRY),token)
        with self.assertRaises(ValueError):P["allowed_input_operand"]("msvcrt")
        with self.assertRaises(D["DebugInputOperandFailure"]):D["input_options"](args)
        self.assertEqual(D["default_basis"](),D["DEFAULT_CRT_ROLE"])
        p=D["debug_plan"](args,WORK,TARGET,OUT,MAP,{},RUST,projection,product=True)
        self.assertEqual(p["firstExpandedProjection"],args+[p["firstExtraOption"]])
        self.assertEqual(p["secondArgs"].index(token),args.index(token));self.assertEqual(p["secondArgs"].count(token),1)
        self.assertEqual(p["searchedDefaultLibrary"],D["DEFAULT_CRT_ROLE"])
        self.assertEqual(p["explicitInputs"],[definition,ENTRY,ARCH])
        roots={**ROOTS,"msvc-lib":r"C:\vs\lib\x64"};wanted=D["default_library_path"](p,roots)
        direct={n:F["meta"](n.encode()) for n in (ENTRY,ARCH,definition)};direct[wanted]=D["DEFAULT_CRT_META"].copy()
        self.assertEqual(D["default_rsp_basis"](),D["DEFAULT_CRT_ROLE"])
        default="/DEFAULTLIB:"+wanted
        rows=[*("/NATVIS:"+n for n in projection),"/DEF:"+definition,ENTRY,ARCH,SDK,default]
        witness_shape=[rows[0],default,*rows[1:-1],*([ARCH]*34)]
        self.assertEqual(len(witness_shape),46)
        self.assertEqual(D["typed_rsp"](rsp(witness_shape),p,roots,direct)[1],("linked","msvc-lib",wanted))
        self.assertEqual(D["typed_rsp"](rsp(rows),p,roots,direct)[-1],("linked","msvc-lib",wanted))
        self.assertEqual(D["replay_arguments"](p,rsp(rows),roots,direct)[0],p["secondArgs"])
        self.assertEqual(D["compare_returned_rsp"](p,rsp(rows),rsp(rows),roots,direct)[-1],("linked","msvc-lib",wanted))
        lower=rows[:-1]+["/defaultlib:"+wanted]
        self.assertEqual(D["typed_rsp"](rsp(lower),p,roots,direct)[-1],("linked","msvc-lib",wanted))
        with self.assertRaises(ValueError):D["compare_returned_rsp"](p,rsp(rows),rsp(lower),roots,direct)
        for bad in (rows[:-1],rows[:-1]+[wanted],rows+[wanted],rows+[default],rows[:-1]+[TARGET+r"\msvcrt.lib"],rows+[TARGET+r"\msvcrt.lib"],rows[:-1]+[default.upper()],rows[:-1]+["/DEFAULTLIB:"+SDK],rows[:-1]+["/DEFAULTLIB:"+ARCH],rows[:-1]+["-DEFAULTLIB:"+wanted],rows[:-1]+["/DEFAULTLIB:"+wanted.replace("\\","/")],rows[:-1]+["/WHOLEARCHIVE:"+wanted],rows[:-1]+["/NODEFAULTLIB:"+wanted]):
            with self.assertRaises(ValueError):D["typed_rsp"](rsp(bad),p,roots,direct)
        with self.assertRaises(ValueError):D["typed_rsp"](rsp(rows),{**p,"searchedDefaultLibrary":None},roots,direct)
        with self.assertRaises(ValueError):D["typed_rsp"](rsp(rows),p,roots,{n:m for n,m in direct.items() if n!=wanted})
        with self.assertRaises(ValueError):D["typed_rsp"](rsp(rows),p,roots,{**direct,wanted:F["meta"](b"bad")})
        for wrong in ("/DEFAULTLIB:MSVCRT","/DEFAULTLIB:other","/NODEFAULTLIB:msvcrt","/WHOLEARCHIVE:msvcrt","msvcrt","/DEFAULTLIB:msvcrt "):
            with self.assertRaises(ValueError):D["debug_plan"]([a if a!=token else wrong for a in args],WORK,TARGET,OUT,MAP,{},RUST,projection,product=True)
        with self.assertRaises(ValueError):D["debug_plan"](args+[token],WORK,TARGET,OUT,MAP,{},RUST,projection,product=True)
        names=set(roots.values())|{WORK}
        checked=[]
        def probe(n):checked.append(n);return n==wanted
        self.assertEqual(D["default_search_scope"](p,roots,names,probe),wanted);self.assertEqual(len(checked),2*len(names))
        for bad in (WORK+r"\msvcrt",WORK+r"\msvcrt.lib",roots["msvc-lib"]+r"\msvcrt"):
            with self.assertRaises(ValueError):D["default_search_scope"](p,roots,names,lambda n:n in (wanted,bad))
        with self.assertRaises(ValueError):D["default_search_scope"](p,roots,names,lambda n:False)
        held={wanted:{"path":wanted}};identity="a"*64;g=D["default_library_metadata"].__globals__
        with patch.dict(g,{"held_meta":lambda *a:{"meta":D["DEFAULT_CRT_META"].copy(),"identitySha256":identity}}):
            self.assertEqual(D["default_library_metadata"](p,roots,held,1)["identitySha256"],identity)
        with patch.dict(g,{"held_meta":lambda *a:{"meta":F["meta"](b"bad"),"identitySha256":identity}}):
            with self.assertRaises(ValueError):D["default_library_metadata"](p,roots,held,1)
    def test_registry_pair_exact_actual_roles_direct_replay_and_holds(self):
        args,projection,definition=self.profile();home=r"C:\owner\cargo-home";B=D["B"]
        graph={"cargoLockSha256":B["LOCK"],"packages":[{"name":v[1],"version":v[2],"scope":"normal","sourceArchiveVerified":True,"sourceArchiveSha256":v[4],"source":"registry+https://github.com/rust-lang/crates.io-index"} for v in B["REGISTRY"]]}
        initial=B["expected_registry"](home,graph);paths=[v["library"] for v in initial.values()];dirs=[v["root"] for v in initial.values()]
        args += [*("/LIBPATH:"+d for d in dirs),*paths]
        self.assertEqual(tuple(D["registry_basis"]()),D["REGISTRY_ROLES"])
        p=D["debug_plan"](args,WORK,TARGET,OUT,MAP,{},RUST,projection,product=True)
        materials=D["registry_materials"](args,p,home,graph);roots=D["registry_roots"](ROOTS,materials)
        self.assertEqual(list(roots)[-2:],list(D["REGISTRY_ROLES"]));self.assertEqual(p["firstExpandedProjection"],args+[p["firstExtraOption"]])
        self.assertEqual(p["secondArgs"][-5:-1],args[-4:]);direct={n:F["meta"](n.encode()) for n in (ENTRY,ARCH,definition)}
        for m in materials.values():direct[m["library"]]=m["libraryMeta"]
        tokens=[*("/NATVIS:"+n for n in projection),"/DEF:"+definition,ENTRY,ARCH,SDK,*paths]
        rows=D["typed_rsp"](rsp(tokens),p,roots,direct);self.assertEqual([r[1] for r in rows[-2:]],list(D["REGISTRY_ROLES"]))
        self.assertEqual(D["compare_returned_rsp"](p,rsp(tokens),rsp(tokens),roots,direct),rows)
        for bad in (tokens[:-1],tokens+[dirs[0]+r"\alien.lib"],tokens[:-1]+[paths[1].upper()]):
            with self.assertRaises(ValueError):D["typed_rsp"](rsp(bad),p,roots,direct)
        with self.assertRaises(ValueError):D["typed_rsp"](rsp(tokens),p,roots,{**direct,paths[0]:F["meta"](b"wrong")})
        for changed in (args[:-1],args+[paths[0]],args+["/LIBPATH:"+home+r"\registry\src\alien\lib"],[a if a!=paths[0] else "/DEFAULTLIB:"+a for a in args],args[:-4]+[args[-3],args[-4],*args[-2:]]):
            cp=D["debug_plan"](changed,WORK,TARGET,OUT,MAP,{},RUST,projection,product=True)
            with self.assertRaises(ValueError):D["registry_materials"](changed,cp,home,graph)
        wrong={**graph,"packages":[{**x,"sourceArchiveVerified":False} if i==0 else x for i,x in enumerate(graph["packages"])]}
        with self.assertRaises(ValueError):D["registry_materials"](args,p,home,wrong)
        # Mock only full stream projection; physical disjointness and exact role
        # bindings still exercised. Real source hashes are independently pinned.
        allheld={};counter=1
        def h(n,m):
            nonlocal counter
            counter+=1;return {"path":n,"meta":m,"identity":(1,0,counter,m["bytes"],0,1)}
        dh={n:h(n,m) for n,m in direct.items()};extras={n:h(n,m) for v in materials.values() for n,m in ((v["archive"],v["archiveMeta"]),(v["buildSource"],v["buildMeta"]))};dr={n:h(n,{"bytes":0}) for n in dirs}
        def projected(obj,n,cap,deadline):return {"meta":obj["meta"],"identitySha256":D["sha"](D["body"](list(obj["identity"])))}
        def listing(n):return [pathlib.PureWindowsPath(m["library"]).name for m in materials.values() if m["root"]==n]
        with patch.dict(D["registry_hold_projection"].__globals__,{"held_meta":projected}):
            reg=D["registry_hold_projection"](materials,dh,extras,dr,listing,time.monotonic()+30);self.assertEqual([v["role"] for v in reg],list(D["REGISTRY_ROLES"]))
            with self.assertRaises(ValueError):D["registry_hold_projection"](materials,dh,extras,dr,lambda n:listing(n)+["alien.lib"],time.monotonic()+30)
            m=next(iter(materials.values()));n=m["buildSource"]
            with self.assertRaises(ValueError):D["registry_hold_projection"](materials,dh,{**extras,n:{**extras[n],"meta":F["meta"](b"bad")}},dr,listing,time.monotonic()+30)
            with self.assertRaises(ValueError):D["registry_hold_projection"](materials,dh,{**extras,n:{**extras[n],"identity":dh[paths[0]]["identity"]}},dr,listing,time.monotonic()+30)
    def test_all_24_actual_sysroot_orders_preserved(self):
        import itertools
        for names in itertools.permutations(NAMES):
            args,projection,definition=self.profile(names)
            p=D["debug_plan"](args,WORK,TARGET,OUT,MAP,{},RUST,projection,product=True)
            self.assertEqual(p["firstExpandedProjection"],args+[p["firstExtraOption"]])
            self.assertEqual([a for a in p["secondArgs"] if a.startswith("/NATVIS:")],[a for a in args if a.startswith("/NATVIS:")])
            direct={n:F["meta"](n.encode()) for n in (ENTRY,ARCH,definition)}
            rows=D["typed_rsp"](rsp([*("/NATVIS:"+n for n in projection),"/DEF:"+definition,ENTRY,ARCH,SDK]),p,ROOTS,direct)
            self.assertEqual([role for kind,role,_ in rows if kind=="debugger"],list(p["debuggerRoles"].values()))
    def test_scope_digest_order_and_finite_refusals(self):
        args,projection,definition=self.profile()
        names=list(projection);base=D["debugger_candidates"](args,RUST,OUT)
        self.assertEqual(list(base.values()),list(D["PRODUCT_DEBUG_ROLES"]))
        cases=[]
        for before,after in ((names[6],names[5]),(names[6],names[6].replace("rustcAb","rustcAB")),(names[6],r"C:\foreign\untrusted.natvis"),(names[6],names[6].replace("-2","-3"))):
            cases.append([a.replace(before,after) if a.startswith("/NATVIS:") else a for a in args])
        wrong_order=list(args);i=wrong_order.index("/NATVIS:"+names[4]);wrong_order[i],wrong_order[i+1]=wrong_order[i+1],wrong_order[i];cases.append(wrong_order)
        cases.append([a.replace(definition,DEF) if a.startswith("/DEF:") else a for a in args])
        cases.append(args+["/NATVIS:"+names[0]])
        cases.append(args+[r"C:\foreign\symbols.o"])
        self.assertEqual(D["debugger_candidates"](args+[str(pathlib.PureWindowsPath(definition).parent/"symbols.o")],RUST,OUT),base)
        for bad in cases:
            with self.assertRaises(ValueError) as caught:D["debugger_candidates"](bad,RUST,OUT)
            row=caught.exception.debug_profile
            self.assertLessEqual(len(row["orderedRoles"]),24)
            self.assertNotIn("foreign",repr(row));self.assertNotIn("rustcAb",repr(row))
        bad=dict(projection);bad[names[-1]]={**bad[names[-1]],"meta":dict(bad[names[-1]]["meta"],sha256="0"*64)}
        with self.assertRaisesRegex(ValueError,"EXACT_DEBUGGER_BOUND_PROJECTION"):D["debug_plan"](args,WORK,TARGET,OUT,MAP,{},RUST,bad,product=True)
    def test_fixed_input_prefix_case_preserved_and_old_generic_refuses(self):
        args,projection,definition=self.profile()
        original_def="/DEF:"+definition
        mixed_def="/dEf:"+definition
        old_plain=[a for a in args if a!="/DEBUG" and a!=D["PDBALT"][0] and not a.startswith("/NATVIS:")]
        with self.assertRaisesRegex(ValueError,"malformed input option"):
            P["plan"]([mixed_def if a==original_def else a for a in old_plain],WORK,TARGET,OUT,MAP,{})
        args[args.index(original_def)]=mixed_def
        fixed=["/lIBpAtH:"+ROOTS["sdk-ucrt"],"/dEfAuLtLiB:ucrt.lib","/noDefaultLib:other.lib","/wholearchive:"+ARCH,"/nOdEfAuLtLiB"]
        args[args.index(D["PDBALT"][1]):args.index(D["PDBALT"][1])]=fixed
        p=D["debug_plan"](args,WORK,TARGET,OUT,MAP,{},RUST,projection,product=True)
        self.assertEqual(p["firstExpandedProjection"],args+[p["firstExtraOption"]])
        self.assertEqual([p["secondArgs"][args.index(x)] for x in (mixed_def,*fixed)], [mixed_def,*fixed])
        self.assertIn(definition,p["explicitInputs"])
        self.assertEqual(P["response_bytes"](p["secondArgs"]),p["secondResponse"])
        self.assertEqual(D["debugger_candidates"](args,RUST,OUT),p["debuggerRoles"])
        # No non-ASCII names, unknown operators, changed operands or aliases.
        for variant in ("/LIBPATH:"+ROOTS["sdk-ucrt"]+"\\.", "/DefaultLib:../evil.lib","/WHOLEARCHIVE:"+ARCH+"\\.", "/UNKNOWN:ucrt.lib","/DÉFAULTLIB:ucrt.lib"):
            broken=args+[variant]
            with self.assertRaises(ValueError):D["debug_plan"](broken,WORK,TARGET,OUT,MAP,{},RUST,projection,product=True)
    def test_input_shape_diagnostic_no_ambiguous_or_empty_admission(self):
        args,projection,definition=self.profile()
        for token,role,shape in (("/WHOLEARCHIVE","WHOLEARCHIVE","MISSING_COLON"),("/lIbPaTh:","LIBPATH","EMPTY_OPERAND"),("/defaultlib","DEFAULTLIB","MISSING_COLON"),("/nodefaultlib:","NODEFAULTLIB","EMPTY_OPERAND"),("/dEf:","DEF","EMPTY_OPERAND")):
            bad=args+[token]
            with self.assertRaises(ValueError) as caught:D["debugger_candidates"](bad,RUST,OUT)
            profile=caught.exception.input_option_profile
            self.assertEqual(profile["firstMalformed"],{"ordinal":len(args),"role":role,"shape":shape})
            self.assertEqual(profile["roles"][role][shape],1)
            self.assertNotIn(definition,repr(profile))
    def test_exact_current_graph_basis(self):
        import copy
        graph={"cargoLockSha256":D["DEBUG_SOURCE_LOCK"],"packages":[{"name":x[0],"version":x[1],"sourceArchiveSha256":x[2],"sourceArchiveVerified":True,"scope":"normal","source":"registry+https://github.com/rust-lang/crates.io-index"} for x in D["DEPENDENCY_VISUALIZERS"]]}
        self.assertTrue(D["source_debugger_basis"](graph))
        for key,value in (("scope","build"),("sourceArchiveVerified",False),("sourceArchiveSha256","0"*64),("version","0.0.0")):
            bad=copy.deepcopy(graph);bad["packages"][0][key]=value
            with self.assertRaises(ValueError):D["source_debugger_basis"](bad)
        with self.assertRaises(ValueError):D["source_debugger_basis"]({**graph,"cargoLockSha256":"0"*64})
if __name__=="__main__":unittest.main()
