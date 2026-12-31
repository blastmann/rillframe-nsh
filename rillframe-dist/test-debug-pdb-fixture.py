import struct, unittest
import windows_0111_debug_pdb_identity as D
G=bytes(range(1,17))
def dll(g=G,age=1,basename=D.PDB_BASENAME):
    raw=bytearray(2048)
    raw[:2]=b"MZ"; struct.pack_into("<I",raw,0x3c,0x80); raw[0x80:0x84]=b"PE\0\0"
    struct.pack_into("<HHIIIHH",raw,0x84,0x8664,1,0,0,0,240,0x2000)
    opt=0x98; struct.pack_into("<H",raw,opt,0x20b); struct.pack_into("<I",raw,opt+60,512); struct.pack_into("<I",raw,opt+108,16)
    struct.pack_into("<II",raw,opt+112+6*8,0x1000,56)
    struct.pack_into("<IIII",raw,opt+240+8,1024,0x1000,1024,512)
    cv=b"RSDS"+g+struct.pack("<I",age)+basename+b"\0"
    struct.pack_into("<IIHHIIII",raw,512,0,0,0,0,2,len(cv),0x1080,640)
    struct.pack_into("<IIHHIIII",raw,540,0,0,0,0,16,0,0,0)
    raw[640:640+len(cv)]=cv
    return bytes(raw)
def pdb(g=G,age=1):
    bs=4096; raw=bytearray(bs*6); raw[:32]=D.MAGIC
    struct.pack_into("<6I",raw,32,bs,1,6,16,0,3)
    struct.pack_into("<I",raw,bs*3,4)
    struct.pack_into("<4I",raw,bs*4,2,0,28,5)
    struct.pack_into("<III",raw,bs*5,20000404,0,age); raw[bs*5+12:bs*5+28]=g
    return bytes(raw)
def replace(raw,offset,fmt,*values):
    raw=bytearray(raw); struct.pack_into(fmt,raw,offset,*values); return bytes(raw)
class Cases(unittest.TestCase):
    def test_equal(self):
        r=D.compare_pairs(dll(),pdb(),dll(),pdb())
        self.assertTrue(r["dllBytesEqual"] and r["pdbBytesEqual"] and r["identityEqual"] and r["reproEqual"])
        self.assertFalse(r["publicationAllowed"] or r["productReplayQualified"])
    def test_equal_identity_different_pdb(self):
        r=D.compare_pairs(dll(),pdb(),dll(),replace(pdb(),4096*5+4,"<I",4))
        self.assertTrue(r["dllBytesEqual"] and r["identityEqual"])
        self.assertFalse(r["pdbBytesEqual"] or r["productReplayQualified"])
    def test_equal_identity_different_dll(self):
        r=D.compare_pairs(dll(),pdb(),replace(dll(),2032,"<I",7),pdb())
        self.assertTrue(r["pdbBytesEqual"] and r["identityEqual"])
        self.assertFalse(r["dllBytesEqual"] or r["productReplayQualified"])
    def test_guid_or_age_disagree(self):
        for p in (pdb(bytes(reversed(G))),pdb(age=2)):
            with self.assertRaisesRegex(ValueError,"PDB_CODEVIEW_MISMATCH"):D.observe_pair(dll(),p)
    def test_codeview_path(self):
        with self.assertRaisesRegex(ValueError,"CODEVIEW_EXACT_BASENAME"):D.pe_identity(dll(basename=b"C:\\private\\nsh_platform_windows.pdb"))
    def test_bad_debug_pointer(self):
        with self.assertRaisesRegex(ValueError,"DEBUG_POINTER"):D.pe_identity(replace(dll(),512+24,"<I",641))
    def test_duplicate_pdb_block(self):
        with self.assertRaisesRegex(ValueError,"MSF_STREAM_BLOCKS"):D.pdb_identity(replace(pdb(),4096*4+12,"<I",4))
    def test_outside_pdb_block(self):
        with self.assertRaisesRegex(ValueError,"MSF_STREAM_BLOCKS"):D.pdb_identity(replace(pdb(),4096*4+12,"<I",6))
    def test_duplicate_codeview(self):
        v=bytearray(dll()); v[540:568]=v[512:540]
        with self.assertRaisesRegex(ValueError,"DEBUG_DUPLICATE"):D.pe_identity(bytes(v))
    def test_directory_declared_beyond_optional_header(self):
        with self.assertRaisesRegex(ValueError,"PE_DIRECTORY_EXTENT"):D.pe_identity(replace(dll(),0x98+108,"<I",17))
    def test_header_alias(self):
        with self.assertRaisesRegex(ValueError,"PE_SECTION_HEADER_OVERLAP"):D.pe_identity(replace(dll(),0x98+240+20,"<I",256))
    def test_physical_section_alias(self):
        v=bytearray(dll()); struct.pack_into("<H",v,0x86,2); struct.pack_into("<IIII",v,0x98+240+40+8,256,0x2000,256,512)
        with self.assertRaisesRegex(ValueError,"PE_SECTION_PHYSICAL_OVERLAP"):D.pe_identity(bytes(v))
    def test_rva_section_alias(self):
        v=bytearray(dll()); struct.pack_into("<H",v,0x86,2); struct.pack_into("<IIII",v,0x98+240+40+8,256,0x1000,256,1536)
        with self.assertRaisesRegex(ValueError,"PE_SECTION_RVA_OVERLAP"):D.pe_identity(bytes(v))
    def test_section_table_header_extent(self):
        with self.assertRaisesRegex(ValueError,"PE_HEADER_EXTENT"):D.pe_identity(replace(dll(),0x98+60,"<I",400))
    def test_repro_payload(self):
        v=bytearray(dll()); struct.pack_into("<IIHHIIII",v,540,0,0,0,0,16,8,0x1100,768); struct.pack_into("<I4s",v,768,4,b"hash")
        self.assertEqual(D.pe_identity(bytes(v))[1][0]["kind"],"LENGTH_PREFIXED_BYTES")
        struct.pack_into("<I",v,768,3)
        with self.assertRaisesRegex(ValueError,"REPRO_PAYLOAD_LENGTH"):D.pe_identity(bytes(v))
    def test_missing_repro_observation_only(self):
        v=bytearray(dll()); struct.pack_into("<I",v,0x98+112+6*8+4,28)
        self.assertEqual(D.pe_identity(bytes(v))[1],[])
        self.assertFalse(D.compare_pairs(bytes(v),pdb(),bytes(v),pdb())["productReplayQualified"])
    def test_truncated(self):
        for f,v in ((D.pe_identity,dll()[:640]),(D.pdb_identity,pdb()[:-1])):
            with self.assertRaises(ValueError):f(v)
import pathlib,runpy,unittest.mock,copy,tempfile,json,hashlib,os
HERE=pathlib.Path(__file__).resolve().parent
X=runpy.run_path(str(HERE/"windows-0111-debug-pdb-fixture.py"))
M=runpy.run_path(str(HERE/"windows-0111-product-managed-probe.py"))
O=runpy.run_path(str(HERE/"windows-0111-product-owned-link.py"))
P=runpy.run_path(str(HERE/"windows-0111-root-linker-env-probe.py"))
def typed_tokens(obj,definition,natvis):
    return ["/NATVIS:"+str(p) for p in natvis]+["/DEF:"+str(definition),str(obj)]
def typed_raw(obj,definition,natvis):
    return X["response_bytes"](typed_tokens(obj,definition,natvis))
class Fixture(unittest.TestCase):
    def test_basis_actual_and_fail_closed(self):
        raw=(HERE/X["RECEIPT"]).read_bytes()
        row=X["basis"](raw,P,42)
        self.assertEqual(row["pdbAltPathRoles"],["RUST_DEFAULT_EXACT","PRODUCER_EXACT"])
        with self.assertRaises(ValueError):X["basis"](raw+b"\n",P,42)
        with self.assertRaises(ValueError):X["basis"](raw,P,53020011732)
    def test_actual_prior_failure_closure_not_held_proof(self):
        raw=(HERE/X["PRIOR_NONPASS"]).read_bytes();row=X["prior_nonpass"](raw,42)
        self.assertFalse(row["actualFixtureComplete"]);self.assertNotIn("jobs",row)
        self.assertEqual(row["diagnostic"],{"presentOutputRoles":sorted(X["FILES"]),"unknownOutputCount":0})
        with self.assertRaises(ValueError):X["prior_nonpass"](raw+b"\n",42)
        with self.assertRaises(ValueError):X["prior_nonpass"](raw,53023783115)
    def test_actual_prior_grammar_witness(self):
        raw=(HERE/X["PRIOR_GRAMMAR_NONPASS"]).read_bytes();row=X["prior_grammar_nonpass"](raw,42)
        self.assertEqual([r["knownRole"] for r in row["diagnostic"]["rspGrammarProjection"]["rows"]],[r for r,_,_ in X["TYPED_INPUTS"]])
        self.assertFalse(row["actualFixtureComplete"]);self.assertNotIn("jobs",row)
        with self.assertRaises(ValueError):X["prior_grammar_nonpass"](raw+b"\n",42)
        with self.assertRaises(ValueError):X["prior_grammar_nonpass"](raw,53028175869)
    def test_exact_path_order_and_response(self):
        w=pathlib.PureWindowsPath("C:/owned/work")
        obj=w/"fixture_entry.obj";d=w/"fixture.def";n=[w/"sysroot"/p for p in X["NATVIS"]]
        args=X["args_for"](w/"first",obj,d,n);second=X["args_for"](w/"second",obj,d,n)
        self.assertEqual([i for i,(a,b) in enumerate(zip(args,second)) if a!=b],[15,16,17,20])
        self.assertEqual([a for a in args if a.startswith("/PDBALTPATH:")],X["PDBALT"])
        self.assertEqual([a[8:] for a in args if a.startswith("/NATVIS:")],[str(p) for p in n])
        self.assertEqual(args.count("/DEBUG"),1);self.assertEqual(args.count("/Brepro"),1)
        s=O["load_exact"]("windows-0111-product-fullpath-seam.py",O["SEAM_SHA"])
        self.assertEqual(s["response_parser"]()(X["response_bytes"](second)),second)
        R=O["load_exact"](X["RSP_SOURCE"],X["RSP_SHA"])
        raw=typed_raw(obj,d,n)
        self.assertEqual(X["replay_arguments"](args,w/"second",raw,R,obj,d,n),second)
        bad=args.copy();bad[7]="/DEBUG:NONE"
        with self.assertRaises(ValueError):X["replay_arguments"](bad,w/"second",raw,R,obj,d,n)
        bad=args.copy();bad[18]=bad[9]
        with self.assertRaises(ValueError):X["replay_arguments"](bad,w/"second",raw,R,obj,d,n)
        with self.assertRaises(ValueError):X["replay_arguments"](args,w/"second",typed_raw(obj,d,list(reversed(n))),R,obj,d,n)
        for bad in ('@x','a"b','a\n','a\0'):
            with self.assertRaises(ValueError):X["response_bytes"]([bad])
        with self.assertRaises(ValueError):X["args_for"](w/"invalid",obj,d,n)
        with self.assertRaises(ValueError):X["args_for"](w/"first",obj,d,list(reversed(n)))
    def test_exact_output_closure(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t)
            for name in X["FILES"].values():(p/name).touch()
            self.assertEqual(X["output_names"](p),set(X["FILES"].values()))
            (p/"unexpected.dll").touch()
            with self.assertRaises(ValueError):X["output_names"](p)
    def test_role_admission_before_native_and_no_product(self):
        with unittest.mock.patch.object(O["C"],"WinDLL") as native:
            with self.assertRaisesRegex(ValueError,"EXCLUSIVE_DEBUG_FIXTURE_ROLE"):O["capture_debug_pdb_fixture"]({})
            for key in ("RF_PRODUCT_FULLPATH_REPLAY_0111","RF_STANDARD_USER_NATIVE_0111","RF_EXACT_SOURCE_FIRST_LAYOUT_0111","RF_NATIVE_0111","RF_NATIVE_HOST_0111","RF_NATIVE_BASELINE_0111","RF_STANDARD_USER_PREFLIGHT_0111","RF_STANDARD_USER_CPWL_0111","RF_LINK_FORMAT_FIXTURE_0111","RF_COMPOSITE_LAYOUT_PROBE_0111","RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","RF_SOURCE_COMPILE_DIAGNOSTIC_0111","RF_PRODUCT_LINK_JOB_POLICY_JSON"):
                with self.subTest(key=key),self.assertRaisesRegex(ValueError,"EXCLUSIVE_DEBUG_FIXTURE_ROLE"):X["require"](O,M,{X["MODE"]:X["ROLE"],key:"true"})
            native.assert_not_called()
    @unittest.skipUnless(os.name=="nt","source guard Windows host identity")
    def test_positive_admission_synthetic_git_only(self):
        h,t="a"*40,"b"*40;env={X["MODE"]:X["ROLE"],"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_REF":"refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_WORKFLOW_REF":"blastmann/rillframe-nsh/.github/workflows/rillframe-windows-desktop-release-r2.yml@refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_RUN_ID":"42","GITHUB_SHA":h,"RF_EXPECTED_RECIPE_SHA":h,"RF_EXPECTED_RECIPE_TREE":t}
        def git(*args):
            if args==("rev-parse","HEAD"):return h
            if args==("rev-parse","HEAD^{tree}"):return t
            return args[1].split(":rillframe-dist/",1)[1]
        def immutable(_git,kind,oid):return (HERE/oid).read_bytes() if kind=="blob" else b"synthetic"
        owner={**O,"exact_git":lambda *x:git,"immutable_git_object":immutable}
        material,_,row,ident=X["require"](owner,M,env)
        self.assertEqual(material,M["FIXTURE_MATERIAL"])
        self.assertEqual(row["runId"],53020011732)
        self.assertEqual(ident,{"recipeHead":h,"recipeTree":t,"runId":42,"runAttempt":1})
        self.assertIsNotNone(O["APPROVED_PRODUCT_JOB_SHA256"])
    def test_controlled_exact_six_sidecars(self):
        m=M["FIXTURE_MATERIAL"];c=m["systemConsole"]
        def member(role,pin,ident,code):
            return {"role":role,"identitySha256":ident*64,"imageSha256":pin["sha256"],"size":pin["bytes"],"signatureSha256":pin["signatureSha256"],"exitCode":code,"newObserved":True}
        members=[member("ROOT",m["imagePins"]["link.exe"],"a",0),member("SYSTEM32_CONHOST",c,"b",0),member("TOOLSET_SIBLING",m["imagePins"]["vctip.exe"],"c",O["CONTROLLED_EXIT"])]
        outputs={k:{"bytes":1,"sha256":"d"*64} for k in X["FILES"]}
        result={"naturalDrain":False,"forcedTermination":True,"controlledAuxiliaryDrain":True,"allLifetimeMembersObserved":True,"jobTotal":3,"jobActive":0,"assignedBeforeResume":True,"rootIdentitySha256":"a"*64,"controlledAuxiliaryProof":{"identitySha256":"c"*64,"signalExitCode":O["CONTROLLED_EXIT"],"preJobTotal":3,"preJobActive":1,"postJobTotal":3,"postJobActive":0,"terminationHandleRebound":True,"exitEventObserved":True,"zeroObserved":True,"preOutput":outputs,"postOutput":copy.deepcopy(outputs)}}
        self.assertFalse(X["controlled_scope"](O,M,result,members,m,c)["actualProductLifecycleVerified"])
        for key in X["FILES"]:
            bad=copy.deepcopy(result);bad["controlledAuxiliaryProof"]["postOutput"][key]["bytes"]=2
            with self.assertRaises(ValueError):X["controlled_scope"](O,M,bad,members,m,c)
            bad=copy.deepcopy(result)
            for name in ("preOutput","postOutput"):del bad["controlledAuxiliaryProof"][name][key]
            with self.assertRaises(ValueError):X["controlled_scope"](O,M,bad,members,m,c)
        for key,val in (("jobActive",1),("naturalDrain",True),("allLifetimeMembersObserved",False),("assignedBeforeResume",False)):
            with self.assertRaises(ValueError):X["controlled_scope"](O,M,{**result,key:val},members,m,c)
        wrong=copy.deepcopy(members);wrong[-1]["role"]="OTHER_OWNED_IMAGE"
        with self.assertRaises(ValueError):X["controlled_scope"](O,M,result,wrong,m,c)
    def test_debug_export_and_map_actual_name(self):
        dll=bytearray(1536);dll[:2]=b"MZ";struct.pack_into("<I",dll,60,64);dll[64:68]=b"PE\0\0"
        struct.pack_into("<HHIIIHH",dll,68,0x8664,2,0,0,0,240,0x2000);struct.pack_into("<H",dll,88,0x20b)
        struct.pack_into("<Q",dll,112,0x180000000);struct.pack_into("<I",dll,144,0x3000);struct.pack_into("<III",dll,196,16,0x2000,128)
        struct.pack_into("<IIII",dll,336,0x100,0x1000,512,512);struct.pack_into("<I",dll,364,0x60000020)
        struct.pack_into("<IIII",dll,376,0x100,0x2000,512,1024);struct.pack_into("<I",dll,404,0x40000040)
        struct.pack_into("<IIHHIIIIIII",dll,1024,0,0,0,0,0x2050,1,1,1,0x2028,0x202c,0x2030)
        struct.pack_into("<IIH",dll,1064,0x1010,0x2070,0)
        name=b"nsh_platform_windows.dll\0";dll[1104:1104+len(name)]=name;dll[1136:1153]=b"rf_fixture_entry\0";dll[528]=0xc3
        mapped=b" nsh_platform_windows\r\n Preferred load address is 0000000180000000\r\n Address Publics by Value Rva+Base Lib:Object\r\n 0001:00000010 rf_fixture_entry 0000000180001010 f fixture_entry.obj\r\n"
        fmt=O["load_exact"](M["FORMAT_SOURCE"],M["FORMAT_SHA256"])
        self.assertEqual(X["verify_dll_map"](bytes(dll),mapped,fmt)["sha256"],hashlib.sha256(dll).hexdigest())
        wrong=bytearray(dll);wrong[1104]=ord("x")
        with self.assertRaises(ValueError):X["verify_dll_map"](bytes(wrong),mapped,fmt)
        with self.assertRaises(ValueError):X["verify_dll_map"](bytes(dll),mapped.replace(b"180001010",b"180001011"),fmt)
    def test_workflow_only_diagnostic_and_sanitized_upload(self):
        w=(HERE.parent/".github/workflows/rillframe-windows-desktop-release-r2.yml").read_text()
        step=w.split("- name: Exact tiny two-link debug PDB fixture only",1)[1].split("- name: Upload only sanitized tiny debug PDB fixture",1)[0]
        self.assertIn("if: inputs.observe_0111_managed_probe == 'debug-pdb'",step)
        self.assertIn("capture_debug_pdb_fixture",step)
        artifact=w.split("- name: Upload only sanitized tiny debug PDB fixture",1)[1].split("- name: Separate exact source-test compile diagnostic only",1)[0]
        self.assertIn("/probe.json",artifact)
        for suffix in ("*.dll","*.pdb","*.map","*.rsp","*.exp","*.lib"):self.assertNotIn(suffix,artifact)
    def test_finite_checkpoint_reason_and_cleanup_projection(self):
        for checkpoint,role in (("HOLD_OUTPUT","dll"),("READ_OUTPUT","pdb"),("PE_CODEVIEW",None)):
            diag={};X["output_checkpoint"](diag,checkpoint,role)
            self.assertEqual(diag,{"outputCheckpoint":checkpoint,"sidecarRole":role})
        for stage,role in (("HOLD_OUTPUT",None),("READ_OUTPUT","private/path"),("PE_CODEVIEW","dll"),("private",None)):
            with self.assertRaises(ValueError):X["output_checkpoint"]({},stage,role)
        self.assertEqual(X["output_reason"](ValueError("PDB_INFO_ID")),"PDB_INFO_ID")
        self.assertEqual(X["output_reason"](ValueError("C:/private/path")),"UNCLASSIFIED_CHECK_FAILURE")
        self.assertEqual(X["output_reason"](OSError("C:/private/path")),"OS_FAILURE")
        self.assertEqual(X["output_reason"](struct.error("C:/private/path")),"STRUCTURE_FAILURE")
        self.assertIsNone(X["callback_cleanup_projection"]({"cleanup":"OWNED_FAILURE_TERMINATION_AND_DRAIN_VERIFIED"}))
        self.assertEqual(X["callback_cleanup_projection"]({"outputCallbackFailure":True,"cleanup":"unverified private"}),"OWNED_FAILURE_CLEANUP_UNVERIFIED")
        self.assertEqual(X["callback_cleanup_projection"]({"outputCallbackFailure":True,"cleanup":"OWNED_FAILURE_TERMINATION_AND_DRAIN_VERIFIED"}),"OWNED_FAILURE_TERMINATION_AND_DRAIN_VERIFIED")
    def test_held_role_failures_have_bounded_checkpoint_no_raw(self):
        from contextlib import ExitStack,contextmanager
        from pathlib import Path
        with tempfile.TemporaryDirectory() as t:
            p=Path(t).resolve()
            for name in X["FILES"].values():(p/name).write_bytes(b"fixture")
            for mode in ("hold","read","complete"):
                for role in X["FILES"] if mode!="complete" else ("dll",):
                    diag={};target=X["FILES"][role]
                    @contextmanager
                    def held(api,path,limit):
                        if path.name==target and mode=="hold":raise ValueError("held-open")
                        raw=path.read_bytes()
                        def chunks():
                            if path.name==target and mode=="read":raise ValueError("held-file-read")
                            yield raw
                        yield {"meta":X["meta"](raw),"chunks":chunks}
                    with ExitStack() as stack:
                        f={"canonical":lambda x:x,"held_identity":held}
                        if mode=="complete":
                            self.assertEqual(set(X["collect_outputs"](p,"first",{},f,None,stack,diag)),set(X["FILES"]))
                            self.assertEqual(diag["outputCheckpoint"],"HELD_OUTPUT_BYTES");self.assertEqual(set(diag["observedHeldByteDigests"]),set(X["FILES"]))
                        else:
                            with self.assertRaises(ValueError) as e:X["collect_outputs"](p,"first",{},f,None,stack,diag)
                            self.assertEqual(diag["sidecarRole"],role)
                            self.assertEqual(diag["outputCheckpoint"],"HOLD_OUTPUT" if mode=="hold" else "READ_OUTPUT")
                            self.assertEqual(X["output_reason"](e.exception),"held-open" if mode=="hold" else "held-file-read")
                            self.assertNotIn(role,diag.get("observedHeldByteDigests",{}))
                    self.assertNotIn(str(p),json.dumps(diag))
    def test_payload_each_guard_checkpoint_and_success(self):
        w=pathlib.PureWindowsPath("C:/owned");d=w/"fixture.def";obj=w/"fixture_entry.obj";nat=[w/"toolchain"/n for n in X["NATVIS"]]
        known=X["known_rsp_roles"](obj,d,nat,w/"first")
        good={"implib":b"!<arch>\n","exp":b"d\x86"+bytes(18),"dll":dll(),"pdb":pdb(),"map":b"fixture map","rsp":typed_raw(obj,d,nat)}
        parser={"pe_identity":D.pe_identity,"pdb_identity":D.pdb_identity};R=O["load_exact"](X["RSP_SOURCE"],X["RSP_SHA"])
        def mock_map(dll,mapped,fmt):
            if mapped!=b"fixture map":raise ValueError("EXACT_DEBUG_FIXTURE_PROOF")
        wrong=typed_tokens(obj,d,nat);wrong[0]=wrong[1]
        cases=(("implib",b"x","IMPLIB_ARCHIVE","EXACT_IMPLIB_ARCHIVE"),("exp",b"x","EXP_COFF","EXACT_EXP_COFF"),("dll",b"x","PE_CODEVIEW","PE_HEADER"),("pdb",b"x","PDB_MSF_INFO","MSF_HEADER"),("pdb",pdb(age=2),"PDB_IDENTITY_MATCH","PDB_CODEVIEW_MISMATCH"),("map",b"x","DLL_EXPORT_MAP","EXACT_DEBUG_FIXTURE_PROOF"),("rsp",b"parse fail","RSP_PARSE","EXACT_TYPED_RSP_ENCODING"),("rsp",X["response_bytes"](wrong),"RSP_PARSE","EXACT_TYPED_RSP_OPERAND_ORDER"))
        with unittest.mock.patch.dict(X["verify_payloads"].__globals__,{"verify_dll_map":mock_map}):
            for role,value,checkpoint,reason in cases:
                diag={}
                with self.subTest(checkpoint=checkpoint),self.assertRaises(ValueError) as e:
                    X["verify_payloads"]({**good,role:value},parser,R,{},obj,d,diag,known)
                self.assertEqual(diag["outputCheckpoint"],checkpoint);self.assertIsNone(diag["sidecarRole"])
                self.assertEqual(X["output_reason"](e.exception),reason)
                self.assertNotIn("C:\\owned",json.dumps(diag))
            diag={};X["verify_payloads"](good,parser,R,{},obj,d,diag,known)
            self.assertEqual(diag["outputCheckpoint"],"RECOVERED_ORDER");self.assertEqual(diag["responseRoles"],[r for r,_,_ in X["TYPED_INPUTS"]])
    def test_actual_prior_rsp_nonpass_only(self):
        raw=(HERE/X["PRIOR_RSP_NONPASS"]).read_bytes();row=X["prior_rsp_nonpass"](raw,42)
        self.assertEqual(row["diagnostic"]["outputReason"],"noncanonical linker path");self.assertFalse(row["actualFixtureComplete"]);self.assertNotIn("jobs",row)
        self.assertEqual(row["outputCallbackFailureCleanup"],"OWNED_FAILURE_TERMINATION_AND_DRAIN_VERIFIED")
        with self.assertRaises(ValueError):X["prior_rsp_nonpass"](raw+b"\n",42)
        with self.assertRaises(ValueError):X["prior_rsp_nonpass"](raw,53025883414)
    def test_finite_rsp_lexical_roles_no_raw_access_or_admission(self):
        obj=r"C:\owned\fixture_entry.obj";nat=r"C:\toolchain\intrinsic.natvis";known={"FIXTURE_OBJ":obj,"DEBUGGER_INTRINSIC":nat}
        values=[obj,obj.lower(),r"\\?\C:\owned\fixture_entry.obj",obj.replace("\\","/"),"fixture_entry.obj",r".\fixture_entry.obj","/NATVIS:"+nat,'/NATVIS:"'+nat+'"',r"\\server\share\private.obj",r"\\.\C:\owned\fixture_entry.obj",r"C:\private\secret.lib",r"C:\owned\..\fixture_entry.obj",r"C:\owned\NUL.obj"]
        raw=b"\xff\xfe"+("\r\n".join('"'+v+'"' for v in values)+"\r\n").encode("utf-16-le")
        parser=O["load_exact"](X["RSP_SOURCE"],X["RSP_SHA"])["parse_rsp"]
        with unittest.mock.patch("pathlib.Path.open",side_effect=AssertionError("must not open arbitrary path")):
            projection=X["rsp_grammar_projection"](raw,known)
        self.assertFalse(projection["authority"]);self.assertEqual(projection["encoding"],"UTF16_LE_BOM");rows=projection["rows"];self.assertEqual([r["index"] for r in rows],list(range(len(values))))
        self.assertEqual([(r["knownRole"],r["knownMatch"]) for r in rows[:8]],[("FIXTURE_OBJ","EXACT_LEXICAL"),("FIXTURE_OBJ","CASE_ONLY_LEXICAL"),("FIXTURE_OBJ","EXTENDED_PREFIX_LEXICAL"),("FIXTURE_OBJ","FORWARD_SLASH_LEXICAL"),("FIXTURE_OBJ","BASENAME_ONLY_NOT_IDENTITY"),("FIXTURE_OBJ","DOT_LEAF_NOT_IDENTITY"),("DEBUGGER_INTRINSIC","EXACT_LEXICAL"),("DEBUGGER_INTRINSIC","QUOTED_OPERAND_LEXICAL")])
        self.assertEqual(rows[6]["optionRole"],"NATVIS");self.assertIn("EXTRA_COLON",rows[6]["rawTokenFailedChecks"]);self.assertEqual(rows[6]["failedChecks"],[])
        self.assertEqual(rows[8]["pathShape"],"UNC");self.assertEqual(rows[9]["pathShape"],"DEVICE");self.assertEqual(rows[10]["knownRole"],"OTHER");self.assertEqual(rows[10]["suffixRole"],"LIB")
        self.assertIn("DOT_SEGMENT",rows[11]["failedChecks"]);self.assertIn("DEVICE_STEM",rows[12]["failedChecks"])
        rendered=json.dumps(projection)
        for private in ("owned","toolchain","secret","server","private","fixture_entry","intrinsic.natvis"):self.assertNotIn(private,rendered)
        self.assertEqual(parser(('"' + obj + '"\r\n').encode()),[obj])
        for alias in (values[2],values[3],values[4],values[6],values[7],values[8],values[9],values[11],values[12]):
            with self.subTest(alias=alias),self.assertRaises(ValueError):parser(('"' + alias + '"\r\n').encode())
    def test_rsp_projection_bounds_quote_and_encoding(self):
        known={"FIXTURE_OBJ":r"C:\owned\fixture_entry.obj"}
        result=X["rsp_grammar_projection"](b"\xef\xbb\xbf"+b'"C:\\owned\\fixture_entry.obj"\n"bad\nnoquote\n',known)
        self.assertEqual(result["encoding"],"UTF8_BOM");self.assertEqual(result["rows"][0]["quoteShape"],"PAIRED");self.assertEqual(result["rows"][1]["quoteShape"],"INCOMPLETE_OR_NONE")
        bad=X["rsp_grammar_projection"](b"\xff\xfe\x01",known);self.assertEqual(bad["status"],"DECODE_REFUSED");self.assertFalse(bad["authority"])
        bound=X["rsp_grammar_projection"]((b'"secret"\n')*40,{})
        self.assertEqual(bound["rowCount"],40);self.assertEqual(len(bound["rows"]),32);self.assertTrue(bound["truncated"]);self.assertNotIn("secret",json.dumps(bound))
        with self.assertRaises(ValueError):X["rsp_grammar_projection"](b"x",{"arbitrary/path":"C:/secret"})
    def test_fixture_typed_rsp_green_original_parser_red(self):
        w=pathlib.PureWindowsPath("C:/owned");d=w/"fixture.def";obj=w/"fixture_entry.obj";nat=[w/"toolchain"/n for n in X["NATVIS"]]
        known=X["known_rsp_roles"](obj,d,nat,w/"first");raw=typed_raw(obj,d,nat);R=O["load_exact"](X["RSP_SOURCE"],X["RSP_SHA"])
        with self.assertRaisesRegex(ValueError,"noncanonical linker path"):R["parse_rsp"](raw)
        rows=X["typed_debug_rsp"](raw,R,known)
        self.assertEqual([r["role"] for r in rows],[r for r,_,_ in X["TYPED_INPUTS"]])
        self.assertEqual([r["operand"] for r in rows],[str(p) for p in [*nat,d,obj]])
        lower=[t.replace("/NATVIS:","/natvis:").replace("/DEF:","/def:") for t in typed_tokens(obj,d,nat)]
        self.assertEqual(X["typed_debug_rsp"](X["response_bytes"](lower),R,known),rows)
        tests=[]
        tokens=typed_tokens(obj,d,nat)
        for i in range(6):
            bad=tokens.copy();bad[i]=tokens[(i+1)%6];tests.append(bad)
        wrong=tokens.copy();wrong[0]="/NATVIS:"+str(nat[0]).lower();tests.append(wrong)
        wrong=tokens.copy();wrong[0]="/NATVIS:"+str(nat[0]).replace("\\","/");tests.append(wrong)
        wrong=tokens.copy();wrong[0]="/NATVIS:\\\\?\\"+str(nat[0]);tests.append(wrong)
        wrong=tokens.copy();wrong[0]="-NATVIS:"+str(nat[0]);tests.append(wrong)
        wrong=tokens.copy();wrong[0]="/NATV\u0131S:"+str(nat[0]);tests.append(wrong)
        wrong=tokens.copy();wrong[4]="/DEF:C:\\private\\foreign.def";tests.append(wrong)
        wrong=tokens.copy();wrong[5]="fixture_entry.obj";tests.append(wrong)
        wrong=tokens.copy();wrong[5]=r"\\.\C:\owned\fixture_entry.obj";tests.append(wrong)
        tests.extend([tokens[:-1],[*tokens,"/NATVIS:"+str(nat[0])]])
        for bad in tests:
            with self.assertRaises(ValueError):X["typed_debug_rsp"](X["response_bytes"](bad),R,known)
        for invalid in (raw[2:],raw+b"\0\0",b"\xff\xfe"+raw[2:-2]):
            with self.assertRaises(ValueError):X["typed_debug_rsp"](invalid,R,known)
    def test_fixture_exact_known_operand_path_literal_still_required(self):
        w=pathlib.PureWindowsPath("C:/owned");d=w/"fixture.def";obj=w/"fixture_entry.obj";nat=[w/"toolchain"/n for n in X["NATVIS"]]
        known=X["known_rsp_roles"](obj,d,nat,w/"first");R=O["load_exact"](X["RSP_SOURCE"],X["RSP_SHA"])
        # Even a supplied lexical expected role cannot make a dot alias canonical.
        aliased=r"C:\owned\..\fixture_entry.obj";known["FIXTURE_OBJ"]=aliased;parts=typed_tokens(obj,d,nat);parts[-1]=aliased
        with self.assertRaises(ValueError):X["typed_debug_rsp"](X["response_bytes"](parts),R,known)
    def test_legacy_capture_body_only_cleanup_diagnostic_clause(self):
        import ast
        source=(HERE/"windows-0111-product-owned-link.py").read_text()
        outer=next(n for n in ast.parse(source).body if isinstance(n,ast.FunctionDef) and n.name=="_managed_entry")
        inner=next(n for n in outer.body if isinstance(n,ast.FunctionDef) and n.name=="capture_owned")
        segment=ast.get_source_segment(source,inner)
        self.assertEqual(hashlib.sha256(segment.encode()).hexdigest(),"9cc81595733f4f60948000585fa6628466cedc1f7057224abf87afccac9b15d4")
        self.assertEqual(hashlib.sha256(segment.replace(' or mismatch.get("outputCallbackFailure") is True',"",1).encode()).hexdigest(),"45087616f9ede31d398eec9668b54dcb93e23b4d42c105b3f372c66e442985db")
if __name__=="__main__":unittest.main()
