"""Pure source contract for the exact hosted tiny static manifest route."""
import json,pathlib,runpy,struct,unittest
from unittest import mock
HERE=pathlib.Path(__file__).resolve().parent
M=runpy.run_path(str(HERE/"windows-0111-libtest-manifest-fixture.py"))
def env():
    return {"RF_PRODUCT_MANAGED_LINK_PROBE_0111":"libtest-manifest",**dict.fromkeys(M["FALSE_ROLES"],"false"),"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_REF":"refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_WORKFLOW_REF":"blastmann/rillframe-nsh/.github/workflows/rillframe-windows-desktop-release-r2.yml@refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_RUN_ID":"123456","GITHUB_SHA":"1"*40,"RF_EXPECTED_RECIPE_SHA":"1"*40,"RF_EXPECTED_RECIPE_TREE":"2"*40}
class Contract(unittest.TestCase):
    def test_mode_exclusive(self):
        M["require_mode"](env())
        for k in M["FALSE_ROLES"]:
            with self.subTest(k=k),self.assertRaises(ValueError):M["require_mode"]({**env(),k:"true"})
        for v in ("off","metadata","fixture","linker-env","debug-pdb","product-argv",""):
            with self.subTest(v=v),self.assertRaises(ValueError):M["require_mode"]({**env(),M["MODE"]:v})
        for k,v in (("GITHUB_RUN_ATTEMPT","2"),("RUNNER_ENVIRONMENT","self-hosted"),("GITHUB_SHA","3"*40),("GITHUB_REF","refs/heads/main"),(M["MARKER"],""),("RF_PRODUCT_LINK_JOB_POLICY_JSON","{}")):
            with self.subTest(k=k),self.assertRaises(ValueError):M["require_mode"]({**env(),k:v})
    def test_source_fixture_exact(self):
        rows={k:M["row"](v.encode("ascii")) for k,v in M["FIXTURE_TEXT"].items()}
        rows[M["MANIFEST_PATH"]]=M["row"]((HERE.parent/M["MANIFEST_PATH"]).read_bytes())
        self.assertEqual(rows,M["FIXTURE_ROWS"]);self.assertEqual(len(rows),5)
        a=M["ARGS"];self.assertEqual(a[0],"test");self.assertEqual(a[-2:],["--no-run","--message-format=json"])
        self.assertIn("--lib",a);self.assertIn("--offline",a);self.assertIn("--locked",a)
        self.assertNotIn("--test",a);self.assertNotIn("--all-targets",a)
    def test_environment_marker_and_fresh_targets(self):
        P=pathlib.Path;c=P("tool/bin/cargo.exe");r=c.with_name("rustc.exe");l=P("msvc/bin/link.exe")
        b=M["role_environment"](P("baseline"),"baseline",c,r,l,P("vc/lib"),P("sdk"),P("system"))
        m=M["role_environment"](P("marker"),"marker",c,r,l,P("vc/lib"),P("sdk"),P("system"))
        self.assertNotIn(M["MARKER"],b);self.assertEqual(m[M["MARKER"]],M["VALUE"])
        for k in ("CARGO_HOME","CARGO_TARGET_DIR","USERPROFILE"):self.assertNotEqual(b[k],m[k])
        self.assertEqual(b["CARGO_NET_OFFLINE"],"true");self.assertEqual(m["CARGO_NET_OFFLINE"],"true")
        with self.assertRaises(ValueError):M["role_environment"](P("unknown"),"other",c,r,l,P("vc/lib"),P("sdk"),P("system"))
    def test_capture_and_output_contract(self):
        stdout=b"fixture";stderr=b""
        q={"jobAssigned":True,"naturalDrain":True,"stdoutEof":True,"stderrEof":True,"forcedTermination":False,"rootExitCode":0,"jobActiveProcesses":0,"jobTotalProcesses":3,"failedStage":None,"rootIdentitySha256":"a"*64,"stdoutBytes":len(stdout),"stdoutSha256":M["sha"](stdout),"stderrBytes":0,"stderrSha256":M["sha"](stderr)}
        M["qualify_job"](q,stdout,stderr)
        for k,v in (("rootExitCode",False),("jobActiveProcesses",False),("jobTotalProcesses",True),("naturalDrain",False),("stdoutEof",1),("stderrEof",False),("forcedTermination",True),("stdoutBytes",True),("stdoutSha256","b"*64),("failedStage","deadline")):
            with self.subTest(k=k),self.assertRaises(ValueError):M["qualify_job"]({**q,k:v},stdout,stderr)
        parser=M["static_parser"]();self.assertEqual(parser["classify_manifest"](b"not a PE"),"unsupported")
        with self.assertRaises(ValueError):M["qualify_pe"]("baseline",parser,b"not a PE",None)
    def test_residual_eligibility_exact_failure_only(self):
        args=["deadline",True,0,True,True,14,1];self.assertTrue(M["residual_eligible"](*args))
        for i,v in [(0,"stdout"),(1,False),(2,1),(2,False),(3,1),(4,False),(5,65),(5,True),(6,0),(6,2),(6,True)]:
            bad=list(args);bad[i]=v
            with self.subTest(i=i,v=v):self.assertFalse(M["residual_eligible"](*bad))
    def test_residual_census_exact_bounded_transport(self):
        args=[14,1,1,1,16,16,136,17];self.assertEqual(M["residual_census_row"](*args),(14,1,17))
        for i,v in [(0,65),(0,True),(1,0),(2,2),(3,0),(3,True),(4,15),(4,137),(7,0),(7,True),(7,0x100000000)]:
            bad=list(args);bad[i]=v
            with self.subTest(i=i,v=v):self.assertIsNone(M["residual_census_row"](*bad))
    def test_residual_role_never_probes_unknown_path(self):
        link=HERE/"link.exe";cargo=HERE/"cargo.exe";calls=[]
        known=(("LINK",link),("CARGO",cargo))
        def held(p):calls.append(p);return p==cargo
        self.assertEqual(M["residual_role_for_image"](str(cargo),known,held,link),"CARGO")
        self.assertEqual(M["residual_role_for_image"](str(link),known,held,link),"OTHER_OWNED_IMAGE")
        self.assertEqual(M["residual_role_for_image"](str(link.with_name("vctip.exe")),known,held,link),"VCTIP_NAME_ONLY_UNQUALIFIED")
        self.assertEqual(M["residual_role_for_image"]("foreign-private-image",known,held,link),"OTHER_OWNED_IMAGE")
        self.assertEqual(calls,[cargo,link])
    def residual_fixture(self,*,censuses=((14,1,17),(14,1,17)),states=(("1001",True),)*3,images=("private-qualified-image",)*2,roles=("RUSTC",)*2,fail="",late=False,close_fails=False,root_pid=9,root_birth="1000",total=14):
        calls=[];clock=[0.0];iter_c=iter(censuses);iter_s=iter(states);iter_i=iter(images);iter_r=iter(roles)
        def record(name,value):
            calls.append(name)
            if fail==name:raise OSError("private detail never emitted")
            return value
        def open_member(pid):
            self.assertEqual(pid,17);handle=record("open",99)
            if late:clock[0]=.3
            return handle
        def state(h,pid):self.assertEqual((h,pid),(99,17));return record("state",next(iter_s))
        def image(h):self.assertEqual(h,99);return record("image",next(iter_i))
        def role(s):return record("role",next(iter_r))
        def close(h):
            self.assertEqual(h,99);calls.append("close")
            if close_fails:raise OSError("private close detail")
        result=M["observe_deadline_residual"](root_pid,root_birth,total,.25,clock=lambda:clock[0],census=lambda:record("census",next(iter_c)),open_member=open_member,member_state=state,read_image=image,image_role=role,close_member=close)
        self.assertEqual(set(result),{"state","role","diagnosticOnly","naturalDrain","qualificationAuthority"})
        self.assertIs(result["diagnosticOnly"],True);self.assertIs(result["naturalDrain"],False);self.assertIs(result["qualificationAuthority"],False)
        self.assertNotIn("private",str(result))
        return result,calls
    def test_residual_active_known_and_unqualified_roles(self):
        for role in M["RESIDUAL_ROLES"]:
            with self.subTest(role=role):
                got,calls=self.residual_fixture(roles=(role,role))
                self.assertEqual(got,M["residual_report"]("OBSERVED",role))
                self.assertEqual(calls,["census","open","state","image","role","state","image","role","census","state","close"])
    def test_residual_unverified_member_never_reads_image(self):
        for bad in [None,("1000",False),("0999",True),("999",True),(1001,True),("18446744073709551616",True),("1001",1)]:
            with self.subTest(bad=bad):
                got,calls=self.residual_fixture(states=(bad,))
                self.assertEqual(got,M["residual_report"]("UNAVAILABLE"));self.assertEqual(calls,["census","open","state","close"])
        for bad in [None,(14,2,17),(14,1,9),(14,True,17),(14,1,0x100000000),(14,1,True)]:
            got,calls=self.residual_fixture(censuses=(bad,))
            self.assertEqual(got,M["residual_report"]("UNAVAILABLE"));self.assertEqual(calls,["census"])
    def test_residual_race_and_unknown_and_close(self):
        for kwargs in [dict(censuses=((14,1,17),(14,1,18))),dict(states=(("1001",True),("1002",True))),dict(states=(("1001",True),("1001",True),None)),dict(images=("known","changed")),dict(roles=("RUSTC","OTHER_OWNED_IMAGE"))]:
            got,calls=self.residual_fixture(**kwargs)
            self.assertEqual(got,M["residual_report"]("CHANGED"));self.assertEqual(calls[-1],"close")
        for kwargs in [dict(fail="state"),dict(fail="image"),dict(fail="role"),dict(close_fails=True),dict(late=True),dict(roles=("private-unknown-role",)),dict(root_birth="01000")]:
            got,calls=self.residual_fixture(**kwargs)
            self.assertEqual(got,M["residual_report"]("UNAVAILABLE"))
            if kwargs.get("root_birth") is None:self.assertEqual(calls[-1],"close")
        got,calls=self.residual_fixture(late=True);self.assertEqual(calls,["census","open","close"])
    def test_residual_status_does_not_qualify_forced_job(self):
        stdout=b"fixture";stderr=b""
        q={"jobAssigned":True,"naturalDrain":False,"stdoutEof":True,"stderrEof":True,"forcedTermination":True,"rootExitCode":0,"jobActiveProcesses":1,"jobTotalProcesses":14,"failedStage":"deadline","rootIdentitySha256":"a"*64,"stdoutBytes":len(stdout),"stdoutSha256":M["sha"](stdout),"stderrBytes":0,"stderrSha256":M["sha"](stderr),"residualDiagnostic":M["residual_report"]("OBSERVED","RUSTC")}
        with self.assertRaises(ValueError):M["qualify_job"](q,stdout,stderr)
        q["preCleanupStaticDiagnostic"]=M["precleanup_static_report"]("OBSERVED",{"classification":"absent","executable":M["row"](b"fixture")})
        with self.assertRaises(ValueError):M["qualify_job"](q,stdout,stderr)
        with self.assertRaises(ValueError):M["residual_report"]("OBSERVED","private")
        with self.assertRaises(ValueError):M["residual_report"]("CHANGED","CARGO")
        helper=(HERE/"windows-0111-libtest-manifest-fixture.py").read_text()
        self.assertEqual(helper.count("terminate(job,1)"),1)
        self.assertLess(helper.index("try:residual=observe_residual"),helper.index("forced=bool(terminate(job,1))"))
        self.assertLess(helper.index("qualify_job(job,stdout,stderr)"),helper.index("exe,res=parse_cargo(stdout,cwd,target)"))
        self.assertIn("openp(0x00101000,False,pid)",helper)
        self.assertNotIn("EnumProcesses",helper)
    def test_precleanup_static_fake_observation_and_negative(self):
        from contextlib import contextmanager
        def scenario(auth=(True,)*5,live=(True,)*5,fail=None,late=False,kind="absent"):
            a=iter(auth);l=iter(live);calls=[];clock=[0.0]
            def auth_fn():calls.append("auth");return next(a)
            def live_fn():calls.append("live");return next(l)
            def select():
                calls.append("select")
                if fail=="select":raise ValueError("private")
                return "exact-pe","exact-res"
            @contextmanager
            def hold(pe,res,budget,gate):
                self.assertEqual((pe,res),("exact-pe","exact-res"))
                calls.append("hold")
                try:
                    budget();gate();gate()
                    if fail=="hold":raise OSError("private")
                    yield b"owned static fixture"
                    if fail=="close":raise OSError("private")
                finally:calls.append("close")
            def classify(b):
                calls.append("classify")
                if late:clock[0]=2
                if fail=="classify":raise ValueError("private")
                return kind
            def guard():
                calls.append("guard")
                if fail=="guard":raise ValueError("private")
            got=M["precleanup_static_observe"](clock=lambda:clock[0],deadline=1,recheck=live_fn,authenticated=auth_fn,select=select,held_read=hold,classify=classify,guard=guard)
            self.assertIs(got["diagnosticOnly"],True);self.assertIs(got["qualificationAuthority"],False);self.assertIs(got["naturalDrain"],False)
            self.assertNotIn("private",str(got));return got,calls
        for kind in ("absent","default-no-common-controls","v6","unsupported"):
            got,calls=scenario(kind=kind);self.assertEqual(got["state"],"OBSERVED")
            self.assertEqual(got["observation"],{"classification":kind,"executable":M["row"](b"owned static fixture")})
            self.assertLess(calls.index("classify"),calls.index("close"))
        for kw in [dict(auth=(False,)),dict(auth=(1,)),dict(live=(False,)),dict(auth=(True,False)),dict(live=(True,False)),dict(live=(True,True,False)),dict(live=(True,True,True,True,False)),dict(auth=(True,True,True,True,False)),dict(fail="select"),dict(fail="hold"),dict(fail="classify"),dict(fail="guard"),dict(fail="close"),dict(late=True),dict(kind="private")]:
            got,calls=scenario(**kw);self.assertEqual(got,M["precleanup_static_report"]("UNAVAILABLE"))
            if kw.get("auth") in ((False,),(1,)) or kw.get("live") in ((False,),):self.assertNotIn("hold",calls)
        helper=(HERE/"windows-0111-libtest-manifest-fixture.py").read_text()
        self.assertLess(helper.index("try:residual=observe_residual"),helper.index("forced=bool(terminate(job,1))"))
        self.assertIn('if role=="baseline":',helper)
        self.assertIn('qualify_job(job,stdout,stderr)',helper)
    def test_precleanup_vctip_pin_exact_prior(self):
        p=HERE/M["VCTIP_PRIOR"];raw=p.read_bytes();current=json.loads(raw)["observations"]["toolchain"]
        got=M["baseline_vctip_pin"](raw,current)
        self.assertEqual(got,{"bytes":521696,"sha256":"726bdba9ae9c4de7a1085825bed6bdb6daee5d41e117059d634cecd5da0839db","signatureSha256":"6924ceb7bf428a0c0a6eb018c13f5e6010ecbfa72fa59deb9a5d7ebf9c6ac895"})
        with self.assertRaises(ValueError):M["baseline_vctip_pin"](raw+b" ",current)
        for key in ("toolsetVersion","locatorSha256","toolsetConfigSha256","tools"):
            with self.subTest(key=key),self.assertRaises((ValueError,TypeError,KeyError)):M["baseline_vctip_pin"](raw,{**current,key:"other"})
    def test_marker_only_mode_and_original_two_roles(self):
        e=env();self.assertEqual(M["selected_roles"](e),("baseline","marker"))
        marker={**e,M["MODE"]:M["MARKER_OBSERVATION_ROLE"]}
        self.assertEqual(M["selected_roles"](marker),("marker",))
        for k in M["FALSE_ROLES"]:
            with self.subTest(k=k),self.assertRaises(ValueError):M["selected_roles"]({**marker,k:"true"})
        with self.assertRaises(ValueError):M["selected_roles"]({**marker,M["MARKER"]:M["VALUE"]})
    def test_marker_only_prehold_mandatory_no_compile_on_unknown(self):
        c=lambda *a:None
        M["require_marker_prehold"](c,lambda:True)
        for args in ((None,lambda:True),(c,None),(c,lambda:False),(c,lambda:1)):
            with self.subTest(args=args),self.assertRaises(ValueError):M["require_marker_prehold"](*args)
        helper=(HERE/"windows-0111-libtest-manifest-fixture.py").read_text()
        self.assertLess(helper.index('if marker_only:result["failedStage"]="marker-prehold"'),helper.index("require_marker_prehold(precleanup,lambda:authenticated(str(vctip)))"))
        self.assertLess(helper.index("require_marker_prehold(precleanup,lambda:authenticated(str(vctip)))"),helper.index("job,stdout,stderr=capture_cargo"))
    def test_marker_baseline_actual_raw_and_no_authority(self):
        raw=(HERE/M["BASELINE_RECEIPT"]).read_bytes()
        self.assertEqual(M["row"](raw),M["BASELINE_RECEIPT_PIN"])
        basis=M["baseline_marker_basis"](raw,123456)
        self.assertEqual(basis["status"],"NONPASS");self.assertIsNone(basis["cases"][0]["pe"])
        for run in (53297176923,True,0):
            with self.assertRaises(ValueError):M["baseline_marker_basis"](raw,run)
        with self.assertRaises(ValueError):M["baseline_marker_basis"](raw+b" ",123456)
        for change in (
            lambda x:x.update(status="PASS_TINY_HOSTED_ROLE_PROOF"),
            lambda x:x.update(releaseAuthorized=True),
            lambda x:x["cases"][0].update(pe={}),
            lambda x:x["cases"][0]["job"].update(postCleanupActiveProcesses=1),
            lambda x:x["cases"][0]["job"].update(rootExitCode=False),
            lambda x:x["cases"][0]["job"].update(naturalDrain=True),
            lambda x:x["cases"][0]["job"]["preCleanupStaticDiagnostic"].update(qualificationAuthority=True),
            lambda x:x["cases"][0]["job"]["preCleanupStaticDiagnostic"]["observation"].update(classification="v6"),
        ):
            x=json.loads(raw);change(x);changed=M["canon"](x)
            with mock.patch.dict(M["baseline_marker_basis"].__globals__,{"BASELINE_RECEIPT_PIN":M["row"](changed)}),self.assertRaises(ValueError):
                M["baseline_marker_basis"](changed,123456)
    def test_marker_static_exact_pe_res_and_language(self):
        manifest=(HERE.parent/M["MANIFEST_PATH"]).read_bytes()
        res=struct.pack("<IIHHHH",0,32,0xffff,0,0xffff,0)+bytes(16)+struct.pack("<IIHHHHIHHII",len(manifest),32,0xffff,24,0xffff,1,0,0x0030,0,0,0)+manifest
        self.assertEqual(M["row"](res),M["RESOURCE"])
        def pe(raw=None,lang=0):
            p=bytearray(4096);p[:2]=b"MZ";struct.pack_into("<I",p,0x3c,0x80);p[0x80:0x84]=b"PE\0\0"
            struct.pack_into("<HHIIIHH",p,0x84,0x8664,1,0,0,0,0xf0,2);opt=0x98
            struct.pack_into("<H",p,opt,0x20b);struct.pack_into("<I",p,opt+108,16)
            struct.pack_into("<IIII",p,opt+0xf0+8,0x800,0x1000,0x800,0x400)
            if raw is not None:
                struct.pack_into("<II",p,opt+112+2*8,0x1000,0x800);base=0x400
                for off in (0,24,48):struct.pack_into("<IIHHHH",p,base+off,0,0,0,0,0,1)
                struct.pack_into("<II",p,base+16,24,0x80000018);struct.pack_into("<II",p,base+40,1,0x80000030);struct.pack_into("<II",p,base+64,lang,72)
                struct.pack_into("<IIII",p,base+72,0x1100,len(raw),0,0);p[base+256:base+256+len(raw)]=raw
            return bytes(p)
        parser=M["static_parser"]()
        diag=M["marker_static_observation"](parser,pe(manifest),res)
        self.assertEqual(diag["classification"],"v6");self.assertIs(diag["exactManifest"],True)
        self.assertEqual(diag["embedded"],M["FIXTURE_ROWS"][M["MANIFEST_PATH"]]);self.assertEqual(diag["language"],0)
        report=M["precleanup_static_report"]("OBSERVED",diag,role="marker")
        self.assertIs(report["qualificationAuthority"],False);self.assertIs(report["naturalDrain"],False)
        for raw in (pe(),pe(manifest,1033),pe(manifest.replace(b"6.0.0.0",b"5.0.0.0")),b"bad"):
            got=M["marker_static_observation"](parser,raw,res);self.assertIs(got["exactManifest"],False);self.assertIsNone(got["embedded"]);self.assertIsNone(got["language"])
        with self.assertRaises(ValueError):M["marker_static_observation"](parser,pe(manifest),res+b" ")
        with self.assertRaises(ValueError):M["precleanup_static_report"]("OBSERVED",{**diag,"language":True},role="marker")
        from contextlib import contextmanager
        @contextmanager
        def held(exe,resource,budget,gate):
            gate();budget();yield pe(manifest),res
        got=M["precleanup_static_observe"](clock=lambda:0,deadline=1,recheck=lambda:True,authenticated=lambda:True,select=lambda:("pe","res"),held_read=held,classify=lambda a,b:M["marker_static_observation"](parser,a,b),guard=lambda:None,role="marker")
        self.assertEqual(got,report)
        got=M["precleanup_static_observe"](clock=lambda:0,deadline=1,recheck=lambda:True,authenticated=lambda:False,select=lambda:("pe","res"),held_read=held,classify=lambda a,b:M["marker_static_observation"](parser,a,b),guard=lambda:None,role="marker")
        self.assertEqual(got,M["precleanup_static_report"]("UNAVAILABLE",role="marker"))
    def test_python_identity(self):
        P=pathlib.Path;exe=P.cwd()/"python.exe";other=P.cwd()/"different.exe"
        meta={"bytes":104952,"sha256":"4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a"}
        signer="5b2cc9e30bac1af084ab22b0cf644f01520ec14b9a6ecf64667c305d041cfdde"
        policy={"size":meta["bytes"],"sha256":meta["sha256"],"signatureSha256":signer}
        self.assertEqual(M["require_python_identity"](exe,exe,meta,signer,policy),{**meta,"signatureSha256":signer,"actualImageMatched":True})
        for args in ((exe,other,meta,signer,policy),(P("python.exe"),P("python.exe"),meta,signer,policy),(exe,exe,{**meta,"bytes":True},signer,policy),(exe,exe,{**meta,"bytes":104951},signer,policy),(exe,exe,{**meta,"sha256":"a"*64},signer,policy),(exe,exe,meta,"a"*64,policy),(exe,exe,meta,signer,{**policy,"signatureSha256":"a"*64}),(exe,exe,meta,signer,{**policy,"size":104952.0})):
            with self.subTest(args=args),self.assertRaises(ValueError):M["require_python_identity"](*args)
    def test_preceding_lineage_step(self):
        e=env();head=e["RF_EXPECTED_RECIPE_SHA"];tree=e["RF_EXPECTED_RECIPE_TREE"]
        with self.assertRaises(ValueError):M["require_lineage"](e,head,tree)
        e.update(RF_LIBTEST_LINEAGE_READY="true",RF_LIBTEST_LINEAGE_HEAD=head,RF_LIBTEST_LINEAGE_TREE=tree,RF_LIBTEST_LINEAGE_RUN_ID=e["GITHUB_RUN_ID"])
        self.assertEqual(M["require_lineage"](e,head,tree),{"head":head,"tree":tree,"runId":int(e["GITHUB_RUN_ID"]),"reviewedRecipeStep":True})
        for k in ("RF_LIBTEST_LINEAGE_READY","RF_LIBTEST_LINEAGE_HEAD","RF_LIBTEST_LINEAGE_TREE","RF_LIBTEST_LINEAGE_RUN_ID"):
            with self.subTest(k=k),self.assertRaises(ValueError):M["require_lineage"]({**e,k:"other"},head,tree)
    def test_workflow_scope(self):
        w=(HERE.parent/".github/workflows/rillframe-windows-desktop-release-r2.yml").read_text()
        self.assertIn("          - libtest-manifest\n          - libtest-manifest-marker-observation\n        default: 'off'",w)
        self.assertEqual(w.count("inputs.observe_0111_managed_probe == 'libtest-manifest'"),4)
        self.assertEqual(w.count("inputs.observe_0111_managed_probe == 'libtest-manifest-marker-observation'"),4)
        self.assertIn("inputs.observe_0111_managed_probe == 'off' }}\n",w)
        self.assertEqual(w.count("/nsh-0111-libtest-manifest-${{ github.run_id }}/libtest-manifest.json"),1)
        self.assertNotIn("/nsh-0111-libtest-manifest-/**",w)
        self.assertIn("steps.libtest_manifest_fixture.outputs.run_id == github.run_id",w)
        self.assertNotIn("contents: write",w)
        self.assertLess(w.index("o[\'attest_source_paths\']()"),w.index("libtest_lineage_ready=true"))
        self.assertIn("RF_LIBTEST_LINEAGE_HEAD: ${{ steps.reviewed_recipe.outputs.libtest_lineage_head }}",w)
        helper=(HERE/"windows-0111-libtest-manifest-fixture.py").read_text()
        self.assertNotIn("attest_source_paths",helper)
        self.assertLess(helper.index("result[\"pythonIdentity\"]"),helper.index("T[\"discover\"]"))
if __name__=="__main__":unittest.main()
