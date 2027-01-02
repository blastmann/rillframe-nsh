import re
import inspect
"""Synthetic producer admission/evidence tests. Never launches Cargo or a DLL."""
import ast
import copy
import pathlib
import runpy
import struct
import tempfile
from unittest.mock import patch, Mock
import unittest

HERE = pathlib.Path(__file__).resolve().parent
M = runpy.run_path(str(HERE / "observe-windows-0111-producer.py"))
PE = runpy.run_path(str(HERE / "windows-0111-pe-review.py"))
SOURCE_TESTS = runpy.run_path(str(HERE / "check-windows-0111-source.py"))
SHA = "a" * 40
TREE = "b" * 40
REF = M["COMBINED_REF"]
ENV = dict(GITHUB_ACTIONS="true", RUNNER_ENVIRONMENT="github-hosted", RUNNER_OS="Windows",
           GITHUB_REPOSITORY=M["REPO"], GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_RUN_ATTEMPT="1",
           GITHUB_REF=REF, GITHUB_WORKFLOW_REF=f'{M["REPO"]}/{M["WORKFLOW"]}@{REF}', GITHUB_SHA=SHA,
           RF_EXPECTED_RECIPE_SHA=SHA, RF_EXPECTED_RECIPE_TREE=TREE, GITHUB_RUN_ID="123")


class Producer(unittest.TestCase):
    def test_immutable_parent_authenticated_first_parent_and_rejected_object_bytes(self):
        import hashlib
        g=M["immutable_parent"].__globals__
        a,b=b"a"*40,b"b"*40
        raw=b"tree "+b"c"*40+b"\nparent "+a+b"\nparent "+b+b"\nauthor Test <t@example.invalid> 1 +0000\ncommitter Test <t@example.invalid> 1 +0000\n\nmessage\n"
        oid=lambda r:hashlib.sha1(b"commit "+str(len(r)).encode()+b"\0"+r).hexdigest()
        with patch.object(g["subprocess"],"check_output",return_value=raw) as call:
            self.assertEqual(M["immutable_parent"](oid(raw)),a.decode())
            call.assert_called_once_with(["git","--no-replace-objects","cat-file","commit",oid(raw)],cwd=M["ROOT"],timeout=30)
            with self.assertRaisesRegex(ValueError,"identity differs"):M["immutable_parent"]("0"*40)
        for broken in (raw.replace(b"parent "+a,b"parent invalid"), raw.replace(b"parent "+a+b"\nparent "+b+b"\n", b""), raw.replace(b"\n\n",b"\n",1)):
            with patch.object(g["subprocess"],"check_output",return_value=broken):
                with self.assertRaises(ValueError):M["immutable_parent"](oid(broken))

    def test_immutable_parent_ignores_real_disposable_git_replace(self):
        import os,subprocess
        env={k:v for k,v in os.environ.items() if not k.startswith("GIT_")}
        with tempfile.TemporaryDirectory(prefix="rf-immutable-parent-test-") as tmp:
            root=pathlib.Path(tmp)
            def git(*args,raw=None):return subprocess.check_output(["git",*args],cwd=root,env=env,input=raw).decode().strip()
            git("init","--quiet");tree=git("mktree",raw=b"")
            def commit(*parents,raw):return git("-c","user.name=Fixture","-c","user.email=fixture@example.invalid","commit-tree",tree,*parents,raw=raw)
            a=commit(raw=b"a\n");b=commit(raw=b"b\n");c=commit("-p",a,"-p",b,raw=b"merge\n");replacement=commit("-p",b,raw=b"replacement\n")
            git("replace",c,replacement)
            self.assertEqual(git("rev-parse",c+"^"),b)
            with patch.dict(os.environ,env,clear=True),patch.dict(M["immutable_parent"].__globals__,{"ROOT":root}):
                self.assertEqual(M["immutable_parent"](c),a)
                self.assertEqual(git("--no-replace-objects","rev-parse",c+"^"),a)
            # A wrong-object result (including a corrupt/forged alternate) is
            # already denied by the real helper's Git-framing hash check.

    def test_exact_hosted_identity(self):
        good = M["hosted_identity"](ENV, SHA, TREE)
        self.assertEqual(good["validatedSourceRevision"], M["SOURCE"])
        for key, value in dict(GITHUB_ACTIONS="false", RUNNER_ENVIRONMENT="self-hosted", RUNNER_OS="Linux",
                               GITHUB_REPOSITORY="other/repo", GITHUB_EVENT_NAME="push", GITHUB_RUN_ATTEMPT="2",
                               GITHUB_REF="refs/heads/main", GITHUB_WORKFLOW_REF="other", GITHUB_SHA="c"*40,
                               RF_EXPECTED_RECIPE_SHA="", RF_EXPECTED_RECIPE_TREE="c"*40, GITHUB_RUN_ID="0").items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                M["hosted_identity"](dict(ENV, **{key: value}), SHA, TREE)

    @staticmethod
    def observation(imports, delayed):
        return {"sha256": "c"*64, "size": 4096, "machine": "AMD64", "exports": list(M["EXPORTS"]),
                "imports": sorted(imports), "delayImports": sorted(delayed),
                "importObservation": PE["import_review"](imports, delayed, observe_imports=True)}

    def test_strict_r4_imports_unchanged_and_observation_not_approval(self):
        old = set(PE["IMPORTS"])
        self.assertFalse(PE["import_review"](old, set())["required"])
        for imports, delayed in ((old | {"new.dll"}, set()), (old - {next(iter(old))}, set()), (old, {"delay.dll"})):
            with self.assertRaises(ValueError):
                PE["import_review"](imports, delayed)
            review = PE["import_review"](imports, delayed, observe_imports=True)
            self.assertTrue(review["required"])
            self.assertFalse(M["native_decision"](self.observation(imports, delayed)))
        self.assertTrue(M["native_decision"](self.observation(old, set())))

    def test_runtime_proposal_never_admits_exact_delta(self):
        R = runpy.run_path(str(HERE / "windows-0111-runtime-observation.py"))
        dll = self.observation(set(PE["IMPORTS"]) | {R["RUNTIME"]}, set())
        self.assertTrue(R["runtime_delta"](dll))
        self.assertFalse(M["native_decision"](dll))
        doc = {"module": R["RUNTIME"], "dllSha256": dll["sha256"], "symbols": ["SyntheticSymbol"],
               "nativeLoadAuthorized": False,
               "systemRuntime": {"observationOnly": True,"canonicalSystem32Handle":True,"sha256":"a"*64,"size":4096,
                                 "machine":"AMD64","observedMatchingExports":["SyntheticSymbol"],
                                 "signature":{"status":"Valid","signatureType":"Authenticode","subject":"Synthetic","issuer":"Synthetic","thumbprint":"x"},
                                 "microsoftSignerObservation":False,"fileVersion":"1","productName":"Fixture",
                                 "acl":[{"owner":"S-1-5-18","areAccessRulesCanonical":True,"rules":[]}] * 3,
                                 "nonTrustedDangerousAllow":[False]*3,"effectiveAccessVerified":False},
               "linkProvenance":{"observationOnly":True,"mapSha256":"b"*64,"mapSize":128,
                                 "symbols":{"SyntheticSymbol":{"matchingRows":1,"objectTokens":["fixture.lib"]}},
                                 "publicSourceSha256":dict.fromkeys(("crates/nsh-platform-windows/build.rs","crates/nsh-platform-windows/src/cxx_guard.cpp","crates/nsh-platform-windows/src/cxx_guard.rs"),"c"*64),
                                 "buildOutput":[],"exactCompilerAndLinkerProvenanceVerified":False},
               "processSearch":{"observationOnly":True,"producerPythonAlreadyLoaded":"not-observed",
                                "candidateDirCollision":False,"futureChildLoaderSearchVerified":False}}
        R["validate"](doc, dll)
        for key,val in (("nativeLoadAuthorized", True), ("dllSha256", "d"*64), ("symbols", []),
                        ("symbols", ["#12"]), ("symbols", ["a","a"]), ("symbols", ["b","a"]),
                        ("module", "arbitrary.dll"), ("processSearch", {})):
            bad = copy.deepcopy(doc); bad[key] = val
            with self.subTest(key=key), self.assertRaises(ValueError):
                R["validate"](bad, dll)
        for key,field in (("systemRuntime","effectiveAccessVerified"),("linkProvenance","exactCompilerAndLinkerProvenanceVerified"),
                          ("processSearch","futureChildLoaderSearchVerified")):
            bad=copy.deepcopy(doc); bad[key][field]=True
            with self.subTest(key=key), self.assertRaises(ValueError): R["validate"](bad,dll)
        for field,value in (("fileVersion",[]),("fileVersion","x"*257),("fileVersion","C:/private"),
                            ("productName",{}),("productName","a\nb"),("productName","")):
            bad=copy.deepcopy(doc); bad["systemRuntime"][field]=value
            with self.subTest(field=field,value=value),self.assertRaises(ValueError): R["validate"](bad,dll)
        self.assertFalse(R["runtime_delta"](self.observation(set(PE["IMPORTS"]) | {R["RUNTIME"], "other.dll"}, set())))
        with tempfile.TemporaryDirectory() as scratch:
            root=pathlib.Path(scratch); receipt=self.fixture(root,"IMPORT_REVIEW_REQUIRED")
            receipt["schema"]="nsh-windows-0111-producer-observation-v2"
            receipt["dll"]=dll; receipt["dllSha256"]=dll["sha256"]; receipt["runtimeObservation"]=doc
            paths={"require_no_private_paths":lambda raw:None}
            self.seal(root,receipt)
            self.assertEqual(M["verify_evidence"](root,paths)["status"],"IMPORT_REVIEW_REQUIRED")
            for key in ("runtimeObservation","foreignAbi","nativeRust"):
                bad=copy.deepcopy(receipt)
                if key=="runtimeObservation": bad[key]=None
                else: bad[key][next(iter(bad[key]))]="PASS"
                self.seal(root,bad)
                with self.subTest(key=key),self.assertRaises(ValueError): M["verify_evidence"](root,paths)
            for field,value in (("fileVersion",["bad"]),("productName","bad\nmetadata")):
                bad=copy.deepcopy(receipt); bad["runtimeObservation"]["systemRuntime"][field]=value
                self.seal(root,bad)
                with self.subTest(field=field),self.assertRaises(ValueError): M["verify_evidence"](root,paths)

        # Source-only mocked system failure: keep exact PE/linked evidence and no native invocation.
        partial={**doc,"systemRuntime":None}
        with patch.dict(R["complete_observation"].__globals__,
                        {"system_observation":Mock(side_effect=ValueError("system unavailable"))}):
            with self.assertRaises(ValueError):R["complete_observation"](partial,dll)
        self.assertIsNone(partial["systemRuntime"])
        R["validate"](partial,dll,allow_partial=True)
        with self.assertRaises(ValueError):R["validate"](partial,dll)
        with tempfile.TemporaryDirectory() as scratch:
            root=pathlib.Path(scratch);receipt=self.fixture(root,"IMPORT_REVIEW_REQUIRED")
            preflight=copy.deepcopy(doc["systemRuntime"]);preflight["observedMatchingExports"]=[]
            receipt.update(schema="nsh-windows-0111-producer-observation-v3",
                           dll=dll,dllSha256=dll["sha256"],runtimePowerShellPreflight=preflight,
                           runtimeObservationPartial=partial,runtimeObservation=None,
                           status="PRODUCER_OBSERVATION_FAILED",failedStage="runtime-import-observation",
                           cHeaderChecks="NOT_RUN")
            for key in ("foreignAbi","nativeRust"):receipt[key]=dict.fromkeys(receipt[key],"NOT_RUN")
            paths={"require_no_private_paths":lambda raw:None}
            self.seal(root,receipt)
            verified=M["verify_evidence"](root,paths)
            self.assertEqual(verified["runtimeObservationPartial"],partial)
            for key,value in (("status","IMPORT_REVIEW_REQUIRED"),("failedStage","same-source-cli"),
                              ("runtimePowerShellPreflight",None),("nativeRust",{**receipt["nativeRust"],next(iter(receipt["nativeRust"])):"PASS"})):
                bad={**receipt,key:value};self.seal(root,bad)
                with self.subTest(key=key),self.assertRaises(ValueError):M["verify_evidence"](root,paths)
            # Partial may be absent if static symbol/link observation failed first.
            no_partial={**receipt,"runtimeObservationPartial":None}
            self.seal(root,no_partial);self.assertEqual(M["verify_evidence"](root,paths)["failedStage"],"runtime-import-observation")
            for base in (receipt,no_partial):
                for key,value in (("foreignAbi",{**receipt["foreignAbi"],next(iter(receipt["foreignAbi"])):"PASS"}),
                                  ("nativeRust",{**receipt["nativeRust"],next(iter(receipt["nativeRust"])):"PASS"}),
                                  ("cHeaderChecks","3/3 passed"),("runtimeObservation",doc)):
                    self.seal(root,{**base,key:value})
                    with self.subTest(partial=base["runtimeObservationPartial"] is not None,key=key),self.assertRaises(ValueError):
                        M["verify_evidence"](root,paths)
            wrong_dll=self.observation(set(PE["IMPORTS"])|{"another.dll"},set())
            self.seal(root,{**no_partial,"dll":wrong_dll,"dllSha256":wrong_dll["sha256"]})
            with self.assertRaises(ValueError):M["verify_evidence"](root,paths)
            # A complete v3 observation is still NOT_RUN until new independent import policy.
            good={**receipt,"runtimeObservation":doc,"status":"IMPORT_REVIEW_REQUIRED","failedStage":None,
                  "cHeaderChecks":"3/3 passed","foreignAbi":dict.fromkeys(receipt["foreignAbi"],"NOT_RUN_UNREVIEWED_IMPORTS"),
                  "nativeRust":dict.fromkeys(receipt["nativeRust"],"NOT_RUN_UNREVIEWED_IMPORTS")}
            self.seal(root,good);self.assertEqual(M["verify_evidence"](root,paths)["status"],"IMPORT_REVIEW_REQUIRED")
            # Failure before long compile is verifiable only with no CLI/DLL/native outcome.
            early={**receipt,"runtimePowerShellPreflight":None,"runtimeObservationPartial":None,
                   "failedStage":"runtime-system-preflight","cli":None,"dll":None,"dllSha256":None}
            self.seal(root,early);self.assertEqual(M["verify_evidence"](root,paths)["failedStage"],"runtime-system-preflight")
            for field,value in (("cli",receipt["cli"]),("cHeaderChecks","3/3 passed"),("runtimePowerShellPreflight",preflight)):
                self.seal(root,{**early,field:value})
                with self.subTest(field=field),self.assertRaises(ValueError):M["verify_evidence"](root,paths)

    def test_canonical_windows_powershell_child_has_no_ambient_module_search(self):
        R=runpy.run_path(str(HERE/"windows-0111-runtime-observation.py"))
        with tempfile.TemporaryDirectory() as scratch:
            root=pathlib.Path(scratch);p=root/"WindowsPowerShell/v1.0";p.mkdir(parents=True)
            (p/"powershell.exe").write_bytes(b"fixture")
            for name in ("Microsoft.PowerShell.Management","Microsoft.PowerShell.Utility","Microsoft.PowerShell.Security"):
                q=p/"Modules"/name;q.mkdir(parents=True);(q/(name+".psd1")).write_text("fixture")
            result=Mock(returncode=0,stdout="{}",stderr="")
            with patch.dict(R["powershell_observation"].__globals__["os"].environ,{"PSModulePath":"private/ambient","GH_TOKEN":"private-token"}), \
                 patch.dict(R["powershell_observation"].__globals__,{"subprocess":Mock(run=Mock(return_value=result))}):
                self.assertEqual(R["powershell_observation"](root),{})
                called=R["powershell_observation"].__globals__["subprocess"].run.call_args
                self.assertEqual(called.kwargs["env"]["PSModulePath"],str(p/"Modules"))
                self.assertNotIn("GH_TOKEN",called.kwargs["env"])
                self.assertEqual(called.args[0][0],str(p/"powershell.exe"))
                self.assertIn("Import-Module -Name $manifest",called.args[0][-1])
            with patch.dict(R["powershell_observation"].__globals__,{"subprocess":Mock(run=Mock(return_value=Mock(returncode=1,stdout="",stderr="PRIVATE raw error")))}):
                with self.assertRaisesRegex(ValueError,"^Canonical Windows PowerShell signature/ACL observation failed$"):
                    R["powershell_observation"](root)

    def test_system_preflight_precedes_first_long_build(self):
        source=(HERE/"observe-windows-0111-producer.py").read_text()
        self.assertLess(source.index('stage = "runtime-system-preflight"'),source.index('["cargo", "build"'))
        self.assertLess(source.index('receipt["runtimeObservationPartial"] ='),source.index('receipt["runtimeObservation"] = runtime["complete_observation"]'))


    def test_pe_exact_runtime_int_names_and_malformed_cases(self):
        # Minimal PE32+ with one export and the exact new import descriptor, entirely synthetic.
        raw = bytearray(4096)
        def put(fmt, offset, *values): struct.pack_into(fmt, raw, offset, *values)
        raw[:2] = b"MZ"; put("<I", 0x3c, 0x80); raw[0x80:0x84] = b"PE\0\0"
        put("<HHIIIHH", 0x84, 0x8664, 1, 0, 0, 0, 240, 0x2000)
        opt = 0x98; put("<H",opt,0x20b); put("<I",opt+108,16)
        put("<II",opt+112,0x1000,0x80); put("<II",opt+120,0x1100,40)
        put("<IIII",opt+240+8,0x800,0x1000,0x800,0x400)
        put("<IIHHIIIIIII",0x400,0,0,0,0,0,1,1,1,0x1040,0x1044,0x1048)
        put("<I",0x440,0x1200); put("<I",0x444,0x1060); put("<H",0x448,0)
        raw[0x460:0x467]=b"export\0"
        put("<IIIII",0x500,0x1140,0,0,0x1180,0x1160)
        put("<QQQ",0x540,0x1198,0x11a8,0)
        name=b"vcruntime140_1.dll\0"; raw[0x580:0x580+len(name)]=name
        for at,name in ((0x598,b"FixtureA\0"),(0x5a8,b"FixtureB\0")):
            raw[at+2:at+2+len(name)]=name
        inspect=lambda a: PE["inspect"](a,expected_exports=("export",),observe_imports=True,observe_runtime_symbols=True)
        self.assertEqual(inspect(raw)["runtimeImportedSymbols"], ["FixtureA","FixtureB"])
        # Mutation: ordinal, duplicate, cleared ILT, impossible RVA, invalid name.
        for offset,fmt,val in ((0x540,"<Q",0x8000000000000001),(0x548,"<Q",0x1198),
                               (0x500,"<I",0),(0x540,"<Q",0xffffffff),(0x59a,"<B",ord("/"))):
            bad=bytearray(raw); struct.pack_into(fmt,bad,offset,val)
            with self.subTest(offset=offset,val=val), self.assertRaises(ValueError): inspect(bad)

    def fixture(self, root, status):
        graph = {"sourceRevision": SHA, "sourceTree": TREE, "cargoLockSha256": M["LEGACY_LOCK"], "normalCount": 1,
                 "normalAndBuildCount": 1, "packages": [{"name": "fixture", "status": "unmatched"}]}
        M["write_json"](root / "cargo-review.json", graph)
        M["write_json"](root / "workspace-asset-candidates.json", {"files": []})
        drift = status == "IMPORT_REVIEW_REQUIRED"
        receipt = {"schema": "nsh-windows-0111-producer-observation-v1", **{**M["hosted_identity"](ENV, SHA, TREE), "cargoLockSha256": M["LEGACY_LOCK"]},
                   **dict.fromkeys(M["NEGATIVE"], False), "status": status, "failedStage": None,
                   "normalCount": 1, "normalAndBuildCount": 1, "cHeaderChecks": "3/3 passed",
                   "cli": {"version": f"nsh 0.11.1 ({SHA[:7]})", "sha256": "d"*64, "size": 4096},
                   "cargoReviewSha256": M["sha_file"](root / "cargo-review.json"),
                   "workspaceAssetsSha256": M["sha_file"](root / "workspace-asset-candidates.json"),
                   "dll": self.observation(set(PE["IMPORTS"]) | ({"new.dll"} if drift else set()), set()), "dllSha256": "c"*64,
                   "foreignAbi": {name: "NOT_RUN_UNREVIEWED_IMPORTS" if drift else "PASS" for name, _, _ in M["FOREIGN"]},
                   "nativeRust": {name: "NOT_RUN_UNREVIEWED_IMPORTS" if drift else "PASS" for name in (*SOURCE_TESTS["LEGACY_TESTS"], SOURCE_TESTS["D3D_FIXTURE_TEST"])}}
        return receipt

    def seal(self, root, receipt):
        path = root / "producer-evidence.json"
        if path.exists():
            path.unlink()
        M["write_json"](path, receipt)
        (root / "SHA256SUMS").write_bytes("".join(f'{M["sha_file"](root/name)}  {name}\n' for name in sorted(M["EVIDENCE_NAMES"])).encode("ascii"))

    def test_exact_evidence_and_authority_flags(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = pathlib.Path(scratch)
            receipt = self.fixture(root, "IMPORT_REVIEW_REQUIRED")
            self.seal(root, receipt)
            paths = {"require_no_private_paths": lambda raw: None}
            self.assertEqual(M["verify_evidence"](root, paths)["status"], "IMPORT_REVIEW_REQUIRED")
            bad = copy.deepcopy(receipt); bad["foreignAbi"][next(iter(bad["foreignAbi"]))] = "PASS"
            self.seal(root, bad)
            with self.assertRaises(ValueError): M["verify_evidence"](root, paths)
            for flag in M["NEGATIVE"]:
                bad = copy.deepcopy(receipt); bad[flag] = True; self.seal(root, bad)
                with self.assertRaises(ValueError): M["verify_evidence"](root, paths)
            self.seal(root, receipt); (root / "unexpected.dll").write_bytes(b"fixture")
            with self.assertRaises(ValueError): M["verify_evidence"](root, paths)

    def test_positive_native_observation_still_unapproved_and_hash_bound(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = pathlib.Path(scratch); receipt = self.fixture(root, "ABI_TESTS_PASSED_GRAPH_UNAPPROVED")
            self.seal(root, receipt); paths = {"require_no_private_paths": lambda raw: None}
            self.assertFalse(M["verify_evidence"](root, paths)["publishEligible"])
            bad = copy.deepcopy(receipt); bad["nativeRust"].pop(next(iter(bad["nativeRust"])))
            self.seal(root, bad)
            with self.assertRaises(ValueError): M["verify_evidence"](root, paths)
            self.seal(root, receipt); (root / "cargo-review.json").write_bytes(b"{}")
            with self.assertRaises(ValueError): M["verify_evidence"](root, paths)

    def test_resealed_dll_shape_and_observation_drift_rejected(self):
        paths = {"require_no_private_paths": lambda raw: None}
        for status in ("IMPORT_REVIEW_REQUIRED", "ABI_TESTS_PASSED_GRAPH_UNAPPROVED"):
            with tempfile.TemporaryDirectory() as scratch:
                root = pathlib.Path(scratch); receipt = self.fixture(root, status)
                for key in receipt["dll"]:
                    bad = copy.deepcopy(receipt); bad["dll"].pop(key)
                    self.seal(root, bad)
                    with self.subTest(status=status, missing=key), self.assertRaises(ValueError):
                        M["verify_evidence"](root, paths)
                for key, value in (("sha256", "bad"), ("sha256", "d"*64), ("size", True), ("size", 0),
                                   ("size", M["MAX_DLL"]+1), ("machine", "ARM64"), ("exports", []),
                                   ("imports", ["invalid/path.dll"]), ("delayImports", ["late.dll"]),
                                   ("imports", sorted(set(PE["IMPORTS"]) | {"another.dll"}))):
                    bad = copy.deepcopy(receipt); bad["dll"][key] = value
                    self.seal(root, bad)
                    with self.subTest(status=status, field=key, value=value), self.assertRaises(ValueError):
                        M["verify_evidence"](root, paths)
                for key, value in (("required", not receipt["dll"]["importObservation"]["required"]),
                                   ("required", 0), ("missingR4", ["fake.dll"]), ("extraR4", ["fake.dll"]),
                                   ("delayed", ["fake.dll"])):
                    bad = copy.deepcopy(receipt); bad["dll"]["importObservation"][key] = value
                    self.seal(root, bad)
                    with self.subTest(status=status, declared=key, value=value), self.assertRaises(ValueError):
                        M["verify_evidence"](root, paths)
                bad = copy.deepcopy(receipt); bad["cHeaderChecks"] = "NOT_RUN"; self.seal(root, bad)
                with self.assertRaises(ValueError): M["verify_evidence"](root, paths)
                bad = copy.deepcopy(receipt); bad["dllSha256"] = None; self.seal(root, bad)
                with self.assertRaises(ValueError): M["verify_evidence"](root, paths)
                bad = copy.deepcopy(receipt)
                bad["dll"] = self.observation(set(PE["IMPORTS"]) | (set() if status == "IMPORT_REVIEW_REQUIRED" else {"new.dll"}), set())
                self.seal(root, bad)
                with self.assertRaises(ValueError): M["verify_evidence"](root, paths)

    def test_fixture_compiler_version_is_exact_stable_recipe_head(self):
        validate = M["validate_fixture_compiler_version"]
        # Real 0.11.1 Windows CLI output from the separate upstream-source
        # candidate (run 52573706370) carries a seven-digit Git revision.
        upstream = "9b9260cd8ce04e797729e424c6188f79715bce85"
        validate("nsh 0.11.1 (9b9260c)", upstream)
        head = "4c6a225fde3dd8470bbc3e87c08869828b640f66"
        validate("nsh 0.11.1 (4c6a225)", head)
        for value in ("nsh 0.11.1", "nsh 0.11.0 (4c6a225)", "nsh 0.11.1 (9b9260c)",
                      f'nsh 0.11.1 ({M["SOURCE"][:7]})', "nsh 0.11.1 (4c6a225f)",
                      "nsh 0.11.1 (4c6a225 nightly 2026-12-29)", "nsh 0.11.1 (unknown)",
                      "nsh 0.11.1 (4c6a225)\nextra", "nsh-cli 0.11.1 (4c6a225)", None):
            with self.subTest(version=value), self.assertRaises(ValueError):
                validate(value, head)
        for malformed in (head[:7], head.upper(), head + "\n", "x"*40, None):
            with self.subTest(head=malformed), self.assertRaises(ValueError):
                validate("nsh 0.11.1 (4c6a225)", malformed)

    def test_actual_main_fixture_compiler_gate_binds_version_and_head(self):
        tree = ast.parse((HERE / "observe-windows-0111-producer.py").read_text(encoding="utf-8"))
        main, = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "producer_main"]
        gate, = [node for node in ast.walk(main) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Name) and node.func.id == "validate_fixture_compiler_version"]
        expression = compile(ast.fix_missing_locations(ast.Expression(body=gate)), "main-cli-gate", "eval")
        scope = {"validate_fixture_compiler_version": M["validate_fixture_compiler_version"]}
        eval(expression, scope, {"version": f"nsh 0.11.1 ({SHA[:7]})", "head": SHA})
        with self.assertRaises(ValueError):
            eval(expression, scope, {"version": f'nsh 0.11.1 ({M["SOURCE"][:7]})', "head": SHA})
        assignments = [node for node in ast.walk(main) if isinstance(node, ast.Assign)
                       and any(isinstance(target, ast.Name) and target.id == "env" for target in node.targets)]
        def is_dict_from(node, source):
            return (isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name)
                    and node.value.func.id == "dict" and len(node.value.args) == 1
                    and ast.dump(node.value.args[0]) == ast.dump(ast.parse(source, mode="eval").body))
        env, = [node for node in assignments if is_dict_from(node, "os.environ")]
        self.assertTrue(any(keyword.arg == "NSH_CHANNEL" and isinstance(keyword.value, ast.Constant)
                            and keyword.value.value == "stable" for keyword in env.value.keywords))
        product_env, = [node for node in assignments if is_dict_from(node, "env")]
        self.assertEqual(len(assignments), 2)
        self.assertEqual([keyword.arg for keyword in product_env.value.keywords],
                         ["RF_PRODUCT_SOURCE_FIRST_SHA256"])
        self.assertEqual(ast.dump(product_env.value.keywords[0].value),
                         ast.dump(ast.parse('product_source["proof"]["receiptSha256"]', mode="eval").body))
        product_if, = [node for node in ast.walk(main) if isinstance(node, ast.If)
                       and product_env in node.body]
        self.assertEqual(ast.dump(product_if.test), ast.dump(ast.parse("product_mode", mode="eval").body))
        fixture, = [node for node in ast.walk(main) if isinstance(node, ast.Call)
                    and node.args and isinstance(node.args[0], ast.List)
                    and any(isinstance(item, ast.Constant) and item.value == "build" for item in node.args[0].elts)
                    and ast.dump(node.args[0].elts[0]) == ast.dump(ast.parse("str(cli)", mode="eval").body)]
        self.assertTrue(env.lineno < gate.lineno < fixture.lineno < product_env.lineno)
        self.assertTrue(any(keyword.arg == "env" and isinstance(keyword.value, ast.Name)
                            and keyword.value.id == "env" for keyword in fixture.keywords))

    def test_resealed_fixture_compiler_identity_stays_recipe_bound(self):
        paths = {"require_no_private_paths": lambda raw: None}
        for status in ("IMPORT_REVIEW_REQUIRED", "ABI_TESTS_PASSED_GRAPH_UNAPPROVED"):
            with tempfile.TemporaryDirectory() as scratch:
                root = pathlib.Path(scratch); receipt = self.fixture(root, status)
                self.seal(root, receipt)
                self.assertEqual(M["verify_evidence"](root, paths)["cli"]["version"], f"nsh 0.11.1 ({SHA[:7]})")
                for key, value in (("version", "nsh 0.11.1"), ("version", f'nsh 0.11.1 ({M["SOURCE"][:7]})'),
                                   ("sha256", "bad"), ("size", True), ("size", 0), ("size", M["MAX_CLI"]+1)):
                    bad = copy.deepcopy(receipt); bad["cli"][key] = value; self.seal(root, bad)
                    with self.subTest(status=status, field=key, value=value), self.assertRaises(ValueError):
                        M["verify_evidence"](root, paths)
                bad = copy.deepcopy(receipt); bad["cli"] = None; self.seal(root, bad)
                with self.assertRaises(ValueError): M["verify_evidence"](root, paths)
            with tempfile.TemporaryDirectory() as scratch:
                root = pathlib.Path(scratch); failed = self.fixture(root, status)
                failed.update(status="PRODUCER_OBSERVATION_FAILED", failedStage="same-source-cli", cli=None,
                              dll=None, dllSha256=None, cHeaderChecks="NOT_RUN",
                              foreignAbi=dict.fromkeys(failed["foreignAbi"], "NOT_RUN"),
                              nativeRust=dict.fromkeys(failed["nativeRust"], "NOT_RUN"))
                self.seal(root, failed)
                self.assertEqual(M["verify_evidence"](root, paths)["failedStage"], "same-source-cli")

    def test_actual_main_native_branch_is_bound_to_strict_decision(self):
        tree = ast.parse((HERE / "observe-windows-0111-producer.py").read_text(encoding="utf-8"))
        main, = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "producer_main"]
        # Select the actual branch that sets the import-review outcome, not
        # the separately tested verifier. Compile its predicate and execute
        # both old and drift observations as the actual main would.
        branch, = [node for node in ast.walk(main) if isinstance(node, ast.If)
                   and any(isinstance(item, ast.Assign) and isinstance(item.value, ast.Constant)
                           and item.value.value == "IMPORT_REVIEW_REQUIRED" for item in node.body)]
        expression = ast.fix_missing_locations(ast.Expression(body=branch.test))
        decision = compile(expression, "main-native-branch", "eval")
        for imports, delayed, expected in (
                (set(PE["IMPORTS"]), set(), False),
                (set(PE["IMPORTS"]) | {"new.dll"}, set(), True),
                (set(PE["IMPORTS"]), {"delay.dll"}, True)):
            receipt = {"dll": self.observation(imports, delayed)}
            self.assertIs(eval(decision, {"native_decision": M["native_decision"]}, {"receipt": receipt}), expected)
        self.assertTrue(any(isinstance(item, ast.Call) and isinstance(item.func, ast.Subscript)
                            and isinstance(item.func.value, ast.Name) and item.func.value.id == "pe"
                            and isinstance(item.func.slice, ast.Constant) and item.func.slice.value == "inspect"
                            for item in ast.walk(ast.Module(body=branch.orelse, type_ignores=[]))))

    def test_combined_native_inventory_and_v4_never_executes(self):
        self.assertEqual(len(SOURCE_TESTS["TESTS"])+1,28)
        self.assertEqual(len(SOURCE_TESTS["LEGACY_TESTS"])+1,22)
        source=(HERE/"observe-windows-0111-producer.py").read_text(encoding="utf-8")
        self.assertNotIn('native["capture_native_proof"](',source)
        self.assertIn('NOT_RUN_UNREVIEWED_PROVENANCE',source)
        self.assertIn('link-arg=/VERBOSE:LIB',source)
        self.assertIn('CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER',source)
        self.assertIn('toolchain-link-observation',source)

    def combined_fixture(self):
        raw=(HERE/"unified-windows-0111-resolver-actual-receipt.json").read_bytes().replace(b"\r\n",b"\n")
        resolver=M["exact_json"](raw)
        import tomllib
        locked={(p["name"],p["version"]):p.get("source") for p in tomllib.loads((HERE.parent/"Cargo.lock").read_text(encoding="utf8"))["package"]}
        packages=[{"name":n,"version":v,"scope":s,"source":locked[(n,v)]} for n,v,s in M["expected_selected"]()]
        indexed={(x["name"],x["version"]):x for x in packages}
        for row in resolver["addedSelectedNoticeCandidates"]+resolver["retainedPatchNoticeCandidates"]:
            indexed[(row["name"],row["version"])].update({"sourceArchiveVerified":True,"sourceArchiveSha256":row["archiveSha256"],"declaredLicense":row["license"],"notices":{n:{"sha256":v["sha256"],"size":v["bytes"]} for n,v in row["notices"].items()}})
        graph={"sourceRevision":SHA,"sourceTree":TREE,"cargoLockSha256":M["LOCK"],"target":M["TARGET"],"features":M["FEATURES"].split(","),"normalCount":418,"normalAndBuildCount":441,"packages":packages}
        return graph,resolver

    def test_combined_graph_exact_archive_notice_candidates(self):
        graph,resolver=self.combined_fixture()
        self.assertEqual(M["combined_graph"](graph,resolver),{"archiveCandidates":15,"rootNoticeCandidates":28,"selectedRowsSha256":M["SELECTED_ROWS"],"approval":False})
        target=next(i for i,row in enumerate(graph["packages"]) if "sourceArchiveVerified" in row)
        for key,val in (("sourceArchiveVerified",False),("sourceArchiveSha256","a"*64),("declaredLicense","unknown"),("name","mac")):
            broken=copy.deepcopy(graph);broken["packages"][target][key]=val
            with self.subTest(key=key),self.assertRaises((ValueError,KeyError)):M["combined_graph"](broken,resolver)
        broken=copy.deepcopy(graph);next(iter(broken["packages"][target]["notices"].values()))["sha256"]="a"*64
        with self.assertRaises(ValueError):M["combined_graph"](broken,resolver)

    def test_combined_selected_scope_and_identity_gate(self):
        graph,resolver=self.combined_fixture()
        common=[i for i,x in enumerate(graph["packages"]) if "sourceArchiveVerified" not in x]
        normal=next(i for i in common if graph["packages"][i]["scope"]=="normal")
        build=next(i for i in common if graph["packages"][i]["scope"]=="build-only")
        for change in (lambda x:x["packages"][normal].update(version="0.0.0"), lambda x:x["packages"][normal].update(scope="unknown"),lambda x:(x["packages"][normal].update(scope="build-only"),x["packages"][build].update(scope="normal")),lambda x:x["packages"].__setitem__(normal,copy.deepcopy(x["packages"][build])),lambda x:x.update(target="wrong-target"),lambda x:x.update(features=[]),lambda x:x["packages"][normal].update(source="unknown")):
            bad=copy.deepcopy(graph);change(bad)
            with self.assertRaises((ValueError,KeyError)):M["combined_graph"](bad,resolver)
    def test_v4_failure_stage_exact_no_invocation(self):
        v={"status":"PRODUCER_OBSERVATION_FAILED","failedStage":"runtime-system-preflight","foreignAbi":{"x":"NOT_RUN"},"nativeRust":{"y":"NOT_RUN"},"runtimePowerShellPreflight":None,"toolchainPreflight":None,"toolchainObservation":None,"cli":None,"dll":None,"runtimeObservationPartial":None,"runtimeObservation":None,"fixtureBundles":{},"cHeaderChecks":"NOT_RUN"}
        M["verify_v4_execution"](v)
        for key,value in (("nativeRust",{"y":"FAILED"}),("foreignAbi",{"x":"arbitrary"}),("cli",{}),("dll",{}),("toolchainPreflight",{}),("toolchainObservation",{}),("cHeaderChecks","3/3 passed"),("failedStage","unknown")):
            with self.subTest(field=key),self.assertRaises(ValueError):M["verify_v4_execution"]({**v,key:value})
        pre={"signature":{"status":"Valid"}};bundles=dict.fromkeys(("generic","d3d11"),{"sha256":"a"*64,"size":1})
        link={**v,"failedStage":"toolchain-link-observation","runtimePowerShellPreflight":pre,"toolchainPreflight":{},"cli":{},"dll":None,"fixtureBundles":bundles}
        with self.assertRaises(ValueError):M["verify_v4_execution"](link)
        # Old import list, so no extra runtime observation required for this synthetic link-stage failure.
        link["dll"]=self.observation(set(PE["IMPORTS"]),set());M["verify_v4_execution"](link)
        for key,value in (("toolchainObservation",{}),("cHeaderChecks","3/3 passed"),("runtimeObservation",{}),("fixtureBundles",{})):
            with self.subTest(field=key),self.assertRaises(ValueError):M["verify_v4_execution"]({**link,key:value})
    def test_v4_receipt_requires_native_hold_and_fh4_consistency(self):
        graph,resolver=self.combined_fixture();paths={"require_no_private_paths":lambda raw:None}
        system={"observationOnly":True,"canonicalSystem32Handle":True,"sha256":"a"*64,"size":4096,
                "machine":"AMD64","observedMatchingExports":[],"signature":{"status":"Valid","signatureType":"Authenticode","subject":"Synthetic","issuer":"Synthetic","thumbprint":"x"},"microsoftSignerObservation":False,"fileVersion":"1","productName":"Fixture","acl":[{"owner":"S-1-5-18","areAccessRulesCanonical":True,"rules":[]}] * 3,"nonTrustedDangerousAllow":[False]*3,"effectiveAccessVerified":False}
        preflight={"observationOnly":True,"toolsetVersion":"14.52.37029","locatorSha256":"a"*64,"toolsetConfigSha256":"b"*64,"tools":{n:{"sha256":"c"*64,"size":100,"version":"14.52.37029","bannerSha256":"d"*64} for n in ("cl.exe","link.exe","dumpbin.exe")}}
        identity={"sha256":"a"*64,"size":100};final={"observationOnly":True,"nativeLoadAuthorized":False,"guard":{"commandSha256":"a"*64,"buildOutputSha256":"a"*64,"effectiveExceptionFlags":["/EHs","/EHc-","/Gy"],"explicitFh4OverrideObserved":False,"object":identity,"archive":identity,"objectMachine":"AMD64","archiveMemberName":"0123456789abcdef-cxx_guard.o","archiveMemberSha256":identity["sha256"]},"dumpbinObjectSymbolsSha256":"a"*64,"dumpbinArchiveSymbolsSha256":"a"*64,"dumpbinImportsSha256":"a"*64,"linkLogSha256":"a"*64,"linkLogSize":100,"peIntFh4":False,"objectUndefinedFh4":True,"archiveUndefinedFh4":True,"archiveMemberObserved":True,"finalDumpbinFh4":False,"actualLinkerInvocationObserved":False,"verboseCausalRows":0,"completeProvenanceVerified":False}
        with tempfile.TemporaryDirectory() as scratch:
            root=pathlib.Path(scratch);receipt=self.fixture(root,"ABI_TESTS_PASSED_GRAPH_UNAPPROVED")
            (root/"cargo-review.json").unlink();M["write_json"](root/"cargo-review.json",graph)
            receipt.update(M["hosted_identity"](ENV,SHA,TREE));receipt.update(schema=M["COMBINED_SCHEMA"],status="PROVENANCE_REVIEW_REQUIRED",normalCount=418,normalAndBuildCount=441,cargoReviewSha256=M["sha_file"](root/"cargo-review.json"),combinedGraphCandidates=M["combined_graph"](graph,resolver),fixtureBundles=dict.fromkeys(("generic","d3d11"),{"sha256":"a"*64,"size":1}),runtimePowerShellPreflight=system,runtimeObservationPartial=None,runtimeObservation=None,toolchainPreflight=preflight,toolchainObservation=final,toolchainPreflightFailure=None,toolchainLinkFailure=None,foreignAbi=dict.fromkeys(receipt["foreignAbi"],"NOT_RUN_UNREVIEWED_PROVENANCE"),nativeRust=dict.fromkeys((*SOURCE_TESTS["TESTS"], SOURCE_TESTS["D3D_FIXTURE_TEST"]),"NOT_RUN_UNREVIEWED_PROVENANCE"))
            self.seal(root,receipt);self.assertEqual(M["verify_evidence"](root,paths)["status"],"PROVENANCE_REVIEW_REQUIRED")
            # Synthetic v5 receipt; the actual Git source attestation is tested
            # separately in the exact reviewed checkout. No actual helper run.
            wire={**receipt,"schema":M["WIRE_SCHEMA"],"wireParent":M["WIRE_PARENT"],"wireParentTree":M["WIRE_PARENT_TREE"],
                  "heldSignatureObservation":{"status":"UNAVAILABLE_TIMEOUT","receipt":None},
                  "restrictedAccessObservation":{"status":"UNAVAILABLE_HELPER","receipt":None},
                  "linkedMaterialObservation":{"status":"UNAVAILABLE_OBSERVATION","receipt":None}}
            def synthetic_git(command):
                return {"HEAD":SHA,"HEAD^{tree}":TREE}[command[-1]]
            attest=Mock()
            with patch.dict(M["verify_evidence"].__globals__,{"run":synthetic_git,"attest_source_paths":attest}):
                self.seal(root,wire)
                self.assertEqual(M["verify_evidence"](root,paths,expected_recipe=(SHA,TREE))["schema"],M["WIRE_SCHEMA"])
                attest.assert_called_once_with()
                for expected in (None,("f"*40,TREE),(SHA,"f"*40)):
                    with self.subTest(expected=expected),self.assertRaises(ValueError):M["verify_evidence"](root,paths,expected_recipe=expected)
                for key,val in (("heldSignatureObservation",{"status":"NOT_RUN","receipt":None}),("restrictedAccessObservation",{"status":"NOT_RUN","receipt":None}),("linkedMaterialObservation",{"status":"NOT_RUN","receipt":None}),("wireParent","f"*40)):
                    self.seal(root,{**wire,key:val})
                    with self.subTest(wire=key),self.assertRaises(ValueError):M["verify_evidence"](root,paths,expected_recipe=(SHA,TREE))
                self.seal(root,{**wire,"schema":M["COMBINED_SCHEMA"]})
                with self.assertRaises(ValueError):M["verify_evidence"](root,paths)
            # Resealed real historical sibling: graph+recipe+CLI identity are
            # coherent, including its actual Git tree, but changed-path set is
            # not the reviewed full wiring. Simulate only its checkout HEAD.
            import subprocess
            sibling="1380383e2abd6198f0c10e850c591a970507697b"
            if subprocess.run(["git","cat-file","-e",sibling+"^{commit}"],cwd=HERE.parent,capture_output=True).returncode==0:
                stree=M["run"](["git","rev-parse",sibling+"^{tree}"])
                graphfile=root/"cargo-review.json";oldgraph=graphfile.read_bytes()
                graphfile.unlink();M["write_json"](graphfile,{**graph,"sourceRevision":sibling,"sourceTree":stree})
                forged={**wire,"recipeHeadSha":sibling,"recipeTree":stree,"cargoReviewSha256":M["sha_file"](graphfile),"cli":{**wire["cli"],"version":f"nsh 0.11.1 ({sibling[:7]})"}}
                real_run=M["run"]
                def sibling_head(command):
                    if command==["git","rev-parse","HEAD"]:return sibling
                    if command==["git","rev-parse","HEAD^{tree}"]:return stree
                    return real_run(command)
                try:
                    self.seal(root,forged)
                    with patch.dict(M["verify_evidence"].__globals__,{"run":sibling_head}):
                        with self.assertRaisesRegex(ValueError,"parent/tree|allowlist"):M["verify_evidence"](root,paths,expected_recipe=(sibling,stree))
                finally:graphfile.write_bytes(oldgraph)
            self.seal(root,receipt)
            for field in ("peIntFh4","nativeLoadAuthorized","completeProvenanceVerified"):
                bad=copy.deepcopy(receipt);bad["toolchainObservation"][field]=True;self.seal(root,bad)
                with self.subTest(field=field),self.assertRaises(ValueError):M["verify_evidence"](root,paths)
            bad=copy.deepcopy(receipt);bad["nativeRust"][next(iter(bad["nativeRust"]))]="PASS";self.seal(root,bad)
            with self.assertRaises(ValueError):M["verify_evidence"](root,paths)
            fail={**receipt,"status":"PRODUCER_OBSERVATION_FAILED","failedStage":"toolchain-preflight","toolchainPreflight":None,"toolchainObservation":None,"cli":None,"dll":None,"dllSha256":None,"fixtureBundles":{},"cHeaderChecks":"NOT_RUN","nativeRust":dict.fromkeys(receipt["nativeRust"],"NOT_RUN"),"foreignAbi":dict.fromkeys(receipt["foreignAbi"],"NOT_RUN"),"toolchainPreflightFailure":{"stage":"environment","reason":"KEY_MISSING","completed":{"tools":{}}}}
            self.seal(root,fail);self.assertEqual(M["verify_evidence"](root,paths)["toolchainPreflightFailure"]["stage"],"environment")
            linkfail={**receipt,"status":"PRODUCER_OBSERVATION_FAILED","failedStage":"toolchain-link-observation","toolchainObservation":None,"cHeaderChecks":"NOT_RUN","nativeRust":dict.fromkeys(receipt["nativeRust"],"NOT_RUN"),"foreignAbi":dict.fromkeys(receipt["foreignAbi"],"NOT_RUN"),"toolchainLinkFailure":{"stage":"guard-compiler-object-archive","reason":"VALIDATION_FAILED","completed":{},"nativeLoadAuthorized":False}}
            self.seal(root,linkfail);self.assertEqual(M["verify_evidence"](root,paths)["toolchainLinkFailure"]["stage"],"guard-compiler-object-archive")
            for diagnostic in (None,{"stage":"private-path","reason":"VALIDATION_FAILED","completed":{},"nativeLoadAuthorized":False},{"stage":"dumpbin-object-symbols","reason":"VALIDATION_FAILED","completed":{},"nativeLoadAuthorized":False}):
                self.seal(root,{**linkfail,"toolchainLinkFailure":diagnostic})
                with self.assertRaises(ValueError):M["verify_evidence"](root,paths)
            for diagnostic in (None,{"stage":"PRIVATE:path","reason":"KEY_MISSING","completed":{"tools":{}}}, {"stage":"environment","reason":"KEY_MISSING","completed":{"tools":{},"locatorSha256":"a"*64}}):
                self.seal(root,{**fail,"toolchainPreflightFailure":diagnostic})
                with self.assertRaises(ValueError):M["verify_evidence"](root,paths)

    def test_real_same_parent_sibling_rejected_when_present(self):
        import subprocess
        sibling="1380383e2abd6198f0c10e850c591a970507697b"
        p=subprocess.run(["git","cat-file","-e",sibling+"^{commit}"],cwd=HERE.parent,capture_output=True)
        if p.returncode!=0:self.skipTest("independent historical sibling not in this object store")
        self.assertEqual(M["run"](["git","rev-parse",sibling+"^"]),M["WIRE_BASE"])
        with self.assertRaisesRegex(ValueError,"parent/tree|allowlist"):M["attest_commit_paths"](sibling)

    def test_actual_standard_source_branch_exitstack_scope(self):
        # The exact original standard/restricted branch tests and with
        # context expression are compiled into one inert function scope.
        # Preserve any conditional local import: before the correction it
        # shadows the global even when the restricted branch is skipped.
        import contextlib, dis, symtable
        source=(HERE/"observe-windows-0111-producer.py").read_text(encoding="utf8")
        tree=ast.parse(source);main=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="producer_main")
        restricted=next(n for n in ast.walk(main) if isinstance(n,ast.If) and ast.unparse(n.test)=="native_policy is not None" and any(isinstance(w,ast.With) and ast.unparse(w.items[0].context_expr)=="ExitStack()" for w in ast.walk(n)))
        standard=next(n for n in main.body if isinstance(n,ast.If) and ast.unparse(n.test)=="standard_native and failure is None")
        exact=next(n for n in ast.walk(standard) if isinstance(n,ast.With) and ast.unparse(n.items[0].context_expr)=="ExitStack()")
        local_imports=[copy.deepcopy(n) for n in ast.walk(restricted) if isinstance(n,(ast.Import,ast.ImportFrom))]
        reduced=ast.parse("def branch(native_policy, standard_native, failure): pass")
        reduced.body[0].body=[ast.If(test=copy.deepcopy(restricted.test),body=local_imports or [ast.Pass()],orelse=[]),ast.If(test=copy.deepcopy(standard.test),body=[ast.With(items=copy.deepcopy(exact.items),body=[ast.Return(value=ast.Constant("held"))])],orelse=[])]
        # This is CPython execution of the unchanged branch predicates and
        # actual with expression, not a claim of actual hosted Win32/Cargo.
        ns={"ExitStack":contextlib.ExitStack};exec(compile(ast.fix_missing_locations(reduced),"<standard-branch-scope>","exec"),ns)
        self.assertEqual(ns["branch"](None,True,None),"held")
        self.assertEqual(ns["branch"](object(),True,None),"held")
        table=next(x for x in symtable.symtable(source,"producer","exec").get_children() if x.get_name()=="producer_main")
        self.assertTrue(table.lookup("ExitStack").is_global())
        self.assertFalse(any(x.is_imported() for x in table.get_symbols()))
        loads=[x.opname for x in dis.get_instructions(M["producer_main"]) if x.argval=="ExitStack" and x.opname.startswith("LOAD")]
        self.assertEqual(loads,["LOAD_GLOBAL","LOAD_GLOBAL"])
    def test_validated_plan_only_ready_marker_and_no_duplicate_upload(self):
        import json
        no_authority=dict.fromkeys(("cargoAuthorized","nativeLoadAuthorized","actualSourceTests","actualD3dFixture","actualForeignAbi","hardwareAcceptance","actualProductUiAcceptance","linkedMaterialComplete","rightsApproved","relinkVerified","packageApproved","releaseAuthorized","retentionAuthorized"),False)
        proof={"status":"CURRENT_HELD_MAP_MEMBERS_AND_PE_INT_DUMPBIN","completeLinkedClosureVerified":False,"nativeLoadAuthorized":False,"rightsApproved":False}
        plan={"status":"NOT_ADMITTED","scope":"SAME_RUN_WINDOWS_0111_STANDARD_USER_NATIVE_PLAN_ONLY",**no_authority,"currentSameRun":{"preflightReceiptVerified":True,"candidatePlan":{"currentMapEvidence":proof},"ordinaryStageGate":{"remainingNonstageBlockers":[],"currentOrdinaryStageVerified":False}}}
        canon=lambda value:(json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False)+"\n").encode("ascii")
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td);f=root/"standard-user-native-plan.json";out=root/"output";out.write_bytes(b"")
            check=Mock();paths={"require_no_private_paths":check};f.write_bytes(canon(plan))
            M["mark_standard_plan_evidence_ready"](f,plan,out,paths)
            check.assert_called_once_with(canon(plan));self.assertEqual(out.read_bytes(),b"standard_plan_evidence_ready=true\n");self.assertNotIn(b"standard_source",out.read_bytes())
            for bad in ({**plan,"releaseAuthorized":True},{**plan,"status":"SUCCESS"},{**plan,"currentSameRun":{**plan["currentSameRun"],"ordinaryStageGate":{"remainingNonstageBlockers":["HELD_RUNTIME_SIGNATURE"],"currentOrdinaryStageVerified":False}}}):
                out.write_bytes(b"");f.write_bytes(canon(bad))
                with self.assertRaises(ValueError):M["mark_standard_plan_evidence_ready"](f,bad,out,paths)
                self.assertEqual(out.read_bytes(),b"")
            f.write_bytes(canon(plan)+b" ")
            with self.assertRaises(ValueError):M["mark_standard_plan_evidence_ready"](f,plan,out,paths)
            self.assertEqual(out.read_bytes(),b"")
            f.write_bytes(canon(plan));check.side_effect=ValueError("private")
            with self.assertRaises(ValueError):M["mark_standard_plan_evidence_ready"](f,plan,out,paths)
            self.assertEqual(out.read_bytes(),b"")
        workflow=(HERE.parent/M["WORKFLOW"]).read_text(encoding="utf8")
        fallback=workflow.split("      - name: Upload only validated standard native plan on source nonpass",1)[1].split("      - name:",1)[0]
        self.assertIn("standard_plan_evidence_ready == 'true'",fallback);self.assertIn("standard_source_evidence_ready != 'true'",fallback)
        self.assertIn("inputs.observe_0111_standard_user_native",fallback);self.assertIn("steps.observe.outputs.run_id == github.run_id",fallback)
        self.assertEqual(fallback.count("standard-user-native-plan.json"),1);self.assertNotIn(".dll",fallback);self.assertNotIn("source-evidence.json",fallback)
    def test_both_layout_outer_budgets_cover_full_pre_post_source(self):
        workflow=(HERE.parent/M["WORKFLOW"]).read_text(encoding="utf-8")
        # Both paths call the same baseline() with two full source attestations.
        # A's observed 314s source-guard tail alone implies about 628s for
        # both, before the bounded owner native execution.
        expected={
            "Separate exact composite layout claim diagnostic only":25,
            "Separate exact CPWL system locale loader only":10,
            "Separate tiny MSVC link format fixture only":20,
            "Separate exact cheap product managed linker probe":5,
            "Exact no-dependency Cargo root linker environment probe only":5,
            "Exact tiny two-link debug PDB fixture only":5,
            "Exact two tiny unit-lib manifest static fixture only":5,
            "Exact locked product root argv diagnostic only":75,
            "Separate harmless CPWL standard-user preflight":8,
            "Separate current CPWL native-layout preflight":25,
            "Separate exact source-test compile diagnostic only":82,
            "Observe hosted native tool and module pins only":8,
            "Exact current standard-user three foreign fixtures":20,
        }
        actual={}
        for step in workflow.split("      - name: ")[1:]:
            match=re.search(r"^        timeout-minutes: ([0-9]+)$",step,re.M)
            if match:actual[step.splitlines()[0]]=int(match.group(1))
        self.assertEqual(actual,expected)
        self.assertIn("timeout-minutes: ${{ inputs.observe_0111_standard_user_native && 150 || 90 }}",workflow)
        native=workflow.split("      - name: Separate current CPWL native-layout preflight",1)[1].split("      - name:",1)[0]
        self.assertIn("if: inputs.observe_0111_standard_user_native",native)
        self.assertIn("id: native_layout",native)
        self.assertIn("run: python -I -S -B rillframe-dist/windows-0111-standard-user-native-caller.py baseline",native)
        caller=runpy.run_path(str(HERE/"windows-0111-standard-user-native-caller.py"))
        identity=inspect.getsource(caller["identity"]);baseline=inspect.getsource(caller["baseline"])
        self.assertEqual(identity.count('observer["attest_source_paths"]()'),1)
        self.assertEqual(baseline.count('observer["attest_source_paths"]()'),1)
        self.assertLess(baseline.index("identity()"),baseline.index('P["run_preflight"]'))
        self.assertLess(baseline.index('N["validate_collision_free_baseline"]'),baseline.index('observer["attest_source_paths"]()'))
        self.assertLess(baseline.index('observer["attest_source_paths"]()'),baseline.index("status=0"))
        self.assertIn('scope,native_layout=True',baseline)
        self.assertIn('RF_STANDARD_LAYOUT_OUTCOME',inspect.getsource(caller["layout_step"]))
        self.assertIn('RF_STANDARD_LAYOUT_RECEIPT_SHA',inspect.getsource(caller["layout_step"]))

    def test_workflow_uploads_only_named_evidence(self):
        workflow = (HERE.parent / M["WORKFLOW"]).read_text(encoding="utf-8")
        self.assertIn("contents: read", workflow)
        self.assertIn("observe_0111_producer:", workflow)
        self.assertIn("default: false", workflow)
        self.assertIn("persist-credentials: false", workflow)
        self.assertNotIn("attestations: write", workflow)
        self.assertNotIn("contents: write", workflow)
        self.assertNotIn("gh release", workflow)
        self.assertNotIn("nsh_platform_windows.dll", workflow)
        for name in M["EVIDENCE_NAMES"] | {"SHA256SUMS"}:
            self.assertIn("/evidence/" + name, workflow)
        self.assertEqual(workflow.count("actions/upload-artifact@"), 22)
        self.assertEqual(workflow.count("/nsh-0111-libtest-manifest-${{ github.run_id }}/libtest-manifest.json"),1)
        self.assertNotIn("/nsh-0111-libtest-manifest-/**",workflow)
        self.assertEqual(workflow.count("/nsh-0111-product-argv-${{ github.run_id }}/probe.json"),1)
        self.assertNotIn("/nsh-0111-product-argv-/**",workflow)
        product_argv=workflow.split("      - name: Exact locked product root argv diagnostic only",1)[1].split("      - name: Observe locked graph",1)[0]
        self.assertIn("if: inputs.observe_0111_managed_probe == 'product-argv'",product_argv)
        self.assertIn("steps.product_argv_diagnostic.outputs.product_argv_ready == 'true'",product_argv)
        self.assertIn("steps.product_argv_diagnostic.outputs.run_id == github.run_id",product_argv)
        self.assertEqual(product_argv.count("actions/upload-artifact@"),1)
        self.assertEqual(workflow.count("/nsh-0111-root-linker-env-${{ github.run_id }}/probe.json"),1)
        self.assertNotIn("/nsh-0111-root-linker-env-/**",workflow)
        composite=workflow.split("      - name: Separate exact composite layout claim diagnostic only",1)[1].split("      - name: Separate exact CPWL system locale loader only",1)[0]
        self.assertIn("timeout-minutes: 25",composite)
        self.assertIn("path: ${{ runner.temp }}/nsh-0111-composite-layout-probe-${{ github.run_id }}/${{ steps.composite_layout_probe.outcome != 'success' && steps.composite_layout_probe.outputs.layout_pending_evidence_ready == 'true' && 'layout-probe-pending.json' || 'layout-probe.json' }}",composite)
        self.assertEqual(composite.count("uses: actions/upload-artifact@"),1)
        self.assertIn("always() && inputs.observe_0111_composite_layout_probe && steps.composite_layout_probe.outputs.run_id == github.run_id",composite)
        self.assertIn("(steps.composite_layout_probe.outcome == 'success' && steps.composite_layout_probe.outputs.layout_evidence_ready == 'true' && steps.composite_layout_probe.outputs.layout_pending_evidence_ready == 'true')",composite)
        self.assertIn("(steps.composite_layout_probe.outcome != 'success' && steps.composite_layout_probe.outputs.layout_pending_evidence_ready == 'true')",composite)
        self.assertIn("(steps.composite_layout_probe.outcome != 'success' && steps.composite_layout_probe.outputs.layout_evidence_ready == 'true' && steps.composite_layout_probe.outputs.layout_pending_evidence_ready != 'true')",composite)
        self.assertNotIn("/nsh-0111-composite-layout-probe-/**",workflow)
        self.assertIn("steps.composite_layout_probe.outputs.layout_evidence_ready == 'true'",workflow)
        self.assertEqual(workflow.count("/nsh-0111-locale-loader-${{ github.run_id }}/locale-loader.json"),1)
        self.assertNotIn("/nsh-0111-locale-loader-/**",workflow)
        self.assertIn("steps.locale_loader.outputs.locale_evidence_ready == 'true'",workflow)
        self.assertEqual(workflow.count("/standard-user-preflight.json"),0)
        self.assertEqual(workflow.count("/standard-user-cpwl-preflight.json"),1)
        self.assertIn("observe_0111_standard_user_cpwl:",workflow)
        self.assertNotIn("/nsh-0111-cpwl-preflight-/**",workflow)
        self.assertIn("observe_0111_standard_user_preflight:",workflow)
        self.assertNotIn("/nsh-0111-standard-preflight-/**",workflow)
        self.assertIn("(inputs.observe_0111_native || inputs.observe_0111_native_baseline) && steps.observe.outputs.native_baseline_ready == 'true'",workflow)
        self.assertEqual(workflow.count("/native-baseline-evidence/native-baseline-evidence.json"),1)
        self.assertNotIn("/native-baseline-evidence/**",workflow)
        self.assertIn("observe_0111_standard_user_native:",workflow)
        self.assertIn("Separate standard native only",workflow)
        self.assertLess(workflow.index("name: Separate current CPWL native-layout preflight"),workflow.index("uses: actions-rust-lang/setup-rust-toolchain@"))
        self.assertLess(workflow.index("name: Observe locked graph"),workflow.index("name: Exact current standard-user three foreign fixtures"))
        for name in ("summary.json","test-desktop-embed.json","test-desktop-host-r2.json","test-desktop-host-r3.json"):
            self.assertEqual(workflow.count("/standard-user-foreign-evidence/"+name),1)
        self.assertNotIn("/standard-user-foreign-evidence/*",workflow)
        self.assertIn("observe_0111_native_host:",workflow)
        self.assertIn("if: ${{ !inputs.observe_0111_native_host && !inputs.observe_0111_standard_user_preflight && !inputs.observe_0111_standard_user_cpwl && !inputs.observe_0111_link_format_fixture && !inputs.observe_0111_source_compile_diagnostic && !inputs.observe_0111_locale_loader_probe && !inputs.observe_0111_composite_layout_probe && inputs.observe_0111_managed_probe == 'off' }}",workflow)
        self.assertEqual(workflow.count("/evidence/host-pins.json"),1)
        self.assertIn("observe_0111_native:",workflow)
        self.assertIn("inputs.observe_0111_native && steps.observe.outputs.native_evidence_ready == 'true'",workflow)
        self.assertEqual(workflow.count("/native-evidence/native-evidence.json"),1)
        self.assertNotIn("/native-evidence/**",workflow)


if __name__ == "__main__":
    unittest.main()
