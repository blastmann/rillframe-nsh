"""Source tests only: no Windows DLL mapping, compiler, dispatch, or workflow upload."""
import ast
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
M=runpy.run_path(str(HERE/"test-windows-r4-hidden-input.py"))
SEAL=runpy.run_path(str(HERE/"seal-windows-r4-input-evidence.py"))


class EvidenceSource(unittest.TestCase):
    def test_exact_published_assets_and_export_inventory(self):
        self.assertEqual(M["ARCHIVE_SHA"],"d3f329a1c28baa20de07249b0361a8197d1d30e8db6f438f3d57cd163b377a56")
        self.assertEqual(M["DLL_SHA"],"3b7f2b15119c31e150b0bcbd539cfbb221d8f823573b5216b7707f1c67c492dc")
        self.assertEqual(len(M["EXPORTS"]),6)
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"fake.zip";p.write_bytes(b"fake")
            with self.assertRaises(ValueError):M["package_bytes"](p)

    def test_fixture_unfocused_and_capabilities_are_exact(self):
        fixture=HERE/"fixtures/desktop-input-hidden"
        source=(fixture/"App.tsx").read_text()
        self.assertIn('import { host, mount, View, Text } from "nsh";',source)
        self.assertIn('import { Input } from "nsh/base";',source)
        self.assertNotIn('Text, Input } from "nsh"',source)
        self.assertIn("<Input",source);self.assertIn("autoFocus={false}",source)
        self.assertIn('defaultValue="Synthetic text"',source)
        self.assertIn('host.post("unexpectedFocus", null)',source)
        self.assertNotIn("focus()",source)
        self.assertEqual(json.loads((fixture/"nsh.json").read_bytes())["capabilities"],M["CAPS"])
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"bundle.nshc";p.write_bytes(b"synthetic")
            cap=p.parent/"capabilities.json";cap.write_text(json.dumps(M["CAPS"]))
            self.assertEqual(M["fixture"](p)["bundleSha256"],M["sha"](b"synthetic"))
            for mutation in ({"openUrl":True},{"host":["ready","unexpectedFocus","network"]},{"fs":{"read":["*"]}}):
                cap.write_text(json.dumps({**M["CAPS"],**mutation}))
                with self.assertRaises(ValueError):M["fixture"](p)
            cap.write_text('{"host":[],"host":[]}')
            with self.assertRaises(ValueError):M["fixture"](p)

    def test_only_default_false_clean_hosted_workflow_and_receipt(self):
        workflow=(HERE.parent/".github/workflows/rillframe-windows-desktop-release-r2.yml").read_text()
        job=workflow.split("  neutral-input:",1)[1]
        for required in ("run_neutral_input_evidence && !inputs.package_reviewed_r2","runs-on: windows-2025",
                         "contents: read","persist-credentials: false","$actualExit = $LASTEXITCODE",
                         "seal-windows-r4-input-evidence.py","receipt.json","github.run_attempt == 1",
                         "github.repository == 'blastmann/rillframe-nsh'","GITHUB_REPOSITORY_ID","GITHUB_EVENT_PATH",
                         "GITHUB_WORKFLOW_SHA","REVIEWED_SOURCE_TREE","hash-object --no-filters","Git/bin/git.exe",
                         "git version 2.56.1.windows.2","IsPathFullyQualified","ReparsePoint","rev-parse --show-toplevel","remote get-url origin"):
            self.assertIn(required,job)
        for forbidden in ("contents: write","release create","upload_candidate","self-hosted","id-token: write","pull_request:","push:"):
            self.assertNotIn(forbidden,job)
        self.assertLess(job.index("Refuse unreviewed event"),job.index("actions/checkout"))
        self.assertLess(job.index("Verify exact reviewed clean checkout"),job.index("Invoke-WebRequest"))
        self.assertNotIn("Git/mingw64/bin/git.exe",job)
        self.assertNotIn("Get-Command git",job)
        self.assertEqual(workflow.count("github.ref == 'refs/heads/main' && !inputs.run_neutral_input_evidence"),2)
        self.assertIn("run_neutral_input_evidence:\n        description:",workflow)
        self.assertNotIn("engine.zip\n",job.split("uses: actions/upload-artifact")[-1])
        source=(HERE/"test-windows-r4-hidden-input.py").read_text()
        self.assertIn('RUNNER_ENVIRONMENT")=="github-hosted"',source)
        self.assertIn('"strictSystemTrust":"NOT_RUN"',source)
        self.assertIn('"privateProductAcceptance":"NOT_RUN"',source)
        self.assertIn("api.create(B.text(bundle),B.text(data),",source)
        self.assertIn(",1,options,c.byref(v)",source)
        self.assertIn('"visiblePixelsVerified":False',source)
        self.assertIn('"mount-unexpected-focus"',source)
        self.assertIn("snapshot_hidden_bgra(view,None,0",source)
        self.assertIn("require(wait(wake,0)==0",source)
        self.assertIn("reason.value==1 and signaled==0",source)
        self.assertIn("ancestor(hwnd,2)==hwnd",source)
        self.assertIn("host.owner_hwnd(view,c.byref(confirmed))==0",source)
        self.assertNotIn("snapshot_hidden_bgra(view,buf",source)
        self.assertEqual(SEAL["BASE"]["scope"],"public-neutral-visible-input")
        self.assertEqual(SEAL["BASE"]["schema"],2)
        docs=(HERE/"WINDOWS-R4-NEUTRAL-INPUT-EVIDENCE.md").read_text(encoding="utf-8")
        for label in ("52665329330","NONPASS","public-neutral-visible-input","visiblePixelsVerified=false","physicalTypingTested=false","strictSystemTrust=NOT_RUN","privateProductAcceptance=NOT_RUN"):
            self.assertIn(label,docs)
        self.assertNotIn("ShowWindow",source)
        for p in ("test-windows-r4-hidden-input.py","windows-r4-input-census.py"):ast.parse((HERE/p).read_bytes())


    def test_windows_x64_msg_abi_and_full_width_handle(self):
        import ctypes as c
        from ctypes import wintypes as w
        msg=M["Msg"]();msg.hwnd=0x12345678F1234567;msg.message=0x113
        self.assertTrue(M["valid_msg_layout"]())
        self.assertEqual(c.sizeof(msg),48)
        self.assertEqual(msg.hwnd,0x12345678F1234567)
        self.assertEqual(M["Msg"].lPrivate.offset,44)
        self.assertEqual(w.MSG.hWnd.offset,0)
        self.assertFalse(hasattr(w.MSG(),"hwnd"))
        source=(HERE/"test-windows-r4-hidden-input.py").read_text()
        self.assertIn('peek=sig(user,"PeekMessageW",[c.POINTER(Msg),w.HWND,U32,U32,U32],w.BOOL)',source)
        self.assertIn('dispatch=sig(user,"DispatchMessageW",[c.POINTER(Msg)],c.c_ssize_t)',source)
        self.assertIn('owner=sig(user,"GetWindowThreadProcessId",[w.HWND,c.POINTER(U32)],U32)',source)
        self.assertIn('actual.value==pid()',source)
        self.assertIn('owner(msg.hwnd,c.byref(actual))==thread()',source)
        self.assertNotIn('msg=w.MSG()',source)

    def test_bounded_parent_seal_success_failure_and_no_data_forwarding(self):
        image={"basename":"python.exe","role":"runner-python","size":2,"sha256":"a"*64}
        engine={"basename":"nsh_platform_windows.dll","role":"package","size":46072832,"sha256":M["DLL_SHA"]}
        fixture={"bundleSha256":"b"*64,"capabilitiesSha256":"c"*64}
        row={**SEAL["BASE"],"normalFunctionalSmoke":"PASS","packageProvenance":"PINNED_OFFICIAL_BYTES",
             "mountSignalReceived":True,"readyWakeObserved":True,"closeWakeObserved":True,"visiblePixelsVerified":False,"physicalTypingTested":False,"orderlyClose":True,"moduleUnloaded":True,
             "archiveSha256":M["ARCHIVE_SHA"],"dllSha256":M["DLL_SHA"],"abiTables":list(M["EXPORTS"]),
             "staticPe":{"sha256":M["DLL_SHA"],"size":46072832,"machine":"AMD64","exports":list(M["EXPORTS"]),
                         "imports":list(M["P"]["IMPORTS"]),"delayImports":[]},"fixture":fixture,
             "visibleWindow":{"visible":True,"clientWidth":320,"clientHeight":240,"hiddenReadbackDenied":True},
             "moduleCensus":{"status":"HELD_FILE_OBSERVATION_ONLY","before":[image],"mounted":[image,engine],"after":[image],"observed":[image,engine]}}
        self.assertEqual(SEAL["seal"](row,0)["normalFunctionalSmoke"],"PASS")
        self.assertEqual(SEAL["seal"](row,1)["normalFunctionalSmoke"],"NONPASS")
        for changed in ({"releaseReady":True},{"strictSystemTrust":"PASS"},{"privateProductAcceptance":"PASS"},{"extra":"C:/private"},
                        {"visibleWindow":{**row["visibleWindow"],"hiddenReadbackDenied":False}},{"visiblePixelsVerified":True},{"readyWakeObserved":False},{"closeWakeObserved":False},{"scope":"public-neutral-hidden-input"},
                        {"moduleCensus":{**row["moduleCensus"],"mounted":[{**image,"basename":"C:/private"},engine]}}):
            self.assertEqual(SEAL["seal"]({**row,**changed},0)["normalFunctionalSmoke"],"NONPASS")
        failure={**SEAL["BASE"],"packageProvenance":"PINNED_OFFICIAL_BYTES","archiveSha256":M["ARCHIVE_SHA"],
                 "dllSha256":M["DLL_SHA"],"staticPe":row["staticPe"],"fixture":fixture}
        for boundary in ("Neutral smoke failed in mount-unexpected-focus","C:/private",{"secret":"path"},"x"*2000):
            result=SEAL["seal"]({**failure,"failureBoundary":boundary},1)
            self.assertEqual(result["failureBoundary"],boundary if boundary=="Neutral smoke failed in mount-unexpected-focus" else "unknown")
        self.assertEqual(SEAL["seal"]({**failure,"failureBoundary":"Neutral smoke failed in mount-unexpected-focus","extra":"private"},1)["failureBoundary"],"unknown")
        with tempfile.TemporaryDirectory() as tmp:
            pending=Path(tmp)/"pending.json";pending.write_bytes(b"x"*(SEAL["LIMIT"]+1))
            self.assertIsNone(SEAL["read_pending"](pending))
            pending.write_text('{"schema":1,"schema":1}')
            self.assertIsNone(SEAL["read_pending"](pending))


if __name__=="__main__":unittest.main()
