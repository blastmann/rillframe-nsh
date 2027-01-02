import ast
import json
import hashlib
import runpy
import unittest
from pathlib import Path

HERE=Path(__file__).resolve().parent
M=runpy.run_path(str(HERE/"windows_0111_tiny_fullpath_probe.py"))
P=M["sha"](M["canonical"](M["policy"]()))
OLD=M["ORIGINAL_TINY_POLICY_SHA"]
LINK={**M["F"]["LINKER"],"bannerSha256":"a"*64}
LINK["size"]=LINK.pop("bytes")
ROLES=M["ROLES"]
PATHS=dict(zip(ROLES,(r"C:\work\fixture_entry.obj",r"C:\work\fixture_guard.lib",
    r"C:\vc\vcruntime.lib",r"C:\vc\msvcrt.lib",r"C:\sdk\ucrt.lib")))
RSP=r"C:\work\root-link-inputs.rsp"
ARGV=[r"C:\vc\link.exe","/DLL","/NODEFAULTLIB",*PATHS.values()]
def rsp(*names):
    return ("\r\n".join('"'+p+'"' for p in names)+"\r\n").encode("ascii")
def fixture():
    data={k:k.encode() for k in ROLES}
    meta={k:{"bytes":len(data[k]),"sha256":M["sha"](data[k])} for k in ROLES}
    held={k:{"path":PATHS[k],"meta":meta[k],"chunks":lambda k=k: iter((data[k],))} for k in ROLES}
    return data,meta,held

class TestTiny(unittest.TestCase):
    def test_policy_parked_and_exact_tool(self):
        self.assertFalse(M["admitted"](None,OLD))
        self.assertTrue(M["admitted"](P,OLD))
        M["preflight"](P,OLD,LINK)
        for pin,old,actual in ((None,OLD,LINK),("0"*64,OLD,LINK),(P,"0"*64,LINK),
                               (P,OLD,{**LINK,"version":"14.10"}),(P,OLD,{**LINK,"size":1})):
            with self.assertRaises(ValueError):M["preflight"](pin,old,actual)
    def test_exact_one_option_preserves_original_roles(self):
        self.assertEqual(M["prepare"](P,ARGV,RSP,PATHS,{}),[*ARGV,"/LINKREPROFULLPATHRSP:"+RSP])
        for pin,argv,out,paths,env in ((None,ARGV,RSP,PATHS,{}),(P,ARGV,RSP,PATHS,{"LiNK":"/OUT:x"}),
                  (P,[*ARGV,"/LINKREPRO:other"],RSP,PATHS,{}),(P,ARGV,r"C:\foreign\root-link-inputs.rsp",PATHS,{}),
                  (P,[*ARGV[:-2],ARGV[-1],ARGV[-2]],RSP,PATHS,{})):
            with self.assertRaises(ValueError):M["prepare"](pin,argv,out,paths,env)
    def test_actual_response_order_and_every_input_rehash(self):
        _,meta,held=fixture()
        out=M["evaluate"](rsp(*reversed(list(PATHS.values()))),PATHS,meta,held)
        self.assertEqual(out["actualInputCount"],5)
        self.assertEqual(out["orderedRoleSha256"],M["sha"](M["canonical"](list(reversed(ROLES)))))
        self.assertTrue(out["exactFivePrePostHeldInputs"])
        self.assertFalse(out["release"])
        self.assertFalse(out["relink"])
        self.assertNotIn("C:\\",str(out))
        self.assertNotIn("entry.obj",str(out))
    def test_missing_extra_duplicate_alias_response_rejected(self):
        _,meta,held=fixture()
        names=list(PATHS.values())
        for raw in (rsp(*names[:-1]),rsp(*names,"C:\\unknown\\other.obj"),rsp(*names[:-1],names[0]),
                    rsp(*[names[0].upper(),*names[1:]]),b"unknown"):
            with self.assertRaises(ValueError):M["evaluate"](raw,PATHS,meta,held)
            negative=M["failure"](raw)
            self.assertFalse(negative["release"])
            self.assertNotIn("C:\\",str(negative))
    def test_non_map_file_and_changed_stream_no_waiver(self):
        _,meta,held=fixture()
        # Root entry is not inferred from MAP; it is one of five required files.
        bad=dict(held);del bad["root-entry"]
        with self.assertRaises(ValueError):M["evaluate"](rsp(*PATHS.values()),PATHS,meta,bad)
        bad=dict(held);bad["root-entry"]={**bad["root-entry"],"chunks":lambda: iter((b"changed",))}
        with self.assertRaises(ValueError):M["evaluate"](rsp(*PATHS.values()),PATHS,meta,bad)
    def test_failure_retains_bounded_numeric_grammar_no_names(self):
        raw=b"unsupported row\r\nsecond row\r\n"
        result=M["failure"](raw)
        self.assertEqual(result["physicalLineCount"],2)
        self.assertIsNone(result["parsedInputCount"])
        self.assertEqual(result["response"]["sha256"],hashlib.sha256(raw).hexdigest())
        self.assertNotIn("unsupported row",str(result))
        with self.assertRaises(ValueError):M["failure"](b"x"*(M["MAX_RSP"]+1))
    def test_fixture_source_dormant_and_pre_signal_post_link(self):
        src=(HERE/"windows-0111-link-format-fixture.py").read_text(encoding="utf-8")
        tree=ast.parse(src)
        slots=[n for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="FULLPATH_TINY_POLICY_SHA256" for t in n.targets)]
        self.assertEqual(len(slots),1)
        self.assertIsNone(ast.literal_eval(slots[0].value))
        self.assertLess(src.index('if FULLPATH_TINY_POLICY_SHA256 is not None:'),src.index('tool_substage="discover";paths,tc='))
        self.assertLess(src.index('probe["preflight"]('),src.index('for tag,argv in commands(paths,lib,work,vc_lib,ucrt):'))
        self.assertLess(src.index('stack.enter_context(F["held_identity"](api,path,limit=probe_meta[role]["bytes"]))'),src.index('if fullpath is None:obs=capture(tag'))
        self.assertIn('"verifyResponse":observe_tiny_response',src)
        cap=(HERE/"windows-0111-owned-fixture-capture.py").read_text(encoding="utf-8")
        self.assertLess(cap.index('output=verify_output()'),cap.index('response=probe["validate_control_response"]('))
        self.assertIn('if probe is not None:observe_tiny_response()\n                result["observations"]["commands"]',src)
        self.assertLess(src.index('need(probe_result is not None);result["observations"]["fullpathProbe"]=probe_result'),src.index('stage="post-source"'))
    def test_only_tiny_outer_deadline_is_twenty_minutes(self):
        workflow=(HERE.parent/".github/workflows/rillframe-windows-desktop-release-r2.yml").read_text()
        self.assertIn("      - name: Separate tiny MSVC link format fixture only\n        if: inputs.observe_0111_link_format_fixture\n        timeout-minutes: 20\n",workflow)
        self.assertEqual(workflow.count("timeout-minutes: 20"),2) # one pre-existing unrelated 20m step
        src=(HERE/"windows-0111-link-format-fixture.py").read_text()
        self.assertIn("finalize_fullpath_evidence(result,work,runner,identity[\"runId\"],api,pending_readiness)",src)
        self.assertIn("if pending_readiness[\"published\"]:return 2",src)
    def test_exact_active_tiny_excludes_other_probe_modes_before_api(self):
        import ctypes,subprocess
        from unittest.mock import patch
        L=runpy.run_path(str(HERE/"windows-0111-link-format-fixture.py"));G=L["G"]
        self.assertIsNone(L["FULLPATH_TINY_POLICY_SHA256"]);self.assertFalse(M["admitted"](L["FULLPATH_TINY_POLICY_SHA256"],L["POLICY_SHA256"]));self.assertTrue(M["admitted"](P,L["POLICY_SHA256"]))
        env={"RF_LINK_FORMAT_FIXTURE_0111":"true","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":G["REPO"],"GITHUB_REF":G["REF"],"GITHUB_WORKFLOW_REF":G["WORKFLOW"],"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1",**{k:"false" for k in L["MODES"]}}
        with patch.object(ctypes,"WinDLL",side_effect=AssertionError("no actual API"),create=True) as api,patch.object(subprocess,"Popen",side_effect=AssertionError("no actual spawn")) as spawn:
            self.assertEqual(L["require_admission"](env),L["policy"]())
            with patch.dict(L["require_admission"].__globals__,{"FULLPATH_TINY_POLICY_SHA256":P}):
                self.assertEqual(L["require_admission"](env),L["policy"]())
                for k in ("RF_COMPOSITE_LAYOUT_PROBE_0111","RF_STANDARD_USER_LOCALE_LOADER_PROBE_0111","RF_SOURCE_COMPILE_DIAGNOSTIC_0111"):
                    for v in ("true","invalid"):
                        with self.assertRaises(ValueError):L["require_admission"]({**env,k:v})
            # Legacy parked capability branch still has original admission
            # shape; no new role may enter the actual new branch via it.
            with patch.dict(L["require_admission"].__globals__,{"FULLPATH_TINY_POLICY_SHA256":None}):
                self.assertEqual(L["require_admission"](env),L["policy"]())
            api.assert_not_called();spawn.assert_not_called()

    def actual_capture_context(self):
        from unittest.mock import Mock
        C=runpy.run_path(str(HERE/"windows-0111-owned-fixture-capture.py"))
        L=runpy.run_path(str(HERE/"windows-0111-link-format-fixture.py"))
        G=L["G"]
        root=HERE/"VC"/"Tools"/"MSVC"/"14.52.37025";bin=root/"bin/Hostx64/x64"
        sdk=HERE/"Windows Kits/10/Lib/10.0.26100.0/ucrt/x64/ucrt.lib"
        argv=list(map(str,L["commands"]({n:bin/n for n in L["T"]["TOOLS"]},bin/"lib.exe",HERE,root/"lib/x64",sdk)[3][1]))
        env={"RF_LINK_FORMAT_FIXTURE_0111":"true","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":G["REPO"],"GITHUB_REF":G["REF"],"GITHUB_WORKFLOW_REF":G["WORKFLOW"],"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1",**{k:"false" for k in L["MODES"]}}
        actual=(HERE/"windows-0111-tiny-fullpath-actual-nonpass-52898210164.json").read_bytes()
        self.assertEqual(M["sha"](actual),"13678204ddcdc2daae42db4abd219926bd558ac35e973ee34b272b758ff34d11")
        old=json.loads(actual);self.assertEqual(old["status"],"NONPASS");self.assertEqual(old["failedStage"],"link");self.assertNotIn("link",old["observations"]["commands"])
        control={"path":bin/"vctip.exe","row":old["observations"]["residualToolCandidate"],"recheckSignature":Mock(return_value=old["observations"]["residualToolCandidate"]),"verifyOutput":Mock(return_value={"sha256":"b"*64,"size":100,"map":{"sha256":"c"*64,"size":100}})}
        self.assertTrue(C["validate_control_context"](control,bin/"link.exe"))
        names=dict(zip(ROLES,argv[-5:]));out=str(HERE/"root-link-inputs.rsp")
        aug=M["prepare"](P,argv,out,names,env)
        data={k:k.encode() for k in ROLES};meta={k:{"bytes":len(data[k]),"sha256":M["sha"](data[k])} for k in ROLES}
        held={k:{"path":names[k],"meta":meta[k],"chunks":lambda k=k:iter((data[k],))} for k in ROLES}
        result=M["evaluate"](rsp(*names.values()),names,meta,held)
        context={"scope":M["CAPTURE_SCOPE"],"policySha256":P,"responsePath":out,"inputMetadataSha256":M["sha"](M["canonical"](meta)),"verifyResponse":Mock(return_value=result)}
        return C,argv,aug,env,control,context,result
    def test_actual_capture_route_legacy_15_and_exact_new_16(self):
        from unittest.mock import patch
        C,argv,aug,env,control,context,result=self.actual_capture_context()
        self.assertTrue(C["exact_tiny_link_argv"](argv,HERE))
        self.assertFalse(C["exact_tiny_link_argv"](aug,HERE))
        self.assertTrue(C["exact_tiny_fullpath_link_argv"](aug,HERE))
        cap=C["capture_fixture_proof"];calls=[]
        def fake(*args,**kwargs):
            calls.append((args,kwargs));return "mock"
        pin=C["FULLPATH_CAPTURE_POLICY_SHA256"];self.assertIsNone(pin)
        with patch.dict(cap.__globals__,{"_capture":fake,"FULLPATH_CAPTURE_POLICY_SHA256":None}):
            self.assertEqual(cap("link",argv,HERE,env,None,LINK["sha256"],control),"mock")
            self.assertEqual(calls[-1][1]["control"],control)
            with self.assertRaises(C["FullpathPrelaunchFailure"]):cap("link",aug,HERE,env,None,LINK["sha256"],control,fullpath=context)
            self.assertEqual(len(calls),1)
        with patch.dict(cap.__globals__,{"_capture":fake,"FULLPATH_CAPTURE_POLICY_SHA256":P}):
            self.assertEqual(cap("link",aug,HERE,env,None,LINK["sha256"],control,fullpath=context),"mock")
            self.assertEqual(calls[-1][0][0],aug)
            self.assertIsNot(calls[-1][1]["control"]["verifyOutput"],control["verifyOutput"])
            before=len(calls)
            for args,ctx,control_arg,env_arg,root_sha in (
                (aug,None,control,env,LINK["sha256"]),
                (aug,context,None,env,LINK["sha256"]),
                (aug,{**context,"policySha256":"0"*64},control,env,LINK["sha256"]),
                (aug,{**context,"responsePath":str(HERE/"wrong.rsp")},control,env,LINK["sha256"]),
                (aug,context,control,{**env,"RF_COMPOSITE_LAYOUT_PROBE_0111":"true"},LINK["sha256"]),
                (aug,context,control,{**env,"LINK":"/OUT:foreign.dll"},LINK["sha256"]),
                (aug,context,control,env,"0"*64),
                (argv,context,control,env,LINK["sha256"]),
                (aug+[ "/EXTRA" ],context,control,env,LINK["sha256"]),
                (aug[:-1]+["/LINKREPRO:"+context["responsePath"]],context,control,env,LINK["sha256"]),
                (aug[:-1]+["/LINKREPROFULLPATHRSP:"+str(HERE/"foreign.rsp")],context,control,env,LINK["sha256"]),
                (aug[:-1]+["/LINKREPROFULLPATHRSP:"+str(HERE)+"\\.\\root-link-inputs.rsp"],context,control,env,LINK["sha256"])):
                with self.assertRaises(C["FullpathPrelaunchFailure"]) as err:cap("link",args,HERE,env_arg,None,root_sha,control_arg,fullpath=ctx)
                self.assertEqual(err.exception.stage,"capture-permit")
            self.assertEqual(len(calls),before,"no capture on rejected arguments")
    def test_actual_capture_wraps_both_control_rechecks_no_signal_if_response_bad(self):
        from unittest.mock import patch,Mock
        C,argv,aug,env,control,context,result=self.actual_capture_context()
        cap=C["capture_fixture_proof"];events=[]
        def fake(*args,**kw):
            wrapped=kw["control"]
            events.append("first-output");a=wrapped["verifyOutput"]()
            events.append("final-output");b=wrapped["verifyOutput"]()
            self.assertEqual(a,b)
            events.append("synthetic-signal");return "mock"
        with patch.dict(cap.__globals__,{"_capture":fake,"FULLPATH_CAPTURE_POLICY_SHA256":P}):
            self.assertEqual(cap("link",aug,HERE,env,None,LINK["sha256"],control,fullpath=context),"mock")
            self.assertEqual(context["verifyResponse"].call_count,2)
            self.assertEqual(events,["first-output","final-output","synthetic-signal"])
            for wrong in ({**result,"actualInputCount":4},{**result,"inputMetadataSha256":"0"*64},
                          {**result,"rawPathsIncluded":True},{**result,"response":{"bytes":0,"sha256":"0"*64}},
                          {**result,"orderedRoleSha256":"0"*64}):
                events.clear()
                bad={**context,"verifyResponse":Mock(side_effect=[result,wrong])}
                with self.assertRaises(C["FixtureCaptureFailure"]):cap("link",aug,HERE,env,None,LINK["sha256"],control,fullpath=bad)
                self.assertNotIn("synthetic-signal",events)
            events.clear()
            mutable=dict(result);count=0
            def same_object_mutation():
                nonlocal count
                count+=1
                if count==2:mutable["orderedRoleSha256"]="0"*64
                return mutable
            with self.assertRaises(C["FixtureCaptureFailure"]):
                cap("link",aug,HERE,env,None,LINK["sha256"],control,fullpath={**context,"verifyResponse":same_object_mutation})
            self.assertEqual(count,2)
            self.assertNotIn("synthetic-signal",events)
        self.assertEqual(M["prelaunch_failure"]("capture-permit"),{"status":"TINY_FULLPATH_PRELAUNCH_NONPASS","substage":"capture-permit","linkerInvoked":False,"rawPathsIncluded":False,"release":False})

if __name__=="__main__":unittest.main()
