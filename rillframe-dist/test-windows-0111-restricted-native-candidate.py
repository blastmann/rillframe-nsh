import ast,copy,runpy,unittest,threading,subprocess,sys
from contextlib import contextmanager
from pathlib import Path,PureWindowsPath
from unittest.mock import Mock,patch

HERE=Path(__file__).resolve().parent
M=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"))
RESTRICT=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"))
class CandidateSource(unittest.TestCase):
    def token(self,kind=1,identity="a"):
        return {"identitySha256":identity*64,"effectiveStateSha256":"b"*64,"tokenType":kind,"restricted":True,"adminEnabled":False,"soleBuiltinUsersRestrictingSid":True,"dangerousPrivilegesAbsent":sorted(RESTRICT["PRIVILEGES"])}
    def test_actual_child_token_id_and_effective_state(self):
        parent=self.token();imp=self.token(2,"c");child=self.token(1,"d")
        self.assertEqual(M["check_child_token"](parent,imp,child,RESTRICT),"d"*64)
        for key,val in (("effectiveStateSha256","f"*64),("tokenType",2),("restricted",False),("adminEnabled",True),("soleBuiltinUsersRestrictingSid",False),("dangerousPrivilegesAbsent",[])):
            bad=dict(child,**{key:val})
            with self.assertRaises((ValueError,RuntimeError,RESTRICT["Stop"])):M["check_child_token"](parent,imp,bad,RESTRICT)
    def test_same_token_access_and_parent_roles(self):
        roles=["runtime-file","runtime-directory","windows-directory","candidate-file","candidate-directory","candidate-ancestor-0"]
        rows=[{"role":r,"heldIdentitySha256":"a"*64,"impersonationIdentitySha256":"b"*64,"securityDescriptorSha256":"c"*64,"accessCheckApiSuccess":True,"accessStatus":True,"maximumAllowedMappedAccess":1179817,"readOnlyCandidate":True} for r in roles]
        self.assertEqual(set(M["check_held_rows"](rows,roles,"b"*64,RESTRICT["mapped_readonly"])),set(roles))
        for key,value in (("maximumAllowedMappedAccess",1179823),("impersonationIdentitySha256","f"*64),("accessStatus",False),("readOnlyCandidate",False),("heldIdentitySha256","bad")):
            bad=copy.deepcopy(rows);bad[-1][key]=value
            with self.assertRaises(ValueError):M["check_held_rows"](bad,roles,"b"*64,RESTRICT["mapped_readonly"])
        with self.assertRaises(ValueError):M["check_held_rows"](rows[:-1],roles,"b"*64,RESTRICT["mapped_readonly"])
    def module(self):
        claim={"candidatePath":r"C:\scratch\restricted-candidate\nsh_platform_windows.dll","candidateSha256":"a"*64,"candidateIdentitySha256":"b"*64,"runtimePath":r"C:\Windows\System32\vcruntime140_1.dll","runtimeSha256":"c"*64,"runtimeIdentitySha256":"d"*64,"childTokenIdentitySha256":"e"*64}
        observed={**claim,"moduleHandle":123,"runtimeHandle":456,"candidateDirectoryCollision":False,"defaultSearchSystem32Only":True,"activationContextUnredirected":True}
        return claim,observed
    def test_module_path_token_and_handle_negatives(self):
        claim,observed=self.module();self.assertEqual(M["check_module"](claim,observed),123)
        for key,value in (("moduleHandle",0),("moduleHandle",True),("runtimeHandle",123),("runtimePath",r"C:\Python\vcruntime140_1.dll"),("candidatePath",r"C:\other.dll"),("childTokenIdentitySha256","f"*64),("candidateDirectoryCollision",True),("defaultSearchSystem32Only",False),("activationContextUnredirected",False)):
            with self.assertRaises(ValueError):M["check_module"](claim,dict(observed,**{key:value}))
        wrong=dict(claim,runtimePath=r"C:\Python\vcruntime140_1.dll")
        with self.assertRaises(ValueError):M["check_module"](wrong,dict(observed,runtimePath=wrong["runtimePath"]))
    def test_capability_not_hardware_claim(self):
        observed={"actualWindowsSession":True,"actualNativeWindowCapability":True,"actualD3dCapability":True,"driverKind":"warp"}
        self.assertFalse(M["require_fixture_capability"]("test-desktop-host-r3.py",observed)["physicalGpuAcceptance"])
        for key in ("actualWindowsSession","actualNativeWindowCapability","actualD3dCapability"):
            with self.assertRaises(ValueError):M["require_fixture_capability"]("test-desktop-host-r3.py",dict(observed,**{key:False}))
    def test_environment_exact_no_ambient_credentials(self):
        root=PureWindowsPath(r"C:\Windows");profile=PureWindowsPath(r"C:\scratch\profile");tmp=PureWindowsPath(r"C:\scratch\tmp")
        env={"SystemRoot":str(root),"WINDIR":str(root),"PATH":str(root/"System32"),"USERPROFILE":str(profile),"TEMP":str(tmp),"TMP":str(tmp),"PYTHONNOUSERSITE":"1"}
        M["check_environment"](env,root,profile,tmp)
        for bad in (dict(env,PATH="C:\\ambient"),dict(env,SECRET_TOKEN="x"),dict(env,TEMP=str(profile))):
            with self.assertRaises(ValueError):M["check_environment"](bad,root,profile,tmp)
    def test_shared_environment_constructor_system32_spelling_and_diagnostic(self):
        system=PureWindowsPath(r"C:\Windows\system32")
        profile=PureWindowsPath(r"C:\scratch\profile");tmp=PureWindowsPath(r"C:\scratch\tmp")
        paths=M["child_environment_paths"](system.parent,profile,tmp)
        self.assertEqual(paths["PATH"],r"C:\Windows\System32")
        self.assertEqual(PureWindowsPath(paths["PATH"]),system)
        trace=M["LaunchDiagnostic"]()
        M["check_environment"](paths,system.parent,profile,tmp,launch_trace=trace)
        # The previous baseline construction directly used str(system).
        # Strict value equality remains unchanged; shared constructor fixes
        # spelling divergence without accepting the alternate string.
        old={**paths,"PATH":str(system)}
        with self.assertRaises(ValueError):M["check_environment"](old,system.parent,profile,tmp,launch_trace=trace)
        self.assertEqual(trace.receipt(),{"substage":"environment-path-values","api":None,"win32LastError":None,"cleanup":"NOT_REACHED"})
        with self.assertRaises(ValueError):M["check_environment"]({**paths,"TOKEN":"secret"},system.parent,profile,tmp,launch_trace=trace)
        self.assertEqual(trace.receipt()["substage"],"environment-key-inventory")
        self.assertNotIn("secret",str(trace.receipt()))
    def test_launch_last_error_immediate_bounded_and_not_inferred_from_success(self):
        trace=M["LaunchDiagnostic"]();calls=[]
        def set_error(code):calls.append(("set",code))
        def fail(*args):calls.append(("call","CreateProcessAsUserW"));return 0
        def get_error():calls.append(("get",1314));return 1314
        with patch.object(M["C"],"set_last_error",side_effect=set_error,create=True),patch.object(M["C"],"get_last_error",side_effect=get_error,create=True):
            self.assertEqual(M["launch_call"](trace,"create-process-as-user","CreateProcessAsUserW",fail),0)
            self.assertEqual(calls,[("set",0),("call","CreateProcessAsUserW"),("get",1314)])
            self.assertEqual(trace.receipt(),{"substage":"create-process-as-user","api":"CreateProcessAsUserW","win32LastError":1314,"cleanup":"NOT_REACHED"})
            # A successful API return may leave a stale code. Never report it.
            self.assertEqual(M["launch_call"](trace,"job-assign","AssignProcessToJobObject",lambda:1),1)
            self.assertIsNone(trace.receipt()["win32LastError"]);self.assertIsNone(trace.receipt()["api"])
            # Normal sizing probe FALSE is not an actual launch failure.
            self.assertEqual(M["launch_call"](trace,"attribute-size","InitializeProcThreadAttributeList",lambda:0,failed=lambda _:False),0)
            self.assertIsNone(trace.receipt()["win32LastError"])
            self.assertEqual(M["launch_call"](trace,"pre-resume-wait","WaitForSingleObject",lambda:0xffffffff,failed=lambda r:r==0xffffffff),0xffffffff)
            self.assertEqual(trace.receipt()["api"],"WaitForSingleObject")
        for bad in (dict(trace.receipt(),substage=r"C:\private"),dict(trace.receipt(),api="CreateProcessAsUserW"),dict(trace.receipt(),win32LastError=True),dict(trace.receipt(),win32LastError=1<<32),dict(trace.receipt(),api=None),dict(trace.receipt(),cleanup="private"),dict(trace.receipt(),raw="private")):
            with self.assertRaises(ValueError):M["validate_launch_diagnostic"](bad)
        # Exception strings never become fields; a stage may have no
        # underlying Win32 failed return at all.
        with patch.object(M["C"],"set_last_error",return_value=None,create=True),patch.object(M["C"],"get_last_error",return_value=123,create=True):
            def error():raise ValueError("private raw argument")
            with self.assertRaises(ValueError):M["launch_call"](trace,"child-token-open","OpenProcessToken",error)
        self.assertEqual(trace.receipt()["api"],None);self.assertNotIn("private",str(trace.receipt()))
    def test_get_file_type_unknown_success_has_stage_only_and_real_failure_code(self):
        trace=M["LaunchDiagnostic"]()
        observed=[]
        current={"last":6}
        def clear(code):
            observed.append(("clear",code));current["last"]=code
        def unknown_success():
            observed.append(("unknown",0));return 0
        def unknown_failure():
            current["last"]=6;return 0
        def real_pipe():
            # Even a stale/nonzero code after a successful return cannot
            # turn the real PIPE return into a failed API diagnostic.
            current["last"]=123;return 3
        with patch.object(M["C"],"set_last_error",side_effect=clear,create=True),patch.object(M["C"],"get_last_error",side_effect=lambda:current["last"],create=True):
            result=M["launch_call"](trace,"child-pipe-type","GetFileType",unknown_success)
            self.assertEqual(result,0);self.assertNotEqual(result,3) # unchanged reject
            self.assertEqual(observed,[("clear",0),("unknown",0)])
            self.assertEqual(trace.receipt(),{"substage":"child-pipe-type","api":None,"win32LastError":None,"cleanup":"NOT_REACHED"})
            result=M["launch_call"](trace,"parent-pipe-type","GetFileType",unknown_failure)
            self.assertEqual(result,0);self.assertNotEqual(result,3)
            self.assertEqual(trace.receipt()["api"],"GetFileType");self.assertEqual(trace.receipt()["win32LastError"],6)
            result=M["launch_call"](trace,"pre-resume-pipe-type","GetFileType",real_pipe)
            self.assertEqual(result,3);self.assertIsNone(trace.receipt()["api"]);self.assertIsNone(trace.receipt()["win32LastError"])
        with self.assertRaises(ValueError):M["validate_launch_diagnostic"](dict(trace.receipt(),api="GetFileType",win32LastError=0))
    def test_capture_child_marker_bounded_complete_and_schema(self):
        trace=M["CaptureDiagnostic"]();launch=M["LaunchDiagnostic"]()
        trace.mark("root-nonzero-exit");trace.resume_result=1;trace.root_exit=2;trace.job_total=1;trace.job_active=0
        trace.write_state="PENDING";trace.observe_writer([(True,123,0)])
        marker=M["child_baseline_marker"]("control-parent")
        trace.observe_io({"stdout":b"","stderr":marker},{"stdout":True,"stderr":False})
        self.assertIsNone(trace.receipt(launch)["childStage"])
        self.assertEqual(trace.receipt(launch)["childMarkerStatus"],"UNRECOGNIZED_OR_PARTIAL")
        trace.observe_io({"stdout":b"","stderr":marker},{"stdout":True,"stderr":True})
        d=trace.receipt(launch);self.assertEqual(d["childStage"],"control-parent");self.assertEqual(d["childMarkerStatus"],"VALID_COMPLETE")
        self.assertEqual(d["rootExitCode"],2);self.assertEqual(d["controlWriteBytes"],123)
        O=runpy.run_path(str(HERE/"observe-windows-0111-producer.py"))
        failure=M["BaselineNonpass"]("restricted-child-capture",None,d)
        rec=O["baseline_failure_record"]({"recipeHeadSha":"a"*40,"recipeTree":"b"*40,"runId":123},{"scope":"windows-0111-hosted-restricted-helper-baseline-only"},M,failure,"HOST_PROBE_EXCLUDES_PINNED_SETUP_ACTION_VERSION_PROBES")
        self.assertEqual(rec["schema"],7);self.assertEqual(rec["captureDiagnostic"],d);self.assertIsNone(rec["launchDiagnostic"])
        for key in ("candidateLoaded","cargoInvoked","nativeLoadAuthorized","releaseAuthorized","retentionAuthorized"):self.assertIs(rec[key],False)
        for bad in (dict(d,childStage="private"),dict(d,stderrEof=False),dict(d,stderrBytes=1),dict(d,rootExitCode=True),dict(d,stdoutBytes=(64<<10)+2),dict(d,api="CreateProcessAsUserW",errorCode=5,errorSource="ctypes-last-error"),dict(d,resumeResult=0xffffffff),dict(d,controlWriteState="PENDING"),dict(d,raw="private")):
            with self.assertRaises(ValueError):M["validate_capture_diagnostic"](bad)
        trace.observe_io({"stdout":b"x","stderr":b"private raw error"+marker},{"stdout":True,"stderr":True})
        unknown=trace.receipt(launch);self.assertIsNone(unknown["childStage"]);self.assertNotIn("private",str(unknown))
        with self.assertRaises(ValueError):M["BaselineNonpass"]("restricted-child-capture")
    def test_capture_mock_nonzero_root_drains_bounded_marker_never_passes(self):
        # Source-only mock of exact owned capture I/O, no real process or API.
        from types import SimpleNamespace
        from unittest.mock import patch
        marker=M["child_baseline_marker"]("mapped-path");trace=M["CaptureDiagnostic"]();launch=M["LaunchDiagnostic"]()
        state={"last":0,"stderrRead":False}
        scope=M["_LiveRestrictedChild"](M["_SCOPE_MINT"])
        # Register exact fake live row so the existing writer-transfer check is
        # exercised; the mock lease below yields that very row.
        row={"mode":"baseline","controlWriter":10,"readers":{"stdout":11,"stderr":12},"job":13,"process":14,"claimRaw":M["canonical_json"]({"mock":True}),"resumed":True,"writer":None}
        @contextmanager
        def owned(_scope,_claim,**kwargs):
            self.assertTrue(kwargs["baseline"]);trace.resume_result=1;yield row
        def peek(h,_a,_b,_c,n,_d):
            if h==12 and not state["stderrRead"]:n._obj.value=len(marker);return 1
            state["last"]=109;return 0
        def read(h,size):
            self.assertEqual(h,12);self.assertGreaterEqual(size,len(marker));state["stderrRead"]=True;return marker,0
        def query(_job,_kind,info,_size,_unused):info._obj.total=1;info._obj.active=0;return 1
        fake=SimpleNamespace(WriteFile=lambda _h,raw:(len(raw),0),CloseHandle=lambda _h:None,ReadFile=read,WaitForSingleObject=lambda _p,_timeout:0,WAIT_OBJECT_0=0,GetExitCodeProcess=lambda _p:2)
        fn=M["_capture_scoped_raw"];g=fn.__globals__;g["_LIVE_SCOPES"][scope]=row
        try:
            with patch.dict(sys.modules,{"_winapi":fake}),patch.dict(g,{"require_baseline_admission":lambda:None,"_capture_lease":owned,"api_fn":lambda _dll,name,*_:{"QueryInformationJobObject":query,"PeekNamedPipe":peek}[name]}),patch.object(M["C"],"WinDLL",return_value=object(),create=True),patch.object(M["C"],"set_last_error",side_effect=lambda v:state.update(last=v),create=True),patch.object(M["C"],"get_last_error",side_effect=lambda:state["last"],create=True):
                with self.assertRaisesRegex(ValueError,"nonzero exit"):fn(scope,{},timeout=2,baseline=True,capture_trace=trace)
            d=trace.receipt(launch)
            self.assertEqual(d["rootExitCode"],2);self.assertEqual(d["jobTotalProcesses"],1);self.assertEqual(d["jobActiveProcesses"],0)
            self.assertTrue(d["stdoutEof"]);self.assertTrue(d["stderrEof"]);self.assertEqual(d["childStage"],"mapped-path")
            self.assertEqual(d["substage"],"root-nonzero-exit");self.assertEqual(d["controlWriteState"],"COMPLETE")
        finally:g["_LIVE_SCOPES"].pop(scope,None);g["_WRITER_TRANSFERRED"].discard(scope)
    def test_startup_prerequisites_exact_and_negative(self):
        R=M;P=runpy.run_path(str(HERE/"windows-0111-native-host-policy-candidate.py"))
        pins=[dict(r,identitySha256="c"*64) for r in P["project"]()["staticModulePins"]]
        sh=R["sha"]; mk=R["prerequisite_row"]
        rows=[mk("module-image",sh((r["base"]+"/"+r["relative"]).encode("ascii")),identity=r["identitySha256"],descriptor="d"*64,mask=0xa0000000,mandatory="e"*64,outcome="PASS") for r in pins]
        rows.extend(mk("startup-file",sh(n.encode("ascii")),identity="c"*64,descriptor="d"*64,mask=0x80000000,mandatory="e"*64,outcome="PASS") for n in R["STARTUP_FILES"])
        rows.extend(mk("helper-source",sh(n.encode("ascii")),identity="c"*64,descriptor="d"*64,mask=0x80000000,mandatory="e"*64,outcome="PASS") for n in R["SOURCE_NAMES"]|{"windows-0111-native-owner-policy-proposal.json","windows-0111-baseline-owner-policy-proposal.json"})
        rows.append(mk("ancestor","a"*64,identity="c"*64,descriptor="d"*64,mask=0x1000a0,mandatory="e"*64,outcome="PASS"))
        for role,mask in (("window-station",0x2016f),("desktop",0x201ff)):
            rows.append(mk(role,sh(role.encode("ascii")),identity="c"*64,descriptor="d"*64,mask=mask,outcome="PASS",station_visible=False if role=="window-station" else None))
        for row in rows:
            if row["role"] not in R["UI_MASKS"]:row.update(restrictedOpen=True,restrictedRead=None if row["role"]=="ancestor" else True,restrictedNativeIdentity=True,normalizedAfterRestore=True,handleClosed=True)
        token=dict(R["empty_token_trace"](),stage="verified",assigned=True,verified=True,restoreStage="restored")
        owned=dict(R["empty_owned_ui"](),stage="owned-active",stationDaclVerified=True,desktopDaclVerified=True,binding=R["ui_binding"](rows))
        report=dict(R["empty_startup_prerequisites"](),rows=rows,tokenIntegritySha256="f"*64,tokenMandatoryPolicy=1,tokenIdentitySha256="1"*64,tokenEffectiveStateSha256="2"*64,restoredThreadToken=True,status="PASS",tokenInitial=dict(token),tokenAccess=dict(token),ownedUI=owned)
        verify=lambda r:R["validate_prerequisites"](r,complete=True,module_pins=pins)
        self.assertEqual(verify(report),report)
        for mutate in (lambda x:x["rows"][0].update(restrictedOpen=False),lambda x:x["rows"][0].update(normalizedAfterRestore=False),lambda x:x["rows"][0].update(handleClosed=False),lambda x:x.update(restoredThreadToken=False),lambda x:x["rows"].pop(),lambda x:x["rows"][0].update(identitySha256="f"*64),lambda x:x["rows"][0].update(mandatoryLabelSha256=None),lambda x:x["rows"][0].update(requestedMask=1),lambda x:x["rows"][0].update(outcome="DENIED",win32Error=5,phase="restricted-open"),lambda x:x["rows"][0].update(keySha256=x["rows"][1]["keySha256"]),lambda x:x["rows"][-1].update(role="window-station"),lambda x:x["rows"][-1].update(rawPath="private")):
            bad=copy.deepcopy(report);mutate(bad)
            with self.assertRaises(ValueError):verify(bad)
        bad=copy.deepcopy(report);bad["rows"][-1].update(outcome="DENIED",win32Error=5,phase="restricted-open");bad["status"]="NONPASS"
        self.assertEqual(R["validate_prerequisites"](bad),bad)
        with self.assertRaises(ValueError):verify(bad)
        failure=R["BaselineNonpass"]("startup-prerequisites",prerequisites=bad)
        O=runpy.run_path(str(HERE/"observe-windows-0111-producer.py"))
        rec=O["baseline_failure_record"]({"recipeHeadSha":"a"*40,"recipeTree":"b"*40,"runId":123},{"scope":"windows-0111-hosted-restricted-helper-baseline-only"},R,failure,"HOST_PROBE_EXCLUDES_PINNED_SETUP_ACTION_VERSION_PROBES")
        self.assertEqual(rec["schema"],7);self.assertEqual(rec["startupPrerequisites"],bad);self.assertFalse(rec["candidateLoaded"]);self.assertFalse(rec["cargoInvoked"])
        with self.assertRaises(ValueError):R["BaselineNonpass"]("restricted-child-launch",prerequisites=bad)
    def test_startup_prerequisite_actual_owner_flow_mock_denial_and_visible_station(self):
        R=M; P=runpy.run_path(str(HERE/"windows-0111-native-host-policy-candidate.py"))
        pins=[dict(r,identitySha256="c"*64) for r in P["project"]()["staticModulePins"]]
        py=Path(r"C:\exact-python\python.exe");source=Path(r"C:\exact-source")
        sources=[source/n for n in sorted(R["SOURCE_NAMES"]|{"windows-0111-native-owner-policy-proposal.json","windows-0111-baseline-owner-policy-proposal.json"})]
        modules=[(py.parent if r["base"]=="python" else Path(r"C:\Windows\System32"))/Path(r["relative"]) for r in pins]
        stage=Path(r"C:\owned-stage")
        with patch.object(Path,"exists",return_value=False):
            groups=R["startup_paths"](py,sources,modules,pins,stage,stage/"profile",stage/"temp")
        self.assertEqual(sum(role=="module-image" for role,_,_ in groups),78)
        self.assertEqual(sum(role=="startup-file" for role,_,_ in groups),len(R["STARTUP_FILES"]))
        self.assertEqual(sum(role=="helper-source" for role,_,_ in groups),8)
        self.assertLessEqual(len(groups)+2,R["PREREQ_MAX_ROWS"])
        state={"identitySha256":"a"*64,"effectiveStateSha256":"b"*64}
        class API:
            @contextmanager
            def held(self,path,directory):
                yield (123,"c"*64,None if directory else "e"*64)
        class Probe:
            active=False
            opened=[]
            def __init__(self,visible,denial):
                self.visible=visible;self.denial=denial;self.opened=[]
            def token_integrity(self,token):return "d"*64,1
            def descriptor(self,handle,flags,object_type=1):return "f"*64
            def station_sessions(self,primary,imp):return dict.fromkeys(("parent","primary","impersonation","process"),1)
            def ui_snapshot(self,role):return (123,role,"WindowStation" if role=="window-station" else "Desktop",int(self.visible) if role=="window-station" else None)
            def ui_dacl(self,h):return b"descriptor"
            @contextmanager
            def same_impersonation(self,imp,expected,trace):
                self.assert_token=(imp,expected);self.active=True;trace.update(stage="verified",assigned=True,verified=True)
                try:yield
                finally:
                    if self.denial=="restore":
                        trace.update(restoreStage="revert",restoreErrorCode=5)
                        raise R["StartupProbeFailure"](5)
                    self.active=False;trace.update(restoreStage="restored")
            def restricted_file_open(self,path,directory,mask):
                if not self.active:raise AssertionError("unrestricted open")
                self.opened.append(("file",path,mask))
                if self.denial=="open" and path.name=="python.exe":raise R["StartupProbeFailure"](5,True)
                return (path,directory,mask)
            def restricted_file_read(self,h):
                self.assert_active(h,True,"read")
                if self.denial=="read" and h[0].name=="python.exe":raise R["StartupProbeFailure"](5)
            def restricted_file_identity(self,h,held,directory):
                self.assert_active(h,True,"native-id")
                if self.denial=="native-id" and h[0].name=="python.exe":raise R["StartupProbeFailure"](5)
            def normalized_file_after_restore(self,h,path,held,directory):
                self.assert_active(h,False,"normalized")
                if h[0]!=path or h[1]!=directory:raise AssertionError("not exact same handle")
                if self.denial=="normalized" and h[0].name=="python.exe":raise R["StartupProbeFailure"](5)
            def close_restricted_file(self,h):
                self.assert_active(h,self.denial=="restore","close")
                if self.denial=="close" and h[0].name=="python.exe":raise R["StartupProbeFailure"](5)
            def assert_active(self,h,expected,phase):
                if self.active!=expected:raise AssertionError("wrong token phase")
                self.opened.append((phase,h[0],h[2]))

            def ui_open(self,role,snapshot,mask,descriptor):
                if not self.active:raise AssertionError("unrestricted UI open")
                self.opened.append(("ui",role,mask))
                if self.denial=="station" and role=="window-station":raise R["StartupProbeFailure"](5,True)
            def station(self):return self.ui_snapshot("window-station")[0]
            def station_dacl_access(self,descriptor,imp,mask):
                self.assert_active_phase(True)
                return {"requestedMask":mask,"apiSuccess":True,"accessStatus":True,"grantedMask":0x2016f,"win32Error":None}
            def station_open_diagnostic(self,snapshot,descriptor_sha,mask):
                self.assert_active_phase(True);self.opened.append(("station-diagnostic","window-station",mask))
                row=R["station_open_row"](mask);row.update(openStatus="DENIED",openErrorCode=5);return row
            def assert_active_phase(self,expected):
                if self.active!=expected:raise AssertionError("wrong token phase")
        from contextlib import ExitStack
        for visible,denial in ((False,None),(False,"open"),(False,"read"),(False,"native-id"),(False,"normalized"),(False,"close"),(False,"restore"),(False,"station"),(True,None)):
            report=R["empty_startup_prerequisites"]();probe=Probe(visible,denial);fn=R["probe_startup_prerequisites"]
            report["tokenInitial"].update(stage="verified",assigned=True,verified=True,restoreStage="restored")
            if not visible:
                report["ownedUI"].update(stage="owned-active",stationDaclVerified=True,desktopDaclVerified=True,binding={role:{"identitySha256":R["sha"](R["canonical_json"](list(probe.ui_snapshot(role)[1:]))),"descriptorSha256":R["sha"](b"descriptor")} for role in R["UI_MASKS"]})
            with patch.dict(fn.__globals__,{"StartupAPIs":lambda a,ns:probe,"canonical":lambda p:p}),ExitStack() as stack:
                if visible or denial:
                    with self.assertRaises((ValueError,R["StartupProbeFailure"])):fn(API(),{},1,2,state,groups,{},stack,report,pins)
                else:self.assertEqual(fn(API(),{},1,2,state,groups,{},stack,report,pins)["status"],"PASS")
            self.assertEqual(probe.active,denial=="restore");self.assertEqual(report["restoredThreadToken"],denial!="restore");self.assertEqual(probe.assert_token,(2,state))
            if denial=="restore":
                self.assertFalse(any(x[0]=="normalized" for x in probe.opened))
                self.assertEqual(sum(x[0]=="file" for x in probe.opened),sum(x[0]=="close" for x in probe.opened))
                self.assertEqual(report["tokenAccess"]["restoreStage"],"revert")
                self.assertTrue(all(r["handleClosed"] for r in report["rows"] if r["role"] not in R["UI_MASKS"]))
            elif denial=="station":
                self.assertEqual(report["stationDiagnostics"]["status"],"COMPLETE")
                self.assertEqual([x[2] for x in probe.opened if x[0]=="station-diagnostic"],list(R["STATION_MATRIX_MASKS"]))
                self.assertEqual(next(r for r in report["rows"] if r["role"]=="window-station")["outcome"],"DENIED")
                self.assertTrue(all(r["outcome"]=="PASS" for r in report["rows"] if r["role"]!="window-station"))
            elif denial:
                d=next(r for r in report["rows"] if r["outcome"]!="PASS")
                self.assertEqual(d["win32Error"],5)
                phases={"open":"restricted-open","read":"restricted-read","native-id":"restricted-native-id","normalized":"normalized-after-restore","close":"handle-close"}
                self.assertEqual(d["phase"],phases[denial])
                self.assertEqual(d["outcome"],"DENIED" if denial=="open" else "UNVERIFIED")
                self.assertEqual(d["restrictedOpen"],denial!="open");self.assertEqual(d["handleClosed"],denial not in ("open","close"))
                # Exactly the same path/handle lifecycle: no retry or reopen.
                relevant=[x[0] for x in probe.opened if x[1]==py]
                expected={"open":["file"],"read":["file","read","close"],"native-id":["file","read","native-id","close"],"normalized":["file","read","native-id","normalized","close"],"close":["file","read","native-id","normalized","close"]}
                self.assertEqual(relevant,expected[denial])
            if visible:
                self.assertFalse(any(x[0]=="ui" for x in probe.opened));self.assertTrue(next(r for r in report["rows"] if r["role"]=="window-station")["stationVisible"])
            if denial!="station":self.assertIsNone(report["stationDiagnostics"])
            self.assertEqual(report["status"],"NONPASS" if visible or denial else "PASS")
    def test_owned_ui_dacl_names_and_context_restoration_failures(self):
        import os
        from contextlib import contextmanager
        R=M;nonce="1"*32;names=R["station_names"](nonce)
        user="S-1-5-21-1-2-3-1001"
        self.assertEqual(R["UI_MASKS"]["window-station"],0x2016f);self.assertEqual(0x2037f^R["UI_MASKS"]["window-station"],0x210)
        self.assertEqual(R["UI_MASKS"]["window-station"]&0xc0000,0)
        self.assertEqual(R["exact_ui_sddl"](user,"window-station"),"D:P(A;;0x0002016f;;;"+user+")(A;;0x0002016f;;;BU)")
        self.assertEqual(R["exact_ui_sddl"](user,"desktop"),"D:P(A;;0x000201ff;;;"+user+")(A;;0x000201ff;;;BU)")
        for invalid in ("S-1-5-32-545","BU","S-1-5-21-1)(A;;GA;;;WD)"):
            with self.assertRaises(ValueError):R["exact_ui_sddl"](invalid,"desktop")
        token=dict(R["empty_token_trace"](),stage="verified",assigned=True,verified=True,restoreStage="restored")
        state=self.token(1);impstate=self.token(2,"c")
        class Probe:
            def __init__(self,fail):
                self.fail=fail;self.st=1;self.dt=2;self.log=[];self.ns=RESTRICT;self.a=self
            def no_thread_token(self):pass
            @contextmanager
            def known_sid(self,s):yield s
            def sid_hash(self,s):return s
            def dangerous_ids(self):return {}
            def token_state(self,t,*args):return state if t==11 else impstate
            @contextmanager
            def current_token(self,query_only):yield 11
            def station(self):return self.st
            def tid(self):return 10
            def desktop(self,tid):return self.dt
            def ui_handle_snapshot(self,role,h):
                name={1:"original-station",2:"original-desktop",3:names[0],4:names[1]}[h]
                return h,name,"WindowStation" if role=="window-station" else "Desktop",int(h==1) if role=="window-station" else None
            def ui_snapshot(self,role):return self.ui_handle_snapshot(role,self.st if role=="window-station" else self.dt)
            def ui_name(self,h,kind):return self.ui_handle_snapshot("window-station" if h in (1,3) else "desktop",h)[1]
            def ui_dacl(self,h):return bytes([h])
            def create_station(self,*args):
                self.log.append("create-station");return 0 if self.fail=="create-station" else 3
            def set_station(self,h):
                self.log.append(("set-station",h))
                if self.fail==("set-station",h):return False
                self.st=h;return True
            def create_desktop(self,*args):
                self.log.append("create-desktop")
                return 0 if self.fail=="create-desktop" else 4
            def set_desktop(self,h):
                self.log.append(("set-desktop",h))
                if self.fail==("set-desktop",h):return False
                self.dt=h;return True
            def handle_flags(self,h,flags):flags._obj.value=0;return True
            def close_station(self,h):
                self.log.append(("close-station",h));return self.fail!="close-station"
            def close_desktop(self,h):
                self.log.append(("close-desktop",h));return self.fail!="close-desktop"
        @contextmanager
        def security(probe,user,role):yield R["UI_SECURITY_ATTRIBUTES"](),bytes([3 if role=="window-station" else 4])
        fn=R["owned_noninteractive_ui"]
        for failure in (None,"create-station","station-dacl",("set-station",3),"create-desktop","desktop-dacl",("set-desktop",4),("set-station",1),("set-desktop",2),"close-station","close-desktop","unknown-drain"):
            probe=Probe(failure);trace=R["empty_owned_ui"]();lease=None
            def dacl(_probe,raw):return b"wrong" if (failure=="station-dacl" and raw==bytes([3]) or failure=="desktop-dacl" and raw==bytes([4])) else raw
            with patch.dict(fn.__wrapped__.__globals__,{"require_baseline_admission":lambda:None,"token_user":lambda _p,_t:(user,"a"*64),"owned_security":security,"protected_dacl_bytes":dacl}),patch.dict(os.environ,{"RF_NATIVE_BASELINE_0111":"true"}):
                if failure is None:
                    with fn(probe,11,12,impstate,nonce,trace,token) as lease:
                        self.assertEqual(lease.checked_name(),names[0]+chr(92)+names[1])
                        self.assertEqual(probe.st,3);self.assertEqual(probe.dt,4)
                        with self.assertRaises(ValueError):R["OwnedUI"](object())
                        with self.assertRaises(ValueError):R["OwnedUI"](R["_UI_MINT"]).checked_name()
                    self.assertEqual(R["validate_owned_ui"](trace,complete=True),trace)
                    with self.assertRaises(ValueError):lease.checked_name()
                else:
                    with self.assertRaises((R["StartupProbeFailure"],ValueError)):
                        with fn(probe,11,12,impstate,nonce,trace,token) as owned:
                            if failure=="unknown-drain":owned.live_row()["childStarted"]=True
                    with self.assertRaises(ValueError):R["validate_owned_ui"](trace,complete=True)
            self.assertNotIn(("close-station",1),probe.log);self.assertNotIn(("close-desktop",2),probe.log)
            if failure in (("set-station",1),("set-desktop",2),"unknown-drain"):
                self.assertEqual(trace["originalRestored"],failure=="unknown-drain");self.assertNotIn(("close-station",3),probe.log);self.assertNotIn(("close-desktop",4),probe.log)
            else:
                self.assertEqual((probe.st,probe.dt),(1,2))
                if failure not in ("create-station","station-dacl",("set-station",3),"create-desktop"):
                    self.assertIn(("close-desktop",4),probe.log)
            if failure=="close-desktop":self.assertIn(("close-station",3),probe.log)
    def test_exact_thread_token_set_and_restore_failure_matrix(self):
        R=M;S=R["StartupAPIs"]
        @contextmanager
        def sid(s):yield s
        from types import SimpleNamespace
        state=self.token(2,"c")
        for failure in (None,"preexisting","set","open","mismatch","revert","restored-check"):
            trace=R["empty_token_trace"]();probe=S.__new__(S);calls=[];last=[0];checks=[0]
            probe.a=SimpleNamespace(known_sid=sid,sid_hash=lambda s:s,dangerous_ids=lambda :{},token_state=lambda *_:dict(state,identitySha256="d"*64) if failure=="mismatch" else state,close=lambda h:True)
            def no_token():
                checks[0]+=1;calls.append("no-token")
                if failure=="preexisting" or failure=="restored-check" and checks[0]==2:raise R["StartupProbeFailure"](5)
            probe.no_thread_token=no_token;probe.thread=lambda:11
            def set_token(thread,token):
                self.assertIsNone(thread);self.assertEqual(token,12);calls.append("set")
                if failure=="set":last[0]=5;return False
                return True
            probe.set_thread_token=set_token
            def open_token(thread,mask,as_self,out):
                self.assertEqual((thread,mask,as_self),(11,8,True));calls.append("open")
                if failure=="open":last[0]=5;return False
                out._obj.value=15;return True
            probe.open_thread=open_token
            def revert():
                calls.append("revert")
                if failure=="revert":last[0]=5;return False
                return True
            probe.revert=revert
            with patch.object(R["C"],"set_last_error",side_effect=lambda v:last.__setitem__(0,v)),patch.object(R["C"],"get_last_error",side_effect=lambda :last[0]):
                if failure is None:
                    with probe.same_impersonation(12,state,trace):calls.append("body")
                    self.assertTrue(trace["verified"]);self.assertEqual(trace["restoreStage"],"restored")
                else:
                    with self.assertRaises(R["StartupProbeFailure"]):
                        with probe.same_impersonation(12,state,trace):calls.append("body")
            self.assertEqual(R["validate_token_trace"](trace),trace)
            if failure in ("preexisting","set"):self.assertNotIn("revert",calls)
            else:self.assertIn("revert",calls)
            if failure in ("preexisting","set","open","mismatch"):self.assertNotIn("body",calls)
            if failure in ("revert","restored-check"):self.assertNotEqual(trace["restoreStage"],"restored")
    def test_station_matrix_is_diagnostic_after_denial_not_launch_gate(self):
        R=M;from types import SimpleNamespace
        import time
        station=R["prerequisite_row"]("window-station",R["sha"](b"window-station"),identity="a"*64,descriptor=R["sha"](b"descriptor"),mask=R["UI_MASKS"]["window-station"],outcome="DENIED",error=5,station_visible=False,phase="restricted-open")
        report=R["empty_startup_prerequisites"]();report.update(tokenIdentitySha256="b"*64,tokenEffectiveStateSha256="c"*64,rows=[station]);report["ownedUI"].update(stationDaclVerified=True,desktopDaclVerified=True,binding={"window-station":{"identitySha256":station["identitySha256"],"descriptorSha256":station["descriptorSha256"]},"desktop":{"identitySha256":"d"*64,"descriptorSha256":"e"*64}})
        state={"identitySha256":report["tokenIdentitySha256"],"effectiveStateSha256":report["tokenEffectiveStateSha256"]}
        snapshot=(3,"rf0111-"+32*"1","WindowStation",0)
        diag=R["station_diag_empty"](station,state);diag.update(sessionIds={k:1 for k in ("parent","primary","impersonation","process")},sessionMatch=True,mandatoryLabelSha256="d"*64)
        masks=R["STATION_MATRIX_MASKS"];self.assertEqual(masks,(1,2,4,8,0x20,0x40,0x100,0x20000,0x20103,0x20123,0x02000000,0x2016f))
        calls=[]
        def dacl(descriptor,imp,mask):
            self.assertEqual((descriptor,imp),(b"descriptor",22));calls.append(("dacl",mask));return {"requestedMask":mask,"apiSuccess":True,"accessStatus":True,"grantedMask":0x2016f,"win32Error":None}
        def op(snap,digest,mask):
            self.assertEqual((snap,digest),(snapshot,station["descriptorSha256"]));calls.append(("open",mask));row=R["station_open_row"](mask)
            if mask==0x2016f:row.update(openStatus="DENIED",openErrorCode=5)
            else:row.update(openStatus="OPENED",ownedHandle=True,closed=True,identityMatched=True if mask&2 or mask==0x02000000 else None,descriptorMatched=True if mask&0x20000 or mask==0x02000000 else None)
            return row
        probe=SimpleNamespace(station=lambda:3,station_dacl_access=dacl,station_open_diagnostic=op)
        R["run_station_matrix"](probe,22,snapshot,b"descriptor",diag,time.monotonic()+10)
        self.assertEqual(calls,[("dacl",m) for m in R["STATION_ACCESSCHECK_MASKS"]]+[("open",m) for m in masks]);self.assertEqual(diag["status"],"COMPLETE")
        report["stationDiagnostics"]=diag
        self.assertEqual(R["validate_prerequisites"](report),report)
        with self.assertRaises(ValueError):R["validate_prerequisites"](report,complete=True)
        for mutate in (lambda x:x["stationDiagnostics"].update(childLaunchAuthorized=True),lambda x:x["stationDiagnostics"]["opens"].reverse(),lambda x:x["stationDiagnostics"]["opens"][0].update(closed=False),lambda x:x["stationDiagnostics"]["opens"][1].update(identityMatched=False),lambda x:x["ownedUI"]["binding"]["window-station"].update(identitySha256="f"*64),lambda x:x["stationDiagnostics"]["opens"][0].update(descriptorMatched=True),lambda x:x["stationDiagnostics"].update(sessionMatch=False),lambda x:x["stationDiagnostics"]["accessChecks"][0].update(apiSuccess=False),lambda x:x["rows"][0].update(outcome="PASS",win32Error=None,phase="complete")):
            bad=copy.deepcopy(report);mutate(bad)
            with self.assertRaises((ValueError,KeyError)):R["validate_prerequisites"](bad)
        # If a limited probe yields an unclosed handle, stop rather than
        # continuing the matrix or treating remaining masks as observed.
        partial=R["station_diag_empty"](station,state);partial.update(sessionIds=diag["sessionIds"],sessionMatch=True)
        def unclosed(snap,digest,mask):
            row=R["station_open_row"](mask);row.update(openStatus="OPENED",ownedHandle=True,closed=False,closeErrorCode=5);return row
        probe.station_open_diagnostic=unclosed
        R["run_station_matrix"](probe,22,snapshot,b"descriptor",partial,time.monotonic()+10)
        self.assertEqual(partial["status"],"PARTIAL");self.assertEqual(len(partial["opens"]),1)
        self.assertEqual(R["validate_station_diag"](partial,station,report),partial)

    def test_station_diagnostic_open_owned_handle_and_denial_mock(self):
        R=M;S=R["StartupAPIs"];probe=S.__new__(S)
        snapshot=(3,"rf0111-"+32*"1","WindowStation",0);desc=b"descriptor";last=[0];closes=[]
        probe.station=lambda:3;probe.desktop=lambda _tid:4;probe.tid=lambda:10
        probe.ui_handle_snapshot=lambda role,h:(h,*snapshot[1:])
        probe.ui_dacl=lambda h:desc
        probe.close_station=lambda h:closes.append(h) or True
        def op(name,inherit,mask):
            self.assertEqual((name,inherit),(snapshot[1],False))
            if mask==0x2016f:last[0]=5;return 0
            if mask==1:return 3 # impossible borrowed alias
            return 90
        probe.open_station=op
        with patch.object(R["C"],"set_last_error",side_effect=lambda x:last.__setitem__(0,x)),patch.object(R["C"],"get_last_error",side_effect=lambda:last[0]):
            denied=probe.station_open_diagnostic(snapshot,R["sha"](desc),0x2016f)
            self.assertEqual(denied["openStatus"],"DENIED");self.assertEqual(denied["openErrorCode"],5)
            alias=probe.station_open_diagnostic(snapshot,R["sha"](desc),1)
            self.assertFalse(alias["ownedHandle"]);self.assertFalse(alias["closed"]);self.assertFalse(closes)
            ok=probe.station_open_diagnostic(snapshot,R["sha"](desc),0x20103)
            self.assertTrue(ok["identityMatched"]);self.assertTrue(ok["descriptorMatched"]);self.assertTrue(ok["closed"]);self.assertEqual(closes,[90])
            limited=probe.station_open_diagnostic(snapshot,R["sha"](desc),0x40)
            self.assertIsNone(limited["identityMatched"]);self.assertIsNone(limited["descriptorMatched"]);self.assertEqual(closes,[90,90])
    def test_baseline_failure_record_finite_launch_schema(self):
        O=runpy.run_path(str(HERE/"observe-windows-0111-producer.py"))
        trace=M["LaunchDiagnostic"]();trace.mark("create-process-as-user");trace.fail_return("CreateProcessAsUserW",1314);trace.cleanup="COMPLETED"
        failure=M["BaselineNonpass"]("restricted-child-launch",trace.receipt())
        identity={"recipeHeadSha":"a"*40,"recipeTree":"b"*40,"runId":123}
        policy={"scope":"windows-0111-hosted-restricted-helper-baseline-only"}
        receipt=O["baseline_failure_record"](identity,policy,M,failure,"HOST_PROBE_EXCLUDES_PINNED_SETUP_ACTION_VERSION_PROBES")
        self.assertEqual(receipt["schema"],7);self.assertEqual(receipt["launchDiagnostic"],trace.receipt());self.assertIsNone(receipt["captureDiagnostic"])
        for key in ("candidateLoaded","cargoInvoked","nativeLoadAuthorized","releaseAuthorized","retentionAuthorized"):self.assertIs(receipt[key],False)
        other=O["baseline_failure_record"](identity,policy,M,ValueError("private error"),"HOST_PROBE_EXCLUDES_PINNED_SETUP_ACTION_VERSION_PROBES")
        self.assertIsNone(other["launchDiagnostic"]);self.assertEqual(other["failureBoundary"],"receipt-verification");self.assertNotIn("private",str(other))
        with self.assertRaises(ValueError):M["BaselineNonpass"]("restricted-child-launch")
        with self.assertRaises(ValueError):M["BaselineNonpass"]("fresh-scratch",trace.receipt())
    def test_exact_hosted_context_is_not_ambient_environment(self):
        root=PureWindowsPath(r"C:\Windows");profile=PureWindowsPath(r"C:\scratch\profile");tmp=PureWindowsPath(r"C:\scratch\tmp")
        paths={"SystemRoot":str(root),"WINDIR":str(root),"PATH":str(root/"System32"),"USERPROFILE":str(profile),"TEMP":str(tmp),"TMP":str(tmp),"PYTHONNOUSERSITE":"1"}
        owner={k:"owner-"+k for k in M["HOSTED_KEYS"]};env={**paths,**owner}
        M["check_environment"](env,root,profile,tmp,hosted_identity=owner)
        for bad in (dict(env,GITHUB_RUN_ID="other"),dict(env,GH_TOKEN="secret"),dict(env,github_sha=owner["GITHUB_SHA"]),{k:v for k,v in env.items() if k!="GITHUB_REF"}):
            with self.assertRaises(ValueError):M["check_environment"](bad,root,profile,tmp,hosted_identity=owner)
        with self.assertRaises(ValueError):M["check_environment"](env,root,profile,tmp)
        with self.assertRaises(ValueError):M["check_environment"](env,root,profile,tmp,hosted_identity={**owner,"GH_TOKEN":"secret"})
    def test_hard_refusal_before_any_api_callback_or_import(self):
        mock=Mock(side_effect=AssertionError("must not invoke"));claim,obs=self.module()
        with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):
            with M["hold_fresh_access"](None,None,mock,None):pass
        with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):
            with M["launch_suspended"](None,None,None,None,None,None,None,None,mock,None,None,None):pass
        with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):
            with M["prospective_suspended_scope"](None,None,None,None,None,None,None,None,None):pass
        with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):
            M["run_foreign_with_verified_handle"]("test-desktop-embed.py",None,None,mock,claim,obs,None)
        mock.assert_not_called()
    def test_fixture_module_seam_and_owned_resume(self):
        tree=ast.parse((HERE/"windows-0111-restricted-native-candidate.py").read_text(encoding="utf8"))
        calls=[n for n in ast.walk(tree) if isinstance(n,ast.Call)]
        self.assertEqual(sum(isinstance(n.func,ast.Name) and n.func.id=="resume" for n in calls),1)
        capture=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="capture_own_restricted_child")
        self.assertEqual(ast.unparse(capture.body[0]),"require_admission()")
        self.assertFalse(any(isinstance(n.func,ast.Attribute) and n.func.attr in ("ResumeThread","CreateProcess") for n in calls))
        for name in M["CASES"]:
            tree=ast.parse((HERE/name).read_text(encoding="utf8"))
            main=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="main")
            self.assertEqual([a.arg for a in main.args.kwonlyargs],["verified_module","argv"])
            branch=next(n for n in main.body if isinstance(n,ast.If))
            self.assertEqual(ast.unparse(branch.test),"verified_module is None")
            self.assertIn("CDLL",ast.unparse(branch.body[1] if len(branch.body)>1 else branch.body[0]))
            self.assertNotIn("CDLL",ast.unparse(branch.orelse[0]))
    def claim(self):
        c,obs=self.module();claim={**c,"schema":1,"nonce":"1"*32,"recipeHead":"2"*40,"recipeTree":"3"*40,"runId":123,"case":"test-desktop-host-r3.py","childPid":456,"childCreation":"789","childEffectiveStateSha256":"f"*64,"parentPid":123,"parentCreation":"456","parentImageSha256":"f"*64,"bundlePath":r"C:\scratch\generic\bundle.nshc","bundleSha256":"9"*64,"bundleIdentitySha256":"8"*64,"proofs":{n:"7"*64 for n in M["REQUIRED_PROOFS"]},"sourcePins":{n:"6"*64 for n in M["SOURCE_NAMES"]}}
        policy=[{"path":c[n+"Path"],"sha256":c[n+"Sha256"],"identitySha256":c[n+"IdentitySha256"],"role":n} for n in ("candidate","runtime")]
        claim["modulePolicy"]=policy;claim["modulePolicySha256"]=M["sha"](M["canonical_json"](policy))
        return claim
    def test_one_nonce_exact_child_parent_and_policy(self):
        claim=self.claim();raw=M["canonical_json"](claim)
        self.assertEqual(M["validate_claim"](raw,claim["nonce"]),claim)
        with self.assertRaises(ValueError):M["validate_claim"](raw,"0"*32)
        with self.assertRaises(ValueError):M["validate_claim"](raw+b"\n",claim["nonce"])
        for k,v in (("childPid",True),("recipeTree","bad"),("modulePolicySha256","0"*64),("proofs",{"ownerAdmission":"1"*64}),("parentPid",claim["childPid"])):
            with self.assertRaises(ValueError):M["validate_claim"](M["canonical_json"](dict(claim,**{k:v})),claim["nonce"])
        token={"identitySha256":claim["childTokenIdentitySha256"],"effectiveStateSha256":claim["childEffectiveStateSha256"]}
        M["verify_child_identity"](claim,claim["childPid"],claim["childCreation"],token)
        with self.assertRaises(ValueError):M["verify_child_identity"](claim,123,claim["childCreation"],token)
        with self.assertRaises(ValueError):M["verify_child_identity"](claim,claim["childPid"],claim["childCreation"],dict(token,identitySha256="0"*64))
        M["verify_control_parent"](claim,claim["parentPid"],claim["childPid"],claim["parentCreation"],claim["parentImageSha256"])
        for bad in ((999,claim["childPid"],claim["parentCreation"],claim["parentImageSha256"]),(claim["parentPid"],999,claim["parentCreation"],claim["parentImageSha256"]),(claim["parentPid"],claim["childPid"],"999",claim["parentImageSha256"])):
            with self.assertRaises(ValueError):M["verify_control_parent"](claim,*bad)
        M["validate_claim"](raw,claim["nonce"],consume=True)
        with self.assertRaisesRegex(ValueError,"already consumed"):M["validate_claim"](raw,claim["nonce"],consume=True)
        M["USED_NONCES"].clear()
    def test_exact_43_plus_symbol_no_import_relaxation(self):
        old=tuple("lib"+str(i)+".dll" for i in range(42))
        row={"sha256":"a"*64,"machine":"AMD64","exports":list(M["EXPECTED_EXPORTS"]),"imports":sorted((*old,"vcruntime140_1.dll")),"delayImports":[],"runtimeImportedSymbols":["__CxxFrameHandler4"],"importObservation":{"required":True,"missingR4":[],"extraR4":["vcruntime140_1.dll"],"delayed":[]}}
        M["check_import_observation"](row,"a"*64,old)
        for k,v in (("imports",sorted((*old,"unknown.dll"))),("runtimeImportedSymbols",["wrong"]),("delayImports",["user.dll"]),("machine","i386")):
            with self.assertRaises(ValueError):M["check_import_observation"](dict(row,**{k:v}),"a"*64,old)
    def test_exact_child_exit_capture_and_no_extra_process(self):
        claim=self.claim();job={"rootExitCode":0,"jobTotalProcesses":1,"jobActiveProcesses":0,"stdoutEof":True,"stderrEof":True,"naturalDrain":True,"forcedTermination":False}
        receipt={"schema":1,"nonce":claim["nonce"],"case":claim["case"],"claimSha256":M["sha"](M["canonical_json"](claim)),"pid":claim["childPid"],"creation":claim["childCreation"],"childTokenIdentitySha256":claim["childTokenIdentitySha256"],"candidateSha256":claim["candidateSha256"],"runtimeSha256":claim["runtimeSha256"],"fixtureBundleSha256":claim["bundleSha256"],"actualMappedModulesSha256":"a"*64,"marker":M["MARKERS"][claim["case"]],"foreignAbiPass":True,"sourceRustTestsExecuted":False,"hardwareAcceptance":False,"driverKind":"unknown","actualHiddenD3dReadback":True}
        raw=M["canonical_json"](receipt)
        self.assertEqual(M["verify_capture"](raw,b"",claim,job)["status"],"CANDIDATE_FOREIGN_RESULT_PENDING_CALLER")
        for key,val in (("rootExitCode",1),("jobTotalProcesses",2),("jobActiveProcesses",1),("stdoutEof",False),("stderrEof",False),("naturalDrain",False),("forcedTermination",True)):
            with self.assertRaises(ValueError):M["verify_capture"](raw,b"",claim,dict(job,**{key:val}))
        for key,val in (("nonce","0"*32),("candidateSha256","0"*64),("marker","wrong"),("childTokenIdentitySha256","0"*64),("hardwareAcceptance",True),("actualHiddenD3dReadback",False)):
            with self.assertRaises(ValueError):M["verify_capture"](M["canonical_json"](dict(receipt,**{key:val})),b"",claim,job)
        with self.assertRaises(ValueError):M["verify_capture"](raw,b"unexpected stderr",claim,job)
        with self.assertRaises(ValueError):M["verify_capture"](raw+b"extra",b"",claim,job)
    def test_direct_imports_no_python_runtime_or_ambient_alias(self):
        system=PureWindowsPath(r"C:\Windows\System32")
        names=["vcruntime140.dll","vcruntime140_1.dll","api-ms-win-core-x.dll"]
        actual={str(system/n).casefold():i+1 for i,n in enumerate(names[:2])}
        policy={p:{"role":"runtime" if p.endswith("_1.dll") else "approved-system-module"} for p in actual}
        M["check_direct_import_paths"](names,actual,policy,system,complete=True)
        ambient=r"c:\python\vcruntime140.dll";bad=dict(actual,**{ambient:3})
        with self.assertRaises(ValueError):M["check_direct_import_paths"](names,bad,dict(policy,**{ambient:{"role":"approved-host-module"}}),system,complete=False)
        missing=dict(actual);missing.pop(next(iter(missing)))
        with self.assertRaises(ValueError):M["check_direct_import_paths"](names,missing,policy,system,complete=True)
    def test_owned_stage_and_data_acl_not_candidate_parent(self):
        root=PureWindowsPath(r"C:\work");candidate=root/"restricted-candidate"/"nsh_platform_windows.dll";case="test-desktop-host-r3.py";cwd=root/"restricted-abi-test-desktop-host-r3"
        M["check_owned_scope"](candidate,cwd,cwd/"profile",cwd/"temp",case)
        for profile,temp in ((root/"profile",cwd/"temp"),(cwd/"profile",candidate.parent)):
            with self.assertRaises(ValueError):M["check_owned_scope"](candidate,cwd,profile,temp,case)
        access={"accessCheckApiSuccess":True,"accessStatus":True,"securityDescriptorSha256":"a"*64,"maximumAllowedMappedAccess":0x1200af}
        M["check_data_access"](access)
        for mask in (0x1200a9,0x1f01ff):
            with self.assertRaises(ValueError):M["check_data_access"](dict(access,maximumAllowedMappedAccess=mask))
    def test_live_scope_linear_resume_no_caller_dict_or_foreign_scope(self):
        claim=self.claim()
        # Source/mock only: register a test object in the private registry, not
        # through public launch. Production mint occurs after actual Win32 checks.
        scope=M["_LiveRestrictedChild"](M["_SCOPE_MINT"])
        foreign=M["_LiveRestrictedChild"](M["_SCOPE_MINT"])
        verify=Mock();resume=Mock(return_value=1)
        row={"mode":"foreign","nonce":claim["nonce"],"pid":claim["childPid"],"creation":claim["childCreation"],
             "childTokenIdentitySha256":claim["childTokenIdentitySha256"],"childEffectiveStateSha256":claim["childEffectiveStateSha256"],
             "candidateIdentitySha256":claim["candidateIdentitySha256"],"runtimeIdentitySha256":claim["runtimeIdentitySha256"],"runtimeSha256":claim["runtimeSha256"],
             "writer":None,"resumed":False,"captureActive":False,"closing":False,"ownerThread":threading.current_thread(),"recheck":verify,"resume":resume}
        M["_LIVE_SCOPES"][scope]=row
        try:
            for x,c in (({"actualChildSuspended":True},claim),(foreign,claim),(None,claim),(scope,dict(claim,nonce="0"*32)),(scope,dict(claim,childPid=999)),(scope,dict(claim,runtimeIdentitySha256="0"*64))):
                with self.assertRaises(ValueError):
                    with M["_capture_lease"](x,c):pass
            verify.assert_not_called();resume.assert_not_called()
            with M["_capture_lease"](scope,claim) as active:
                self.assertIs(active,row);self.assertTrue(row["captureActive"])
            self.assertFalse(row["captureActive"])
            self.assertTrue(row["resumed"]);verify.assert_called_once();resume.assert_called_once()
            with self.assertRaises(ValueError):
                with M["_capture_lease"](scope,claim):pass
            verify.assert_called_once();resume.assert_called_once()
        finally:M["_LIVE_SCOPES"].pop(scope,None)
        with self.assertRaises(ValueError):
                with M["_capture_lease"](scope,claim):pass
        verify.assert_called_once();resume.assert_called_once()
    def test_live_scope_recheck_failure_is_consumed_without_resume(self):
        claim=self.claim();scope=M["_LiveRestrictedChild"](M["_SCOPE_MINT"])
        verify=Mock(side_effect=ValueError("actual process/thread/Job changed"));resume=Mock(return_value=1)
        row={"mode":"foreign","nonce":claim["nonce"],"pid":claim["childPid"],"creation":claim["childCreation"],
             "childTokenIdentitySha256":claim["childTokenIdentitySha256"],"childEffectiveStateSha256":claim["childEffectiveStateSha256"],
             "candidateIdentitySha256":claim["candidateIdentitySha256"],"runtimeIdentitySha256":claim["runtimeIdentitySha256"],"runtimeSha256":claim["runtimeSha256"],
             "writer":None,"resumed":False,"captureActive":False,"closing":False,"ownerThread":threading.current_thread(),"recheck":verify,"resume":resume}
        M["_LIVE_SCOPES"][scope]=row
        try:
            with self.assertRaisesRegex(ValueError,"actual process/thread/Job"):
                with M["_capture_lease"](scope,claim):pass
            self.assertTrue(row["resumed"]);verify.assert_called_once();resume.assert_not_called()
            with self.assertRaises(ValueError):
                with M["_capture_lease"](scope,claim):pass
            verify.assert_called_once();resume.assert_not_called()
        finally:M["_LIVE_SCOPES"].pop(scope,None)
    def test_resume_binds_immutable_claim_before_actual_recheck(self):
        claim=self.claim();raw=M["canonical_json"](claim);scope=M["_LiveRestrictedChild"](M["_SCOPE_MINT"])
        def recheck():claim["candidateSha256"]="0"*64
        resume=Mock(return_value=1)
        row={"mode":"foreign","nonce":claim["nonce"],"pid":claim["childPid"],"creation":claim["childCreation"],
             "childTokenIdentitySha256":claim["childTokenIdentitySha256"],"childEffectiveStateSha256":claim["childEffectiveStateSha256"],
             "candidateIdentitySha256":claim["candidateIdentitySha256"],"runtimeIdentitySha256":claim["runtimeIdentitySha256"],"runtimeSha256":claim["runtimeSha256"],
             "writer":None,"resumed":False,"captureActive":False,"closing":False,"ownerThread":threading.current_thread(),"recheck":recheck,"resume":resume}
        M["_LIVE_SCOPES"][scope]=row
        try:
            with M["_capture_lease"](scope,claim):
                self.assertEqual(row["claimRaw"],raw);self.assertNotEqual(M["canonical_json"](claim),raw)
        finally:M["_LIVE_SCOPES"].pop(scope,None)
    def test_concurrent_close_refused_before_unwind_and_failure_cleanup(self):
        claim=self.claim();scope=M["_LiveRestrictedChild"](M["_SCOPE_MINT"])
        verify=Mock();resume=Mock(return_value=1);cleanup=Mock()
        row={"mode":"foreign","nonce":claim["nonce"],"pid":claim["childPid"],"creation":claim["childCreation"],
             "childTokenIdentitySha256":claim["childTokenIdentitySha256"],"childEffectiveStateSha256":claim["childEffectiveStateSha256"],
             "candidateIdentitySha256":claim["candidateIdentitySha256"],"runtimeIdentitySha256":claim["runtimeIdentitySha256"],"runtimeSha256":claim["runtimeSha256"],
             "writer":None,"resumed":False,"captureActive":False,"closing":False,"ownerThread":threading.current_thread(),"recheck":verify,"resume":resume}
        @contextmanager
        def mocked_owned_inner():
            M["_LIVE_SCOPES"][scope]=row
            try:yield scope
            finally:
                self.assertFalse(row["captureActive"])
                self.assertTrue(row["closing"])
                cleanup();M["_LIVE_SCOPES"].pop(scope,None)
        inner=M["_OwnerBoundContext"](mocked_owned_inner());outer_cleanup=Mock()
        @contextmanager
        def mocked_held_stage():
            with inner as child:
                try:yield child
                finally:outer_cleanup()
        ctx=M["_OwnerBoundContext"](mocked_held_stage())
        self.assertIs(ctx.__enter__(),scope)
        errors=[]
        def foreign_capture():
            try:
                with M["_capture_lease"](scope,claim):errors.append("unexpected capture")
            except ValueError:errors.append("foreign capture refused")
        t=threading.Thread(target=foreign_capture);t.start();t.join(2)
        self.assertFalse(t.is_alive());self.assertEqual(errors,["foreign capture refused"])
        verify.assert_not_called();resume.assert_not_called();cleanup.assert_not_called()
        def foreign_close():
            try:ctx.__exit__(None,None,None);errors.append("unexpected close")
            except ValueError:errors.append("foreign close refused")
        with self.assertRaisesRegex(ValueError,"mock capture failure"):
            with M["_capture_lease"](scope,claim):
                t=threading.Thread(target=foreign_close);t.start();t.join(2)
                self.assertFalse(t.is_alive());self.assertEqual(errors[-1],"foreign close refused")
                with self.assertRaisesRegex(ValueError,"capture lease active"):ctx.__exit__(None,None,None)
                self.assertTrue(row["captureActive"]);self.assertFalse(row["closing"])
                with self.assertRaisesRegex(ValueError,"capture lease active"):inner.__exit__(None,None,None)
                cleanup.assert_not_called();outer_cleanup.assert_not_called();self.assertIn(scope,M["_LIVE_SCOPES"])
                raise ValueError("mock capture failure")
        self.assertFalse(row["captureActive"]);verify.assert_called_once();resume.assert_called_once()
        ctx.__exit__(None,None,None);cleanup.assert_called_once();outer_cleanup.assert_called_once()
        self.assertNotIn(scope,M["_LIVE_SCOPES"])
        with self.assertRaises(ValueError):ctx.__exit__(None,None,None)
        cleanup.assert_called_once()
    def _run_reentrant_close_callbacks(self):
        claim=self.claim();scope=M["_LiveRestrictedChild"](M["_SCOPE_MINT"])
        inner_cleanup=Mock();outer_cleanup=Mock();events=[]
        row={"mode":"foreign","nonce":claim["nonce"],"pid":claim["childPid"],"creation":claim["childCreation"],
             "childTokenIdentitySha256":claim["childTokenIdentitySha256"],"childEffectiveStateSha256":claim["childEffectiveStateSha256"],
             "candidateIdentitySha256":claim["candidateIdentitySha256"],"runtimeIdentitySha256":claim["runtimeIdentitySha256"],"runtimeSha256":claim["runtimeSha256"],
             "writer":None,"resumed":False,"captureActive":False,"closing":False,"ownerThread":threading.current_thread()}
        @contextmanager
        def owned_inner():
            M["_LIVE_SCOPES"][scope]=row
            try:yield scope
            finally:
                self.assertFalse(row["captureActive"]);self.assertTrue(row["closing"])
                inner_cleanup();M["_LIVE_SCOPES"].pop(scope,None)
        inner=M["_OwnerBoundContext"](owned_inner())
        @contextmanager
        def held_stage():
            with inner as c:
                try:yield c
                finally:outer_cleanup()
        outer=M["_OwnerBoundContext"](held_stage())
        def callback(label):
            self.assertTrue(row["captureActive"]);self.assertTrue(row["resumed"])
            for context in (outer,inner):
                with self.assertRaisesRegex(ValueError,"capture lease active"):
                    context.__exit__(None,None,None)
            with self.assertRaises(ValueError):
                with M["_capture_lease"](scope,claim):pass
            self.assertFalse(row["closing"]);inner_cleanup.assert_not_called();outer_cleanup.assert_not_called()
            events.append(label)
        row["recheck"]=lambda:callback("recheck")
        def resume():
            callback("resume");return 1
        row["resume"]=resume
        self.assertIs(outer.__enter__(),scope)
        with M["_capture_lease"](scope,claim):
            self.assertEqual(events,["recheck","resume"]);self.assertTrue(row["captureActive"])
        self.assertFalse(row["captureActive"])
        outer.__exit__(None,None,None)
        inner_cleanup.assert_called_once();outer_cleanup.assert_called_once()
        self.assertNotIn(scope,M["_LIVE_SCOPES"])
    def test_same_owner_reentrant_close_during_recheck_and_resume_bounded(self):
        # A regression of the non-reentrant lock deadlock must fail the test
        # promptly rather than hang the entire source suite.
        result=subprocess.run([sys.executable,"-B",str(Path(__file__).resolve()),"--reentrant-close-probe"],capture_output=True,timeout=5)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(result.stdout.strip(),b"REENTRANT_CLOSE_CALLBACKS_PASS")
    def test_capture_no_external_writer_arguments_and_launcher_mint(self):
        tree=ast.parse((HERE/"windows-0111-restricted-native-candidate.py").read_text(encoding="utf8"))
        capture=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="capture_own_restricted_child")
        self.assertEqual([x.arg for x in capture.args.args],["scope","claim"])
        self.assertEqual([x.arg for x in capture.args.kwonlyargs],["timeout"])
        self.assertEqual(ast.unparse(capture.body[0]),"require_admission()")
        launch=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="launch_suspended")
        text=ast.unparse(launch)
        for token in ("GetProcessId", "GetThreadId","GetProcessIdOfThread","GetThreadTimes","IsProcessInJob","QueryInformationJobObject","actual suspended child token changed","_LiveRestrictedChild(_SCOPE_MINT)"):
            self.assertIn(token,text)
    def test_loader_and_capture_actual_entries_hardblocked(self):
        for method,args,kw in (("child_bootstrap",(None,),{}),("actual_child_loader",(None,None,None,None),{}),("run_one_candidate",(None,)*8,{}),("capture_own_restricted_child",(None,None),{})):
            with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):M[method](*args,**kw)
if __name__=="__main__":
    if sys.argv[1:]==["--reentrant-close-probe"]:
        CandidateSource()._run_reentrant_close_callbacks()
        print("REENTRANT_CLOSE_CALLBACKS_PASS")
    else:unittest.main()
