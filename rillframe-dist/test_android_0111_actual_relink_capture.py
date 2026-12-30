import contextlib,copy,io,json,os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch,Mock
import android_0111_actual_relink_capture as C
import android_0111_root_link_witness as W
import android_0111_link_observer as L
import android_0111_material_observation as M
from android_0111_root_driver_pins import SDK,TOOLCHAIN,DRIVERS,PINS
from android_0111_lld_dependency_capture import plan_with_depfile
from android_0111_root_link_witness import pack,sha
T="aarch64-linux-android";A="/runner/audit";S="/runner/source";OUT=S+"/target/"+T+"/release/deps/libnsh.so";MAP=A+"/"+T+".map";DRIVER=SDK+"/"+DRIVERS[T]["name"];CLANG=SDK+"/"+TOOLCHAIN[0]["name"];LLD=SDK+"/"+TOOLCHAIN[1]["name"]
def complete_receipt_fixture():
    # Synthetic structural replay ONLY; does not claim actual execution.
    dep=A+"/"+T+".inputs.d";argv=["--no-default-config","-o",OUT,"-Wl,-Map,"+MAP,"-Wl,--dependency-file="+dep];_,planrow=plan_with_depfile(argv,argv,S,A,T,OUT,MAP)
    h=sha(b"binary");direct={"target":T,"argvSha256":planrow["basePlan"]["originalArgvSha256"],"argumentCount":len(argv),"driver":PINS[T],"linkedOutput":{"identity":"workspace/target/libnsh.so","bytes":6,"sha256":h},"rootObjects":[{"pathTokenSha256":"1"*64},{"pathTokenSha256":"2"*64}]}
    pf={"utilities":{role:{"pathTokenSha256":sha(path.encode()),"resolvedPathTokenSha256":sha(path.encode())} for role,path in C.UTILITIES.items()}};pfsha=sha(pack(pf));tok=sha(b"/sdk/libc.so");known=[tok]
    trace={"tracerCommandSha256":"3"*64,"tracerExit":0,"returnedExit":0,"groupAbsent":True,"driverOutput":{"status":"BOUNDED_HASH_ONLY","stdoutBytes":0,"stderrBytes":0,"stdoutSha256":sha(b""),"stderrSha256":sha(b"")},"status":"OBSERVED","trace":{"rootPid":11,"lineage":[{"pid":11,"parent":None,"bytes":24,"sha256":"4"*64},{"pid":12,"parent":11,"bytes":30,"sha256":"5"*64}],"successfulExecs":[{"pid":11,"pathTokenSha256":PINS[T]["pathTokenSha256"],"role":"driver"},{"pid":11,"pathTokenSha256":sha(CLANG.encode()),"role":"clang"},{"pid":12,"pathTokenSha256":sha(LLD.encode()),"role":"lld"}],"openedPathCount":1,"openedPathTokens":known,"openedPathInventorySha256":sha(pack(known)),"scope":"OWNED_ACTUAL_EXEC_AND_OPEN_PATH_OBSERVATION_NOT_LINKED_CLOSURE"}}
    inv={"inputs":[{"identity":"android-ndk/libc.so","pathTokenSha256":tok,"bytes":100,"sha256":"6"*64}],"scriptEdgeTokens":{},"scope":"FIRST_OBSERVED_DEPFILE_INPUTS_HELD_NOT_PRE_FIRST_OR_LINKED_CLOSURE","linkedClosureApproved":False,"rightsApproved":False,"releaseAuthorized":False}
    row={"schema":1,"scope":"ACTUAL_ANDROID_FIRST_ROOT_RELINK_OBSERVATION_NOT_RELEASE","target":T,"preflightSha256":pfsha,"rootWitnessSha256":sha(pack(direct)),"originalOutput":direct["linkedOutput"],"plan":planrow,"firstTrace":trace,"rightsApproved":False,"linkedClosureApproved":False,"releaseAuthorized":False,"actualRelink":"BYTE_MATCH_CANDIDATE","status":"OBSERVED_NOT_INDEPENDENT_REVIEW","effectiveProbes":{"firstSha256":"1"*64,"secondSha256":"2"*64,"firstEffectiveArgvSha256":"3"*64,"secondEffectiveArgvSha256":"4"*64,"environmentSha256":"5"*64},"firstDependencySha256":"7"*64,"dependencyCount":1,"heldDependencyInventory":inv,"newlyDiscoveredAfterFirstPathTokens":[],"firstDepfileObservedOpenPathTokens":known,"librarySelectionCandidates":[{"argumentIndex":1,"name":"c","state":"dynamic","pathTokenSha256":tok}],"preFirstDependencyHoldComplete":True,"firstMapDependencyMatchedPathTokens":known,"secondMapDependencyMatchedPathTokens":known,"secondTrace":copy.deepcopy(trace),"secondExit":0,"secondDepfileObservedOpenPathTokens":known,"dependencyComparison":{"firstDependencySha256":"7"*64,"secondDependencySha256":"8"*64,"heldInventorySha256":sha(pack(inv)),"inputCount":1,"scope":"DEPFILE_EQUAL_SET_CANDIDATE_NOT_ACTUAL_RELINK_OR_RIGHTS","releaseAuthorized":False},"mapComparison":{"observedMapInputsSha256":"9"*64,"observedFileCount":1,"observedOccurrences":2,"observedBytes":100,"unresolvedRootTokens":[],"linkedClosureApproved":False},"secondOutput":{"bytes":6,"sha256":h},"secondMapSha256":"0"*64,"secondObservedDependencySha256":"8"*64}
    row["secondTrace"]["tracerCommandSha256"]="c"*64
    receipt={"rootCodegenWitnessSha256":row["rootWitnessSha256"],"linkedOutput":"target/libnsh.so","linkedBytes":6,"linkedSha256":h}
    return row,receipt,direct,pf,pfsha

class Tests(unittest.TestCase):
    def test_exact_ndk_publisher_version_forms_and_unknown_rejected(self):
        for name,raw in C.lld_version_forms().items():
            with self.subTest(name=name):
                self.assertEqual(C.lld_version_candidate(raw),name)
                self.assertNotIn("/mnt",name);self.assertNotIn("https://",name)
        actual_shape=C.lld_version_forms()["LLD 21.0.0 (NDK_R30_PUBLISHER_BUILD)"]
        for raw in (actual_shape.replace(b"21.0.0",b"21.0.1"),actual_shape.replace(C.LLD_REVISION.encode(),b"0"*40),actual_shape.replace(b"/mnt/disks",b"/private"),actual_shape+b"extra\n",actual_shape.rstrip(),actual_shape.replace(b"compatible",b"other"),b"LLD unknown\n"):
            with self.subTest(raw_digest=sha(raw)),self.assertRaisesRegex(ValueError,"RELINK_LLD_VERSION_GRAMMAR"):C.lld_version_candidate(raw)
        diagnostic=C.lld_version_diagnostic(actual_shape.replace(b"/mnt/disks",b"/SECRET"))
        self.assertFalse(diagnostic["expectedPublisherSource"]);self.assertTrue(diagnostic["expectedRevision"]);self.assertNotIn("SECRET",str(diagnostic))
    def test_preflight_unknown_version_finite_and_no_receipt(self):
        unknown=b"LLD 21.0.0 (/SECRET unexpected) (compatible with GNU linkers)\n"
        help_text=b"  --dependency-file=<file>\n                          Write a dependency file\n"
        with tempfile.TemporaryDirectory() as td:
            runner=Path(td).resolve();output=io.StringIO();tools={"lld":(LLD,Mock()),"tracer":("/usr/bin/strace",Mock())}
            with patch.object(C,"gate",return_value=runner),patch.object(C,"tool_holds",return_value=({},tools)),patch.object(C,"check_tools"),patch.object(C,"bounded_run",side_effect=[(0,help_text,b""),(0,unknown,b""),(0,b"strace -- version 6.8\n",b"")]) as run,contextlib.redirect_stdout(output):
                with self.assertRaisesRegex(ValueError,"RELINK_LLD_VERSION_GRAMMAR"):C.preflight({})
            self.assertEqual(run.call_count,3)
            prefix="ANDROID_RELINK_LLD_VERSION_NONPASS ";line=output.getvalue().strip()
            self.assertTrue(line.startswith(prefix));self.assertNotIn("SECRET",line)
            self.assertEqual(json.loads(line[len(prefix):]),C.lld_version_diagnostic(unknown))
            self.assertFalse((runner/"nsh-0111-android-relink-preflight.json").exists())
    def test_preflight_version_shape_digest_bound_in_reader(self):
        def pin(role,p):
            return {"name":Path(p).name,"bytes":1,"sha256":"a"*64,"pathTokenSha256":"b"*64,"resolvedPathTokenSha256":"c"*64}
        env={"GITHUB_SHA":"a"*40,"EXPECTED_TREE":"b"*40,"GITHUB_RUN_ID":"123"}
        name="LLD 21.0.0 (NDK_R30_PUBLISHER_BUILD)"
        row={"schema":1,"scope":"ACTUAL_HELD_NDK_LLD_HELP_AND_TRACE_TOOL_PREFLIGHT_NOT_LINK","recipe":env["GITHUB_SHA"],"tree":env["EXPECTED_TREE"],"run":"123","attempt":"1","utilities":dict({role:pin(role,p) for role,p in C.UTILITIES.items()},**C.wrapper_utility_pins()),"toolchain":TOOLCHAIN,"help":{"helpSha256":"a"*64,"status":"HELP_FEATURE_OBSERVED_NOT_ACTUAL_LINK"},"lldVersion":name,"versionBytes":len(C.lld_version_forms()[name]),"versionSha256":sha(C.lld_version_forms()[name]),"tracerVersionSha256":"b"*64,"productLinkerInvoked":False,"releaseAuthorized":False}
        with tempfile.TemporaryDirectory() as td:
            runner=Path(td).resolve();p=runner/"nsh-0111-android-relink-preflight.json";p.write_bytes(pack(row))
            with patch.object(C,"gate",return_value=runner),patch.object(C,"validate_driver_pin"):
                self.assertEqual(C.read_preflight(env)[0],row)
                row["versionBytes"]+=1;p.write_bytes(pack(row))
                with self.assertRaisesRegex(ValueError,"RELINK_PREFLIGHT_PINS"):C.read_preflight(env)
                row["versionBytes"]-=1
                row["lldVersion"]="LLD 21.0.0 (NDK_R30_OFFICIAL_REPOSITORY)";p.write_bytes(pack(row))
                with self.assertRaisesRegex(ValueError,"RELINK_PREFLIGHT_PINS"):C.read_preflight(env)
    def test_preflight_unknown_help_logs_only_finite_shape_and_stops(self):
        secret=b"SECRET_UNKNOWN_NDK_OUTPUT\n"
        with tempfile.TemporaryDirectory() as td:
            runner=Path(td).resolve();output=io.StringIO()
            with patch.object(C,"gate",return_value=runner),patch.object(C,"tool_holds",return_value=({},{"lld":(LLD,Mock())})),patch.object(C,"bounded_run",return_value=(0,secret,b"")) as run,contextlib.redirect_stdout(output):
                with self.assertRaisesRegex(ValueError,"DEPFILE_HELP_UNPROVEN"):C.preflight({})
            self.assertEqual(run.call_count,1)
            marker=output.getvalue().strip();prefix="ANDROID_RELINK_LLD_HELP_NONPASS "
            self.assertTrue(marker.startswith(prefix));self.assertNotIn("SECRET",marker)
            self.assertEqual(json.loads(marker[len(prefix):]),{"helpSha256":sha(secret),"helpBytes":len(secret),"optionSubstringCount":0,"exactSingleLineCount":0,"exactWrappedCount":0})
            self.assertFalse((runner/"nsh-0111-android-relink-preflight.json").exists())
    def test_root_only_flags_default_unchanged(self):
        args=["--crate-name","nsh","--crate-type","cdylib","--target",T];base=L.observed_arguments("android","nsh-platform-android",args,Path(MAP));self.assertEqual(len(base),len(args)+4)
        new=L.observed_arguments("android","nsh-platform-android",args,Path(MAP),True);self.assertEqual(new[:len(base)],base);self.assertIn("link-arg=--no-default-config",new);self.assertTrue(any("--dependency-file=" in x for x in new))
        with self.assertRaises(RuntimeError):L.observed_arguments("android","nsh-platform-android",args+["-C","link-arg=--config=bad-default-config"],Path(MAP),True)
    def test_effective_three_slot_pair(self):
        d=A+"/"+T+".inputs.d";n=A+"/"+T+".relink.inputs.d";f=[LLD,"-o",OUT,"-Map",MAP,"--dependency-file="+d,"-lc"]
        s=list(f);s[2]=A+"/"+T+".relink.so";s[4]=A+"/"+T+".relink.map";s[5]="--dependency-file="+n
        fmt=lambda x:(" "+" ".join(json.dumps(y) for y in x)+"\n").encode()
        self.assertEqual(C.effective_dep_pair(fmt(f),fmt(s),LLD,OUT,MAP,A,T),(f,s))
        s[-1]="-lm"
        with self.assertRaisesRegex(ValueError,"DRIFT"):C.effective_dep_pair(fmt(f),fmt(s),LLD,OUT,MAP,A,T)
    def test_owned_exec_access_synthetic(self):
        lib="/sdk/libc.so";r={11:(f'execve("{DRIVER}", [], 0x0) = 0\nexecve("/usr/bin/bash", [], 0x0) = 0\nclone(0) = 12\nclone(0) = 13\n+++ exited with 0 +++\n').encode(),12:b'execve("/usr/bin/dirname", [], 0x0) = 0\n+++ exited with 0 +++\n',13:(f'execve("{CLANG}", [], 0x0) = 0\nclone(0) = 14\n+++ exited with 0 +++\n').encode(),14:(f'execve("{LLD}", [], 0x0) = 0\nopenat(AT_FDCWD, "{lib}", O_RDONLY) = 3<{lib}>\nclone(0) = 15\n+++ exited with 0 +++\n').encode(),15:b"+++ exited with 0 +++\n"}
        allowed={DRIVER:"driver",CLANG:"clang",LLD:"lld","/usr/bin/bash":"shell","/usr/bin/dirname":"dirname"};opened,rec=C.access_inventory(r,allowed,DRIVER,{LLD});self.assertEqual(opened,{lib});self.assertEqual(rec["openedPathCount"],1);self.assertTrue(rec["wrapperLineage"]["allTraceFilesExitZero"])
        for mutation in (r[14].replace(b"3</sdk/libc.so>",b"3"),r[14].replace(LLD.encode(),b"/foreign/ld"),r[14].replace(b"+++ exited with 0",b"+++ exited with 1")):
            with self.subTest(mutation=mutation[:40]),self.assertRaises(ValueError):C.access_inventory(r|{14:mutation},allowed,DRIVER,{LLD})
        with self.assertRaises(ValueError):C.access_inventory({11:r[11]},allowed,DRIVER,{LLD})
        writeonly=r[14].replace(b"O_RDONLY",b"O_WRONLY");opened,_=C.access_inventory(r|{14:writeonly},allowed,DRIVER,{LLD});self.assertEqual(opened,set())
        # Exact actual wrapper chain only: swapped fork order, extra shell,
        # no-exec sibling outside LLD, or wrong parent all fail closed.
        for bad in (r|{11:r[11].replace(b"clone(0) = 12\nclone(0) = 13",b"clone(0) = 13\nclone(0) = 12")},
                    r|{15:b'execve("/usr/bin/bash", [], 0x0) = 0\n+++ exited with 0 +++\n'},
                    r|{11:r[11].replace(b"+++ exited",b"clone(0) = 16\n+++ exited"),16:b"+++ exited with 0 +++\n"},
                    r|{12:r[12].replace(b"+++ exited",b"clone(0) = 16\n+++ exited"),16:b"+++ exited with 0 +++\n"}):
            with self.assertRaises(ValueError):C.access_inventory(bad,allowed,DRIVER,{LLD})
    def test_witness_callback_inside_same_stack(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);driver=root/"clang";driver.write_bytes(b"x");source=root/"source";source.mkdir();audit=root/"audit";audit.mkdir();out=source/"out";out.mkdir();m=audit/"map";product=out/"libnsh.so"
            events=[];driverhold=Mock(path=driver.resolve(),size=1,digest=sha(b"x"));linked=Mock(path=product,size=10,digest=sha(b"product"));obj=Mock(path=out/"nsh.abc.rcgu.o",size=5,digest=sha(b"obj"));r=Mock();r.before.side_effect=lambda *a:events.append("before");r.run_first.side_effect=lambda *a:events.append("first") or 0;r.after.side_effect=lambda *a:events.append("after")
            with patch.object(W,"Held",side_effect=[driverhold,linked]),patch.object(W,"binding",return_value=([obj],[],product)),patch.object(W,"map_binding",return_value={"bytes":1,"sha256":sha(b"m")}):
                rc,receipt=W.witness(["fixture"],source,out,audit,T,m,driver,W.actual_driver_pin(driver,driverhold),lambda argv:events.append("legacy") or 1,relink=r)
            self.assertEqual(rc,0);self.assertEqual(events,["before","first","after"]);self.assertEqual(receipt["relinkStatus"],"NOT_RUN");self.assertEqual(r.after.call_args.args[1],linked);self.assertFalse(receipt["releaseAuthorized"])
    def test_semantic_port_linux_callback_and_android_default_remain_separate(self):
        try:import linux_0111_actual_link_trace as linux
        except ModuleNotFoundError:self.skipTest("combined Linux source not present in sparse Android checkout")
        # Existing Linux workflow never checks out Android relink helpers. The
        # Android workflow's source-only test may import this module from a
        # combined source checkout; actual Linux callbacks here are mocked.
        for target,linux_enabled in (("x86_64-unknown-linux-gnu",True),(T,False)):
            with self.subTest(target=target),tempfile.TemporaryDirectory() as td:
                runner=Path(td).resolve();audit=runner/"audit";audit.mkdir();source=runner/"source";source.mkdir();proxy=audit/"proxy";proxy.write_bytes(b"fixture");driver=runner/"driver";driver.write_bytes(b"fixture");outdir=source/"out";outdir.mkdir();mapfile=audit/"map"
                env={"RUNNER_TEMP":str(runner),"NSH_WITNESS_TARGET":target,"NSH_WITNESS_SOURCE":str(source),"NSH_WITNESS_OUTDIR":str(outdir),"NSH_WITNESS_AUDIT":str(audit),"NSH_WITNESS_MAP":str(mapfile),"NSH_WITNESS_DRIVER":str(driver),"NSH_WITNESS_PROXY":str(proxy)}
                if linux_enabled:env["NSH_LINUX_EFFECTIVE_AUDIT"]="1"
                direct={"linkedOutput":{"bytes":6,"sha256":sha(b"root")},"rootExit":0};calls=[]
                def fake_witness(*args,**kw):
                    self.assertEqual(kw,{});calls.append(args)
                    if linux_enabled:self.assertEqual(args[-1]([str(driver),"fixture"]),0)
                    return 0,direct
                with patch.dict(os.environ,env,clear=True),patch.object(W.sys,"argv",[str(proxy),"fixture"]),patch.object(W,"hosted"),patch.object(W,"expected_driver_pin",return_value={}),patch.object(W,"witness",side_effect=fake_witness),patch.object(linux,"run_actual",return_value={"tracerExit":0}) as actual,patch.object(linux,"validate_effective") as validate,patch.object(C,"RootCapture",side_effect=AssertionError("unexpected Android relink activation")):
                    self.assertEqual(W.main(),0);self.assertEqual(actual.call_count,int(linux_enabled));self.assertEqual(validate.call_count,int(linux_enabled));self.assertEqual(len(calls),1)
                    self.assertEqual(json.loads((audit/(target+".root-link.json")).read_bytes()),direct)
                    if linux_enabled:self.assertEqual(json.loads((audit/(target+".effective-linker.json")).read_bytes()),{"tracerExit":0,"rootWitnessSha256":sha(pack(direct)),"linkedOutput":direct["linkedOutput"]})
    def test_material_nonpass_sidecar_and_digest(self):
        row,receipt,direct,pf,pfsha=complete_receipt_fixture();row={k:v for k,v in row.items() if k in C.BASE_FIELDS};row["status"]="NONPASS";row["actualRelink"]="NOT_RUN";row["reason"]="UNKNOWN"
        raw=pack(row)
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);maps=root/"maps";maps.mkdir();out=root/"evidence";out.mkdir();p=maps/(T+".relink-observation.json");p.write_bytes(raw);receipt["relinkObservationSha256"]=sha(raw)
            res=M.verify_relink_observation(receipt,T,maps,out,direct,pf,pfsha);self.assertEqual(res["status"],"NONPASS");self.assertEqual((out/p.name).read_bytes(),raw)
            row["releaseAuthorized"]=True;p.write_bytes(pack(row));receipt["relinkObservationSha256"]=sha(pack(row))
            with self.assertRaises(ValueError):M.verify_relink_observation(receipt,T,maps,out,direct,pf,pfsha)
    def test_resealed_minimal_byte_match_rejected(self):
        row,receipt,direct,pf,pfsha=complete_receipt_fixture()
        # Former gate accepted a resealed small claim with no full proof.
        minimal={k:row[k] for k in ("scope","target","rootWitnessSha256","originalOutput","rightsApproved","linkedClosureApproved","releaseAuthorized","actualRelink","status","preFirstDependencyHoldComplete","secondOutput")};raw=pack(minimal)
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);maps=root/"maps";maps.mkdir();out=root/"evidence";out.mkdir();(maps/(T+".relink-observation.json")).write_bytes(raw);receipt["relinkObservationSha256"]=sha(raw)
            with self.assertRaises(ValueError):M.verify_relink_observation(receipt,T,maps,out,direct,pf,pfsha)
    def test_exact_alias_and_nonmaterial_entropy_reader(self):
        row,receipt,direct,pf,pfsha=complete_receipt_fixture();a,b=next(iter(C.ndk_alias_pairs(T,"direct-input").items()))
        row["effectiveProbes"]["effectiveAliasBindings"]=[C.alias_binding(a,b,"direct-input")]
        ent={"device":"URANDOM_CHAR_1_9","deviceIdentitySha256":"a"*64,"cwdTokenSha256":"b"*64,"count":1,"events":[{"pid":11,"ordinal":2,"fd":3,"rowSha256":"c"*64,"rowBytes":117}],"linkedMaterial":False,"determinismProven":False}
        for k in ("firstTrace","secondTrace"):row[k]["trace"]["entropyDeviceObservation"]=copy.deepcopy(ent)
        self.assertEqual(C.validate_relink_observation(pack(row),receipt,direct,pf,pfsha,T)["actualRelink"],"BYTE_MATCH_CANDIDATE")
        for mutation in (lambda r:r["effectiveProbes"]["effectiveAliasBindings"][0].update(canonicalPathTokenSha256="f"*64),
                         lambda r:r["firstTrace"]["trace"]["entropyDeviceObservation"].update(linkedMaterial=True),
                         lambda r:r["secondTrace"]["trace"]["entropyDeviceObservation"].update(determinismProven=True),
                         lambda r:r["firstTrace"]["trace"]["entropyDeviceObservation"].update(device="OTHER"),
                         lambda r:r["firstTrace"]["trace"]["entropyDeviceObservation"]["events"][0].update(pid=99),
                         lambda r:r["firstTrace"]["trace"]["entropyDeviceObservation"].update(count=2),
                         lambda r:r["firstTrace"]["trace"]["entropyDeviceObservation"]["events"][0].update(fd=0)):
            bad=copy.deepcopy(row);mutation(bad)
            with self.assertRaises(ValueError):C.validate_relink_observation(pack(bad),receipt,direct,pf,pfsha,T)
    def test_reader_exact_wrapper_roles_and_forks_reseal_negatives(self):
        row,receipt,direct,pf,pfsha=complete_receipt_fixture()
        actual_pf=copy.deepcopy(pf);actual_pf["utilities"].update(C.wrapper_utility_pins());apsha=sha(pack(actual_pf));row["preflightSha256"]=apsha
        root=11;tokens={"driver":PINS[T]["pathTokenSha256"],"shell":C.wrapper_utility_pins()["shell"]["resolvedPathTokenSha256"],"dirname":C.wrapper_utility_pins()["dirname"]["pathTokenSha256"],"clang":sha(CLANG.encode()),"lld":sha(LLD.encode())}
        lineage=[{"pid":p,"parent":parent,"bytes":22,"sha256":"f"*64} for p,parent in ((11,None),(12,11),(13,11),(14,13),(15,14))]
        execs=[{"pid":p,"ordinal":o,"role":role,"pathTokenSha256":tokens[role]} for p,o,role in ((11,0,"driver"),(11,3,"shell"),(12,0,"dirname"),(13,0,"clang"),(14,0,"lld"))]
        forks=[{"parentPid":p,"childPid":q,"ordinal":o} for p,q,o in ((11,12,5),(11,13,8),(13,14,6),(14,15,9))]
        marker=C.wrapper_exec_topology(root,lineage,execs,forks,tokens["driver"])
        for key in ("firstTrace","secondTrace"):row[key]["trace"].update(lineage=lineage,successfulExecs=execs,wrapperLineage=marker)
        self.assertEqual(C.validate_relink_observation(pack(row),receipt,direct,actual_pf,apsha,T)["actualRelink"],"BYTE_MATCH_CANDIDATE")
        for mutation in (lambda x:x.pop("wrapperLineage"),lambda x:x["wrapperLineage"].update(allTraceFilesExitZero=False),lambda x:x["wrapperLineage"].update(allTraceFilesExitZero=1),lambda x:x["wrapperLineage"].update(implicitEnvExplicitExec=0),lambda x:x["wrapperLineage"]["forkEdges"][0].update(ordinal=9),lambda x:x["successfulExecs"][1].update(role="env"),lambda x:x["lineage"][4].update(parent=11),lambda x:x["successfulExecs"][2].update(pathTokenSha256="0"*64)):
            bad=copy.deepcopy(row);mutation(bad["firstTrace"]["trace"])
            with self.assertRaises(ValueError):C.validate_relink_observation(pack(bad),receipt,direct,actual_pf,apsha,T)
    def test_complete_candidate_and_tamper(self):
        row,receipt,direct,pf,pfsha=complete_receipt_fixture();self.assertEqual(C.validate_relink_observation(pack(row),receipt,direct,pf,pfsha,T)["actualRelink"],"BYTE_MATCH_CANDIDATE")
        for f in ("preflightSha256","plan","firstTrace","secondTrace","secondExit","heldDependencyInventory","dependencyComparison","mapComparison","firstDepfileObservedOpenPathTokens","secondDepfileObservedOpenPathTokens"):
            bad=copy.deepcopy(row);bad.pop(f)
            with self.subTest(f=f),self.assertRaises(ValueError):C.validate_relink_observation(pack(bad),receipt,direct,pf,pfsha,T)
        for field,mut in (("firstTrace",lambda x:x.update(tracerExit=1)),("secondTrace",lambda x:x.update(groupAbsent=False)),("firstTrace",lambda x:x["trace"].update(openedPathTokens=[])),("dependencyComparison",lambda x:x.update(heldInventorySha256="f"*64)),("plan",lambda x:x.update(dependencyArgIndex=2))):
            bad=copy.deepcopy(row);mut(bad[field])
            with self.subTest(field=field),self.assertRaises(ValueError):C.validate_relink_observation(pack(bad),receipt,direct,pf,pfsha,T)
        bad=copy.deepcopy(row);bad["actualRelink"]="BYTE_MATCH_AFTER_FIRST_DISCOVERY_CANDIDATE"
        with self.assertRaises(ValueError):C.validate_relink_observation(pack(bad),receipt,direct,pf,pfsha,T)
        bad["newlyDiscoveredAfterFirstPathTokens"]=bad["firstDepfileObservedOpenPathTokens"];bad["preFirstDependencyHoldComplete"]=False;self.assertEqual(C.validate_relink_observation(pack(bad),receipt,direct,pf,pfsha,T)["actualRelink"],"BYTE_MATCH_AFTER_FIRST_DISCOVERY_CANDIDATE")
        with self.assertRaises(ValueError):C.validate_relink_observation(pack(row).replace(b'"schema":1',b'"schema":1,"schema":1'),receipt,direct,pf,pfsha,T)
    def mock_after(self,*,discovered=False,first_nonpass=False,second_nonpass=False,missing_access=False,output_mismatch=False):
        # Simulated owned callbacks: no actual compiler/linker/trace process.
        with tempfile.TemporaryDirectory() as td:
            a=Path(td);c=C.RootCapture.__new__(C.RootCapture);c.audit=a;c.scratch=a;c.target=T;c.preflight_sha="a"*64;c.plan={"scope":"fixture"};c.stack=contextlib.ExitStack();c.output=a/"first.so";c.mapfile=a/"first.map";c.first_dep=a/"first.d";c.second_output=a/"second.so";c.second_map=a/"second.map";c.second_dep=a/"second.d";c.driver=DRIVER;c.relink=["fixture"]
            c.first_trace={"status":"NONPASS" if first_nonpass else "OBSERVED"};c.status={"status":"NONPASS","reason":"EFFECTIVE_PREFLIGHT"} if first_nonpass else {"status":"NOT_RUN"};c.first_effective=[LLD,"-lc"];c.controlled={};c.allowed={};c.lld={LLD};c.tools={"tracer":("fixture",None)};c.roots=[];c.recheck=Mock();c.hold=Mock()
            deps=[Path("/sdk/libc.so")];c.preheld={} if discovered else {str(deps[0]):Mock()};c.first_access=set() if missing_access else {str(deps[0])}
            fm=Mock(digest=sha(b"first map"),size=9);fm.read.return_value=b"first map";fd=Mock(digest=sha(b"first dep"),size=9);fd.read.return_value=b"first dep"
            sm=Mock(digest=sha(b"second map"),size=10);sm.read.return_value=b"second map";sd=Mock(digest=sha(b"second dep"),size=10);sd.read.return_value=b"second dep";so=Mock(digest=sha(b"different" if output_mismatch else b"binary"),size=6)
            linked=Mock(digest=sha(b"binary"),size=6);receipt={"linkedOutput":{"identity":"workspace/first.so","sha256":linked.digest,"bytes":6},"map":{"sha256":fm.digest,"bytes":9},"rootObjects":[{"pathTokenSha256":"1"*64}]}
            trace=(0,None,{"status":"NONPASS"}) if second_nonpass else (0,{str(deps[0])},{"status":"OBSERVED"})
            with patch.object(C,"Held",side_effect=[fm,fd,sm,sd,so]),patch.object(C,"parse_depfile",return_value=deps),patch.object(C,"held_dependency_inventory",return_value={"scope":"fixture"}),patch.object(C,"library_candidates",return_value=[{"name":"c"}]),patch.object(C,"trace_run",return_value=trace) as second,patch.object(C,"compare_depfiles",return_value={"scope":"fixture"}),patch.object(C,"map_dependency_tokens",return_value=["4"*64]),patch.object(M,"map_observations",return_value={"fixture":True}),patch("android_0111_relink_witness_plan.compare_observed_maps",return_value={"fixture":True}):
                c.after(receipt,linked);row=json.loads((a/(T+".relink-observation.json")).read_bytes());return row,second.call_count
    def test_mock_after_first_control_paths(self):
        for opts,status,calls in (({},"BYTE_MATCH_CANDIDATE",1),({"discovered":True},"BYTE_MATCH_AFTER_FIRST_DISCOVERY_CANDIDATE",1),({"first_nonpass":True},"NOT_RUN",0),({"missing_access":True},"NOT_RUN",0),({"second_nonpass":True},"EXECUTED_NONPASS",1),({"output_mismatch":True},"EXECUTED_NONPASS",1)):
            with self.subTest(opts=opts):
                row,n=self.mock_after(**opts);self.assertEqual(row["actualRelink"],status);self.assertEqual(n,calls);self.assertFalse(row["releaseAuthorized"]);self.assertFalse(row["rightsApproved"])
                if opts.get("discovered"):self.assertFalse(row["preFirstDependencyHoldComplete"]);self.assertEqual(len(row["newlyDiscoveredAfterFirstPathTokens"]),1)
    def test_bounded_driver_output_never_writes_excess(self):
        a,b=io.BytesIO(),io.BytesIO();cap=C.BoundedDriverOutput(a,b,5);cap.write("stdout",b"abc")
        with self.assertRaisesRegex(ValueError,"OUTPUT_CAP"):cap.write("stderr",b"defgh")
        self.assertEqual(a.getvalue(),b"abc");self.assertEqual(b.getvalue(),b"de");self.assertEqual(cap.receipt(),{"status":"OUTPUT_CAP_EXCEEDED","stdoutBytes":3,"stderrBytes":2,"observedMinimumBytes":8,"stdoutPrefixSha256":sha(b"abc"),"stderrPrefixSha256":sha(b"de")})
    def test_trace_driver_nonzero_preserved_without_raw_stdout_stderr(self):
        class FakeSelector:
            def __init__(self):self.map={}
            def __enter__(self):return self
            def __exit__(self,*a):pass
            def register(self,pipe,mask,role):self.map[pipe.fileno()]=Mock(fileobj=pipe,data=role)
            def get_map(self):return self.map
            def select(self,timeout):return [(x,1) for x in list(self.map.values())]
            def unregister(self,pipe):self.map.pop(pipe.fileno())
        q=Mock();q.pid=1000;q.stdout=Mock();q.stdout.fileno.return_value=41;q.stderr=Mock();q.stderr.fileno.return_value=42;q.poll.return_value=7;q.wait.return_value=7;q.returncode=7;q.__enter__=Mock(return_value=q);q.__exit__=Mock(return_value=False)
        chunks={41:[b"private stdout",b""],42:[b"private stderr",b""]};log=io.StringIO()
        with tempfile.TemporaryDirectory() as td,patch.object(C,"EntropyHold"),patch.object(C.subprocess,"Popen",return_value=q) as pop,patch.object(C.selectors,"DefaultSelector",FakeSelector),patch.object(C.os,"getpgid",return_value=1000,create=True),patch.object(C.os,"killpg",side_effect=ProcessLookupError,create=True),patch.object(C.os,"read",side_effect=lambda fd,n:chunks[fd].pop(0)),contextlib.redirect_stderr(log):
            rc,paths,row=C.trace_run([DRIVER],{},Path(td)/"capture","/usr/bin/strace",{},DRIVER,{LLD});self.assertEqual(rc,7);self.assertIsNone(paths);self.assertEqual(row["tracerExit"],7);self.assertEqual(row["returnedExit"],7);self.assertEqual(row["driverOutput"]["stdoutSha256"],sha(b"private stdout"));self.assertEqual(row["driverOutput"]["stderrSha256"],sha(b"private stderr"));self.assertNotIn("private stdout",log.getvalue());self.assertNotIn("private stderr",log.getvalue());self.assertEqual(pop.call_args.kwargs["stdout"],C.subprocess.PIPE);self.assertEqual(pop.call_args.kwargs["stderr"],C.subprocess.PIPE)
    def test_compiler_output_exact_manifest_and_map_candidate(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);src=root/"source";src.mkdir();cargo=root/"cargo";cargo.mkdir();maps=root/"maps";maps.mkdir();manifest=src/"Cargo.toml";manifest.write_bytes(b"manifest");out=src/"target"/T/"release"/"deps";out.mkdir(parents=True);binary=out/"libfoo-0123456789abcdef.rlib";binary.write_bytes(b"rlib")
            args=["--crate-name","foo","--crate-type","rlib","--target",T,"--out-dir",str(out),"-C","extra-filename=-0123456789abcdef"]
            L.capture_package_output(args,src,maps,{"CARGO_PKG_NAME":"foo","CARGO_PKG_VERSION":"1.0.0","CARGO_MANIFEST_DIR":str(src),"CARGO_HOME":str(cargo)})
            linked={"files":[{"identity":"workspace/"+binary.relative_to(src).as_posix(),"sha256":sha(b"rlib"),"bytes":4}]};meta={"packages":[{"name":"foo","version":"1.0.0","manifest_path":str(manifest),"id":"public-fixture"}]};graph=[{"package":"foo","version":"1.0.0","sourceStatus":"PINNED_WORKSPACE_SOURCE"}]
            r=M.correlate_compiler_outputs(maps,T,meta,graph,linked,src,cargo);self.assertEqual(len(r["matched"]),1);self.assertEqual(r["matched"][0]["packageIdSha256"],sha(b"public-fixture"));linked["files"][0]["sha256"]="0"*64;self.assertEqual(M.correlate_compiler_outputs(maps,T,meta,graph,linked,src,cargo)["matched"],[])
if __name__=="__main__":unittest.main()
