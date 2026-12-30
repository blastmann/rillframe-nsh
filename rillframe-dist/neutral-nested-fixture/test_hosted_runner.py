import unittest,io,json,tempfile,subprocess
from pathlib import Path
from contextlib import redirect_stdout
from unittest.mock import patch,Mock,MagicMock
from run_hosted_fixture import (oracle,validate_ports,empty_ports,EXPECTED,OwnerError,
 failure_code,bounded_log,port_summary,receipt,Stage,main,final_drain,
 adb_environment,adb_server_args,probe_transport,legacy_bind_failure,ADB_SOCKET,ADB_PORT,PKG,
 install_result,installed_uid,installed_path,installed_sha,host_apk_sha,residual_details,
 instrumentation_observation,reap_owned_groups,own_children_absent,
 reap_adopted_zombies,graceful_emulator_stop,signal_owned_group,tracked_descendants)
GOOD="INSTRUMENTATION_RESULT: stream=NestedFixture PASS ["+", ".join(EXPECTED)+"]\n\nINSTRUMENTATION_CODE: -1\n"
class RunnerTests(unittest.TestCase):
 def test_exact_markers(self):oracle(GOOD)
 def test_false_success(self):
  for result in (GOOD.replace(EXPECTED[0],"wrong"),GOOD.replace("CODE: -1","CODE: 0"),GOOD+"INSTRUMENTATION_FAILED\n",GOOD+"NestedFixture FAIL []\n"):
   with self.assertRaises(RuntimeError):oracle(result)
 def test_listener_collision(self):
  good={15066:[("127.0.0.1:15066",[42])]}
  validate_ports(good,42)
  for bad in ({5037:[("127.0.0.1:5037",[9])],**good},{15066:[("0.0.0.0:15066",[42])]},{15066:[("127.0.0.1:15066",[43])]},{}):
   with self.assertRaises(RuntimeError):validate_ports(bad,42)
  with self.assertRaises(RuntimeError):empty_ports(good)
 def test_failure_codes_never_disclose(self):
  self.assertEqual(failure_code(OwnerError("private ADB listener owner mismatch")),"ADB_LISTENER")
  self.assertEqual(failure_code(OwnerError("secret.example/key")),"UNCLASSIFIED_GUARD")
  self.assertEqual(failure_code(RuntimeError("secret.example/key")),"UNCLASSIFIED_EXCEPTION")
  self.assertEqual(failure_code(subprocess.TimeoutExpired(["secret.example/key"],1)),"COMMAND_TIMEOUT")
 def test_bounded_log_no_raw_data(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"log";p.write_bytes(b"unknown option private:token"+b"x"*100000+b"address already in use")
   out=bounded_log(p)
   self.assertEqual(out["labels"],["bind_error","option_error"])
   self.assertEqual(len(out["sample_sha256"]),64)
   self.assertEqual(out["bytes"],100050)
   self.assertNotIn("private:token",json.dumps(out))
   self.assertEqual(bounded_log(Path(d)/"missing"),{"status":"unavailable"})
 def test_port_counts_redact_addresses_and_pids(self):
  out=port_summary({15066:[("127.0.0.1:15066",[41]),("secret:15066",[99,42])]})
  self.assertEqual(out,{"15066":{"count":2,"loopback":1,"pid_count":3}})
 def test_failure_stage_never_passes(self):
  b=io.StringIO();stage=Stage()
  with redirect_stdout(b):
   stage("adb_spawn");stage("adb_listener")
   receipt(stage.current,"FAIL",code="ADB_LISTENER")
   stage("teardown",previous_ok=False)
   receipt("teardown","PASS",groups=1,ports_empty=True,forced_kill_count=0)
  rows=[json.loads(line.removeprefix("OWNER ")) for line in b.getvalue().splitlines()]
  self.assertEqual([(r["stage"],r["state"]) for r in rows],[
   ("adb_spawn","START"),("adb_spawn","PASS"),("adb_listener","START"),
   ("adb_listener","FAIL"),("teardown","START"),("teardown","PASS")])
 def test_successful_markers_forced_drain_nonpass(self):
  b=io.StringIO()
  with patch("run_hosted_fixture.rows",return_value={}),patch("run_hosted_fixture.os.killpg",side_effect=ProcessLookupError,create=True),patch("run_hosted_fixture.reap_owned_groups",return_value=[]),patch("run_hosted_fixture.group_members",return_value=([{}],{})),patch("run_hosted_fixture.own_children_absent",return_value=True),redirect_stdout(b):
   self.assertFalse(final_drain(True,[Mock(returncode=-9,pid=42)],1))
  out=b.getvalue()
  self.assertIn('"code":"FORCED_DRAIN"',out)
  self.assertIn('"forced_kill_count":1',out)
  self.assertNotIn('"state":"PASS"',out)
  self.assertNotIn("native acceptance PASS",out)
 def test_natural_drain_only_passes_successful_markers(self):
  for native in (False,True):
   b=io.StringIO()
   with patch("run_hosted_fixture.rows",return_value={}),patch("run_hosted_fixture.os.killpg",side_effect=ProcessLookupError,create=True),patch("run_hosted_fixture.reap_owned_groups",return_value=[]),patch("run_hosted_fixture.group_members",return_value=([{}],{})),patch("run_hosted_fixture.own_children_absent",return_value=True),redirect_stdout(b):
    self.assertEqual(final_drain(native,[Mock(returncode=-15,pid=42)],0),native)
   self.assertEqual("native acceptance PASS" in b.getvalue(),native)
 def test_incomplete_drain_cannot_report_success(self):
  # The actual final drain guard rejects a lingering group after markers.
  b=io.StringIO()
  def fail(root,stage):
   stage("instrumentation");stage("teardown")
   return final_drain(True,[Mock(returncode=-15,pid=42)],0)
  with patch("run_hosted_fixture.execute",fail),patch("run_hosted_fixture.rows",return_value={}),patch("run_hosted_fixture.os.killpg",return_value=None,create=True),patch("run_hosted_fixture.reap_owned_groups",return_value=[]),patch("run_hosted_fixture.group_members",return_value=([{"Z":1}],{})),patch("run_hosted_fixture.own_children_absent",return_value=True),patch("run_hosted_fixture.time.monotonic",side_effect=[0,11]),redirect_stdout(b):
   self.assertFalse(main(Path(".")))
  self.assertIn('"code":"GROUP_DRAIN"',b.getvalue())
  self.assertNotIn('"stage":"teardown","state":"PASS"',b.getvalue())
  self.assertNotIn("native acceptance PASS",b.getvalue())
 def test_incomplete_port_drain_cannot_report_success(self):
  b=io.StringIO()
  def fail(root,stage):
   stage("instrumentation");stage("teardown")
   return final_drain(True,[],0)
  with patch("run_hosted_fixture.execute",fail),patch("run_hosted_fixture.rows",return_value={5037:[("127.0.0.1:5037",[99])]}),patch("run_hosted_fixture.time.monotonic",side_effect=[0,11]),patch("run_hosted_fixture.os.getpgid",side_effect=ProcessLookupError,create=True),patch("run_hosted_fixture.reap_owned_groups",return_value=[]),patch("run_hosted_fixture.group_members",return_value=([],{})),patch("run_hosted_fixture.own_children_absent",return_value=True),redirect_stdout(b):
   self.assertFalse(main(Path(".")))
  self.assertIn('"code":"PORT_DRAIN"',b.getvalue())
  self.assertNotIn('"stage":"teardown","state":"PASS"',b.getvalue())
 def test_corrected_argv_and_disabled_discovery(self):
  e=adb_environment({"ADB_SERVER_SOCKET":"tcp:external:5037","ADB_USB":"1",
                    "ADB_MDNS":"1","ADB_MDNS_AUTO_CONNECT":"all","ANDROID_SERIAL":"other",
                    "GITHUB_TOKEN":"secret"},"sdk","home","avd")
  self.assertEqual([e[k] for k in ("ADB_USB","ADB_MDNS","ADB_MDNS_AUTO_CONNECT")],["0","0","0"])
  self.assertEqual(e["ADB_SERVER_SOCKET"],"tcp:localhost:15066")
  self.assertNotIn("ANDROID_SERIAL",e)
  self.assertNotIn("GITHUB_TOKEN",e)
  self.assertEqual(adb_server_args("adb"),["adb","-L","tcp:localhost:15066","server","nodaemon"])
  self.assertEqual(adb_server_args("adb",True),["adb","-H","127.0.0.1","-P","15066","server","nodaemon"])
 def test_scan_range_collision(self):
  with self.assertRaises(OwnerError):
   validate_ports({15066:[("127.0.0.1:15066",[42])],5555:[("127.0.0.1:5555",[99])]},42)
 def test_raw_probe_exact_zero_transport(self):
  for seq,ok in (([b"OK",b"AY",b"0000"],True),([b"OKAY",b"0001",b"x"],False),([b"FAIL"],False)):
   sock=MagicMock();sock.__enter__.return_value=sock;sock.recv.side_effect=seq
   with patch("run_hosted_fixture.socket.create_connection",return_value=sock) as conn:
    if ok:probe_transport()
    else:
     with self.assertRaises(OwnerError):probe_transport()
   conn.assert_called_once_with(("127.0.0.1",ADB_PORT),timeout=4)
   sock.sendall.assert_called_once_with(b"000chost:devices")
 def test_legacy_failure_requires_both_exact_source_labels(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"log";p.write_bytes(b"could not install *smartsocket* listener: listening on specified hostname currently unsupported")
   labels=bounded_log(p)["labels"]
  self.assertEqual(labels,["adb_hostname_unsupported","adb_smartsocket_listener"])
  self.assertTrue(legacy_bind_failure("adb_listener","ADB_EXITED",[-6],{},labels))
  for args in (("adb_spawn","ADB_EXITED",[-6],{},labels),("adb_listener","ADB_EXITED",[1],{},labels),
               ("adb_listener","ADB_EXITED",[-6],{"5037":{}},labels),
               ("adb_listener","ADB_EXITED",[-6],{},labels[:1])):
   self.assertFalse(legacy_bind_failure(*args))
 def test_probe_only_does_not_credit_native(self):
  b=io.StringIO()
  with tempfile.TemporaryDirectory() as d,patch("run_hosted_fixture.execute",side_effect=["expected_legacy_bind_failure",True]) as ex,redirect_stdout(b):
   self.assertTrue(main(Path(d),True))
  self.assertEqual([c.args[2:] for c in ex.call_args_list],[(True,True),(True,False)])
  self.assertIn("ADB A/B exact preflight PASS (native NOT_RUN)",b.getvalue())
  self.assertNotIn("native acceptance PASS",b.getvalue())
 def test_probe_only_requires_exact_old_failure(self):
  with tempfile.TemporaryDirectory() as d,patch("run_hosted_fixture.execute",return_value=True) as ex:
   self.assertFalse(main(Path(d),True))
  self.assertEqual(ex.call_count,1)
 def test_corrected_preflight_does_not_repeat_legacy_abort(self):
  with tempfile.TemporaryDirectory() as d,patch("run_hosted_fixture.execute",return_value=True) as ex:
   self.assertTrue(main(Path(d),True,True))
  self.assertEqual(ex.call_count,1)
  self.assertEqual(ex.call_args.args[2:],(True,False))
 def test_exact_stream_success_and_reject_nonzero_incremental_output(self):
  good="Performing Streamed Install\nSuccess\n"
  for r,ok in ((Mock(returncode=0,stdout=good,stderr=""),True),
               (Mock(returncode=1,stdout=good,stderr=""),False),
               (Mock(returncode=0,stdout="Success\n",stderr=""),False),
               (Mock(returncode=0,stdout="Performing Incremental Install\nInstall command complete in 20 ms\n",stderr=""),False),
               (Mock(returncode=0,stdout=good,stderr="unknown warning"),False),
               (Mock(returncode=0,stdout=" "+good,stderr=""),False),
               (Mock(returncode=1,stdout="Performing Streamed Install",stderr="Failure [INSTALL_FAILED_INVALID_APK: private/example]"),False)):
   actual,details=install_result(r);self.assertEqual(actual,ok)
   self.assertNotIn("private/example",json.dumps(details))
  _,details=install_result(Mock(returncode=1,stdout="",stderr="Failure [INSTALL_FAILED_INVALID_APK: private/example]"))
  self.assertIn("INSTALL_FAILED_INVALID_APK",details["labels"])
 def test_exact_user0_uid_and_path(self):
  good=Mock(returncode=0,stdout="package:"+PKG+" uid:10123\n",stderr="")
  self.assertEqual(installed_uid(good),10123)
  for value in ("package:"+PKG+" uid:999","package:"+PKG+" uid:101123","package:"+PKG+" uid:10123\npackage:other uid:10124","package:other uid:10123"):
   with self.assertRaises(OwnerError):installed_uid(Mock(returncode=0,stdout=value,stderr=""))
  with self.assertRaises(OwnerError):installed_uid(Mock(returncode=1,stdout=good.stdout,stderr=""))
  with self.assertRaises(OwnerError):installed_uid(Mock(returncode=0,stdout=good.stdout,stderr=" \n"))
  path="/data/app/~~"+"a"*22+"==/"+PKG+"-"+"b"*22+"==/base.apk"
  self.assertEqual(installed_path(Mock(returncode=0,stdout="package:"+path+"\n",stderr="")),path)
  with self.assertRaises(OwnerError):installed_path(Mock(returncode=0,stdout="package:"+path+"\n",stderr=" \n"))
  for value in (path+"\npackage:"+path.replace("base.apk","split.apk"),"/data/local/tmp/base.apk",path.replace("a"*22,"a"*18+";cmd"),path.replace(PKG,"other")):
   with self.assertRaises(OwnerError):installed_path(Mock(returncode=0,stdout="package:"+value,stderr=""))
 def test_exact_installed_sha_no_fallback(self):
  path="/data/app/~~"+"a"*22+"==/"+PKG+"-"+"b"*22+"==/base.apk";h="a"*64
  self.assertTrue(installed_sha(Mock(returncode=0,stdout=h+"  "+path+"\n",stderr=""),path,h))
  for rc,out,err in ((0,"b"*64+"  "+path,""),(1,h+"  "+path,"Permission denied"),(0,h+"  /wrong",""),(0,h+"  "+path,"unexpected"),(0,h+"  "+path," \n")):
   with self.assertRaises(OwnerError):installed_sha(Mock(returncode=rc,stdout=out,stderr=err),path,h)
 def test_host_sha_current_fixture_receipt_required(self):
  import hashlib
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);apk=root/"fixture.apk";apk.write_bytes(b"synthetic")
   expected=hashlib.sha256(b"synthetic").hexdigest();rf=root/"fixture.apk.sha256"
   rf.write_text(expected+"  "+str(apk)+"\n")
   self.assertEqual(host_apk_sha(root),expected)
   apk.write_bytes(b"changed")
   with self.assertRaises(OwnerError):host_apk_sha(root)
   rf.write_text(expected+"  other.apk\n")
   with self.assertRaises(OwnerError):host_apk_sha(root)
 def test_residual_owner_group_and_process_categories(self):
  observed={5566:[("127.0.0.1:5566",[11,22,33])]}
  with patch("run_hosted_fixture.os.getpgid",side_effect=[10,20,ProcessLookupError()],create=True),patch("run_hosted_fixture.process_kind",side_effect=["qemu","other","unknown"]),patch("run_hosted_fixture.process_state",side_effect=["S","Z","unknown"]):
   detail=residual_details(observed,[Mock(pid=10)])["5566"]
  self.assertEqual((detail["owned_group"],detail["other_group"],detail["unknown_group"]),(1,1,1))
  self.assertEqual(detail["states"],{"S":1,"Z":1,"unknown":1})
  self.assertNotIn("127.0.0.1",json.dumps(detail))
 def test_instrumentation_raw_result_and_failure_redaction(self):
  for stream,code,want in (("NestedFixture FAIL [] reason=AssertionError:real progressive load",0,"PROGRESSIVE_LOAD"),
                           ("NestedFixture FAIL ["+EXPECTED[0]+"] reason=AssertionError:private/token",0,"OTHER_FIXTURE_FAILURE")):
   out="INSTRUMENTATION_RESULT: stream="+stream+"\n\nINSTRUMENTATION_CODE: "+str(code)+"\n"
   d=instrumentation_observation(Mock(stdout=out,stderr="",returncode=0))
   self.assertEqual(d["failure_code"],want)
   self.assertTrue(d["ordered_prefix"])
   self.assertNotIn("private",json.dumps(d))
   with self.assertRaises(OwnerError):oracle(out)
  d=instrumentation_observation(Mock(stdout=GOOD,stderr="",returncode=0))
  self.assertEqual(d["known_observed_cases"],list(EXPECTED))
  self.assertEqual(d["instrumentation_codes"],[-1])
  with self.assertRaises(OwnerError):oracle(GOOD.replace("INSTRUMENTATION_RESULT: stream=",""))
  with self.assertRaises(OwnerError):oracle(GOOD+"INSTRUMENTATION_RESULT: shortMsg=unknown\n")
 def test_unknown_case_and_framework_crash_sanitized(self):
  out="INSTRUMENTATION_RESULT: stream=NestedFixture FAIL [private/name] reason=IllegalStateException:private/token\nINSTRUMENTATION_RESULT: shortMsg=Process crashed.\nINSTRUMENTATION_CODE: 0\n"
  d=instrumentation_observation(Mock(stdout=out,stderr="secret",returncode=0))
  self.assertEqual(d["unknown_case_count"],1)
  self.assertFalse(d["ordered_prefix"])
  self.assertIn("PROCESS_CRASHED",d["known_labels"])
  self.assertNotIn("private",json.dumps(d));self.assertNotIn("secret",json.dumps(d))
 def test_reap_exact_adopted_group_only(self):
  pending=Mock(si_pid=501,si_code=1,si_status=0)
  waitid=Mock(side_effect=[pending,ChildProcessError(),None])
  wait=Mock(return_value=(501,0));ident=(7,42,"Z",100)
  with patch("run_hosted_fixture.os.waitid",waitid,create=True),patch("run_hosted_fixture.os.P_PGID",2,create=True),patch("run_hosted_fixture.os.WEXITED",4,create=True),patch("run_hosted_fixture.os.WNOHANG",1,create=True),patch("run_hosted_fixture.os.WNOWAIT",8,create=True),patch("run_hosted_fixture.os.CLD_EXITED",1,create=True),patch("run_hosted_fixture.os.waitpid",wait),patch("run_hosted_fixture.os.waitstatus_to_exitcode",return_value=0,create=True),patch("run_hosted_fixture.os.getpid",return_value=7),patch("run_hosted_fixture.proc_identity",return_value=ident),patch("run_hosted_fixture.observed_child_role",return_value="other"),redirect_stdout(io.StringIO()):
   self.assertEqual(reap_owned_groups([Mock(pid=42),Mock(pid=43)]),[0])
  self.assertEqual([c.args for c in waitid.call_args_list],[(2,42,13),(2,42,13),(2,43,13)])
  wait.assert_called_once_with(501,1)
 def test_grace_reaps_before_group_absence_and_never_waives_abnormal(self):
  from run_hosted_fixture import natural_emulator_drain
  em=Mock(pid=43); ident=(7,43,"Z",101)
  with patch("run_hosted_fixture.reap_owned_groups",side_effect=[[0],[-9]]) as reap,patch("run_hosted_fixture.group_presence",side_effect=[["present"],["absent"]]),patch("run_hosted_fixture.proc_snapshot",return_value={91:ident}),patch("run_hosted_fixture.proc_identity",return_value=ident),patch("run_hosted_fixture.time.monotonic",side_effect=[0,1,1,2,2.5]),patch("run_hosted_fixture.time.sleep"),redirect_stdout(io.StringIO()):
   exits,elapsed,state=natural_emulator_drain(em,{(91,101)},{},{})
  self.assertEqual((exits,elapsed,state),([0,-9],2.5,"absent"));self.assertEqual(reap.call_count,2)
  with patch("run_hosted_fixture.rows",return_value={}),patch("run_hosted_fixture.group_presence",return_value=["absent"]),patch("run_hosted_fixture.reap_owned_groups",return_value=[]),patch("run_hosted_fixture.group_members",return_value=([{}],{})),patch("run_hosted_fixture.own_children_absent",return_value=True),redirect_stdout(io.StringIO()):
   with self.assertRaises(OwnerError) as cm:final_drain(True,[Mock(pid=43,returncode=0)],0,early_reaped=exits,grace_seconds=elapsed)
  self.assertEqual(str(cm.exception),"DESCENDANT_ABNORMAL_EXIT")
 def test_grace_unknown_members_never_promoted(self):
  from run_hosted_fixture import natural_emulator_drain,grace_result
  with patch("run_hosted_fixture.reap_owned_groups",return_value=[]),patch("run_hosted_fixture.group_presence",return_value=["present"]),patch("run_hosted_fixture.proc_snapshot",return_value={91:(7,43,"S",101)}),patch("run_hosted_fixture.proc_identity",return_value=(7,43,"S",101)),patch("run_hosted_fixture.os.getpid",return_value=8),redirect_stdout(io.StringIO()):
   exits,elapsed,state=natural_emulator_drain(Mock(pid=43),set(),{},{} )
  self.assertEqual(state,"unknown")
  b=io.StringIO()
  with patch("run_hosted_fixture.rows",return_value={}),patch("run_hosted_fixture.group_presence",return_value=["absent"]),patch("run_hosted_fixture.reap_owned_groups",return_value=[]),patch("run_hosted_fixture.group_members",return_value=([{}],{})),patch("run_hosted_fixture.own_children_absent",return_value=True),redirect_stdout(b):
   self.assertFalse(final_drain(grace_result(True,state),[Mock(pid=43,returncode=0)],0,early_reaped=exits,grace_seconds=elapsed))
  self.assertIn('"code":"ADOPTED_IDENTITY"',b.getvalue())
  self.assertIn('result=grace_result(result,grace_state)',(Path(__file__).parent/"run_hosted_fixture.py").read_text())
 def test_grace_overrun_full_elapsed_and_no_second_reap(self):
  from run_hosted_fixture import natural_emulator_drain
  ident=(7,43,"S",101)
  with patch("run_hosted_fixture.reap_owned_groups",return_value=[]) as reap,patch("run_hosted_fixture.group_presence",return_value=["present"]),patch("run_hosted_fixture.proc_snapshot",return_value={91:ident}),patch("run_hosted_fixture.proc_identity",return_value=ident),patch("run_hosted_fixture.time.monotonic",side_effect=[0,4,4]),redirect_stdout(io.StringIO()):
   self.assertEqual(natural_emulator_drain(Mock(pid=43),{(91,101)},{},{}),([],4,"live_residual"))
  reap.assert_called_once()
  with patch("run_hosted_fixture.time.monotonic",return_value=4),patch("run_hosted_fixture.os.waitid",create=True) as waitid:
   self.assertEqual(reap_owned_groups([Mock(pid=43)],deadline=3),[])
  waitid.assert_not_called()
 def test_grace_exact_empty_race_and_direct_adoption_only(self):
  from run_hosted_fixture import grace_group_state,grace_identity
  em=Mock(pid=43);tracked={(43,99)};seen={}
  with patch("run_hosted_fixture.group_presence",side_effect=[["present"],["absent"],["absent"]]),patch("run_hosted_fixture.proc_snapshot",side_effect=[{},{}]):
   self.assertEqual(grace_group_state(em,tracked,seen),("absent","group_presence_empty_race"))
  ident=(7,43,"S",101)
  with patch("run_hosted_fixture.os.getpid",return_value=7),patch("run_hosted_fixture.proc_identity",return_value=ident),patch("run_hosted_fixture.observed_child_role",return_value="emulator"),redirect_stdout(io.StringIO()):
   self.assertEqual(grace_identity(91,ident,43,tracked,seen),(True,"stable_direct_adoption"))
  self.assertEqual(tracked,{(43,99)});self.assertEqual(seen[91]["birth_ticks"],101)
  with patch("run_hosted_fixture.proc_snapshot",return_value={91:ident}),patch("run_hosted_fixture.proc_identity",return_value=ident),patch("run_hosted_fixture.os.killpg",create=True) as kill:
   em.poll.return_value=0
   self.assertFalse(signal_owned_group(em,15,tracked,{43:99}))
  kill.assert_not_called()
  self.assertEqual(grace_identity(91,(7,43,"S",102),43,tracked,seen),(False,"changed_birth"))
  self.assertEqual(grace_identity(91,(7,44,"S",101),43,tracked,seen),(False,"changed_group"))
  with patch("run_hosted_fixture.os.getpid",return_value=7),patch("run_hosted_fixture.proc_identity",return_value=(8,43,"S",101)):
   self.assertEqual(grace_identity(91,(8,43,"S",101),43,tracked,{}),(False,"untracked_nonowner"))
  with patch("run_hosted_fixture.os.getpid",return_value=7),patch("run_hosted_fixture.proc_identity",return_value=ident),patch("run_hosted_fixture.observed_child_role",return_value="other"):
   self.assertEqual(grace_identity(91,ident,43,tracked,{}),(False,"untracked_role"))
 def test_grace_new_zombie_uses_scoped_wnowait_and_exact_pid(self):
  pending=Mock(si_pid=91,si_code=1,si_status=0);ident=(7,43,"Z",101);tracked={(43,99)};seen={};b=io.StringIO()
  with patch("run_hosted_fixture.os.waitid",side_effect=[pending,None],create=True) as waitid,patch("run_hosted_fixture.os.P_PGID",2,create=True),patch("run_hosted_fixture.os.WEXITED",4,create=True),patch("run_hosted_fixture.os.WNOHANG",1,create=True),patch("run_hosted_fixture.os.WNOWAIT",8,create=True),patch("run_hosted_fixture.os.CLD_EXITED",1,create=True),patch("run_hosted_fixture.os.waitpid",return_value=(91,0)) as wait,patch("run_hosted_fixture.os.waitstatus_to_exitcode",return_value=0,create=True),patch("run_hosted_fixture.os.getpid",return_value=7),patch("run_hosted_fixture.proc_identity",return_value=ident),patch("run_hosted_fixture.observed_child_role",return_value="emulator"),redirect_stdout(b):
   self.assertEqual(reap_owned_groups([Mock(pid=43)],tracked=tracked,natural_seen=seen),[0])
  self.assertEqual([c.args for c in waitid.call_args_list],[(2,43,13),(2,43,13)])
  wait.assert_called_once_with(91,1)
  self.assertEqual(tracked,{(43,99)});self.assertIn('"previously_tracked":false',b.getvalue())
 def test_drain_reaps_adopted_then_requires_group_absence(self):
  b=io.StringIO()
  with patch("run_hosted_fixture.rows",return_value={}),patch("run_hosted_fixture.group_presence",side_effect=[["present"],["absent"]]),patch("run_hosted_fixture.reap_owned_groups",side_effect=[[],[0]]),patch("run_hosted_fixture.group_members",side_effect=[([{"Z":1}],{}),([{}],{})]),patch("run_hosted_fixture.own_children_absent",side_effect=[False,True]),patch("run_hosted_fixture.time.sleep"),redirect_stdout(b):
   self.assertTrue(final_drain(True,[Mock(pid=42,returncode=0)],0))
  self.assertIn('"reaped_owned_descendants":1',b.getvalue())
 def test_abnormal_or_unscoped_child_fail_closed(self):
  with patch("run_hosted_fixture.rows",return_value={}),patch("run_hosted_fixture.group_presence",return_value=["absent"]),patch("run_hosted_fixture.reap_owned_groups",return_value=[-9]),patch("run_hosted_fixture.group_members",return_value=([{}],{})),patch("run_hosted_fixture.own_children_absent",return_value=True):
   with self.assertRaises(OwnerError) as cm:final_drain(True,[Mock(pid=42,returncode=0)],0)
   self.assertEqual(str(cm.exception),"DESCENDANT_ABNORMAL_EXIT")
  with patch("run_hosted_fixture.rows",return_value={}),patch("run_hosted_fixture.group_presence",return_value=["absent"]),patch("run_hosted_fixture.reap_owned_groups",return_value=[]),patch("run_hosted_fixture.group_members",return_value=([{}],{"Z":1})),patch("run_hosted_fixture.own_children_absent",return_value=False),patch("run_hosted_fixture.time.monotonic",side_effect=[0,11]):
   with self.assertRaises(OwnerError) as cm:final_drain(True,[Mock(pid=42,returncode=0)],0)
   self.assertEqual(str(cm.exception),"ADOPTED_DESCENDANT")
 def test_retired_a_terms_exact_and_no_unknown_export(self):
  prefix="INSTRUMENTATION_RESULT: stream=NestedFixture FAIL ["+", ".join(EXPECTED[:2])+"] reason=AssertionError:"
  d=instrumentation_observation(Mock(stdout=prefix+"retired A stale terms: progress=false,loads=false,errors=true,late=true,hits=false\nINSTRUMENTATION_CODE: 0\n",stderr="",returncode=0))
  self.assertEqual(d["failure_code"],"RETIRED_A");self.assertEqual(d["retired_a_stale_terms"],["errors","late"])
  d=instrumentation_observation(Mock(stdout=prefix+"retired A stale terms: progress=false,loads=false,errors=private,late=true,hits=false\nINSTRUMENTATION_CODE: 0\n",stderr="",returncode=0))
  self.assertEqual(d["retired_a_stale_terms"],[]);self.assertNotIn("private",json.dumps(d))
 def test_content_denial_terms_are_fixed_and_redacted(self):
  keys=("hit","sent415","body","mediaHeaders","wrong","io","boot","start","load","progress","error","mediaError","otherError","invalidError","fatal","late","current","problem","hostError","forgeryRejected")
  vals={k:k in ("hit","sent415","boot","start","current") for k in keys}
  prefix="INSTRUMENTATION_RESULT: stream=NestedFixture FAIL ["+", ".join(EXPECTED[:5])+"] reason=AssertionError:"
  terms="content denial terms: hls"+''.join(","+k+"="+str(v).lower() for k,v in vals.items())
  out=prefix+terms+"\nINSTRUMENTATION_CODE: 0\n"
  d=instrumentation_observation(Mock(stdout=out,stderr="",returncode=0))
  self.assertEqual(d["failure_code"],"CONTENT_DENIAL_HLS");self.assertEqual(d["content_denial_terms"],vals)
  with self.assertRaises(OwnerError):oracle(out)
  for bad in (terms.replace("hit=true","hit=private"),terms+",private=true",terms.replace("hls","private")):
   d=instrumentation_observation(Mock(stdout=prefix+bad+"\nINSTRUMENTATION_CODE: 0\n",stderr="",returncode=0))
   self.assertEqual(d["content_denial_terms"],{});self.assertNotIn("private",json.dumps(d))
 def test_progress_advance_diagnostic_is_finite_and_never_passes(self):
  from run_hosted_fixture import PROGRESS_TERM_FIELDS
  values={k:("zero" if t=="bucket" else "1" if k in ("ackVersion","pauseAck","load","start","progress","numeric","hits") else "true" if k=="current" else "false" if t=="bool" else "0") for k,t in PROGRESS_TERM_FIELDS}
  terms="progress advance terms: "+",".join(k+"="+values[k] for k,_ in PROGRESS_TERM_FIELDS)
  prefix="INSTRUMENTATION_RESULT: stream=NestedFixture FAIL [] reason=AssertionError:"
  badline=prefix+terms+"\nINSTRUMENTATION_CODE: 0\n"
  d=instrumentation_observation(Mock(stdout=badline,stderr="",returncode=0))
  self.assertEqual(d["failure_code"],"PROGRESS_ADVANCE");self.assertEqual(d["progress_advance_terms"]["pauseAck"],1);self.assertEqual(d["progress_advance_terms"]["after"],"zero")
  self.assertEqual(d["known_observed_cases"],[])
  with self.assertRaises(OwnerError):oracle(badline)
  for bad in (terms+",private=true",terms.replace("hits=1","hits=999"),terms.replace("ackVersion=1","ackVersion=0"),terms.replace("after=zero","after=private")):
   obs=instrumentation_observation(Mock(stdout=prefix+bad+"\nINSTRUMENTATION_CODE: 0\n",stderr="",returncode=0))
   self.assertNotIn("progress_advance_terms",obs);self.assertNotIn("private",json.dumps(obs))
  good=instrumentation_observation(Mock(stdout=GOOD,stderr="",returncode=0));self.assertNotIn("progress_advance_terms",good)
  oracle(GOOD)
 def test_progress_fixture_predicate_and_diagnostic_ack_preserved(self):
  root=Path(__file__).resolve().parent
  java=(root/"java/org/example/nsh/nestedvideo/NestedFixture.java").read_text()
  child=(root/"child/App.tsx").read_text()
  self.assertIn('until("real progressive load",()->first.loads.get()>0,15000)',java)
  self.assertIn('onUi(()->first.control("pause",false))',java)
  self.assertIn('until("progress advancing",()->first.seconds.get()>0.25,10000)',java)
  self.assertIn('if(!"progress advancing".equals(e.getMessage()))throw e;',java)
  self.assertIn('message.sourceGeneration!==current.sourceGeneration',child)
  self.assertLess(child.index('paused.set(message.value)'),child.index('event("controlAck"'))
 def test_adopted_zombie_requires_stable_direct_identity(self):
  owner=Mock(pid=42);snap={90:(7,80,"Z",100),91:(7,81,"S",101),92:(9,82,"Z",102),93:(7,42,"Z",103)}
  wait=Mock(return_value=(90,0))
  with patch("run_hosted_fixture.proc_snapshot",return_value=snap),patch("run_hosted_fixture.os.getpid",return_value=7),patch("run_hosted_fixture.proc_identity",return_value=snap[90]),patch("run_hosted_fixture.os.waitpid",wait),patch("run_hosted_fixture.os.WNOHANG",1,create=True),patch("run_hosted_fixture.os.waitstatus_to_exitcode",return_value=0,create=True),patch("run_hosted_fixture.os.waitid",return_value=Mock(si_pid=90,si_code=1,si_status=0),create=True),patch("run_hosted_fixture.os.P_PID",1,create=True),patch("run_hosted_fixture.os.WEXITED",4,create=True),patch("run_hosted_fixture.os.WNOWAIT",8,create=True),patch("run_hosted_fixture.os.CLD_EXITED",1,create=True),patch("run_hosted_fixture.observed_child_role",return_value="other"),redirect_stdout(io.StringIO()):
   self.assertEqual(reap_adopted_zombies([owner],{(90,100)}),([0],1))
  wait.assert_called_once_with(90,1)
  with patch("run_hosted_fixture.proc_snapshot",return_value=snap),patch("run_hosted_fixture.os.getpid",return_value=7),patch("run_hosted_fixture.proc_identity",return_value=(7,80,"Z",200)),patch("run_hosted_fixture.os.waitpid") as w:
   with self.assertRaises(OwnerError):reap_adopted_zombies([owner],set())
  w.assert_not_called()
 def test_console_stop_only_exact_owned_serial(self):
  owner=Mock(pid=42);em=Mock(pid=43,returncode=0);owner.poll.return_value=None;em.poll.return_value=None
  b=io.StringIO()
  with patch("run_hosted_fixture.rows",return_value={}),patch("run_hosted_fixture.validate_ports") as validate,patch("run_hosted_fixture.query_transports",return_value=b"emulator-5566\tdevice\n"),patch("run_hosted_fixture.live_leader",return_value=(7,42,"S",100)),patch("run_hosted_fixture.subprocess.run",return_value=Mock(returncode=0,stdout="OK",stderr="")) as run,redirect_stdout(b):
   graceful_emulator_stop("adb",{},[owner,em],{42:100,43:101})
  self.assertEqual(validate.call_count,2);run.assert_called_once()
  self.assertEqual(run.call_args.args[0],["adb","-H","127.0.0.1","-P","15066","-s","emulator-5566","emu","kill"])
  em.wait.assert_called_once_with(timeout=5)
  with patch("run_hosted_fixture.rows",return_value={}),patch("run_hosted_fixture.validate_ports"),patch("run_hosted_fixture.query_transports",return_value=b"other\tdevice\n"),patch("run_hosted_fixture.live_leader",return_value=(7,42,"S",100)),patch("run_hosted_fixture.subprocess.run") as run,redirect_stdout(b):
   graceful_emulator_stop("adb",{},[owner,em],{42:100,43:101})
  run.assert_not_called()
 def test_signal_exited_leader_only_witnessed_group(self):
  p=Mock(pid=42);p.poll.return_value=0
  with patch("run_hosted_fixture.proc_snapshot",return_value={91:(7,42,"S",101)}),patch("run_hosted_fixture.proc_identity",return_value=(7,42,"S",101)),patch("run_hosted_fixture.os.killpg",create=True) as kill:
   self.assertFalse(signal_owned_group(p,15,set(),{42:100}));kill.assert_not_called()
   self.assertTrue(signal_owned_group(p,15,{(91,101)},{42:100}));kill.assert_called_once_with(42,15)
  with patch("run_hosted_fixture.proc_snapshot",side_effect=[{91:(7,42,"S",101)},{91:(7,42,"S",101),92:(7,42,"S",102)}]),patch("run_hosted_fixture.proc_identity",return_value=(7,42,"S",101)),patch("run_hosted_fixture.os.killpg",create=True) as kill:
   self.assertFalse(signal_owned_group(p,15,{(91,101)},{42:100}));kill.assert_not_called()
 def test_exited_or_reused_leader_never_self_certifies_group(self):
  p=Mock(pid=42);p.poll.return_value=0
  snap={42:(99,42,"S",500),91:(42,42,"S",501)}
  with patch("run_hosted_fixture.proc_snapshot",return_value=snap),patch("run_hosted_fixture.proc_identity",return_value=snap[42]),patch("run_hosted_fixture.os.getpid",return_value=7),patch("run_hosted_fixture.os.killpg",create=True) as kill:
   self.assertEqual(tracked_descendants([p],{42:100}),set())
   self.assertFalse(signal_owned_group(p,15,set(),{42:100}));kill.assert_not_called()
  p.poll.return_value=None
  with patch("run_hosted_fixture.proc_snapshot",return_value=snap),patch("run_hosted_fixture.proc_identity",return_value=(7,42,"S",500)),patch("run_hosted_fixture.os.getpid",return_value=7),patch("run_hosted_fixture.os.killpg",create=True) as kill:
   self.assertEqual(tracked_descendants([p],{42:100}),set())
   self.assertFalse(signal_owned_group(p,15,set(),{42:100}));kill.assert_not_called()
 def test_verified_live_leader_snapshot_requires_stable_identity(self):
  p=Mock(pid=42);p.poll.return_value=None
  ident=(7,42,"S",100);snap={42:ident,91:(42,42,"S",101)}
  with patch("run_hosted_fixture.proc_snapshot",return_value=snap),patch("run_hosted_fixture.proc_identity",return_value=ident),patch("run_hosted_fixture.os.getpid",return_value=7):
   self.assertEqual(tracked_descendants([p],{42:100}),{(42,100),(91,101)})
  with patch("run_hosted_fixture.proc_snapshot",return_value=snap),patch("run_hosted_fixture.proc_identity",side_effect=[ident,(7,42,"S",500)]),patch("run_hosted_fixture.os.getpid",return_value=7):
   self.assertEqual(tracked_descendants([p],{42:100}),set())
 def test_outer_failure_redacted_and_nonpass(self):
  b=io.StringIO()
  def fail(root,stage):
   stage("avd_create");raise subprocess.CalledProcessError(42,["secret.example/key"])
  with patch("run_hosted_fixture.execute",fail),redirect_stdout(b):
   self.assertFalse(main(Path(".")))
  self.assertNotIn("secret",b.getvalue())
  self.assertIn('"code":"COMMAND_EXIT"',b.getvalue())
  self.assertIn('"returncode":42',b.getvalue())
if __name__=="__main__":unittest.main(verbosity=2)
