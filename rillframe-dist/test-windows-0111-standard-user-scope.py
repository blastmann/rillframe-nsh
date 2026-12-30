import ctypes as C,os,runpy,tempfile,unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch
M=runpy.run_path(str(Path(__file__).with_name("windows-0111-standard-user-scope.py")));E=M["ScopeError"]
N="a"*32;PS="S-1-5-21-1-2-3-4";LS="S-1-5-5-1-2";I=(PS,"a"*64)
class Profile:
    def __init__(self,root):self.root=root;self.path=root/"rfstd";self.events=[];self.drained=True;self.reg=(None,False)
    def profile_reg(self,i,expected):return self.reg
    def profile_root(self):
        if getattr(self,"_profile_trace",None) is not None:self._profile_trace.row["rootFacts"]={"absolute":True,"canonical":True,"directory":True,"nonreparse":True}
        return self.root
    def load(self,t,n):self.events.append("load");self.reg=(self.path,True);return 1
    def profile_path(self,t):return self.path
    def profile_identity(self,p):self.events.append("identity");return (1,2,3)
    def require_dependents_closed(self):
        self.events.append("drain")
        if not self.drained:raise E("ui-drain")
    def unload(self,t,p):self.events.append("unload");self.reg=(self.path,False)
    def delete_exact(self,*args):self.events.append("delete");self.reg=(None,False)
class UI:
    def __init__(self):
        self.st=1;self.de=2;self.events=[];self.fail=False;self.existing=False
    def no_thread_token(self):pass
    def tid(self):return 1
    def station(self):return self.st
    def desktop(self,_):return self.de
    def ui_snapshot(self,r):return self.ui_handle_snapshot(r,self.st if r=="window-station" else self.de)
    def ui_handle_snapshot(self,r,h):return (h,{1:"orig-st",2:"orig-de",3:M["ui_names"](N)[0],4:M["ui_names"](N)[1]}[h],r,1 if h==1 else 0)
    def ui_dacl(self,h):return b"dacl"
    def create_station(self,*args):
        self.events.append("create-st");C.set_last_error(183 if self.existing else 0);return 3
    def set_station(self,h):self.events.append(("set-st",h));self.st=h;return True
    def create_desktop(self,*args):
        self.events.append("create-de");C.set_last_error(0);return 0 if self.fail else 4
    def set_desktop(self,h):self.events.append(("set-de",h));self.de=h;return True
    def close_desktop(self,h):self.events.append(("close-de",h));return True
    def close_station(self,h):self.events.append(("close-st",h));return True
class Api:
    def __init__(self):
        self.ui=UI();self.drained=True;self.ns={"snapshot_binding":lambda p:{"st":p.st,"de":p.de}}
    def require_dependents_closed(self):
        self.ui.events.append("drain")
        if not self.drained:raise E("ui-drain")
@contextmanager
def security(*args):yield M["SA"](),b"dacl"
class Tests(unittest.TestCase):
    def test_no_api_before_gate(self):
        with patch.dict(os.environ,{"RF_STANDARD_USER_PREFLIGHT_0111":"false","RF_STANDARD_USER_CPWL_0111":"false","RF_STANDARD_USER_NATIVE_0111":"false"}),patch.object(C,"WinDLL",side_effect=AssertionError("actual API"),create=True) as w:
            with self.assertRaises(ValueError):M["ScopeAPIs"](None)
            w.assert_not_called()
    def test_exact_noninteractive_masks(self):
        self.assertEqual(M["ui_sddl"](PS,LS,"window-station"),f"D:P(A;;0x2016f;;;{PS})(A;;0x2016f;;;{LS})")
        self.assertEqual(M["ui_sddl"](PS,LS,"desktop"),f"D:P(A;;0x201ff;;;{PS})(A;;0x201ff;;;{LS})")
        for p,l,r in [(PS,"S-1-5-32-545","desktop"),("S-1-5-32-544",LS,"desktop"),(PS,LS,"file")]:
            with self.assertRaises(E):M["ui_sddl"](p,l,r)
    def test_profile_exact_cleanup_only_after_drain(self):
        with tempfile.TemporaryDirectory() as t:
            api=Profile(Path(t))
            with M["isolated_profile"](api,"rfstd",I,1):pass
            self.assertEqual(api.events,["load","identity","drain","identity","unload","delete"])
            api=Profile(Path(t));api.drained=False
            with self.assertRaises(E):
                with M["isolated_profile"](api,"rfstd",I,1):pass
            self.assertEqual(api.events,["load","identity","drain"])
    def test_profile_existing_or_alias(self):
        with tempfile.TemporaryDirectory() as t:
            api=Profile(Path(t));api.path.mkdir()
            with self.assertRaises(E):
                with M["isolated_profile"](api,"rfstd",I,1):pass
            self.assertEqual(api.events,[])
            api=Profile(Path(t));api.path=Path(t)/"other"
            with self.assertRaises(E):
                with M["isolated_profile"](api,"rfstd2",I,1):pass
            self.assertEqual(api.events,["load","unload"])
    def test_profile_caller_readonly_exact_privileges(self):
        from types import SimpleNamespace
        ns=runpy.run_path(str(Path(__file__).with_name("windows-0111-restricted-access-observation.py")))
        for restore in (2,None,4):
            missing=restore is None;denied=missing or bool(restore&4)
            events=[]
            class Api:
                @contextmanager
                def current_token(self,query_only=False):self_test.assertTrue(query_only);events.append("query");yield 1
                @contextmanager
                def known_sid(self,s):yield s
                def sid_hash(self,s):return s
                def group_rows(self,t,cls):return [("S-1-5-32-544",4)]
                def token_info(self,t,cls):
                    b=C.create_string_buffer(C.sizeof(ns["SID_ATTR"]));ns["SID_ATTR"].from_buffer(b).sid=55;return b
                def privilege_rows(self,t):return [((0,100),0)]+([] if missing else [((0,101),restore)])
                def lookup(self,sys,name,p):
                    self_test.assertIn(name,M["PROFILE_PRIVILEGES"]);events.append(name)
                    val=C.cast(p,C.POINTER(ns["LUID"])).contents;val.low=100+M["PROFILE_PRIVILEGES"].index(name);val.high=0;return True
            self_test=self;api=object.__new__(M["ScopeAPIs"]);api.a=Api();api.account=SimpleNamespace(A=ns)
            trace=M["ProfileTrace"]()
            if denied:
                with self.assertRaises(E) as e:api.require_profile_caller(trace)
                trace.capture(e.exception);self.assertEqual(trace.report()["firstFailure"]["phase"],"caller-requirements")
            else:api.require_profile_caller(trace)
            self.assertEqual(trace.row["caller"],{"adminEnabled":True,"localSystem":False,"privileges":[{"name":"SeBackupPrivilege","attributes":0},{"name":"SeRestorePrivilege","attributes":restore}]})
            self.assertEqual(events,["query","SeBackupPrivilege","SeRestorePrivilege"])
    def test_profile_load_actual_api_error_and_rollback_shape(self):
        trace=M["ProfileTrace"]();trace.row.update(rootObserved=True,rootFacts={"absolute":True,"canonical":True,"directory":True,"nonreparse":True},initialAbsent=True,initialFacts={"pathAbsent":True,"registryPathAbsent":True,"hiveAbsent":True},loadAttempted=True,caller={"adminEnabled":True,"localSystem":False,"privileges":[{"name":"SeBackupPrivilege","attributes":0},{"name":"SeRestorePrivilege","attributes":0}]})
        trace.begin("load-api");api=object.__new__(M["ScopeAPIs"]);api._profile_trace=trace
        def load(token,ptr):
            self.assertEqual(token,1);C.set_last_error(1314);return False
        api.load_profile=load
        with self.assertRaises(E) as e:api.load(1,"synthetic")
        trace.capture(e.exception);report=trace.report()
        self.assertEqual(report["firstFailure"],{"phase":"load-api","win32Error":1314,"holdStage":None,"registry":None});self.assertFalse(report["loadSucceeded"]);self.assertIsNone(report["loadHandlePresent"])
        for k,v in (("initialAbsent",False),("physicalVerified",True),("registryAbsent",True),("loadHandlePresent",True)):
            q=dict(report);q[k]=v
            with self.assertRaises(E):M["validate_profile_diagnostic"](q)
    def test_profile_primary_preserved_and_after_failure_never_deletes(self):
        caller={"adminEnabled":True,"localSystem":False,"privileges":[{"name":"SeBackupPrivilege","attributes":0},{"name":"SeRestorePrivilege","attributes":0}]}
        with tempfile.TemporaryDirectory() as t:
            api=Profile(Path(t));api.path=Path(t)/"different";trace=M["ProfileTrace"]();trace.row["caller"]=caller
            with self.assertRaises(E):
                with M["isolated_profile"](api,"rfstd",I,1,trace):self.fail()
            report=trace.report();self.assertEqual(report["firstFailure"]["phase"],"mapping");self.assertEqual(report["rollbackFailure"]["phase"],"unrecorded-profile")
            self.assertTrue(report["unloadSucceeded"]);self.assertFalse(report["deleteAttempted"]);self.assertFalse(report["registryAbsent"])
            self.assertEqual(report["afterFailure"],{"expectedPathAbsent":True,"registryPathAbsent":False,"hiveAbsent":True});self.assertEqual(api.events,["load","unload"])
    def test_profile_registry_shape_failure_is_redacted(self):
        import sys
        from types import SimpleNamespace
        api=object.__new__(M["ScopeAPIs"]);trace=M["ProfileTrace"]();trace.begin("mapping");api._profile_trace=trace;api.a=SimpleNamespace(system_root=lambda:Path("C:/Windows"))
        @contextmanager
        def key(*args):yield object()
        fake=SimpleNamespace(HKEY_LOCAL_MACHINE=1,HKEY_USERS=2,KEY_READ=1,KEY_WOW64_64KEY=0x100,REG_SZ=1,REG_EXPAND_SZ=2,OpenKey=key,QueryValueEx=lambda *_:("%OTHER%\\private",2))
        with patch.dict(sys.modules,{"winreg":fake}):
            with self.assertRaises(E) as e:api.profile_reg(I,Path('C:/Users/rfstd'))
        trace.capture(e.exception);r=trace.report()["firstFailure"]
        self.assertEqual(r["registry"],{"part":"expansion","keyPresent":True,"valueKind":2,"valueString":True,"exactExpansion":False,"hivePresent":None,"form":"OTHER"})
        self.assertNotIn("private",str(r));self.assertNotIn(PS,str(r))
    def test_exact_registry_profile_forms(self):
        f=M["profile_registry_match"];expected=r"C:\Users\rfstd";root=r"C:\Windows"
        for value,kind,form in ((expected,1,"ABSOLUTE_LITERAL"),(expected,2,"ABSOLUTE_LITERAL"),(r"%SystemDrive%\Users\rfstd",2,"SYSTEM_DRIVE"),(r"%systemdrive%\users\rfstd",2,"SYSTEM_DRIVE")):
            self.assertEqual(f(value,kind,expected,root),(form,True))
        self.assertEqual(f(r"%SystemRoot%\Profiles\rfstd",2,r"C:\Windows\Profiles\rfstd",root),("SYSTEM_ROOT",True))
        for value,kind in ((r"%OTHER%\Users\rfstd",2),(r"%SystemDrive%\Users\other",2),(r"%SystemDrive%\Users\.\rfstd",2),(r"%SystemDrive%\Users\rfstd",1),(r"C:\Users\rfstd"+chr(92),2),(r"C:/Users/rfstd",2),(r"%SystemRoot%\..\Users\rfstd",2),(r"C:\Users\rfstd"+chr(0),2),(r"C:\Users\rfstd",0)):
            self.assertFalse(f(value,kind,expected,root)[1])
        self.assertFalse(f(r"%SystemDrive%\Users\rfstd",2,expected,r"D:\Windows")[1])
    def test_actual_bound_ui_attributes_class(self):
        from types import SimpleNamespace
        from ctypes import wintypes as W
        U=runpy.run_path(str(Path(__file__).with_name("windows-0111-restricted-native-candidate.py")));T=U["UI_SECURITY_ATTRIBUTES"];SA=M["SA"]
        self.assertIsNot(T,SA);self.assertEqual((C.sizeof(T),C.alignment(T),[getattr(T,k).offset for k,_ in T._fields_]),(24,8,[0,8,16]))
        P=C.c_void_p;D=W.DWORD;H=W.HANDLE
        station=C.CFUNCTYPE(H,W.LPCWSTR,D,D,C.POINTER(T))(lambda *_:3)
        desktop=C.CFUNCTYPE(H,W.LPCWSTR,W.LPCWSTR,P,D,D,C.POINTER(T))(lambda *_:4)
        probe=SimpleNamespace(create_station=station,create_desktop=desktop)
        attrs=M["bound_ui_attributes"](probe,P(123))
        self.assertIs(type(attrs),T);self.assertEqual((attrs.length,attrs.descriptor,attrs.inherit),(24,123,0))
        self.assertEqual(station("test",1,1,C.byref(attrs)),3)
        self.assertEqual(desktop("test",None,None,0,1,C.byref(attrs)),4)
        with self.assertRaises(C.ArgumentError):station("test",1,1,C.byref(SA()))
        desktop.argtypes=(*desktop.argtypes[:-1],C.POINTER(SA))
        with self.assertRaises(E):M["bound_ui_attributes"](probe,P(123))
    def test_ui_diagnostic_actual_create_failure(self):
        api=Api();trace=M["UITrace"]()
        with patch.dict(M["isolated_ui"].__wrapped__.__globals__,{"ui_security":security,"dacl_bytes":lambda *_:b"dacl"}):
            def denied(*_):C.set_last_error(5);return 0
            api.ui.create_desktop=denied
            with self.assertRaises(E):
                with M["isolated_ui"](api,PS,LS,N,trace):self.fail()
        r=trace.report();self.assertEqual(r["firstFailure"],{"phase":"desktop-create","win32Error":5,"ctypesArgumentError":False});self.assertTrue(r["stationCreated"]);self.assertFalse(r["desktopCreated"]);self.assertTrue(r["stationClosed"]);self.assertTrue(r["originalRestored"])
        self.assertNotIn("test",str(r));self.assertIsNone(r["rollbackFailure"])
        for key,value in (("desktopClosed",True),("originalRestored",False),("yielded",True)):
            altered=dict(r);altered[key]=value
            with self.assertRaises(E):M["validate_ui_diagnostic"](altered)
    def test_ui_diagnostic_separate_cleanup(self):
        api=Api();trace=M["UITrace"]()
        with patch.dict(M["isolated_ui"].__wrapped__.__globals__,{"ui_security":security,"dacl_bytes":lambda *_:b"dacl"}):
            def denied(*_):C.set_last_error(5);return 0
            def invalid(*_):C.set_last_error(6);return False
            api.ui.create_desktop=denied;api.ui.close_station=invalid
            with self.assertRaises(E):
                with M["isolated_ui"](api,PS,LS,N,trace):self.fail()
        r=trace.report();self.assertEqual(r["firstFailure"]["phase"],"desktop-create");self.assertEqual(r["rollbackFailure"],{"phase":"station-close","win32Error":6,"ctypesArgumentError":False});self.assertFalse(r["stationClosed"])
    def ui(self,api):
        with patch.dict(M["isolated_ui"].__wrapped__.__globals__,{"ui_security":security,"dacl_bytes":lambda *_:b"dacl"}):
            with M["isolated_ui"](api,PS,LS,N) as (_,s):self.assertEqual(s,{"st":3,"de":4})
    def test_ui_natural_restore_close(self):
        api=Api();self.ui(api)
        self.assertEqual((api.ui.st,api.ui.de),(1,2))
        self.assertEqual(api.ui.events,["create-st",("set-st",3),"create-de",("set-de",4),("set-st",1),("set-de",2),"drain",("close-de",4),("close-st",3)])
    def test_ui_unknown_drain_restore_but_no_close(self):
        api=Api();api.drained=False
        with self.assertRaises(E):self.ui(api)
        self.assertEqual((api.ui.st,api.ui.de),(1,2));self.assertEqual(api.ui.events[-1],"drain")
    def test_ui_partial_and_existing(self):
        api=Api();api.ui.fail=True
        with self.assertRaises(E):self.ui(api)
        self.assertEqual((api.ui.st,api.ui.de),(1,2));self.assertEqual(api.ui.events[-1],("close-st",3));self.assertNotIn("drain",api.ui.events)
        api=Api();api.ui.existing=True
        with self.assertRaises(E):self.ui(api)
        self.assertEqual(api.ui.events,["create-st",("close-st",3)])
if __name__=="__main__":unittest.main()
