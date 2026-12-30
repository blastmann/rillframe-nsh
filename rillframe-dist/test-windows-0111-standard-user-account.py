import copy,ctypes as C,hashlib,json,os,runpy,unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch
M=runpy.run_path(str(Path(__file__).with_name("windows-0111-standard-user-account.py")))
E=M["Refusal"];N="a"*32;I=("S-1-5-21-1-2-3-1001","a"*64)
class Fake:
    def __init__(self):self.row=None;self.events=[];self.drained=True;self.members=True;self.lost=False
    def get(self,name):self.events.append("get");return self.row
    def create(self,name,password):
        assert self.row is None and password and C.wstring_at(password)
        self.events.append("create");self.row=None if self.lost else I
    def users_only(self,name):self.events.append("members");return self.members
    def provision_users_only(self,name,identity):return self.users_only(name)
    def logon_user(self,name,password):
        assert password and C.wstring_at(password)
        self.events.append("logon");return 1
    def token_row(self,*args):self.events.append("token");return {"synthetic":True}
    def current_session(self,privilege_names):return 2
    def require_dependents_closed(self):
        self.events.append("drain")
        if not self.drained:raise E("not-admitted")
    def close_token(self,t):self.events.append("close")
    def delete_exact(self,name,identity):
        self.events.append("delete")
        if self.row!=identity:raise E("account-delete")
        self.row=None
class AccountTest(unittest.TestCase):
    def test_nonce(self):
        self.assertEqual(M["account_name"](N),"rfstd"+"a"*15)
        for n in ("","../","a"*31,"A"*32):
            with self.assertRaises(E):M["account_name"](n)
    def test_no_actual_api_before_gate(self):
        with patch.dict(os.environ,{"RF_STANDARD_USER_PREFLIGHT_0111":"false","RF_STANDARD_USER_CPWL_0111":"false","RF_STANDARD_USER_NATIVE_0111":"false"}),patch.object(C,"WinDLL",side_effect=AssertionError("unexpected Win32"),create=True) as win:
            with self.assertRaises(ValueError):M["AccountAPIs"]()
            win.assert_not_called()
    def test_zero_mutable_secret_even_exception(self):
        original=C.memset;calls=[]
        def zero(p,value,size):
            calls.append((value,size));ret=original(p,value,size)
            self.assertEqual(C.string_at(p,size),bytes(size));return ret
        with patch.object(C,"memset",side_effect=zero):
            with self.assertRaises(RuntimeError):
                with M["password_buffer"]() as p:
                    value=C.wstring_at(p)
                    self.assertTrue(len(value)==48 and any(c.isupper() for c in value) and any(c.islower() for c in value) and any(c.isdigit() for c in value) and any(c in "!@#%+-_=" for c in value))
                    raise RuntimeError()
        self.assertEqual(calls,[(0,49*C.sizeof(C.c_wchar))])
    def test_fresh_owner_natural_cleanup(self):
        api=Fake()
        with M["owned_account"](api,N,()) as (_,identity,token,row):self.assertEqual((identity,token,row),(I,1,{"synthetic":True}))
        self.assertEqual(api.events,["get","create","get","members","logon","token","drain","close","delete"])
        self.assertIsNone(api.row)
    def test_existing_rejects_no_mutation(self):
        api=Fake();api.row=I
        with self.assertRaises(E):
            with M["owned_account"](api,N,()):self.fail()
        self.assertEqual(api.events,["get"])
    def test_lost_created_identity_never_delete(self):
        api=Fake();api.lost=True
        with self.assertRaises(E):
            with M["owned_account"](api,N,()):self.fail()
        self.assertNotIn("delete",api.events);self.assertNotIn("logon",api.events)
    def test_wrong_membership_no_logon_exact_cleanup(self):
        api=Fake();api.members=False
        with self.assertRaises(E):
            with M["owned_account"](api,N,()):self.fail()
        self.assertNotIn("logon",api.events);self.assertEqual(api.events[-1],"delete")
    def test_uncertain_descendants_no_delete_or_close(self):
        api=Fake()
        with self.assertRaises(E):
            with M["owned_account"](api,N,()):api.drained=False
        self.assertEqual(api.events[-1],"drain");self.assertEqual(api.row,I)
    def test_wrong_identity_no_delete(self):
        api=Fake()
        with self.assertRaises(E):
            with M["owned_account"](api,N,()):api.row=("other","b"*64)
        self.assertEqual(api.row,("other","b"*64))
class MembershipTest(unittest.TestCase):
    def group(self,flags,rows=(),status=0,total=None):
        n=len(rows)
        return {"flags":flags,"netStatus":status,"entriesRead":n,"totalEntries":n if total is None else total,"bufferPresent":bool(n),"bufferSizeStatus":0 if n else None,"bufferBytes":2048 if n else None,"groups":list(rows),"freed":True}
    def report(self):
        user={"sidClass":"BUILTIN_USERS","sidUse":4,"lookupErrorCodes":[]}
        return {"schema":1,"direct":self.group(0),"includingIndirect":self.group(1,[user]),"usersAliasLookup":{"stage":"complete","win32Error":None,"sidUse":4,"matched":True}}
    def test_membership_diagnostic_and_gate(self):
        report=self.report();self.assertTrue(M["membership_pass"](report))
        for k,v in (("netStatus",5),("totalEntries",2),("freed",False)):
            r=copy.deepcopy(report);r["includingIndirect"][k]=v;self.assertFalse(M["membership_pass"](r))
        r=copy.deepcopy(report);r["includingIndirect"]=self.group(1);self.assertFalse(M["membership_pass"](r))
        r=copy.deepcopy(report);r["includingIndirect"]["groups"][0]["sidClass"]="BUILTIN_ADMINISTRATORS";self.assertFalse(M["membership_pass"](r))
        r=copy.deepcopy(report);r["usersAliasLookup"].update(stage="resolve",win32Error=1332,sidUse=None,matched=False);self.assertFalse(M["membership_pass"](r))
        r=copy.deepcopy(report);r["direct"]=self.group(0,status=5);self.assertFalse(M["membership_pass"](r))
    def test_malformed_diagnostic_rejected(self):
        r=self.report();r["includingIndirect"]["groups"][0]["name"]="must never be emitted"
        with self.assertRaises(E):M["validate_membership_report"](r)
        r=self.report();r["includingIndirect"]["bufferBytes"]=1
        with self.assertRaises(E):M["validate_membership_report"](r)
        r=self.report();r["usersAliasLookup"]["matched"]=1
        with self.assertRaises(E):M["validate_membership_report"](r)
    def test_zero_group_and_query_error_observed(self):
        a=object.__new__(M["AccountAPIs"]);a.user_groups=lambda *args:0
        q,n=a.group_observation("synthetic",1)
        self.assertEqual((q["netStatus"],q["entriesRead"],q["totalEntries"],q["bufferPresent"],n),(0,0,0,False,[]))
        a.user_groups=lambda *args:5
        q,n=a.group_observation("synthetic",1)
        self.assertEqual((q["netStatus"],q["entriesRead"],n),(5,0,[]))
    def test_bounded_group_buffer_and_no_raw_name(self):
        a=object.__new__(M["AccountAPIs"]);buf=C.create_string_buffer(128);ptr=C.addressof(buf)
        arr=M["LOCALGROUP_USERS_INFO_0"].from_buffer(buf);name=C.create_unicode_buffer("synthetic private group")
        C.memmove(ptr+16,name,C.sizeof(name));arr.name=ptr+16
        def query(_server,_name,_level,_flags,out,_pref,read,total):
            C.cast(out,C.POINTER(C.c_void_p))[0]=ptr
            C.cast(read,C.POINTER(M["D"]))[0]=1;C.cast(total,C.POINTER(M["D"]))[0]=1
            return 0
        def size(_ptr,out):C.cast(out,C.POINTER(M["D"]))[0]=128;return 0
        a.user_groups=query;a.net_size=size;a.net_free=lambda _:0
        a.local_group_class=lambda value:{"sidClass":"BUILTIN_USERS" if value=="synthetic private group" else "UNVERIFIED","sidUse":4 if value else None,"lookupErrorCodes":[]}
        row,names=a.group_observation("synthetic",1)
        self.assertEqual(names,["synthetic private group"]);self.assertEqual(row["groups"][0]["sidClass"],"BUILTIN_USERS")
        self.assertNotIn("synthetic private group",repr(row))
        arr.name=1
        row,names=a.group_observation("synthetic",1)
        self.assertEqual(names,[None]);self.assertEqual(row["groups"][0]["sidClass"],"UNVERIFIED")
    def test_exact_cleanup_observation_on_membership_failure(self):
        r=self.report();r["includingIndirect"]=self.group(1)
        for delete_ok in (True,False):
            api=Fake()
            def reject(_):raise M["MembershipFailure"](r)
            api.users_only=reject
            if not delete_ok:
                def refuse(*args):raise E("account-delete")
                api.delete_exact=refuse
            with self.assertRaises(M["MembershipFailure"]) as err:
                with M["owned_account"](api,N,()):self.fail()
            self.assertEqual(err.exception.accountCleanupVerified,delete_ok)
            self.assertEqual(err.exception.cleanupStage,"EXACT_SID_DELETED_ABSENT" if delete_ok else "UNVERIFIED")
            self.assertNotIn("logon",api.events)
class ProvisioningTest(unittest.TestCase):
    group=MembershipTest.group
    report=MembershipTest.report
    def empty(self):
        r=self.report();r["includingIndirect"]=self.group(1);r["usersAliasLookup"]["matched"]=False;return r
    def sole(self):
        r=self.report();r["direct"]=self.group(0,r["includingIndirect"]["groups"]);return r
    def api(self,initial=None,add_code=0,remove_code=0):
        api=object.__new__(M["AccountAPIs"]);api._createdName=M["account_name"](N);api._createdIdentity=I;api._deleted=False;api._provisioning=None
        state={"identity":I};events=[]
        api.get=lambda name:state["identity"] if name==api._createdName else None
        api.exact_users_alias=lambda:"localized-users"
        reports=iter([initial if initial is not None else self.empty(),self.sole(),self.empty()])
        api.membership_observation=lambda _:next(reports)
        class Sid:
            @contextmanager
            def known_sid(self,text):
                assert text==I[0];yield C.c_void_p(1234)
            def sid_hash(self,p):return I[1]
        api.a=Sid()
        def group(kind,code):
            def call(server,alias,level,member,count):
                self.assertEqual((server,alias,level,count),(None,"localized-users",0,1))
                self.assertEqual(C.cast(member,C.POINTER(M["LOCALGROUP_MEMBERS_INFO_0"])).contents.sid,1234)
                events.append(kind);return code
            return call
        api.group_add=group("add",add_code);api.group_remove=group("remove",remove_code)
        def delete(server,name):
            self.assertIsNone(server);self.assertEqual(name,api._createdName);events.append("delete");state["identity"]=None;return 0
        api.user_del=delete
        return api,state,events
    def test_only_fresh_exact_sid_add_remove_cleanup(self):
        api,state,events=self.api()
        self.assertTrue(api.provision_users_only(api._createdName,I));self.assertEqual(events,["add"])
        api.delete_exact(api._createdName,I);self.assertEqual(events,["add","remove","delete"])
        self.assertIsNone(state["identity"]);self.assertEqual(api.provisioning_receipt()["removeStatus"],0)
        self.assertTrue(api.provisioning_receipt()["accountDeletedAbsent"])
    def test_existing_or_wrong_identity_no_group_mutation(self):
        api,state,events=self.api()
        with self.assertRaises(E):api.provision_users_only("existing",I)
        with self.assertRaises(E):api.provision_users_only(api._createdName,("different","b"*64))
        self.assertEqual(events,[])
    def test_nonempty_initial_refused_no_group_mutation(self):
        api,state,events=self.api(self.sole())
        with self.assertRaises(M["MembershipFailure"]):api.provision_users_only(api._createdName,I)
        self.assertEqual(events,[]);api.delete_exact(api._createdName,I);self.assertEqual(events,["delete"])
    def test_nonzero_add_status_not_retried_or_removed(self):
        api,state,events=self.api(add_code=1378)
        with self.assertRaises(M["MembershipFailure"]):api.provision_users_only(api._createdName,I)
        self.assertEqual(events,["add"]);api.delete_exact(api._createdName,I);self.assertEqual(events,["add","delete"])
        with self.assertRaises(E):api.provisioning_receipt()
    def test_nonzero_remove_retains_nonpass_but_exact_account_deleted(self):
        api,state,events=self.api(remove_code=5);api.provision_users_only(api._createdName,I)
        with self.assertRaises(M["MembershipFailure"]):api.delete_exact(api._createdName,I)
        self.assertEqual(events,["add","remove","delete"]);self.assertIsNone(state["identity"])
        with self.assertRaises(E):api.provisioning_receipt()
    def test_post_add_wrong_membership_no_logon(self):
        api,state,events=self.api();rows=iter([self.empty(),self.empty(),self.empty()])
        api.membership_observation=lambda _:next(rows)
        with self.assertRaises(M["MembershipFailure"]):api.provision_users_only(api._createdName,I)
        self.assertEqual(events,["add"]);api.delete_exact(api._createdName,I);self.assertEqual(events,["add","remove","delete"])
class TokenDiagnosticTest(unittest.TestCase):
    def make(self,privileges=None,session=2,integrity=8192,admin=False,elevated=0,elevation_type=1):
        ns=runpy.run_path(str(Path(__file__).with_name("windows-0111-restricted-access-observation.py")))
        names=tuple(sorted(M["PRIVILEGE_NAMES"]))
        indexes={p:i+100 for i,p in enumerate(names)};bykey={v:k for k,v in indexes.items()}
        privileged=privileges if privileges is not None else [(0,indexes[n],f) for n,f in M["PRIVILEGE_ROWS"]]
        class API:
            def token_info(self,t,cls):
                if cls in (1,25):
                    b=C.create_string_buffer(C.sizeof(ns["SID_ATTR"]));ns["SID_ATTR"].from_buffer(b).sid=1 if cls==1 else 2;return b
                value={12:session,8:1,18:elevation_type,20:elevated}[cls];b=C.create_string_buffer(4);M["D"].from_buffer(b).value=value;return b
            def group_rows(self,t,cls):
                if cls==11:return []
                rows=[("c"*64,4),("b"*64,0xc0000000)]
                if admin:rows.append(("a"*64,4))
                return rows
            def isRestricted(self,t):return False
            @contextmanager
            def known_sid(self,name):yield name
            def sid_hash(self,sid):return "a"*64 if sid==M["GROUP_ADMIN"] else "c"*64
            def privilege_rows(self,t):return [((hi,lo),flags) for hi,lo,flags in privileged]
        def lookup(_sys,name,ptr):
            v=C.cast(ptr,C.POINTER(ns["LUID"])).contents;v.low=indexes[name];v.high=0;return 1
        def lookup_name(_sys,ptr,buf,n):
            value=C.cast(ptr,C.POINTER(ns["LUID"])).contents.low
            name=bykey.get(value,"SeRemoteShutdownPrivilege")
            if buf is None:
                C.cast(n,C.POINTER(M["D"]))[0]=len(name)+1;C.set_last_error(122);return 0
            buf.value=name;return 1
        account=("S-1-5-21-1-2-3-4","1"*64)
        def sid_text(ptr):return account if ptr==1 else ("S-1-16-"+str(integrity),"2"*64)
        return (API(),ns,lookup,lookup_name,sid_text,1,account,names,2)
    def test_exact_observed_token_pass(self):
        row=M["read_token_row"](*self.make());self.assertEqual(row["integrityRid"],8192);self.assertTrue(row["privilegePolicyVerified"])
    def test_actual_prior_nonpass_replay_and_new_profile(self):
        raw=(Path(__file__).with_name("producer-evidence-history")/"52731874708/standard-user-preflight.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),"3233f1f821bffabb5a1f24c8ac8547caee18c7f1568504522daadcd5028458f8")
        previous=json.loads(raw);self.assertEqual(previous["status"],"STANDARD_USER_PREFLIGHT_NONPASS")
        old=M["validate_token_diagnostic"](previous["tokenDiagnostic"]);self.assertEqual(old["failedPredicates"],["exact-privilege-policy"])
        self.assertEqual(old["privilegeRows"],[{"name":n,"attributes":f,"lookupError":None} for n,f in M["PRIVILEGE_ROWS"]])
        self.assertEqual(M["derive_token_predicates"]({**old,"schema":2,"expectedPrivilegeNames":list(M["PRIVILEGE_NAMES"]),"privilegePolicyMatched":True}),[])
        self.assertTrue(M["read_token_row"](*self.make())["privilegePolicyVerified"])
    def test_missing_extra_duplicate_or_different_flags_denied(self):
        for rows in ([(0,100,3)],[(0,100,3),(0,101,0),(0,999,0)],[(0,100,3),(0,101,2)],[(0,100,2),(0,101,0)],[(0,100,3),(0,100,3)],[(0,100,3),(0,101,0x80000000)]):
            with self.subTest(rows=rows),self.assertRaises(M["TokenDiagnosticFailure"]) as e:M["read_token_row"](*self.make(privileges=rows))
            self.assertEqual(e.exception.tokenDiagnostic["failedPredicates"],["exact-privilege-policy"])
    def test_elevation_and_admin_still_denied(self):
        for args,expected in (({"admin":True},["administrators-absent"]),({"elevated":1},["not-elevated"]),({"elevation_type":2},["default-elevation-type"])):
            with self.subTest(args=args),self.assertRaises(M["TokenDiagnosticFailure"]) as e:M["read_token_row"](*self.make(**args))
            self.assertEqual(e.exception.tokenDiagnostic["failedPredicates"],expected)
    def test_actual_expected_privileges_mismatch_not_relaxed(self):
        args=self.make(privileges=[(0,999,2)])
        with self.assertRaises(M["TokenDiagnosticFailure"]) as e:M["read_token_row"](*args)
        row=e.exception.tokenDiagnostic;self.assertEqual(row["failedPredicates"],["exact-privilege-policy"])
        self.assertEqual(row["privilegeRows"],[{"name":"SeRemoteShutdownPrivilege","attributes":2,"lookupError":None}]);self.assertFalse(row["privilegePolicyMatched"])
        self.assertNotIn("S-1-5-21",repr(row));self.assertNotIn("999",repr(row))
    def test_independent_failed_predicates(self):
        with self.assertRaises(M["TokenDiagnosticFailure"]) as e:M["read_token_row"](*self.make(session=0,integrity=12288,admin=True))
        self.assertEqual(e.exception.tokenDiagnostic["failedPredicates"],["medium-integrity","administrators-absent","session"])
        self.assertEqual(e.exception.tokenDiagnostic["adminFlags"],[4])
        tampered=copy.deepcopy(e.exception.tokenDiagnostic);tampered["failedPredicates"]=[]
        with self.assertRaises(E):M["validate_token_diagnostic"](tampered)
    def test_query_failure_does_not_infer_predicate(self):
        args=self.make()
        def fail(*_):C.set_last_error(5);raise E("token")
        args[0].token_info=fail
        with self.assertRaises(M["TokenDiagnosticFailure"]) as e:M["read_token_row"](*args)
        row=e.exception.tokenDiagnostic;self.assertEqual((row["status"],row["stage"],row["win32Error"],row["failedPredicates"]),("QUERY_OR_SHAPE_NONPASS","user",5,[]))
if __name__=="__main__":unittest.main()
