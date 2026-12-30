import copy,ctypes as C,os,runpy,unittest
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
    def logon_user(self,name,password):
        assert password and C.wstring_at(password)
        self.events.append("logon");return 1
    def token_row(self,*args):self.events.append("token");return {"synthetic":True}
    def current_session(self):return 2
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
        with patch.dict(os.environ,{"RF_STANDARD_USER_PREFLIGHT_0111":"false"}),patch.object(C,"WinDLL",side_effect=AssertionError("unexpected Win32"),create=True) as win:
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
if __name__=="__main__":unittest.main()
