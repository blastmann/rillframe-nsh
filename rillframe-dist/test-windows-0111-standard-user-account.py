import ctypes as C,os,runpy,unittest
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
if __name__=="__main__":unittest.main()
