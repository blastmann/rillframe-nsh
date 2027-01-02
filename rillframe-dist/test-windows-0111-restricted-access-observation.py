import importlib.util,unittest,ctypes as C
from pathlib import Path
from contextlib import contextmanager
p=Path(__file__).with_name("windows-0111-restricted-access-observation.py")
spec=importlib.util.spec_from_file_location("receipt",p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
R=Path("C:/Windows/System32/vcruntime140_1.dll");D=Path("C:/candidate/runtime.dll")
SHA="a"*64
class Fake:
    def __init__(self,wrong=False,blocked=False):self.calls=[];self.wrong=wrong;self.blocked=blocked
    def system_root(self):return R.parent
    @contextmanager
    def held(self,path,directory):
        self.calls.append(("hold",path.name,directory))
        yield 17,"b"*64,None if directory else ("c"*64 if self.wrong else m.RUNTIME_SHA) if path==R else SHA
    @contextmanager
    def create_candidate_tokens(self):
        self.calls.append(("tokens",))
        p={"identitySha256":"e"*64,"effectiveStateSha256":"d"*64,"restricted":True,"tokenType":1,"adminEnabled":False,"soleBuiltinUsersRestrictingSid":True,"dangerousPrivilegesAbsent":sorted(m.PRIVILEGES)}
        yield 21,22,p,{**p,"identitySha256":"f"*64,"tokenType":2}
    def effective_access(self,h,token):
        self.calls.append(("access",token))
        access=m.REQUIRED|(2 if self.blocked else 0)
        return {"securityDescriptorSha256":"a"*64,"accessCheckApiSuccess":True,"accessStatus":True,"maximumAllowedMappedAccess":access,"readOnlyCandidate":m.mapped_readonly(access)}
class Tests(unittest.TestCase):
    def run_case(self,a,sha=SHA):return m.observe_access(D,sha,"1"*40,"123",lambda:a)
    def test_role_scope(self):
        self.assertEqual(tuple(m.role_plan(R,D)),m.ROLES)
        with self.assertRaises(m.Stop):m.role_plan(R,R)
        with self.assertRaises(m.Stop):m.role_plan(R,Path("relative.dll"))
    def test_readonly_effective_masks(self):
        self.assertTrue(m.mapped_readonly(m.REQUIRED))
        for bit in (2,4,16,0x10000,0x40000,0x80000,0x80000000,0x01000000):
            self.assertFalse(m.mapped_readonly(m.REQUIRED|bit))
        self.assertFalse(m.mapped_readonly(m.REQUIRED^32))
    def test_wrong_runtime_no_token_no_access(self):
        a=Fake(wrong=True);x=self.run_case(a);self.assertEqual(x["stage"],"held-hash")
        self.assertNotIn(("tokens",),a.calls);self.assertEqual(x["access"],[])
    def test_same_impersonation_all_roles_and_authority_false(self):
        a=Fake();x=self.run_case(a)
        self.assertEqual(x["stage"],"complete");self.assertEqual([z["role"] for z in x["access"]],list(m.ROLES))
        self.assertEqual(a.calls.count(("access",22)),5)
        self.assertFalse(x["actualChildCreated"]);self.assertFalse(x["nativeLoadAuthorized"]);self.assertEqual(x["childSearch"],"NOT_RUN")
    def test_writable_role_not_approval(self):
        x=self.run_case(Fake(blocked=True))
        self.assertTrue(all(not z["readOnlyCandidate"] for z in x["access"]))
        self.assertFalse(x["completeTrustVerified"]);self.assertEqual(x["status"],"REVIEW_REQUIRED")
    def test_producer_child_search_refuses(self):
        a=Fake()
        x=m.child_search(D,SHA,"d"*64,"1"*40,"123",apis_factory=lambda:a)
        self.assertEqual(x["stage"],"helper-context");self.assertEqual(a.calls,[])
        self.assertFalse(x["system32OnlySet"]);self.assertEqual(x["postLoadModule"],"NOT_RUN")
    def test_sdk_x64_abi_shapes(self):
        self.assertEqual(C.sizeof(m.LUID),8);self.assertEqual(C.sizeof(m.LUID_ATTR),12);self.assertEqual(C.sizeof(m.SID_ATTR),16)
        self.assertEqual(m.GROUPS1.entries.offset,8);self.assertEqual(m.PRIVS1.entries.offset,4)
        self.assertEqual(C.sizeof(m.TOKEN_STATS),56);self.assertEqual(C.sizeof(m.MAPPING),16);self.assertEqual(C.sizeof(m.FILE_ID),52)
    def test_access_raw_receipt_validator_and_mask(self):
        x=self.run_case(Fake());self.assertEqual(m.validate_access_observation(x,"1"*40,"123",SHA),"REVIEW_REQUIRED")
        x["access"][0]["maximumAllowedMappedAccess"]|=0x800
        with self.assertRaises(m.Stop):m.validate_access_observation(x,"1"*40,"123",SHA)
    def test_scope_and_token_mutation(self):
        x=self.run_case(Fake());x["access"][0]["impersonationIdentitySha256"]="a"*64
        with self.assertRaises(m.Stop):m.validate_access_observation(x,"1"*40,"123",SHA)
        x=self.run_case(Fake());x["actualChildCreated"]=True
        with self.assertRaises(m.Stop):m.validate_access_observation(x,"1"*40,"123",SHA)
    def test_incomplete_access_fails_closed(self):
        x=self.run_case(Fake(wrong=True))
        self.assertEqual(m.validate_access_observation(x,"1"*40,"123",SHA),"REVIEW_REQUIRED")
        x["stage"]="complete"
        with self.assertRaises(m.Stop):m.validate_access_observation(x,"1"*40,"123",SHA)
    def test_child_search_boolean_never_mutates_real_or_fake(self):
        a=Fake()
        x=m.child_search(D,SHA,"d"*64,"1"*40,"123",trusted_helper_process=True,apis_factory=lambda:a)
        self.assertEqual(a.calls,[]);self.assertEqual(x["stage"],"helper-context")
        self.assertEqual(m.validate_search_observation(x,"1"*40,"123",SHA,"d"*64),"REVIEW_REQUIRED")
        x["stage"]="complete";x["system32OnlySet"]=True
        with self.assertRaises(m.Stop):m.validate_search_observation(x,"1"*40,"123",SHA,"d"*64)
    def test_sole_builtin_users_restriction_exact(self):
        u="a"*64;other="b"*64
        self.assertTrue(m.sole_users_restriction([(u,0)],u))
        for rows in ([],[(other,0)],[(u,0),(other,0)],[(u,0),(u,0)]):
            self.assertFalse(m.sole_users_restriction(rows,u))
    def test_wrong_actual_restriction_no_access(self):
        class Wrong(Fake):
            @contextmanager
            def create_candidate_tokens(self):
                with super().create_candidate_tokens() as (p,i,state,impstate):
                    state["soleBuiltinUsersRestrictingSid"]=False
                    yield p,i,state,impstate
        a=Wrong();x=self.run_case(a)
        self.assertEqual(x["stage"],"restricted-token-state");self.assertNotIn(("access",22),a.calls)
        x=self.run_case(Fake());x["token"]["impersonation"]["soleBuiltinUsersRestrictingSid"]=False
        with self.assertRaises(m.Stop):m.validate_access_observation(x,"1"*40,"123",SHA)
if __name__=="__main__":unittest.main()
