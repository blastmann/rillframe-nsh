import importlib.util,sys,pathlib,unittest,ctypes as C
p=pathlib.Path(__file__).with_name("windows-0111-held-signature-observation.py")
spec=importlib.util.spec_from_file_location("receipt",p)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Fake:
    def __init__(self,code=0,fail=None):self.calls=[];self.code=code;self.fail=fail
    def verify(self,choice,subject):
        self.calls.append(("verify",choice,subject.file))
        if self.fail:raise m.Stop(self.fail)
        return {"winVerifyTrustStatus":self.code}
    def catalog(self,path,handle):
        self.calls.append(("catalog",handle))
        return {"winVerifyTrustStatus":0}
class Cases(unittest.TestCase):
    def setUp(self):
        self.raw=b"x"*50544;self.sha=m.SHA;m.SHA=m.digest(self.raw)
    def tearDown(self):m.SHA=self.sha
    def run_case(self,a,raw=None,recipe="a"*40):
        return m.observe_held("not-opened.dll",17,self.raw if raw is None else raw,recipe,"123",lambda:a)
    def test_wrong_bytes_never_wintrust(self):
        a=Fake();x=self.run_case(a,b"wrong");self.assertEqual(a.calls,[]);self.assertEqual(x["stage"],"runtime-identity")
    def test_no_execution_authority_even_zero(self):
        a=Fake();x=self.run_case(a);self.assertEqual(a.calls,[("verify",1,17)]);self.assertEqual(x["stage"],"complete")
        self.assertFalse(x["nativeLoadAuthorized"]);self.assertFalse(x["completeTrustVerified"]);self.assertEqual(x["status"],"REVIEW_REQUIRED")
    def test_only_exact_no_signature_falls_back(self):
        a=Fake(m.NOSIG);x=self.run_case(a);self.assertEqual(a.calls,[("verify",1,17),("catalog",17)]);self.assertEqual(x["embeddedNoSignature"],m.NOSIG)
        a=Fake(0x800b0109);x=self.run_case(a);self.assertEqual(a.calls,[("verify",1,17)]);self.assertNotIn("embeddedNoSignature",x)
    def test_finite_error_no_raw_path(self):
        a=Fake(fail="cert-chain");x=self.run_case(a);self.assertEqual(x["stage"],"cert-chain");self.assertIsNone(x["signature"])
        self.assertNotIn("not-opened",str(x))
    def test_recipe_identity_fails(self):
        a=Fake();x=self.run_case(a,recipe="user-private");self.assertEqual(a.calls,[]);self.assertEqual(x["stage"],"recipe-identity")
    def test_x64_sdk_structure_sizes(self):
        self.assertEqual(C.sizeof(C.c_void_p),8)
        self.assertEqual(C.sizeof(m.GUID),16);self.assertEqual(C.sizeof(m.FILE_INFO),32)
        self.assertEqual(C.sizeof(m.CAT_INFO),72);self.assertEqual(C.sizeof(m.TRUST_DATA),88)
        self.assertEqual(C.sizeof(m.PROVIDER_SIGNER),64);self.assertEqual(C.sizeof(m.CERT_CONTEXT),40)
    def test_flags_state_and_catalog_hash(self):
        f=m.FILE_INFO(C.sizeof(m.FILE_INFO),"ignored",17,None);x=m.flags(1,f)
        self.assertEqual((x.ui,x.revocation,x.choice,x.stateAction,x.flags),(2,1,1,1,0x2080))
        self.assertEqual(m.u32(-2146762496),m.NOSIG)
    def test_receipt_failed_state_exact(self):
        a=Fake(0x800b0109)
        doc=self.run_case(a)
        doc["signature"]={"winVerifyTrustStatus":0x800b0109,"subjectMode":"embedded","wholeChainRevocationRequested":True,"providerFlags":m.REVOCATION_FLAGS,"noUI":True,"signer":None,"counterSigners":[]}
        self.assertEqual(m.validate_observation(doc,"a"*40,"123",m.SHA,50544),"REVIEW_REQUIRED")
        doc["nativeLoadAuthorized"]=True
        with self.assertRaises(m.Stop):m.validate_observation(doc,"a"*40,"123",m.SHA,50544)
    def test_receipt_raw_unreviewed_name_rejected(self):
        doc=self.run_case(Fake())
        cert={"derSha256":"b"*64,"sha1":"C"*40,"subject":"UNREVIEWED_NAME_SHA256:"+"d"*64,"issuer":"UNREVIEWED_NAME_SHA256:"+"e"*64,"providerError":0,"revokedReason":0,"trustedRoot":False,"chainElementErrorStatus":0,"chainElementInfoStatus":0,"eku":["1.3.6.1.5.5.7.3.3"]}
        signer={"providerError":0,"signerType":0,"asOfFiletime":1,"chainErrorStatus":0,"chainInfoStatus":0,"simpleChainCount":1,"policyApiSuccess":True,"policyError":0,"counterSignerCount":0,"certs":[cert]}
        doc["signature"]={"winVerifyTrustStatus":0,"subjectMode":"embedded","wholeChainRevocationRequested":True,"providerFlags":m.REVOCATION_FLAGS,"noUI":True,"signer":signer,"counterSigners":[]}
        self.assertEqual(m.validate_observation(doc,"a"*40,"123",m.SHA,50544),"REVIEW_REQUIRED")
        cert["subject"]="arbitrary private name"
        with self.assertRaises(m.Stop):m.validate_observation(doc,"a"*40,"123",m.SHA,50544)
    def test_mismatch_receipt_cannot_carry_trust(self):
        doc=self.run_case(Fake(),b"wrong")
        self.assertEqual(m.validate_observation(doc,"a"*40,"123",m.digest(b"wrong"),5),"REVIEW_REQUIRED")
        doc["stage"]="complete"
        with self.assertRaises(m.Stop):m.validate_observation(doc,"a"*40,"123",m.digest(b"wrong"),5)
    def test_catalog_cleanup_fails_closed(self):
        from contextlib import contextmanager
        class Cat(Fake):
            def __init__(self,which):super().__init__(m.NOSIG);self.which=which
            def acquire(self,admin,*unused):admin._obj.value=19;return True
            def hash(self,admin,handle,size,raw,*unused):
                size._obj.value=32
                if raw is not None:
                    for i in range(32):raw[i]=i
                return True
            def enum(self,*unused):return 42
            def catinfo(self,cat,info,*unused):info._obj.path="unused.cat";return True
            @contextmanager
            def held_catalog(self,*unused):
                yield "a"*64
                if self.which=="catalog-close":raise m.Stop("catalog-close")
            def releasecat(self,*unused):return self.which!="catalog-release-context"
            def releaseadmin(self,*unused):return self.which!="catalog-release-admin"
            catalog=m.APIs.catalog
        for stage in ("catalog-close","catalog-release-context","catalog-release-admin"):
            x=self.run_case(Cat(stage))
            self.assertEqual(x["stage"],stage);self.assertIsNone(x["signature"])
            self.assertEqual(m.validate_observation(x,"a"*40,"123",m.SHA,50544),"REVIEW_REQUIRED")
    def test_actual_held_catalog_close_bool(self):
        import tempfile
        from pathlib import Path
        class Closed:
            def open(self,*unused):return 17
            def final(self,h,buf,*unused):buf.value=self.actual;return len(buf.value)
            def file_identity(self,h):return (1,2,3,8,4,5)
            def snapshot(self,h,size):return "a"*64
            def close(self,h):return False
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/"System32"/"CatRoot"/"guid"/"test.cat"
            path.parent.mkdir(parents=True);path.write_bytes(b"example!")
            a=Closed();a.actual="\\\\?\\"+str(path)
            with self.assertRaises(m.Stop) as err:
                with m.APIs.held_catalog(a,str(path),path.parents[2]/"vcruntime140_1.dll"):pass
            self.assertEqual(err.exception.stage,"catalog-close")
    def test_catalog_stage_and_nosig_exact(self):
        doc=self.run_case(Fake(0x800b0109))
        doc["signature"]={"winVerifyTrustStatus":m.NOSIG,"subjectMode":"embedded","wholeChainRevocationRequested":True,"providerFlags":m.REVOCATION_FLAGS,"noUI":True,"signer":None,"counterSigners":[]}
        with self.assertRaises(m.Stop):m.validate_observation(doc,"a"*40,"123",m.SHA,50544)
        doc["signature"]=None;doc["stage"]="embedded";doc["embeddedNoSignature"]=m.NOSIG
        with self.assertRaises(m.Stop):m.validate_observation(doc,"a"*40,"123",m.SHA,50544)
        del doc["embeddedNoSignature"];doc["stage"]="catalog-release-context"
        with self.assertRaises(m.Stop):m.validate_observation(doc,"a"*40,"123",m.SHA,50544)
    def test_chain_count_bool_rejected(self):
        cert={"derSha256":"b"*64,"sha1":"C"*40,"subject":"UNREVIEWED_NAME_SHA256:"+"d"*64,"issuer":"UNREVIEWED_NAME_SHA256:"+"e"*64,"providerError":0,"revokedReason":0,"trustedRoot":False,"chainElementErrorStatus":0,"chainElementInfoStatus":0,"eku":["1.3.6.1.5.5.7.3.3"]}
        signer={"providerError":0,"signerType":0,"asOfFiletime":1,"chainErrorStatus":0,"chainInfoStatus":0,"simpleChainCount":True,"policyApiSuccess":True,"policyError":0,"counterSignerCount":0,"certs":[cert]}
        with self.assertRaises(m.Stop):m.validate_signer(signer)
if __name__=="__main__":unittest.main()
