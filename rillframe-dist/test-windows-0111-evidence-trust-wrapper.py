import importlib.util,unittest,subprocess,json
from pathlib import Path
from types import SimpleNamespace
p=Path(__file__).with_name("windows-0111-evidence-trust-wrapper.py")
s=importlib.util.spec_from_file_location("wire",p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
SHA="a"*40;RUN="123";RUNTIME={"sha256":"b"*64,"size":1};CANDIDATE="c"*64
def reply(status=0,raw=b"",err=b""):return SimpleNamespace(returncode=status,stdout=raw,stderr=err)
def sig():
    return {"schema":"windows-0111-held-signature-observation-v1","recipe":SHA,"runId":RUN,"runtimeSha256":RUNTIME["sha256"],"runtimeSize":RUNTIME["size"],
            "nativeLoadAuthorized":False,"completeTrustVerified":False,"status":"REVIEW_REQUIRED","stage":"runtime-identity","signature":None}
class Tests(unittest.TestCase):
    def test_bounded_helper_scrubs_env_and_binds_receipt(self):
        def runner(args,**kw):
            self.assertEqual(kw["timeout"],120);self.assertNotIn("GITHUB_TOKEN",kw["env"]);self.assertIn("-I",args);self.assertEqual(args[-3:],["signature",SHA,RUN])
            return reply(raw=json.dumps(sig()).encode())
        d=m.bounded_helper("signature",SHA,RUN,RUNTIME,{"GITHUB_SHA":SHA,"GITHUB_TOKEN":"private"},Path("."),runner=runner)
        self.assertEqual(d["status"],"REVIEW_REQUIRED");self.assertEqual(d["receipt"],sig())
        m.validate_envelope("signature",d,SHA,RUN,RUNTIME,None,[],attempted=True)
    def test_wrong_receipt_identity_and_duplicate_key(self):
        for raw in (json.dumps({**sig(),"runId":"999"}).encode(),b'{"a":1,"a":2}',b"x"*(m.MAX+1)):
            d=m.bounded_helper("signature",SHA,RUN,RUNTIME,{},Path("."),runner=lambda *a,**k:reply(raw=raw))
            self.assertEqual(d,m.envelope("INVALID_RECEIPT"))
    def test_timeout_failure_and_empty_stdout(self):
        def timeout(*a,**k):raise subprocess.TimeoutExpired("hidden",120)
        self.assertEqual(m.bounded_helper("signature",SHA,RUN,RUNTIME,{},Path("."),runner=timeout),m.envelope("UNAVAILABLE_TIMEOUT"))
        for p in (reply(2,b"private",b"hidden"),reply(0,b"valid",b"hidden")):
            self.assertEqual(m.bounded_helper("signature",SHA,RUN,RUNTIME,{},Path("."),runner=lambda *a,**k:p),m.envelope("UNAVAILABLE_HELPER"))
    def test_stage_coherence_and_authority(self):
        for mode in ("signature","access","linked"):
            with self.assertRaises(ValueError):m.validate_envelope(mode,m.envelope(),SHA,RUN,RUNTIME,CANDIDATE,[],attempted=True)
        with self.assertRaises(ValueError):m.validate_envelope("signature",m.envelope("UNAVAILABLE_HELPER"),SHA,RUN,RUNTIME,None,[],attempted=False)
        d=m.envelope("REVIEW_REQUIRED",{**sig(),"nativeLoadAuthorized":True})
        with self.assertRaises(Exception):m.validate_envelope("signature",d,SHA,RUN,RUNTIME,None,[],attempted=True)
    def test_access_wrong_runtime_and_child_claim(self):
        doc={"schema":"windows-0111-restricted-access-observation-v1","recipe":SHA,"runId":RUN,"candidateSha256":CANDIDATE,"runtimeSha256":"d"*64,
             "nativeLoadAuthorized":False,"completeTrustVerified":False,"actualChildCreated":False,"childSearch":"NOT_RUN","postLoadModule":"NOT_RUN","status":"REVIEW_REQUIRED","stage":"held-hash","token":None,"access":[]}
        for val in (doc,{**doc,"runtimeSha256":RUNTIME["sha256"],"actualChildCreated":True}):
            d=m.bounded_helper("access",SHA,RUN,RUNTIME,{},Path("."),candidate_path=Path("C:/fixture.dll"),candidate_sha=CANDIDATE,runner=lambda *a,**k:reply(raw=json.dumps(val).encode()))
            self.assertEqual(d,m.envelope("INVALID_RECEIPT"))
    def test_stream_limit_before_accumulation(self):
        import io,threading
        for count,expected,failed in ((8,8,False),(9,0,True),(100000,0,True)):
            out=bytearray();flag=threading.Event();m.read_stream(io.BytesIO(b"x"*count),8,out,flag)
            self.assertEqual(len(out),expected);self.assertEqual(flag.is_set(),failed)
        out=bytearray();flag=threading.Event();m.read_stream(io.BytesIO(b"x"*100000),10000,out,flag)
        self.assertEqual(len(out),8192);self.assertTrue(flag.is_set())
    def test_output_limit_is_finite(self):
        def limit(*args,**kw):raise m.OutputLimit("not exported")
        d=m.bounded_helper("signature",SHA,RUN,RUNTIME,{},Path("."),runner=limit)
        self.assertEqual(d,m.envelope("UNAVAILABLE_OUTPUT_LIMIT"))
        m.validate_envelope("signature",d,SHA,RUN,RUNTIME,None,[],attempted=True)
    def test_actual_bounded_python_fixture_no_product(self):
        import os,sys
        # Actual independent tiny Python producer only, no Windows trust API,
        # no DLL, no compiled product and no network.
        args=[sys.executable,"-I","-B","-c","import sys;sys.stdout.buffer.write(b'x'*4)"]
        r=m.bounded_run(args,cwd=Path("."),env=dict(os.environ),capture_output=True,timeout=120)
        self.assertEqual(r.returncode,0);self.assertEqual(r.stdout,b"xxxx")
        args[-1]="import sys;sys.stdout.buffer.write(b'x'*1048576)"
        with self.assertRaises(m.OutputLimit):m.bounded_run(args,cwd=Path("."),env=dict(os.environ),capture_output=True,timeout=120)
if __name__=="__main__":unittest.main()
