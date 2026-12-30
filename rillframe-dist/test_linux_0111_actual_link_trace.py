import hashlib,json,unittest
from pathlib import Path
import linux_0111_actual_link_trace as A
PROOF=Path(__file__).parent/"candidates/android-cli-0111-four-patches/linux-trace-preflight.json"

def allowed():
    r=A.fixture_receipt(PROOF);out={}
    for n,role in A.ROLES.items():
        row=r["toolIdentities"][n];pin=row["pin"]
        for p in (row["path"],row["resolved"]):
            out[p]={"role":role,"bytes":pin["bytes"],"sha256":pin["sha256"],"resolvedPathTokenSha256":pin["resolvedPathTokenSha256"]}
    return out
def execrow(path):return ('execve("'+path+'", ["opaque"], 0x1) = 0\n').encode()
def end():return b'exit_group(0) = ?\n+++ exited with 0 +++\n'
def wait(pid):return f"wait4({pid}, [{{WIFEXITED(s) && WEXITSTATUS(s) == 0}}], 0, NULL) = {pid}\n".encode()
def gnu():
    return {11:execrow(A.ROOT)+b"vfork() = 12\n"+wait(12)+end(),
            12:execrow("/usr/libexec/gcc/x86_64-linux-gnu/13/collect2")+b"vfork() = 13\n"+wait(13)+end(),
            13:execrow("/usr/bin/ld")+end()}

class ProductTrace(unittest.TestCase):
    def test_exact_gnu_chain(self):
        r=A.parse_processes(gnu(),allowed());self.assertEqual(r["effectiveLinkerRole"],"gnu-linker");self.assertEqual(r["processCount"],3)
    def test_lld_wrapper_and_threads(self):
        r=gnu();pins=allowed();wrapper=next(p for p,row in pins.items() if row["role"]=="rust-lld-wrapper");lld=next(p for p,row in pins.items() if row["role"]=="rust-lld")
        r[13]=execrow(wrapper)+execrow(lld)+b"clone(child_stack=0, flags=CLONE_VM|CLONE_THREAD) = 14\n"+end()
        r[14]=b"exit(0) = ?\n+++ exited with 0 +++\n";x=A.parse_processes(r,pins);self.assertEqual(x["effectiveLinkerRole"],"rust-lld");self.assertEqual(x["threadCount"],1)
    def test_unknown_and_wrong_lineage(self):
        r=gnu();r[13]=execrow("/usr/bin/foreign")+end()
        with self.assertRaisesRegex(ValueError,"UNKNOWN_EXEC"):A.parse_processes(r,allowed())
        r=gnu();r[12]=r[12].replace(b"vfork() = 13",b"vfork() = 99")
        with self.assertRaises(ValueError):A.parse_processes(r,allowed())
    def test_missing_wait_or_nonzero_exit(self):
        r=gnu();r[11]=r[11].replace(wait(12),b"")
        with self.assertRaises(ValueError):A.parse_processes(r,allowed())
        r=gnu();r[13]=r[13].replace(b"exited with 0",b"exited with 1")
        with self.assertRaises(ValueError):A.parse_processes(r,allowed())
    def test_order_before_exec_and_after_exit(self):
        for raw in (end().splitlines()[0]+b"\n"+gnu()[11].replace(end(),b"+++ exited with 0 +++\n"),
                    execrow(A.ROOT)+b"exit_group(0) = ?\n"+b"vfork() = 12\n"+wait(12)+b"+++ exited with 0 +++\n",
                    b"vfork() = 12\n"+execrow(A.ROOT)+wait(12)+end(),
                    execrow(A.ROOT)+wait(12)+b"vfork() = 12\n"+end()):
            r=gnu();r[11]=raw
            with self.assertRaises(ValueError):A.parse_processes(r,allowed())
    def test_unknown_thread_exec(self):
        r=gnu();r[13]=execrow("/usr/bin/ld")+b"clone(flags=CLONE_THREAD) = 14\n"+end();r[14]=execrow("/usr/bin/ld")+end()
        with self.assertRaises(ValueError):A.parse_processes(r,allowed())
    def test_effective_receipt_binds_argv_output_and_trace_pin(self):
        direct={"argvSha256":"a"*64,"linkedOutput":{"sha256":"b"*64},"rootExit":0}
        row={"schema":1,"scope":"ACTUAL_LINUX_ROOT_EFFECTIVE_EXEC_NOT_RELINK","target":A.TARGET,
             "preflightSha256":A.PREFLIGHT_SHA,"driverArgvSha256":direct["argvSha256"],"tracerCommandSha256":"c"*64,
             "tracerPid":9,"tracerExit":0,"groupAbsent":True,"heldPreAndPost":True,"actualEffectiveLinkerProven":True,
             "trace":A.parse_processes(gnu(),allowed()),"rawTraceRetained":False,"relink":False,"rightsApproved":False,"releaseAuthorized":False,
             "rootWitnessSha256":A.sha(A.pack(direct)),"linkedOutput":direct["linkedOutput"]}
        self.assertEqual(A.validate_effective(row,direct,PROOF),row)
        for k,v in (("driverArgvSha256","f"*64),("heldPreAndPost",False),("linkedOutput",{}),("tracerCommandSha256","/synthetic/private-token"),("tracerPid",{}),("tracerPid",11),("tracerPid",True),("tracerPid",0),("tracerPid",2**31),("tracerExit",False),("schema",True)):
            with self.assertRaises(ValueError):A.validate_effective({**row,k:v},direct,PROOF)
        for key,value in (("processCount",3.0),("processCount",True),("lineage",{})):
            bad=json.loads(json.dumps(row));bad["trace"][key]=value
            with self.assertRaises(ValueError):A.validate_effective(bad,direct,PROOF)
        for value in (11.0,True,{}):
            bad=json.loads(json.dumps(row));bad["trace"]["successfulExecs"][0]["pid"]=value
            with self.assertRaises(ValueError):A.validate_effective(bad,direct,PROOF)
        bad=json.loads(json.dumps(row));bad["trace"]["effectiveLinkerPin"]["sha256"]="f"*64
        with self.assertRaises(ValueError):A.validate_effective(bad,direct,PROOF)

if __name__=="__main__":unittest.main()
