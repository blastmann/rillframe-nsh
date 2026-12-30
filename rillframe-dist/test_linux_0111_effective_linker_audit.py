import unittest
import linux_0111_effective_linker_audit as A

P={"/usr/bin/cc":"driver","/usr/libexec/gcc/x86_64-linux-gnu/13/collect2":"collect2",
   "/usr/bin/ld":"gnu-linker","/rust/gcc-ld/ld.lld":"rust-lld-wrapper","/rust/rust-lld":"rust-lld"}
ROWS={p:{"role":role,"bytes":10,"sha256":"a"*64,"resolvedPathTokenSha256":"b"*64} for p,role in P.items()}
def trace(*paths):
    return b"".join((str(i+1)+' execve("'+p+'", ["opaque"], 0x123 /* 1 var */) = 0\n').encode() for i,p in enumerate(paths))

class TraceTests(unittest.TestCase):
    def test_actual_gnu_chain_shape(self):
        x=A.parse_trace(trace(*tuple(P)[:3]),ROWS)
        self.assertEqual(x["terminalRole"],"gnu-linker")
        self.assertFalse(x["heldPreAndPostVerified"])
        self.assertFalse(x["rootDriverExitVerified"])
    def test_rust_lld_chain_distinct(self):
        x=A.parse_trace(trace(*tuple(P)[:2],*tuple(P)[3:]),ROWS)
        self.assertEqual(x["terminalRole"],"rust-lld")
    def test_unknown_or_ambiguous_execution(self):
        for p in ("/unknown/ld","/usr/bin/../bin/ld", "/rust/gcc-ld/ld.lld"):
            with self.assertRaises(ValueError):A.parse_trace(trace(*tuple(P)[:2],p),ROWS)
        with self.assertRaises(ValueError):A.parse_trace(trace(*tuple(P)[:3],"/usr/bin/ld"),ROWS)
    def test_unhandled_execveat_and_unfinished(self):
        for row in (b'3 execveat(5, "", [], [], AT_EMPTY_PATH) = 0\n',b'3 execve("/usr/bin/ld", <unfinished ...>\n'):
            with self.assertRaises(ValueError):A.parse_trace(trace(*tuple(P)[:2])+row,ROWS)
    def test_failed_attempt_not_success(self):
        failed=b'3 execve("/not/selected", [], []) = -1 ENOENT (No such file or directory)\n'
        x=A.parse_trace(trace(*tuple(P)[:2])+failed+trace("/usr/bin/ld"),ROWS)
        self.assertEqual(x["failedExecCount"],1)
        self.assertNotIn("/not/selected",str(x))
    def test_malformed_trace_fails_closed(self):
        for raw in (b"",b"bad",b"x"*(A.MAX_TRACE+1)):
            with self.assertRaises(ValueError):A.parse_trace(raw,ROWS)

if __name__=="__main__":unittest.main()
