import unittest
from contextlib import contextmanager
from unittest.mock import patch
import windows_0111_fullpath_rsp as M

def archive(*members):
    raw=b"!<arch>\n"
    for name,body in members:
        raw += (name.ljust(16,b" ")+b"0".ljust(12,b" ")+b"0".ljust(6,b" ")*2+
                b"0".ljust(8,b" ")+str(len(body)).encode().ljust(10,b" ")+b"\x60\n"+
                body+(b"\n" if len(body)&1 else b""))
    return raw

def rsp(*names):
    return ("\r\n".join('"'+p+'"' for p in names)+"\r\n").encode("ascii")

def mapraw(*origins):
    return (b" Address Publics by Value Rva+Base Lib:Object\n"+
            b"".join(b" 0001:00000001 foo 0000000180001000 f "+p+b"\n" for p in origins))

class TestFullpath(unittest.TestCase):
    def test_dormant_exact_linker_and_output(self):
        with self.assertRaisesRegex(ValueError,"DORMANT"):
            M.option("a"*64,M.LINKER,r"C:\work\root-link-inputs.rsp")
        with patch.object(M,"APPROVED_POLICY_SHA256","a"*64):
            self.assertEqual(M.option("a"*64,M.LINKER,r"C:\work\root-link-inputs.rsp"),
                             r"/LINKREPROFULLPATHRSP:C:\work\root-link-inputs.rsp")
            for which in ({**M.LINKER,"version":"14.10"}, {**M.LINKER,"bytes":1}):
                with self.assertRaises(ValueError):M.option("a"*64,which,r"C:\work\root-link-inputs.rsp")
            for p in (r"C:\work\foreign.rsp",r"C:\work\..\root-link-inputs.rsp"):
                with self.assertRaises(ValueError):M.option("a"*64,M.LINKER,p)
    def test_documented_rows_and_encoding(self):
        p=r"C:\work dir\root.obj"
        self.assertEqual(M.parse_rsp(rsp(p,p)),[p,p])
        self.assertEqual(M.parse_rsp(b"\xff\xfe"+rsp(p).decode().encode("utf-16-le")),[p])
        self.assertEqual(M.parse_rsp(b"\xef\xbb\xbf"+rsp(p)),[p])
    def test_unrecognized_response_rejected(self):
        for raw in (b"",b"bad\r\n",b'"/OUT:foreign.dll"\n',b'"C:\\bad\\..\\foo.obj"\n',
                    b'"C:\\a\\foo.obj" "C:\\a\\bar.obj"\n',b'"C:\\a\\foo.obj"\n\n',
                    b'"\\\\server\\foo.obj"\n',b'"C:\\a\\foo.obj:ads"\n',
                    b'"C:\\a\\CON.obj"\n',b'"C:\\a\\foo.dll"\n',b'"C:\\a\\foo\xff.obj"\n',
                    b'"C:\\a\\foo.obj"\r'):
            with self.subTest(raw=raw),self.assertRaises(ValueError):M.parse_rsp(raw)
    def test_archive_long_member_and_duplicate(self):
        a=archive((b"//",b"C:\\leaf\\origin.obj/\n"),(b"/0",b"abc"),(b"other.obj/",b"xyz"))
        result=M.archive_candidates(lambda: iter((a[:13],a[13:])),M.meta(a),{b"origin.obj",b"other.obj",b"missing.obj"})
        self.assertEqual(result[b"origin.obj"]["member"]["sha256"],M.sha(b"abc"))
        self.assertEqual(result[b"other.obj"]["status"],"UNIQUE_HELD_MEMBER_CANDIDATE")
        self.assertEqual(result[b"missing.obj"]["status"],"MEMBER_MISSING")
        a=archive((b"origin.obj/",b"abc"),(b"origin.obj/",b"def"))
        self.assertEqual(M.archive_candidates(lambda:iter((a,)),M.meta(a),{b"origin.obj"})[b"origin.obj"]["status"],"MEMBER_AMBIGUOUS")
    def test_archive_unknown_is_not_integrity_waiver(self):
        a=archive((b"#1/4",b"abcd"))
        self.assertEqual(M.archive_candidates(lambda:iter((a,)),M.meta(a),{b"x"})[b"x"]["status"],"ARCHIVE_FORMAT_UNRESOLVED")
        with self.assertRaisesRegex(ValueError,"digest"):
            M.archive_candidates(lambda:iter((a[:-1]+b"x",)),M.meta(a),{b"x"})
    def fixture(self):
        a=r"C:\target\foo.lib"; b=r"C:\sdk\bar.lib"; obj=r"C:\target\root.obj"
        data={a:archive((b"one.obj/",b"one")),b:archive((b"two.obj/",b"two")),obj:b"obj"}
        roots={"target":r"C:\target","sdk-um":r"C:\sdk"}
        events=[]
        @contextmanager
        def held(path,root,maximum):
            events.append(("enter",path))
            yield {"path":path,"meta":M.meta(data[path]),"chunks":lambda:iter((data[path],))}
            events.append(("exit",path))
        return a,b,obj,data,roots,events,held
    def test_time_bound_is_not_unknown_archive(self):
        a=archive((b"one.obj/",b"data"))
        with self.assertRaisesRegex(ValueError,"time bound"):
            M.archive_candidates(lambda:iter((a,)),M.meta(a),{b"one.obj"},deadline=-1)
    def test_projection_crossbinds_both_known_roles_no_raw_or_authority(self):
        a,b,obj,data,roots,events,held=self.fixture()
        result=M.project(rsp(a,b,obj,a),mapraw(b"foo:one.obj",b"bar:two.obj",b"other:x.obj"),roots,
                         {a:M.meta(data[a])},held,expanded_argument_sha="a"*64,dll=M.meta(b"dll"),linker=M.LINKER)
        self.assertEqual(result["uniqueInputCount"],3)
        self.assertEqual(len(result["inputRows"]),4)
        self.assertEqual([r["status"] for r in result["origins"]].count("UNIQUE_HELD_MEMBER_CANDIDATE"),2)
        self.assertEqual(len(events),6)
        self.assertNotIn("C:\\",str(result))
        self.assertNotIn("one.obj",str(result))
        for k in ("completeLinkedClosureVerified","cleanRelinkVerified","rightsApproved","retentionAuthorized","releaseAuthorized"):
            self.assertIs(result[k],False)
    def test_projection_unknown_root_missing_or_changed_direct_and_alias(self):
        a,b,obj,data,roots,events,held=self.fixture()
        for paths,direct in (((b,obj),{a:M.meta(data[a])}),
                             ((a,obj),{a:M.meta(b"wrong")}),
                             ((a,r"C:\foreign\bad.obj"),{a:M.meta(data[a])}),
                             ((a,a.upper()),{a:M.meta(data[a])})):
            with self.assertRaises(ValueError):
                M.project(rsp(*paths),mapraw(b"foo:one.obj"),roots,direct,held,
                          expanded_argument_sha="a"*64,dll=M.meta(b"dll"),linker=M.LINKER)
    def test_ambiguous_origin_never_selected(self):
        a,b,obj,data,roots,events,held=self.fixture()
        b=r"C:\sdk\foo.lib"; data[b]=data[a]
        q=M.project(rsp(a,b),mapraw(b"foo:one.obj"),roots,{a:M.meta(data[a])},held,
                    expanded_argument_sha="a"*64,dll=M.meta(b"dll"),linker=M.LINKER)
        self.assertEqual(q["origins"][0]["status"],"ARCHIVE_ORIGIN_AMBIGUOUS")

if __name__=="__main__":
    unittest.main()
