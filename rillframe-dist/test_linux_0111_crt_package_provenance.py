import hashlib
import pathlib
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch
import linux_0111_driver_discovery as d
import linux_0111_crt_package_provenance as c

class Provenance(unittest.TestCase):
    def good(self):
        return {"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted",
                "GITHUB_REPOSITORY":"blastmann/rillframe-nsh","GITHUB_REF":"refs/heads/dot/android-0111-release-graph",
                "GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","CANDIDATE":"true",
                "LINUX_CRT_ONLY":"true","ImageOS":"ubuntu24","ImageVersion":c.IMAGE,
                "EXPECTED_HEAD":"a"*40,"EXPECTED_TREE":"b"*40,"GITHUB_SHA":"a"*40,
                "GITHUB_RUN_ID":"52742764380",**{k:"false" for k in c.FALSE_FLAGS}}
    def test_exact_gate(self):
        env=self.good()
        c.gate(env,"Linux","x86_64")
        for key in env:
            changed=env|{key:"UNKNOWN"}
            with self.subTest(key=key),self.assertRaises(ValueError):
                c.gate(changed,"Linux","x86_64")
        with self.assertRaises(ValueError):
            c.gate(env,"Windows","AMD64")
    def test_owner_exact(self):
        path=next(iter(c.PINS))
        raw=("libgcc-13-dev:amd64: "+path+"\n").encode()
        self.assertEqual(c.owner_line(raw,path),"libgcc-13-dev:amd64")
        for b in (raw+raw,raw.replace(b": ",b", other: "),raw.replace(path.encode(),b"/tmp/other"),raw[:-1]):
            with self.subTest(raw=b),self.assertRaises(ValueError):
                c.owner_line(b,path)
    def test_package(self):
        b=b"libgcc-13-dev:amd64\t13.3.0-6ubuntu2~24.04.1\tgcc-13\t13.3.0-6ubuntu2~24.04.1\tamd64\tinstall ok installed\n"
        row=c.package_line(b,"libgcc-13-dev:amd64")
        self.assertEqual(row["sourcePackage"],"gcc-13")
        for raw in (b+b,b.replace(b"gcc-13\t",b"/tmp/evil\t"),b.replace(b"amd64\tinstall",b"arm64\tinstall"),b[:-1]):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                c.package_line(raw,"libgcc-13-dev:amd64")
        with self.assertRaises(ValueError):
            c.package_line(b,"libc6-dev:amd64")
    def test_md5_exact(self):
        p=next(iter(c.PINS)); b=b"test"; digest=hashlib.md5(b,usedforsecurity=False).hexdigest()
        raw=(digest+"  "+p[1:]+"\n").encode()
        self.assertEqual(c.md5_record(raw,p,b),digest)
        for x in (raw+raw,raw.replace(p[1:].encode(),b"tmp/other"),raw.replace(digest.encode(),b"0"*32)):
            with self.subTest(raw=x),self.assertRaises(ValueError):
                c.md5_record(x,p,b)
        with self.assertRaises(ValueError):
            c.md5_record(raw,p,b"changed")
    def test_bounded_diagnostic(self):
        pr=c.Progress()
        p=next(iter(c.PINS));pr.set("object-identity",p)
        self.assertEqual(c.failure_label(ValueError("CRT_PRIOR_HASH"),pr),
                         "LINUX_CRT_PROVENANCE_NONPASS stage=object-identity object=gcc-crtbeginS.o reason=CRT_PRIOR_HASH")
        self.assertNotIn("secret",c.failure_label(ValueError("/home/secret"),pr))
        self.assertIn("reason=UNCLASSIFIED",c.failure_label(ValueError("/home/secret"),pr))
        self.assertIn("reason=OS_ERROR errno=2",c.failure_label(FileNotFoundError(2,"/home/secret"),pr))
        with self.assertRaises(ValueError):pr.set("secret")
        with self.assertRaises(ValueError):pr.set("object-identity","/home/secret")
    def test_owned_query_timeout_scope(self):
        held=MagicMock();held.path=c.DPKG
        def verify(fn,module,deadline,bound):
            path=MagicMock();path.resolve.return_value=held.path
            proc=MagicMock();proc.poll.return_value=None
            sel=MagicMock();sel.get_map.return_value=True;sel.select.return_value=[]
            with patch.object(c,"DPKG",path), patch.object(module.time,"monotonic",side_effect=[0,0,0,bound+1]), \
                    patch.object(module.subprocess,"Popen") as popen, patch.object(module.selectors,"DefaultSelector") as selector:
                popen.return_value.__enter__.return_value=proc
                selector.return_value.__enter__.return_value=sel
                with self.assertRaisesRegex(ValueError,"LINUX_DRIVER_TIMEOUT"):
                    fn(path,deadline)
                self.assertEqual(sel.select.call_args.args,(bound,))
                proc.kill.assert_called_once_with()
                proc.wait.assert_called_once_with(timeout=2)
                self.assertTrue(popen.call_args.kwargs["start_new_session"])
                self.assertFalse(popen.call_args.kwargs["shell"])
        verify(lambda path,deadline:c.crt_query(["-S",next(iter(c.PINS))],held,deadline),c,90,15)
        verify(lambda path,deadline:c.crt_query(["-S",next(iter(c.PINS))],held,deadline),c,5,5)
        verify(lambda path,deadline:d.query(path,["-S",next(iter(c.PINS))],held,deadline),d,90,3)
        with self.assertRaisesRegex(ValueError,"CRT_QUERY_ARGS"):
            c.crt_query(["-S","/tmp/unapproved"],held,90)
        with self.assertRaisesRegex(ValueError,"CRT_QUERY_ARGS"):
            c.crt_query(["-W","-f=anything","libc6"],held,90)
        self.assertEqual(c.CRT_WALL_SECONDS,90)
    def test_local_notice_mode_gate_separate(self):
        for uid,mode in ((1000,0o100644),(0,0o100664),(0,0o100646)):
            with self.subTest(uid=uid,mode=mode), \
                    patch.object(c.Path,"resolve",lambda self,strict:self), \
                    patch.object(c.Path,"stat",return_value=SimpleNamespace(st_uid=uid,st_mode=mode)), \
                    patch.object(c,"Held") as hold,patch.object(c.os,"open") as opener:
                result,notice,alias=c.observe_notice(None,"libgcc-13-dev:amd64")
                self.assertEqual(result,{"noticeObserved":False,"mode":{
                    "uidRoot":uid==0,"groupWritable":bool(mode&stat.S_IWGRP),
                    "otherWritable":bool(mode&stat.S_IWOTH)}})
                self.assertIsNone(notice);self.assertIsNone(alias);hold.assert_not_called();opener.assert_not_called()
        self.assertTrue(c.notice_allowed(c.notice_mode(SimpleNamespace(st_uid=0,st_mode=0o100644))))
    def test_initial_good_open_bad_never_reads_or_hashes(self):
        initial=SimpleNamespace(st_uid=0,st_mode=0o100644,st_dev=1,st_ino=5,st_size=42,st_mtime_ns=1,st_ctime_ns=1)
        for opened in (
            SimpleNamespace(**(vars(initial)|{"st_uid":1000})),
            SimpleNamespace(**(vars(initial)|{"st_mode":0o100664})),
            SimpleNamespace(**(vars(initial)|{"st_mode":0o100646})),
        ):
            with self.subTest(mode=opened.st_mode,uid=opened.st_uid), \
                    patch.object(c.Path,"resolve",lambda self,strict:self),patch.object(c.Path,"stat",return_value=initial), \
                    patch.object(c.os,"O_NOFOLLOW",0x20000,create=True),patch.object(c.os,"open",return_value=7) as opener, \
                    patch.object(c.os,"fstat",return_value=opened),patch.object(c.os,"fdopen") as fdopen, \
                    patch.object(c.os,"close") as close,patch.object(c,"sha") as digest,patch.object(c,"Held") as generic:
                result,notice,alias=c.observe_notice(None,"libgcc-13-dev:amd64")
                self.assertFalse(result["noticeObserved"]);self.assertIsNone(notice);self.assertIsNone(alias)
                self.assertEqual(opener.call_args.args[1],c.os.O_RDONLY|c.os.O_NOFOLLOW)
                fdopen.assert_not_called();digest.assert_not_called();generic.assert_not_called();close.assert_called_once_with(7)
        changed=SimpleNamespace(**(vars(initial)|{"st_ino":6}))
        with patch.object(c.Path,"resolve",lambda self,strict:self),patch.object(c.Path,"stat",return_value=initial), \
             patch.object(c.os,"O_NOFOLLOW",0x20000,create=True),patch.object(c.os,"open",return_value=7), \
             patch.object(c.os,"fstat",return_value=changed),patch.object(c.os,"fdopen") as fdopen, \
             patch.object(c.os,"close") as close,patch.object(c,"sha") as digest:
            with self.assertRaisesRegex(ValueError,"CRT_NOTICE_CHANGED"):c.observe_notice(None,"libgcc-13-dev:amd64")
            fdopen.assert_not_called();digest.assert_not_called();close.assert_called_once_with(7)
    def test_notice_descriptor_checks_before_every_read(self):
        raw=b"verified notice"
        good=SimpleNamespace(st_uid=0,st_mode=0o100644,st_dev=1,st_ino=5,st_size=len(raw),st_mtime_ns=1,st_ctime_ns=1)
        file=MagicMock();file.fileno.return_value=7;file.read.return_value=raw
        path=MagicMock();path.resolve.return_value=path;path.stat.return_value=good
        with patch.object(c.os,"fstat",return_value=good):
            held=c.NoticeHeld(path,file,good)
            self.assertEqual(held.read(),raw)
            self.assertEqual(held.digest,hashlib.sha256(raw).hexdigest())
        file.read.reset_mock()
        bad=SimpleNamespace(**(vars(good)|{"st_mode":0o100664}))
        with patch.object(c.os,"fstat",return_value=bad):
            with self.assertRaisesRegex(ValueError,"CRT_FILE_MODE"):held.read()
            file.read.assert_not_called()
    def test_all_five_md5_before_notice_candidate(self):
        paths=list(c.PINS)
        data={p:("fixture:"+p).encode() for p in paths};objects={}
        for i,p in enumerate(paths):
            h=MagicMock();h.key=(1,i+1);h.size,h.digest=c.PINS[p]
            objects[p]=(h,data[p])
        md=MagicMock();md.digest="1"*64
        good=b"".join((hashlib.md5(data[p],usedforsecurity=False).hexdigest()+"  "+p[1:]+"\n").encode() for p in paths)
        dpkg=MagicMock();dpkg.size=137792;dpkg.digest=c.DPKG_SHA
        mode={"uidRoot":False,"groupWritable":False,"otherWritable":False}
        def query(args,held,deadline):
            if args[0]=="-S":return ("libgcc-13-dev:amd64: "+args[1]+"\n").encode(),{}
            return b"libgcc-13-dev:amd64\t13.3.0-6ubuntu2~24.04.1\tgcc-13\t13.3.0-6ubuntu2~24.04.1\tamd64\tinstall ok installed\n",{}
        def run(raw,expect_notice):
            md.read.return_value=raw
            with patch.object(c.platform,"system",return_value="Linux"),patch.object(c.platform,"machine",return_value="x86_64"), \
                 patch.object(c,"identity",return_value=({},dpkg)),patch.object(c,"root_readonly"), \
                 patch.object(c,"exact_object",side_effect=lambda stack,p:objects[p]),patch.object(c,"crt_query",side_effect=query), \
                 patch.object(c.Path,"resolve",lambda self,strict:self),patch.object(c,"Held",return_value=md), \
                 patch.object(c,"observe_notice",return_value=({"noticeObserved":False,"mode":mode},None,None)) as notice:
                if expect_notice:
                    result,raw_notices=c.observe(self.good())
                    self.assertTrue(result["provenanceCandidate"])
                    self.assertTrue(result["allPackageFileMd5Matched"])
                    self.assertEqual(len(result["rows"]),5)
                    self.assertFalse(result["allLocalNoticesObserved"])
                    self.assertFalse(result["officialSourceArchiveAndNoticeVerified"])
                    self.assertFalse(result["releaseAuthorized"])
                    self.assertEqual(raw_notices,{})
                    notice.assert_called_once()
                else:
                    with self.assertRaisesRegex(ValueError,"CRT_PACKAGE_MD5"):c.observe(self.good())
                    notice.assert_not_called()
        run(good,True)
        run(good.replace(hashlib.md5(data[paths[-1]],usedforsecurity=False).hexdigest().encode(),b"0"*32),False)
        run(good+good,False)
    def test_workflow_exclusive(self):
        root=pathlib.Path(__file__).resolve().parents[1]
        workflow=(root/".github/workflows/rillframe-promote.yml").read_bytes()
        self.assertEqual(workflow,(root/"rillframe-dist/android-0111-material-observation.yml.in").read_bytes())
        lines=[x for x in workflow.decode().splitlines() if x.startswith("    if: github.repository")]
        self.assertEqual(len(lines),8)
        self.assertEqual(sum("inputs.observe_linux_crt_only == false" in line for line in lines),7)
        self.assertEqual(sum("inputs.observe_linux_crt_only == true" in line for line in lines),1)
        job=workflow.decode().split("  linux_crt_package_provenance:",1)[1].split("\n  android_relink_tiny_fixture:",1)[0]
        self.assertIn("inputs.observe_linux_crt_only == true",job.splitlines()[1])
        for forbidden in ("apt-get","setup-rust","cargo ","sdkmanager","sudo ","attest-build","checkout@v"):
            self.assertNotIn(forbidden,job)
        self.assertIn("ImageVersion",job)
        self.assertEqual(len(c.PINS),5)

if __name__=="__main__":unittest.main()
