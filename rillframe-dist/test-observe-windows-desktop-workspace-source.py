import importlib.util
from pathlib import Path
import unittest

path=Path(__file__).with_name("observe-windows-desktop-workspace-source.py")
spec=importlib.util.spec_from_file_location("observe",path)
p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)
OID="a"*40


class BatchFixture:
    def __init__(self,head,raw,tail=b"\n"):
        self.head=head;self.raw=raw;self.tail=tail;self.sent=[]
    def send(self,raw):self.sent.append(raw)
    def line(self):return self.head
    def exact(self,n):
        if n==1 and not self.raw:return self.tail
        out=self.raw[:n];self.raw=self.raw[n:];return out


class Reader(unittest.TestCase):
    def test_fixed_framing(self):
        raw=b"tiny"
        fixture=BatchFixture(OID.encode()+b" blob 4\n",raw)
        self.assertEqual(p.batch_object(fixture,OID,"blob",10,4),raw)
        self.assertEqual(fixture.sent,[OID.encode()+b"\n"])
        for bad in (b"a blob 4\n",OID.encode()+b" missing\n",OID.encode()+b" blob 04\n",
                    OID.encode()+b" blob 400000000\n",OID.encode()+b" tree 4\n",OID.encode()+b" blob 4\nsecret"):
            with self.assertRaises(ValueError):p.header(bad,OID,"blob",10,4)
        with self.assertRaises(ValueError):p.batch_object(BatchFixture(OID.encode()+b" blob 4\n",raw,b"!"),OID,"blob",10,4)

    def test_exact_scope_and_clean_env(self):
        env={"GITHUB_ACTIONS":"true","RUNNER_OS":"Linux","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_REPOSITORY":p.REPO,
             "GITHUB_REF":"refs/heads/main","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1",
             "GITHUB_WORKFLOW_REF":f"{p.REPO}/{p.WORKFLOW}@refs/heads/main","REVIEW_WORKSPACE_SOURCE":"true",
             "GITHUB_SHA":"a"*40,"GITHUB_RUN_ID":"42"}
        self.assertEqual(p.identity(env)["runId"],42)
        for k,v in (("GITHUB_REF","refs/heads/other"),("GITHUB_RUN_ATTEMPT","2"),("REVIEW_WORKSPACE_SOURCE","false"),
                    ("RUNNER_ENVIRONMENT","self-hosted"),("GITHUB_WORKFLOW_REF","external"),("GITHUB_RUN_ID","+1")):
            with self.assertRaises(ValueError):p.identity(dict(env,**{k:v}))
        clean=p.clean_env(Path("scratch"))
        self.assertEqual(clean["PATH"],"/usr/bin");self.assertEqual(clean["GIT_ALLOW_PROTOCOL"],"")
        self.assertEqual(clean["GIT_NO_LAZY_FETCH"],"1")
        self.assertNotIn("GH_TOKEN",clean);self.assertNotIn("GIT_ALTERNATE_OBJECT_DIRECTORIES",clean)

    def test_config_indirection_refused(self):
        valid=(b"[core]\n repositoryformatversion = 0\n filemode = true\n bare = false\n logallrefupdates = true\n"
               b"[remote \"origin\"]\n url = https://github.com/blastmann/rillframe-nsh\n fetch = +refs/heads/*:refs/remotes/origin/*\n"
               b"[gc]\n auto = 0\n[http \"https://github.com/\"]\n")
        p.check_local_config(valid)
        for bad in (b"[include]\n path = /outside\n",b"[includeIf \"gitdir:/outside\"]\n path = /outside",
                    b"[extensions]\n worktreeConfig = true",b"[extensions]\n partialclone = origin",
                    b"[credential]\n helper = !command",b"[alias]\n cat-file = !command",b"[core]\n worktree = /outside",
                    b"[remote \"origin\"]\n promisor = true",b"\0",b"[http \"https://github.com/\"]\n extraheader = secret",
                    b"[core]\n bare = true",b"[core]\n bare = false \\",
                    b"[core]\n bare = false # hidden",b"[core]\n \"worktree\" = /outside"):
            # Some variants create duplicated sections; mutation of the
            # existing section separately exercises the unknown key refusal.
            with self.assertRaises(ValueError):p.check_local_config(valid+bad)
        for bad in (valid.replace(b"filemode = true",b"worktree = /outside"),
                    valid.replace(b"bare = false",b"bare = false \\"),
                    valid.replace(b"url = https://github.com/blastmann/rillframe-nsh",b"url = file:///outside"),
                    valid.replace(b"fetch = +refs/heads/*:refs/remotes/origin/*",b"promisor = false"),
                    valid.replace(b"bare = false",b"bare = \"false\""),valid.replace(b"bare = false",b"bare = false\x0b"),b"[core]\n repositoryformatversion = 0\n"):
            with self.assertRaises(ValueError):p.check_local_config(bad)


    def test_refusal_output_only_fixed_phase_reason(self):
        valid=(b"[core]\n repositoryformatversion = 0\n filemode = true\n bare = false\n logallrefupdates = true\n"
               b"[remote \"origin\"]\n url = https://github.com/blastmann/rillframe-nsh\n fetch = +refs/heads/*:refs/remotes/origin/*\n")
        for raw,reason in ((valid+b"[includeIf \"gitdir:/private/credential\"]\n","section"),
                           (valid.replace(b"bare = false",b"bare = secret-value"),"key_value"),
                           (valid.replace(b"bare = false\n",b""),"required_fields"),
                           (valid+b"\xff","syntax")):
            with self.assertRaises(p.FixedRefusal) as caught:
                with p.phase("local_config"):p.check_local_config(raw)
            self.assertEqual(p.refusal_line(caught.exception),f"workspace_source_review_refused phase=local_config reason={reason}")
        with self.assertRaises(p.FixedRefusal) as caught:
            with p.phase("source_checkout"):
                with p.phase("raw_git_frame"):
                    p.need(False,"Git object deadline")
        self.assertEqual(p.refusal_line(caught.exception),"workspace_source_review_refused phase=raw_git_frame reason=deadline")
        with self.assertRaises(p.FixedRefusal) as caught:
            with p.phase("git_storage"):raise OSError("private/path SECRET")
        self.assertEqual(p.refusal_line(caught.exception),"workspace_source_review_refused phase=git_storage reason=io_refused")
        self.assertEqual(p.refusal_line(ValueError("SECRET")),"workspace_source_review_refused phase=identity reason=internal")
        invalid=p.FixedRefusal("local_config","section");invalid.phase="secret";invalid.reason="secret"
        self.assertEqual(p.refusal_line(invalid),"workspace_source_review_refused phase=identity reason=internal")

    def test_workflow_metadata_only(self):
        text=(path.parent.parent/".github/workflows/rillframe-windows-workspace-source-review.yml").read_text()
        self.assertIn("default: false",text);self.assertIn("permissions:\n  contents: read",text)
        self.assertIn(f"ref: {p.M['SOURCE']}",text);self.assertEqual(text.count("persist-credentials: false"),2)
        self.assertIn("path: ${{ runner.temp }}/nsh-workspace-source-review-only.json",text)
        self.assertEqual(text.count("actions/upload-artifact@"),1)
        self.assertNotIn("contents: write",text);self.assertNotIn(".tar",text)

    @unittest.skipUnless(__import__("sys").platform=="linux","actual local inert raw Git pipe requires Linux")
    def test_inert_local_objects_through_held_git_and_bounded_process(self):
        # Construct tiny inert Git object bytes directly, never fetch or
        # execute source. Exercise actual held executable, fd roots and pipes.
        import tempfile,time,zlib
        with tempfile.TemporaryDirectory(prefix="nsh-source-reader-fixture-") as d:
            root=Path(d);source=root/"source";git=source/".git";obj=git/"objects"
            obj.mkdir(parents=True);(git/"refs").mkdir();scratch=root/"scratch";scratch.mkdir()
            def put(kind,raw):
                oid=p.M["git_oid"](kind,raw);dest=obj/oid[:2]/oid[2:];dest.parent.mkdir(exist_ok=True)
                dest.write_bytes(zlib.compress(f"{kind} {len(raw)}\0".encode()+raw));return oid
            blob=b"fixture\n";oid=put("blob",blob)
            tree=put("tree",b"100644 file.txt\0"+bytes.fromhex(oid))
            body=b"tree "+tree.encode()+b"\nauthor Fixture <fixture@example.invalid> 0 +0000\ncommitter Fixture <fixture@example.invalid> 0 +0000\n\nfixture\n"
            commit=put("commit",body);(git/"HEAD").write_bytes(commit.encode()+b"\n")
            (git/"config").write_text("[core]\n repositoryformatversion = 0\n")
            budget=[65536];deadline=time.monotonic()+30
            with p.hold_git() as (fd,tool,verify_tool),p.hold_directories(source) as (src,_),p.hold_directories(git) as (gfd,_):
                with p.process(fd,src,gfd,["ls-tree","-r","-l","-z","--full-tree",tree],p.clean_env(scratch),deadline,budget) as proc:
                    listing=proc.all(4096);self.assertIn(oid.encode(),listing)
                with p.process(fd,src,gfd,["cat-file","--batch"],p.clean_env(scratch),deadline,budget) as proc:
                    self.assertEqual(p.batch_object(proc,commit,"commit",65536),body)
                    self.assertEqual(p.batch_object(proc,oid,"blob",1024,len(blob)),blob);proc.finish()
                verify_tool();self.assertGreater(tool["bytes"],0)
            self.assertGreater(budget[0],0);self.assertLess(budget[0],65536)

    @unittest.skipUnless(__import__("sys").platform=="linux","actual local owned group and dirfd requires Linux")
    def test_config_worktree_file_and_git_storage_refusal(self):
        import os,tempfile
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/"objects").mkdir()
            with p.hold_directories(root) as (fd,_):
                p.git_inventory(fd)
                for name in ("config.worktree","commondir","gitdir"):
                    f=root/name;f.write_text("untrusted")
                    try:
                        with self.assertRaises(ValueError):p.git_inventory(fd)
                    finally:f.unlink()
                (root/"worktrees").mkdir()
                with self.assertRaises(ValueError):p.git_inventory(fd)

    def test_cleanup_terminates_before_reap_even_if_root_already_exited(self):
        from unittest.mock import Mock,patch
        proc=object.__new__(p.BoundedProcess);proc.reaped=False;proc.buf=bytearray()
        root=Mock();root.pid=123;root.stdin.closed=False;root.stdout=Mock()
        proc.p=root
        observed=[]
        root.wait.side_effect=lambda **_:observed.append("wait")
        with patch.object(p.os,"killpg",side_effect=lambda *args:observed.append("killpg"),create=True),patch.object(p.signal,"SIGKILL",9,create=True):
            proc.close()
        self.assertEqual(observed,["killpg","wait"]);self.assertTrue(proc.reaped)
        root.poll.assert_not_called()

    @unittest.skipUnless(__import__("sys").platform=="linux","actual inert process group timeout requires Linux")
    def test_root_exit_descendant_holds_pipe_killed_before_root_reap(self):
        import os,subprocess,sys,time
        # Tiny owned synthetic process, never execute a real tool or source.
        # Root emits child's PID and exits; child keeps stdout open.
        code="import os,time; child=os.fork(); (time.sleep(60) if child==0 else (print(child,flush=True),os._exit(0)))"
        root=subprocess.Popen([sys.executable,"-B","-c",code],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                              start_new_session=True,bufsize=0)
        proc=object.__new__(p.BoundedProcess);proc.p=root;proc.deadline=time.monotonic()+3
        proc.remaining=[4096];proc.buf=bytearray();proc.reaped=False
        os.set_blocking(root.stdout.fileno(),False);os.set_blocking(root.stdin.fileno(),False)
        child=None
        try:
            child=int(proc.line().strip())
            # Root exit observed without reap. The descendant's live pipe
            # causes finish to time out, cleanup must kill exact group first.
            proc._observe_root_exit()
            with self.assertRaisesRegex(ValueError,"deadline"):proc.finish()
            self.assertIsNone(root.returncode)
        finally:proc.close()
        self.assertTrue(proc.reaped);self.assertEqual(root.returncode,0)
        self.assertIsNotNone(child)
        for _ in range(100):
            state=Path(f"/proc/{child}/stat")
            try:
                if state.read_text().rsplit(")",1)[1].split()[0]=="Z":break
            except FileNotFoundError:break
            time.sleep(.01)
        else:self.fail("owned descendant still running")


if __name__=="__main__":unittest.main()
