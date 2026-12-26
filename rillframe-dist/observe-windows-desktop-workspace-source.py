"""Explicit fresh hosted workspace-source observation. No raw output or build."""
import contextlib
import hashlib
import os
from pathlib import Path
import re
import runpy
import select
import signal
import stat
import subprocess
import sys
import tempfile
import time

M=runpy.run_path(str(Path(__file__).with_name("project-windows-desktop-workspace-source.py")))
REPO="blastmann/rillframe-nsh"
WORKFLOW=".github/workflows/rillframe-windows-workspace-source-review.yml"
GIT="/usr/bin/git"
MIB=1024**2
GIT_CAP=16*MIB
# Limits for already acquired, fresh source checkout's Git storage; no
# assertion that Actions checkout imposes a streaming transport byte quota.
GIT_STORE_CAP=128*MIB
GIT_STORE_ENTRIES=12000
TRANSPORT_CAP=M["CAP"]+M["MAX_LISTING"]+M["MAX_COMMIT"]+2*MIB
DEADLINE_SECONDS=180
RECEIPT_CAP=128*1024
HEX=re.compile(r"[0-9a-f]{40}\Z")
HEADER=re.compile(rb"([0-9a-f]{40}) (blob|commit) (0|[1-9][0-9]{0,8})\n\Z")


PHASES=frozenset(("identity","proof_checkout","scratch","git_tool","source_checkout","detached_head","shallow_boundary",
                  "local_config","git_storage","source_recheck","tree_listing","raw_git_frame","source_manifest","receipt"))
REASONS=frozenset(("refused","io_refused","deadline","output_cap","frame","section","key_value","required_fields","syntax","internal"))
# Map only our own exact fixed literals. Never report arbitrary exception text.
FIXED_REASONS={"Git object deadline":"deadline","Git transport byte cap":"output_cap",
               "Git command output cap":"output_cap","Git read frame cap":"output_cap","Git header cap":"output_cap",
               "Git batch object size":"frame","Git batch header identity":"frame","Git object delimiter":"frame",
               "unexpected Git trailing bytes":"frame","truncated Git object":"frame","truncated Git header":"frame",
               "Git local config syntax":"syntax","Git local config section refused":"section",
               "Git local config key/value refused":"key_value","fresh checkout config fields absent":"required_fields"}


class FixedRefusal(ValueError):
    def __init__(self,phase,reason):
        # A malformed or unexpected internal diagnostic cannot escape raw text.
        self.phase=phase if phase in PHASES else "identity"
        self.reason=reason if reason in REASONS else "internal"
        super().__init__("workspace_source_review_refused")


class GuardRefusal(ValueError):
    def __init__(self,message):
        self.reason=FIXED_REASONS.get(message,"refused")
        super().__init__(message)


def need(ok,msg):
    if not ok:raise GuardRefusal(msg)


@contextlib.contextmanager
def phase(phase_name):
    try:yield
    except FixedRefusal:raise
    except GuardRefusal as exc:raise FixedRefusal(phase_name,exc.reason) from None
    except UnicodeError:raise FixedRefusal(phase_name,"syntax") from None
    except subprocess.TimeoutExpired:raise FixedRefusal(phase_name,"deadline") from None
    except OSError:raise FixedRefusal(phase_name,"io_refused") from None
    except ValueError:raise FixedRefusal(phase_name,"refused") from None
    except Exception:raise FixedRefusal(phase_name,"internal") from None


@contextlib.contextmanager
def guarded(phase_name,manager):
    with phase(phase_name):
        with manager as value:yield value


def refusal_line(exc):
    # Revalidate even the fixed subclass's fields at the logging boundary.
    if type(exc) is FixedRefusal and exc.phase in PHASES and exc.reason in REASONS:
        return f"workspace_source_review_refused phase={exc.phase} reason={exc.reason}"
    return "workspace_source_review_refused phase=identity reason=internal"


def identity(env):
    fixed={"GITHUB_ACTIONS":"true","RUNNER_OS":"Linux","RUNNER_ENVIRONMENT":"github-hosted",
           "GITHUB_REPOSITORY":REPO,"GITHUB_REF":"refs/heads/main","GITHUB_EVENT_NAME":"workflow_dispatch",
           "GITHUB_RUN_ATTEMPT":"1","GITHUB_WORKFLOW_REF":f"{REPO}/{WORKFLOW}@refs/heads/main",
           "REVIEW_WORKSPACE_SOURCE":"true"}
    need(all(env.get(k)==v for k,v in fixed.items()) and HEX.fullmatch(env.get("GITHUB_SHA","")) and
         re.fullmatch(r"[1-9][0-9]{0,17}",env.get("GITHUB_RUN_ID","")),"fixed hosted source review request")
    return {"repository":REPO,"recipeHeadSha":env["GITHUB_SHA"],"sourceRef":"refs/heads/main",
            "workflowPath":WORKFLOW,"runId":int(env["GITHUB_RUN_ID"]),"runAttempt":1}


def stat_key(info):
    return (info.st_dev,info.st_ino,info.st_mode,info.st_size,info.st_mtime_ns,info.st_ctime_ns,info.st_nlink)


def dir_key(info):
    return (info.st_dev,info.st_ino,info.st_mode)


@contextlib.contextmanager
def hold_directories(path):
    # Hold each ordinary absolute ancestor using relative no-follow opens.
    need(type(path) is Path or isinstance(path,Path),"path type")
    need(path.is_absolute() and path.anchor=="/" and ".." not in path.parts,"absolute ordinary path required")
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
    fds=[];keys=[]
    try:
        fd=os.open("/",flags);fds.append(fd);keys.append(dir_key(os.fstat(fd)))
        for name in path.parts[1:]:
            fd=os.open(name,flags,dir_fd=fd);fds.append(fd);keys.append(dir_key(os.fstat(fd)))
        def verify():
            need(dir_key(os.stat("/",follow_symlinks=False))==keys[0],"root directory changed")
            for i,name in enumerate(path.parts[1:],1):
                need(dir_key(os.fstat(fds[i]))==keys[i] and
                     dir_key(os.stat(name,dir_fd=fds[i-1],follow_symlinks=False))==keys[i],"held directory changed")
        verify();yield fd,verify;verify()
    finally:
        for fd in reversed(fds):os.close(fd)


def file_digest(fd,cap):
    info=os.fstat(fd);need(stat.S_ISREG(info.st_mode) and 0<info.st_size<=cap and info.st_nlink>=1,"ordinary bounded executable required")
    h=hashlib.sha256();used=0;os.lseek(fd,0,os.SEEK_SET)
    while used<info.st_size:
        b=os.read(fd,min(MIB,info.st_size-used));need(b,"truncated held executable")
        used+=len(b);h.update(b)
    need(os.read(fd,1)==b"" and stat_key(os.fstat(fd))==stat_key(info),"held executable changed")
    return {"bytes":used,"sha256":h.hexdigest()}


@contextlib.contextmanager
def hold_git():
    path=Path(GIT)
    with hold_directories(path.parent) as (parent,recheck):
        # Root-owned trusted hosted OS path, no PATH/caller wrapper or symlink.
        for d in (Path("/"),Path("/usr"),path.parent):
            i=d.lstat();need(i.st_uid==0 and not i.st_mode&0o022,"untrusted Git ancestor")
        fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
        try:
            initial=os.fstat(fd);key=stat_key(initial)
            need(initial.st_uid==0 and not initial.st_mode&0o022 and initial.st_mode&0o111,"untrusted Git executable")
            row=file_digest(fd,GIT_CAP)
            def verify():
                recheck()
                need(stat_key(os.stat(path.name,dir_fd=parent,follow_symlinks=False))==key and
                     stat_key(os.fstat(fd))==key and file_digest(fd,GIT_CAP)==row,"Git executable identity changed")
            verify();yield fd,row,verify;verify()
        finally:os.close(fd)


def read_at(fd,name,cap):
    f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
    try:
        before=os.fstat(f);need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<before.st_size<=cap,"ordinary Git metadata required")
        raw=b""
        while len(raw)<before.st_size:
            b=os.read(f,min(65536,before.st_size-len(raw)));need(b,"truncated Git metadata");raw+=b
        need(os.read(f,1)==b"" and stat_key(os.fstat(f))==stat_key(before) and
             stat_key(os.stat(name,dir_fd=fd,follow_symlinks=False))==stat_key(before),"Git metadata changed")
        return raw
    finally:os.close(f)


def git_inventory(fd):
    """Bound and reobserve all ordinary .git paths; no alternates or aliases."""
    root=os.fstat(fd);need(root.st_uid==os.getuid() and not root.st_mode&0o022,"untrusted Git root");rows=[];total=0;seen=set()
    def walk(parent,prefix,depth):
        nonlocal total
        need(depth<=8,"Git storage depth")
        with os.scandir(parent) as stream:
            for entry in stream:
                name=entry.name;rel=prefix+name;fold=rel.casefold()
                need(re.fullmatch(r"[A-Za-z0-9_.+/-]{1,240}",rel) and name not in (".","..") and
                     fold not in seen and len(seen)<GIT_STORE_ENTRIES,"Git storage path/inventory")
                seen.add(fold);info=entry.stat(follow_symlinks=False)
                need(info.st_dev==root.st_dev and info.st_uid==os.getuid() and not info.st_mode&0o022,
                     "untrusted Git storage object")
                need(fold not in ("objects/info/alternates","objects/info/http-alternates","commondir","gitdir","config.worktree","info/grafts") and
                     not fold.startswith(("refs/replace","worktrees/")) and fold!="worktrees" and not fold.endswith((".promisor",".lock")),"Git alternate/promisor/replace/lock refused")
                if stat.S_ISDIR(info.st_mode):
                    child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
                    try:
                        need(dir_key(os.fstat(child))==dir_key(info),"Git storage directory changed")
                        rows.append((rel,stat_key(info)));walk(child,rel+"/",depth+1)
                    finally:os.close(child)
                else:
                    need(stat.S_ISREG(info.st_mode) and info.st_nlink==1,"linked or special Git object refused")
                    total+=info.st_size;need(0<=total<=GIT_STORE_CAP,"Git storage byte cap")
                    rows.append((rel,stat_key(info)))
    walk(fd,"",0)
    return (tuple(sorted(rows)),total)


def check_local_config(raw):
    """Only the ordinary keys of a fresh detached Actions checkout.

    Reject all other Git syntax rather than interpreting opaque quoting,
    includes, worktree configuration, aliases, helper commands or escapes.
    """
    text=raw.decode("ascii","strict")
    need(all(32<=ord(c)<127 or c in "\t\r\n" for c in text) and
         "\r" not in text.replace("\r\n",""),"Git local config syntax")
    allowed={
        "core":{"repositoryformatversion":{"0"},"filemode":{"true"},"bare":{"false"},
                "logallrefupdates":{"true"},"sparsecheckout":{"false"}},
        'remote "origin"':{"url":{"https://github.com/blastmann/rillframe-nsh","https://github.com/blastmann/rillframe-nsh.git"},
                           "fetch":{"+refs/heads/*:refs/remotes/origin/*"}},
        "gc":{"auto":{"0"}},
        # Checkout may leave the credential section empty after unset.
        'http "https://github.com/"':{},
        "index":{"sparse":{"false"}},
    }
    sections=set();seen={};section=None
    for line in text.splitlines():
        if not line.strip():continue
        # No escapes, continuation, comments, inline comments or arbitrary
        # quoted values. Exact section spelling; keys case-insensitive.
        match=re.fullmatch(r"\[([^\[\]\\]+)\]",line)
        if match:
            section=match[1]
            need(section in allowed and section not in sections,"Git local config section refused")
            sections.add(section);continue
        match=re.fullmatch(r"[ \t]*([A-Za-z][A-Za-z0-9]*)[ \t]*=[ \t]*([^ \t\\#;\x00-\x1f]+)[ \t]*",line)
        need(match is not None and section is not None,"Git local config syntax")
        key=match[1].lower();value=match[2];pair=(section,key)
        need(pair not in seen and key in allowed[section] and value in allowed[section][key],"Git local config key/value refused")
        seen[pair]=value
    required={("core","repositoryformatversion"),("core","filemode"),("core","bare"),("core","logallrefupdates"),('remote "origin"',"url"),('remote "origin"',"fetch")}
    need(required<=seen.keys(),"fresh checkout config fields absent")


@contextlib.contextmanager
def held_source(path):
    with hold_directories(path) as (source,verify_source):
        with hold_directories(path/".git") as (git,verify_git):
            with phase("detached_head"):
                head=read_at(git,"HEAD",41)
                need(head==M["SOURCE"].encode()+b"\n","exact detached source HEAD")
            with phase("shallow_boundary"):
                shallow=read_at(git,"shallow",41)
                need(shallow==head,"exact first-depth source boundary")
            with phase("local_config"):
                config=read_at(git,"config",64*1024);check_local_config(config)
            with phase("git_storage"):
                before=git_inventory(git)
            def verify():
                with phase("source_recheck"):
                    verify_source();verify_git()
                    need(read_at(git,"HEAD",41)==head and read_at(git,"shallow",41)==shallow and
                         read_at(git,"config",64*1024)==config and git_inventory(git)==before,"source Git storage changed")
            verify();yield source,git,before[1],verify;verify()


def clean_env(scratch):
    return {"PATH":"/usr/bin","HOME":str(scratch),"TMPDIR":str(scratch),"LC_ALL":"C","TZ":"UTC",
            "GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null","GIT_CONFIG_SYSTEM":"/dev/null",
            "GIT_OPTIONAL_LOCKS":"0","GIT_NO_REPLACE_OBJECTS":"1","GIT_TERMINAL_PROMPT":"0",
            "GIT_PROTOCOL_FROM_USER":"0","GIT_ALLOW_PROTOCOL":"","GIT_CONFIG_COUNT":"0","GIT_NO_LAZY_FETCH":"1"}


def header(raw,requested,kind,maximum,exact=None):
    m=HEADER.fullmatch(raw)
    need(m is not None and m[1].decode()==requested and m[2].decode()==kind,"Git batch header identity")
    n=int(m[3]);need(0<=n<=maximum and (exact is None or n==exact),"Git batch object size")
    return n


class BoundedProcess:
    """One owned child group; bounded nonblocking I/O and one total deadline."""
    def __init__(self,fd,source,gitdir,args,env,deadline,remaining):
        executable=f"/proc/self/fd/{fd}"
        self.p=subprocess.Popen([GIT,"--no-replace-objects","--git-dir",f"/proc/self/fd/{gitdir}",
                                "-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null",*args],
                                executable=executable,cwd=f"/proc/self/fd/{source}",env=env,
                                pass_fds=(fd,source,gitdir),stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL,start_new_session=True,bufsize=0)
        self.deadline=deadline;self.remaining=remaining;self.buf=bytearray();self.reaped=False
        try:
            os.set_blocking(self.p.stdout.fileno(),False);os.set_blocking(self.p.stdin.fileno(),False)
        except BaseException:
            self.close();raise
    def _wait(self,reads,writes):
        remain=self.deadline-time.monotonic();need(remain>0,"Git object deadline")
        r,w,_=select.select(reads,writes,[],remain);need(r or w,"Git object deadline")
    def _read(self,n):
        self._wait([self.p.stdout.fileno()],[])
        b=os.read(self.p.stdout.fileno(),min(n,65536))
        self.remaining[0]-=len(b);need(self.remaining[0]>=0,"Git transport byte cap")
        return b
    def exact(self,n):
        need(0<=n<=M["MAX_BLOB"],"Git read frame cap")
        out=bytearray()
        if self.buf:
            take=min(n,len(self.buf));out.extend(self.buf[:take]);del self.buf[:take]
        while len(out)<n:
            b=self._read(n-len(out));need(b,"truncated Git object")
            out.extend(b)
        return bytes(out)
    def line(self,maximum=128):
        while b"\n" not in self.buf:
            need(len(self.buf)<maximum,"Git header cap")
            b=self._read(maximum-len(self.buf));need(b,"truncated Git header");self.buf.extend(b)
        index=self.buf.index(b"\n")+1;need(index<=maximum,"Git header cap")
        out=bytes(self.buf[:index]);del self.buf[:index];return out
    def send(self,raw):
        need(type(raw) is bytes and 0<len(raw)<=128,"Git request cap")
        while raw:
            self._wait([],[self.p.stdin.fileno()])
            n=os.write(self.p.stdin.fileno(),raw);need(n>0,"Git request refused");raw=raw[n:]
    def all(self,maximum):
        self.p.stdin.close();out=bytearray()
        while True:
            b=self._read(min(65536,maximum-len(out)+1))
            if not b:break
            out.extend(b);need(len(out)<=maximum,"Git command output cap")
        self.finish();return bytes(out)
    def _kill_owned_before_reap(self):
        # A child PID cannot be recycled while its root remains unreaped.
        # Never poll or wait first: an exited root may still own descendants
        # holding the pipe (or no pipe), and reaping it would lose that proof.
        need(not self.reaped,"Git process group after root reap refused")
        try:os.killpg(self.p.pid,signal.SIGKILL)
        except ProcessLookupError:pass
    def _observe_root_exit(self):
        # Linux waitid observes exit without reaping (WNOWAIT); the root PID
        # and its exact process group remain owned until group termination.
        while True:
            remain=self.deadline-time.monotonic();need(remain>0,"Git object deadline")
            info=os.waitid(os.P_PID,self.p.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
            if info is not None and info.si_pid==self.p.pid:return
            time.sleep(min(.01,remain))
    def finish(self):
        need(not self.buf,"unexpected Git trailing bytes")
        if not self.p.stdin.closed:self.p.stdin.close()
        need(self._read(1)==b"","unexpected Git trailing bytes")
        self._observe_root_exit()
        # Even EOF does not prove no descendant is alive. Kill residual owned
        # group while the exited root is still unreaped, then collect status.
        self._kill_owned_before_reap()
        self.p.wait(timeout=max(.001,self.deadline-time.monotonic()));self.reaped=True
        need(self.p.returncode==0,"Git command refused")
    def close(self):
        try:
            if not self.reaped:
                self._kill_owned_before_reap()
                self.p.wait(timeout=5);self.reaped=True
        finally:
            if not self.p.stdin.closed:self.p.stdin.close()
            self.p.stdout.close()


@contextlib.contextmanager
def process(fd,source,gitdir,args,env,deadline,remaining):
    p=BoundedProcess(fd,source,gitdir,args,env,deadline,remaining)
    try:yield p
    finally:p.close()


def batch_object(p,oid,kind,maximum,exact=None):
    with phase("raw_git_frame"):
        need(type(oid) is str and HEX.fullmatch(oid),"Git object request identity")
        p.send(oid.encode()+b"\n")
        n=header(p.line(),oid,kind,maximum,exact)
        raw=p.exact(n);need(p.exact(1)==b"\n","Git object delimiter")
        return raw


def observe(env):
    with phase("identity"):
        ident=identity(env);need(sys.platform=="linux","hosted Linux only")
        workspace=Path(env["GITHUB_WORKSPACE"]);temp=Path(env["RUNNER_TEMP"])
        need(workspace!=temp and workspace not in temp.parents and temp not in workspace.parents,"source scratch overlap")
        need(Path.cwd()==workspace/"proof","proof checkout required")
    with guarded("proof_checkout",hold_directories(workspace/"proof"/".git")) as (proof,verify_proof):
        need(read_at(proof,"HEAD",41)==ident["recipeHeadSha"].encode()+b"\n","exact proof checkout HEAD")
        with guarded("scratch",hold_directories(temp)):
            with tempfile.TemporaryDirectory(prefix="nsh-source-companion-",dir=temp) as name:
                child=clean_env(Path(name));deadline=time.monotonic()+DEADLINE_SECONDS;remaining=[TRANSPORT_CAP]
                with guarded("git_tool",hold_git()) as (fd,tool,verify_tool),guarded("source_checkout",held_source(workspace/"workspace-source")) as (source,gitdir,store_bytes,verify_source):
                    with guarded("tree_listing",process(fd,source,gitdir,["ls-tree","-r","-l","-z","--full-tree",M["TREE"]],child,deadline,remaining)) as p:
                        listing=p.all(M["MAX_LISTING"])
                    with guarded("raw_git_frame",process(fd,source,gitdir,["cat-file","--batch"],child,deadline,remaining)) as p:
                        body=batch_object(p,M["SOURCE"],"commit",M["MAX_COMMIT"])
                        with phase("source_manifest"):
                            receipt=M["observe"](body,listing,lambda oid,n:batch_object(p,oid,"blob",M["MAX_BLOB"],n))
                        p.finish()
                    with phase("git_tool"):verify_tool()
                    verify_source()
                with phase("proof_checkout"):verify_proof()
        # Return metadata only; raw bytes never retained outside process RAM.
    return {**ident,"schema":"windows-desktop-workspace-source-hosted-v1","gitTool":tool,
            "gitStoreBytes":store_bytes,"gitTransportBytes":TRANSPORT_CAP-remaining[0],
            "gitTransportCapBytes":TRANSPORT_CAP,"gitStoreCapBytes":GIT_STORE_CAP,
            "gitDeadlineSeconds":DEADLINE_SECONDS,"sourceObservation":receipt,
            "rawSourceUploaded":False,"actualSourceCompanionRetained":False,"releaseAuthorized":False,
            "distributionRightsReviewed":False,"actualLinkClosureVerified":False}


def main():
    receipt=observe(os.environ)
    with phase("receipt"):
        raw=M["canonical"](receipt);need(0<len(raw)<=RECEIPT_CAP,"source receipt cap")
        out=Path(os.environ["RUNNER_TEMP"])/"nsh-workspace-source-review-only.json"
        with hold_directories(out.parent):
            with out.open("xb") as f:f.write(raw)
    print("workspace-source-review-only: exact metadata observation; no archive or release")


if __name__=="__main__":
    try:main()
    except Exception as exc:
        print(refusal_line(exc),file=sys.stderr)
        raise SystemExit(1)
