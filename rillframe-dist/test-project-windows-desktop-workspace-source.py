import hashlib
import io
from pathlib import Path
import runpy
import tarfile
import unittest
from dataclasses import replace

M=runpy.run_path(str(Path(__file__).with_name("project-windows-desktop-workspace-source.py")))
OID=M["git_oid"]


def fixture(payload=None):
    data={"Cargo.lock":b"lock\n","src/file.rs":b"fn test() {}\n","src/run.sh":b"#!/bin/sh\n","website/[locale].ts":b""}
    if payload is not None:data["src/file.rs"]=payload
    rows=[(path,"100755" if path.endswith(".sh") else "100644",OID("blob",raw),len(raw)) for path,raw in sorted(data.items())]
    by_path={path:(mode,oid,size) for path,mode,oid,size in rows}
    # Independently form canonical tree bytes, including directory sort key.
    def entry(mode,name,oid):return mode.encode()+b" "+name.encode()+b"\0"+bytes.fromhex(oid)
    src=OID("tree",b"".join(entry(by_path[p][0],p.split("/")[1],by_path[p][1]) for p in ("src/file.rs","src/run.sh")))
    site=OID("tree",entry("100644","[locale].ts",by_path["website/[locale].ts"][1]))
    tree=OID("tree",entry("100644","Cargo.lock",by_path["Cargo.lock"][1])+entry("40000","src",src)+entry("40000","website",site))
    commit=b"tree "+tree.encode()+b"\nauthor Fixture <fixture@example.invalid> 0 +0000\ncommitter Fixture <fixture@example.invalid> 0 +0000\n\nfixture\n"
    pin=M["Profile"](OID("commit",commit),tree,M["sha"](data["Cargo.lock"]),4,2,3,1,sum(map(len,data.values())),4,{"Cargo.lock":by_path["Cargo.lock"][1]})
    listing=b"".join(f"{mode} blob {oid} {size:7d}\t{path}".encode()+b"\0" for path,mode,oid,size in rows)
    by_oid={OID("blob",raw):raw for raw in data.values()}
    return pin,commit,listing,data,by_oid


class WorkspaceCompanion(unittest.TestCase):
    def test_exact_tree_and_deterministic_archive_projection(self):
        pin,commit,listing,data,by_oid=fixture()
        observed=M["_observe"](pin,commit,listing,lambda oid,n:by_oid[oid])
        self.assertEqual(observed["sourceTree"],pin.tree)
        self.assertEqual(observed["trackedRegularFileCount"],4)
        self.assertEqual(observed["trackedPayloadBytes"],sum(map(len,data.values())))
        self.assertEqual(observed["requiredSourceInputs"]["Cargo.lock"]["sha256"],pin.lock_sha256)
        out=io.BytesIO()
        with tarfile.open(fileobj=out,mode="w",format=tarfile.USTAR_FORMAT) as t:
            for path,raw in sorted(data.items()):
                i=tarfile.TarInfo(path);i.mode=0o755 if path.endswith(".sh") else 0o644;i.size=len(raw);i.mtime=0
                t.addfile(i,io.BytesIO(raw))
        self.assertEqual(observed["companionProjectedBytes"],len(out.getvalue()))
        self.assertEqual(observed["companionProjectedSha256"],hashlib.sha256(out.getvalue()).hexdigest())
        self.assertEqual(observed,M["_observe"](pin,commit,listing,lambda oid,n:by_oid[oid]))
        for field in ("actualSourceCompanionRetained","rawSourceUploaded","actualLinkClosureVerified","completeSourceVerified","noticePolicyApproved","distributionRightsReviewed","relinkVerified","releaseAuthorized"):
            self.assertIs(observed[field],False)

    def test_reject_commit_listing_blob_and_lock_tampering(self):
        pin,commit,listing,_,by_oid=fixture()
        reader=lambda oid,n:by_oid[oid]
        for bad in (listing[:-1],listing.replace(b"src/file.rs",b"src/else.rs"),listing.replace(b"100755",b"100644"),listing.replace(b"100755",b"120000"),listing.replace(b"src/run.sh",b"src/File.rs")):
            with self.assertRaises(ValueError):M["_observe"](pin,commit,bad,reader)
        with self.assertRaises(ValueError):M["_observe"](pin,commit+b"x",listing,reader)
        with self.assertRaises(ValueError):M["_observe"](pin,commit,listing,lambda oid,n:b"x"*n)
        with self.assertRaises(ValueError):M["_observe"](replace(pin,lock_sha256="0"*64),commit,listing,reader)
        with self.assertRaises(ValueError):M["observe"](commit,listing,reader)

    def test_reject_path_alias_collision_and_unresolved_lfs(self):
        pin,commit,listing,_,by_oid=fixture()
        for path in (b"src/../escape",b"src/.git/object",b"src/CON",b"src/file.rs.",b"src\\file.rs",b"src/FILE.rs",b"/outside",b"src",b"Cargo.lock"):
            bad=listing.replace(b"src/run.sh",path)
            with self.assertRaises(ValueError):M["_observe"](pin,commit,bad,lambda oid,n:by_oid[oid])
        for uri in (b"https://git-lfs.github.com/spec/v1",b"https://hawser.github.com/spec/v1"):
            for prefix in (b"",b"\xef\xbb\xbf",b"  ",b"\xef\xbb\xbf\t",b"\n\t"):
                for suffix in (b"\r\n",b" extra\n",b" \t\n"):
                    pin,commit,listing,_,by_oid=fixture(prefix+b"version "+uri+suffix+b"oid sha256:abcdef\r\nsize 123")
                    with self.assertRaisesRegex(ValueError,"LFS"):M["_observe"](pin,commit,listing,lambda oid,n:by_oid[oid])

    def test_same_oid_requires_same_sha256_even_if_sha1_check_mocked(self):
        pin,commit,listing,data,by_oid=fixture()
        # Force one repeated object in a synthetic tree; mock only SHA1 blob
        # collision at observation to exercise the independent SHA256 guard.
        rows=M["parse_listing"](listing,pin)
        p0,m0,o0,n0=rows[0];p1,m1,_,_=rows[1]
        rows[1]=(p1,m1,o0,n0)
        tree=M["tree_oid"](rows);commit=b"tree "+tree.encode()+b"\n\nfixture\n"
        pin=replace(pin,commit=OID("commit",commit),tree=tree,payload=sum(x[3] for x in rows),unique_blobs=3)
        listing=b"".join(f"{mode} blob {oid} {size:7d}\t{path}".encode()+b"\0" for path,mode,oid,size in rows)
        original=M["_observe"].__globals__["git_oid"];calls=0
        def get(oid,n):
            nonlocal calls
            if oid==o0:
                calls+=1
                return data[p0] if calls==1 else b"x"*n
            return by_oid[oid]
        from unittest.mock import patch
        def collision(kind,raw):
            if kind=="blob" and raw==b"x"*n0:return o0
            return original(kind,raw)
        with patch.dict(M["_observe"].__globals__,{"git_oid":collision}):
            with self.assertRaisesRegex(ValueError,"repeated Git blob"):M["_observe"](pin,commit,listing,get)

    def test_tree_uses_git_directory_sort_and_bound_caps(self):
        # Git compares directory names with '/' suffix, so a.c comes before a/.
        f=[("a/b","100644",OID("blob",b"x"),1),("a.c","100644",OID("blob",b"y"),1)]
        entry=lambda mode,name,oid:mode.encode()+b" "+name.encode()+b"\0"+bytes.fromhex(oid)
        child=OID("tree",entry("100644","b",f[0][2]))
        self.assertEqual(M["tree_oid"](f),OID("tree",entry("100644","a.c",f[1][2])+entry("40000","a",child)))
        self.assertGreater(M["tar_size"]([("a","100644","0"*40,M["CAP"])]),M["CAP"])
        pin,commit,listing,_,by_oid=fixture()
        huge=listing.replace(b"      5\tCargo.lock",b"99999999\tCargo.lock")
        with self.assertRaises(ValueError):M["_observe"](pin,commit,huge,lambda oid,n:by_oid[oid])


if __name__=="__main__":unittest.main()
