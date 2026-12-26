"""Synthetic map/events only; no Cargo, linker, DLL, or network."""
import json
import os
from pathlib import Path
import runpy
import tempfile
import time
import unittest
from unittest.mock import patch
from types import SimpleNamespace

W=runpy.run_path(str(Path(__file__).with_name("project-windows-desktop-link-witness.py")))
HEADER=b" Address         Publics by Value              Rva+Base       Lib:Object\r\n"
def row(origin):
    return b" 0001:00000100 _private_symbol 0000000180001100 f "+origin+b"\r\n"

class Witness(unittest.TestCase):
    def test_map_observations_and_no_raw_symbols(self):
        raw=HEADER+row(b"libfoo-123.rlib:foo.obj")+row(b"quickjs.lib:quickjs.obj")+row(b"unknown.obj")+b" 0002:00000100 malformed\r\n"
        value=W["map_rows"](raw)
        self.assertEqual(value["addressRows"],4)
        self.assertEqual(value["archiveRows"],{"libfoo-123.rlib":1,"quickjs.lib":1})
        self.assertEqual(value["unparsedAddressRows"],1)
        self.assertEqual(value["rowsWithoutArchiveOrigin"],1)
        self.assertNotIn("private_symbol",json.dumps(value))
        with self.assertRaises(ValueError):W["map_rows"](row(b"quickjs.lib:quickjs.obj"))

    def test_current_artifact_and_static_directive_correlation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);source=root/"source";target=root/"cargo";source.mkdir();target.mkdir()
            a=target/"libfoo-123.rlib";a.write_bytes(b"rust synthetic")
            n=target/"quickjs.lib";n.write_bytes(b"native synthetic")
            events=[dict(reason="compiler-artifact",package_id=W["REGISTRY"]+"#foo@1.2.3",filenames=[str(a)]),
                    dict(reason="build-script-executed",package_id=W["REGISTRY"]+"#quickjs-jit-sys@0.14.2",
                         linked_libs=["static=quickjs"],linked_paths=["native="+str(target)])]
            details=W["snapshot"](events,HEADER+row(b"libfoo-123.rlib:foo.obj")+row(b"quickjs.lib:quickjs.obj")+row(b"other.lib:unknown.obj"),source,target)
            self.assertEqual(details["mapArchiveMatchedRows"],2)
            self.assertEqual(details["mapArchiveUnmatchedRows"],1)
            self.assertEqual(details["knownNativeArchiveMapRows"]["quickjs.lib"],1)
            self.assertEqual({x["sha256"] for x in details["matchedArchiveCandidates"]},{W["sha"](a.read_bytes()),W["sha"](n.read_bytes())})
            self.assertNotIn(str(root),json.dumps(details))

    def test_unmapped_and_ambiguous_are_not_membership(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);a=root/"a";b=root/"b";a.mkdir();b.mkdir()
            for folder in (a,b):(folder/"quickjs.lib").write_bytes(b"synthetic")
            events=[dict(reason="build-script-executed",package_id=W["REGISTRY"]+"#quickjs@1.0.0",
                         linked_libs=["static=quickjs"],linked_paths=["native="+str(a),"native="+str(b)])]
            detail=W["snapshot"](events,HEADER+row(b"quickjs.lib:x.obj"),root,root)
            self.assertEqual(detail["mapArchiveAmbiguousRows"],1)
            self.assertEqual(detail["matchedArchiveCandidates"],[])

    def test_candidate_external_file_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);target=root/"cargo";target.mkdir();file=root/"libfoo-1.rlib";file.write_bytes(b"x")
            events=[dict(reason="compiler-artifact",package_id=W["REGISTRY"]+"#foo@1.0.0",filenames=[str(file)])]
            with self.assertRaises(ValueError):W["snapshot"](events,HEADER+row(b"libfoo-1.rlib:x.obj"),root,target)

    @unittest.skipUnless(os.name=="nt","NTFS short-name behavior")
    def test_short_alias_same_identity_and_duplicate_spelling(self):
        import ctypes
        from ctypes import wintypes
        kernel=ctypes.WinDLL("kernel32",use_last_error=True)
        short_name=kernel.GetShortPathNameW
        short_name.argtypes=[wintypes.LPCWSTR,wintypes.LPWSTR,wintypes.DWORD]
        short_name.restype=wintypes.DWORD
        with tempfile.TemporaryDirectory(prefix="nsh-witness-long-alias-") as tmp:
            root=Path(tmp).resolve();target=root/"long owned Cargo target"
            target.mkdir();archive=target/"libfoo-123.rlib";archive.write_bytes(b"synthetic")
            buf=ctypes.create_unicode_buffer(32768)
            n=short_name(str(target),buf,len(buf))
            if not 0<n<len(buf) or Path(buf.value)==target:
                self.skipTest("8.3 aliases unavailable on this volume")
            alias=Path(buf.value)
            self.assertEqual(alias.resolve(),target)
            self.assertEqual(W["held_path"](alias,alias/archive.name),archive)
            self.assertEqual(W["held_path"](target,alias/archive.name),archive)
            self.assertEqual(W["held_path"](alias,archive),archive)
            events=[dict(reason="compiler-artifact",package_id=W["REGISTRY"]+"#foo@1.0.0",
                         filenames=[str(archive),str(alias/archive.name)])]
            detail=W["snapshot"](events,HEADER+row(b"libfoo-123.rlib:x.obj"),root,target)
            self.assertEqual(detail["mapArchiveMatchedRows"],1)
            self.assertEqual(detail["mapArchiveAmbiguousRows"],0)

    def test_reparse_or_symlink_refused_even_when_inside_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();target=root/"target";outside=root/"outside"
            target.mkdir();outside.mkdir();inside=target/"inside";inside.mkdir()
            for folder in (inside,outside):(folder/"candidate.lib").write_bytes(b"synthetic")
            for dest in (inside,outside):
                alias=target/"alias"
                if os.name=="nt":
                    import _winapi
                    if not hasattr(_winapi,"CreateJunction"):self.skipTest("Junction fixture unavailable")
                    _winapi.CreateJunction(str(dest),str(alias))
                    remove=lambda:alias.rmdir()
                else:
                    alias.symlink_to(dest,target_is_directory=True)
                    remove=lambda:alias.unlink()
                try:
                    with self.assertRaisesRegex(ValueError,"Linked artifact path"):
                        W["held_path"](target,alias/"candidate.lib")
                finally:remove()

    @unittest.skipUnless(os.name=="nt","WindowsPath case-folding behavior")
    def test_casefold_sibling_identity_is_not_containment(self):
        # Real WindowsPath.relative_to accepts these spellings. Mock only
        # the filesystem observations to represent a case-sensitive directory
        # containing two physically different siblings; no system case-mode
        # change or external filesystem access is required.
        root=Path(r"C:\synthetic-owned-parent\owned")
        sibling=Path(r"C:\synthetic-owned-parent\OWNED")
        candidate=sibling/"candidate.lib"
        self.assertEqual(candidate.relative_to(root).parts,("candidate.lib",))
        self.assertEqual(sibling.relative_to(root).parts,())
        def observe(path):
            if str(path)==str(root):
                return path,SimpleNamespace(st_dev=10,st_ino=101,st_mode=0o040755,st_file_attributes=0)
            if str(path)==str(sibling):
                return path,SimpleNamespace(st_dev=10,st_ino=102,st_mode=0o040755,st_file_attributes=0)
            self.fail("Wrong root-depth identity probe")
        with patch.object(type(root),"is_dir",return_value=True), patch.dict(
                W["held_path"].__globals__,{"canonical_owned_name":lambda path:Path(path),"checked_chain":observe}):
            # Both a child and the case-folded equal-depth sibling are refused.
            with self.assertRaisesRegex(ValueError,"ancestor is not the owned root"):
                W["held_path"](root,candidate)
            with self.assertRaisesRegex(ValueError,"ancestor is not the owned root"):
                W["held_path"](root,sibling)
            self.assertEqual(W["held_path"](root,root),root)

    @unittest.skipUnless(os.name=="nt","WindowsPath case-folding behavior")
    def test_casefold_distinct_archive_files_remain_ambiguous(self):
        root=Path(r"C:\synthetic-owned-parent\owned")
        lower=root/"libfoo-123.rlib"
        upper=root/"LIBFOO-123.RLIB"
        self.assertEqual(lower,upper) # real WindowsPath semantics
        def observe(path):
            inode={str(lower):101,str(upper):102}[str(path)]
            return SimpleNamespace(st_dev=10,st_ino=inode,st_mode=0o100644,st_file_attributes=0)
        events=[dict(reason="compiler-artifact",package_id=W["REGISTRY"]+"#foo@1.0.0",
                     filenames=[str(lower),str(upper)])]
        with patch.object(type(lower),"lstat",autospec=True,side_effect=observe), patch.dict(
                W["snapshot"].__globals__,{"held_path":lambda root,path:Path(path),
                    "file_hash":lambda *args,**kwargs:{"bytes":1,"sha256":"a"*64}}):
            details=W["snapshot"](events,HEADER+row(b"libfoo-123.rlib:x.obj"),root,root)
            self.assertEqual(details["mapArchiveAmbiguousRows"],1)
            self.assertEqual(details["mapArchiveMatchedRows"],0)
            self.assertEqual(details["matchedArchiveCandidates"],[])

    @unittest.skipUnless(os.name=="nt","WindowsPath case-folding behavior")
    def test_static_casefold_variants_are_enumerated_not_single_path(self):
        root=Path(r"C:\synthetic-owned-parent\owned")
        lower=root/"foo.lib";upper=root/"FOO.lib"
        self.assertEqual(lower,upper)
        # A mock of a case-sensitive direct directory. Both physical file
        # identities differ although WindowsPath compares names equal.
        def observe(path):
            inode={str(root):100,str(lower):101,str(upper):102}[str(path)]
            mode=0o040755 if str(path)==str(root) else 0o100644
            return SimpleNamespace(st_dev=10,st_ino=inode,st_mode=mode,st_file_attributes=0,st_mtime_ns=1,st_ctime_ns=1)
        class Entries:
            def __enter__(self):
                return iter([SimpleNamespace(name="foo.lib"),SimpleNamespace(name="FOO.lib")])
            def __exit__(self,*args):pass
        events=[dict(reason="build-script-executed",package_id=W["REGISTRY"]+"#foo@1.0.0",
                     linked_libs=["static=foo"],linked_paths=["native="+str(root)])]
        with patch.object(type(lower),"is_file",return_value=True), patch.object(
                type(lower),"lstat",autospec=True,side_effect=observe), patch(
                "os.scandir",return_value=Entries()), patch.dict(W["snapshot"].__globals__,{
                    "held_path":lambda root,path:Path(path),"checked_chain":lambda path:(Path(path),observe(path)),
                    "file_hash":lambda *args,**kwargs:{"bytes":1,"sha256":"a"*64}}):
            detail=W["snapshot"](events,HEADER+row(b"foo.lib:x.obj"),root,root)
            self.assertEqual(detail["mapArchiveAmbiguousRows"],1)
            self.assertEqual(detail["mapArchiveMatchedRows"],0)
            self.assertEqual(detail["matchedArchiveCandidates"],[])

    def test_static_direct_scan_case_variant_and_bounds(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();actual=root/"FOO.lib";actual.write_bytes(b"synthetic")
            (root/"unrelated.dat").write_bytes(b"x")
            files,count=W["direct_static_candidates"](root,root,"foo.lib",2)
            self.assertEqual([str(path) for path in files],[str(actual.resolve())])
            self.assertEqual(count,2)
            with self.assertRaisesRegex(ValueError,"directory scan bound"):
                W["direct_static_candidates"](root,root,"foo.lib",1)

    def test_candidate_replacement_before_hash_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();path=root/"candidate.lib";replacement=root/"new.lib"
            path.write_bytes(b"original");replacement.write_bytes(b"replacement")
            before=W["path_identity"](path.lstat())
            self.assertNotEqual(before,W["path_identity"](replacement.lstat()))
            replacement.replace(path)
            with self.assertRaisesRegex(ValueError,"candidate identity changed"):
                W["file_hash"](root,path,1024,time.monotonic()+1,expected_identity=before)

    def test_actual_review_claims_stay_false(self):
        hosted={"sourceRevision":"a"*40,"sourceTree":"b"*40,"cargoLockSha256":"c"*64}
        graph={**hosted,"normalAndBuildCount":443,"packages":[{"name":f"fake-{i}","version":"1.0.0"} for i in range(443)]}
        details={"cargoArtifactPackages":[("fake-0","1.0.0")],"matchedArchiveCandidates":[]}
        report=W["report"](hosted,details,"d"*64,12,"e"*64,{"sha256":"f"*64},json.dumps(graph).encode(),{})
        self.assertEqual(report["cargoGraphPackagesWithCompilerArtifactEvent"],[["fake-0","1.0.0"]])
        for key in ("cargoGraphIsLinkMembership","fatLtoPerCrateMembershipComplete","actualLinkClosureVerified",
                    "archiveBasenameProvesExactLinkerInputIdentity","completeToolchainIdentityVerified","linkedBomVerified","noticePolicyApproved","publishEligible",
                    "releaseAuthorized","rawMapIncluded","rawCargoEventsIncluded","binaryIncluded"):
            self.assertIs(report[key],False)


if __name__=="__main__":unittest.main()
