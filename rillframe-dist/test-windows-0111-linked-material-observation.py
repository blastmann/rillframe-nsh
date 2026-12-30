import importlib.util,unittest,tempfile,copy
from pathlib import Path
p=Path(__file__).with_name("windows-0111-linked-material-observation.py")
s=importlib.util.spec_from_file_location("linked",p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
SHA="a"*64;PKGS=[{"name":"some-crate","version":"1.0.0","scope":"normal"},{"name":"some-crate","version":"2.0.0","scope":"normal"}]
class Tests(unittest.TestCase):
    def fixture_root(self,raw):
        path=Path(raw).resolve(strict=True)
        self.assertEqual(m.ordinary_status(path),"ORDINARY","Canonical test fixture root not ordinary")
        return path
    def test_loaded_not_searching_and_governed_archive_bytes(self):
        with tempfile.TemporaryDirectory() as t:
            root=self.fixture_root(t)/"target";root.mkdir()
            a=root/"libsome_crate-1234567890abcdef.rlib";a.write_bytes(b"!<arch>\nfixture")
            log=f"Searching {a}:\n   Loaded {a}(some.o)\n   Loaded {a}(some.o)\nSearching other.lib:\nLoaded relative.lib(unknown.obj)\n".encode()
            result=m.observation(log,b" libsome.lib:thing.obj\n",SHA,PKGS,{"build-target":root})
            self.assertEqual(result["loadedRows"],3);self.assertEqual(result["duplicateLoadedRows"],1)
            first,second=result["records"];self.assertEqual(first["archive"]["sha256"],m.sha(a.read_bytes()))
            self.assertEqual(first["packageCandidates"],PKGS);self.assertEqual(second["status"],"UNRESOLVED_PATH")
            self.assertEqual(result["mapTokenHashes"],[m.sha(b"libsome.lib:thing.obj")]);self.assertNotIn(str(root),str(result))
            self.assertEqual(m.validate(result,SHA,PKGS),"REVIEW_REQUIRED")
            self.assertFalse(result["completeLinkedClosureVerified"]);self.assertFalse(result["rightsApproved"])
    def test_outside_root_unresolved_does_not_read(self):
        with tempfile.TemporaryDirectory() as t:
            root=self.fixture_root(t)/"target";root.mkdir();outside=self.fixture_root(t)/"outside.lib";outside.write_bytes(b"!<arch>\nforeign")
            def never(*args):raise AssertionError("outside read")
            d=m.observation(f"Loaded {outside}(x.obj)\n".encode(),b"map",SHA,PKGS,{"build-target":root},archive_reader=never)
            self.assertEqual(d["records"][0]["status"],"UNRESOLVED_PATH")
    def test_nonarchive_and_bad_root_and_unknown_loaded(self):
        with tempfile.TemporaryDirectory() as t:
            root=self.fixture_root(t);f=root/"x.lib";f.write_bytes(b"not archive")
            d=m.observation(f"Loaded {f}(x.obj)\nLoaded unparsed other\nSearching x.lib\n".encode(),b"map",SHA,PKGS,{"build-target":root})
            self.assertEqual(d["unparsedLoadedRows"],1);self.assertEqual(d["records"][0]["status"],"UNRESOLVED_ARCHIVE")
            self.assertEqual(m.validate(d,SHA,PKGS),"REVIEW_REQUIRED")
    def test_mutation_rights_unknown_package_counts(self):
        with tempfile.TemporaryDirectory() as t:
            root=self.fixture_root(t);f=root/"libsome_crate-1234567890abcdef.rlib";f.write_bytes(b"!<arch>\nfixture")
            d=m.observation(f"Loaded {f}(x.o)\n".encode(),b"map",SHA,PKGS,{"build-target":root})
            for key,value in (("completeLinkedClosureVerified",True),("rightsApproved",True),("loadedRows",9),("hashedArchiveBytes",0)):
                q=copy.deepcopy(d);q[key]=value
                with self.assertRaises(ValueError):m.validate(q,SHA,PKGS)
            d["records"][0]["packageCandidates"][0]["version"]="wrong"
            with self.assertRaises(ValueError):m.validate(d,SHA,PKGS)
    def test_bound_truncation(self):
        old=m.MAX_UNIQUE;m.MAX_UNIQUE=1
        try:
            d=m.observation(b"Loaded a.lib(a.o)\nLoaded b.lib(b.o)\n",b"map",SHA,[],{})
            self.assertTrue(d["truncated"]);self.assertEqual(d["loadedRows"],2);self.assertEqual(m.validate(d,SHA,[]),"REVIEW_REQUIRED")
        finally:m.MAX_UNIQUE=old
    def test_actual_noncanonical_alias_rejected_and_reparse_diagnostic(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as t:
            root=self.fixture_root(t);f=root/"x.lib";f.write_bytes(b"!<arch>\nfixture")
            alias=root/".."/root.name
            self.assertEqual(m.ordinary_status(alias),"NONCANONICAL")
            d=m.observation(f"Loaded {f}(x.obj)\n".encode(),b"map",SHA,PKGS,{"build-target":alias})
            self.assertEqual(d["rootObservations"],{"build-target":"NONCANONICAL"})
            self.assertEqual(d["records"][0]["status"],"UNRESOLVED_PATH")
            self.assertEqual(m.validate(d,SHA,PKGS),"REVIEW_REQUIRED")
            self.assertEqual(m.ordinary_status(alias.resolve(strict=True)),"ORDINARY")
            # Deterministic exact Windows reparse attribute, without creating a junction.
            with patch.object(type(root),"lstat",return_value=SimpleNamespace(st_file_attributes=0x400)):
                self.assertEqual(m.ordinary_status(root),"REPARSE_ANCESTOR")
                d=m.observation(f"Loaded {f}(x.obj)\n".encode(),b"map",SHA,PKGS,{"build-target":root})
                self.assertEqual(d["rootObservations"],{"build-target":"REPARSE_ANCESTOR"})
                self.assertEqual(d["records"][0]["status"],"UNRESOLVED_PATH")
            bad={**d,"rootObservations":{"build-target":str(root)}}
            with self.assertRaises(ValueError):m.validate(bad,SHA,PKGS)
    def test_relative_root_and_missing_root_finite(self):
        self.assertEqual(m.ordinary_status(Path("relative")),"NOT_ABSOLUTE")
        with tempfile.TemporaryDirectory() as t:
            root=self.fixture_root(t)/"missing"
            self.assertEqual(m.ordinary_status(root),"PATH_UNAVAILABLE")
if __name__=="__main__":unittest.main()
