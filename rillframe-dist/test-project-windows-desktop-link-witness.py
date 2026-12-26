"""Synthetic map/events only; no Cargo, linker, DLL, or network."""
import json
from pathlib import Path
import runpy
import tempfile
import unittest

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
