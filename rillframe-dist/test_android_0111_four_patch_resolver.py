import copy
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

import android_0111_four_patch_resolver as m

def fixture():
    a = {"version":4,"package":[{"name":"nsh-cli","version":"0.11.1",
         "dependencies":list(m.PINS)}]}
    for name,(old,_,_) in m.PINS.items():
        a["package"].append({"name":name,"version":old,"source":m.REGISTRY,
                             "checksum":"a"*64})
    b = copy.deepcopy(a)
    for row in b["package"]:
        if row["name"] in m.PINS:
            _,row["version"],row["checksum"] = m.PINS[row["name"]]
    return a,b

def metadata(lock):
    packages, nodes = [], []
    for row in lock["package"]:
        row = copy.deepcopy(row)
        row["id"] = row["name"]+"@"+row["version"]
        packages.append(row)
    for row in packages:
        deps = [next(p for p in packages if p["name"]==n) for n in row.get("dependencies",[])]
        nodes.append({"id":row["id"],"features":["feature"],"dependencies":[x["id"] for x in deps],
                      "deps":[{"name":x["name"],"pkg":x["id"],
                               "dep_kinds":[{"kind":None,"target":None}]} for x in deps]})
    return {"version":1,"packages":packages,"resolve":{"nodes":nodes}}

class LockTests(unittest.TestCase):
    def setUp(self):
        self.a,self.b = fixture()
    def check(self):
        return m.verify_locks(self.a,self.b,(5,4))
    def test_exact_four(self):
        self.check()
    def test_changed_common_checksum(self):
        for lock in (self.a,self.b):
            lock["package"].append({"name":"common","version":"1.0","source":m.REGISTRY,
                                    "checksum":"a"*64})
        self.b["package"][-1]["checksum"]="b"*64
        with self.assertRaisesRegex(ValueError,"CHANGED_OR_UNPINNED_CHECKSUM"):
            m.verify_locks(self.a,self.b,(6,5))
    def test_missing_patch(self):
        self.b["package"].pop()
        with self.assertRaisesRegex(ValueError,"UNEXPECTED_LOCK_IDENTITY_DELTA"):self.check()
    def test_other_version(self):
        self.b["package"][0]["version"]="0.11.2"
        with self.assertRaisesRegex(ValueError,"UNEXPECTED_LOCK_IDENTITY_DELTA"):self.check()
    def test_wrong_new_checksum(self):
        self.b["package"][1]["checksum"]="b"*64
        with self.assertRaisesRegex(ValueError,"CHANGED_OR_UNPINNED_CHECKSUM"):self.check()
    def test_new_dependency(self):
        self.b["package"][1]["dependencies"]=["escape-simd"]
        with self.assertRaisesRegex(ValueError,"UNEXPECTED_LOCK_EDGE_DELTA"):self.check()
    def test_duplicate(self):
        self.b["package"].append(copy.deepcopy(self.b["package"][-1]))
        with self.assertRaisesRegex(ValueError,"DUPLICATE_LOCK_IDENTITY"):self.check()
    def test_alternate_registry(self):
        self.b["package"][1]["source"]="git+https://example.org/repo"
        with self.assertRaisesRegex(ValueError,"INVALID_PACKAGE_IDENTITY"):self.check()
    def test_ambiguous_short_dependency(self):
        for lock in (self.a,self.b):
            lock["package"].append({"name":"crc32c","version":"1.0","source":m.REGISTRY,
                                    "checksum":"a"*64})
        with self.assertRaisesRegex(ValueError,"UNRESOLVED_OR_AMBIGUOUS"):
            m.verify_locks(self.a,self.b,(6,5))
    def test_workspace_checksum(self):
        self.b["package"][0]["checksum"]="a"*64
        with self.assertRaisesRegex(ValueError,"WORKSPACE_CHECKSUM"):self.check()

class GraphTests(unittest.TestCase):
    def setUp(self):
        a,b = fixture()
        self.ar,self.br=m.verify_locks(a,b,(5,4))
        self.a,self.b=metadata(a),metadata(b)
    def check(self):
        return m.verify_graph(self.a,self.b,self.ar,self.br,"nsh-cli",5)
    def test_exact(self):
        self.assertEqual(set(self.check()["newPatchIdentities"]),set(m.PINS))
    def test_feature_drift(self):
        self.b["resolve"]["nodes"][1]["features"]=["changed"]
        with self.assertRaisesRegex(ValueError,"UNEXPECTED_SELECTED_GRAPH_DELTA"):self.check()
    def test_kind_drift(self):
        self.b["resolve"]["nodes"][0]["deps"][0]["dep_kinds"][0]["kind"]="build"
        with self.assertRaisesRegex(ValueError,"UNEXPECTED_SELECTED_GRAPH_DELTA"):self.check()
    def test_missing_root(self):
        self.b["resolve"]["nodes"].pop(0)
        with self.assertRaisesRegex(ValueError,"MISSING_SELECTED_ROOT"):self.check()
    def test_missing_edge(self):
        self.b["resolve"]["nodes"][0]["deps"].pop()
        with self.assertRaisesRegex(ValueError,"UNRESOLVED_METADATA_EDGE"):self.check()
    def test_omitted_selected_package(self):
        self.b["resolve"]["nodes"][0]["deps"].pop()
        self.b["resolve"]["nodes"][0]["dependencies"].pop()
        with self.assertRaisesRegex(ValueError,"SELECTED_GRAPH_COUNT"):self.check()
    def test_duplicate_node(self):
        self.b["resolve"]["nodes"].append(self.b["resolve"]["nodes"][0])
        with self.assertRaisesRegex(ValueError,"INVALID_METADATA_NODE"):self.check()
    def test_unlocked_identity(self):
        self.b["packages"][1]["version"]="100.0"
        with self.assertRaisesRegex(ValueError,"INVALID_METADATA_PACKAGE"):self.check()
    def test_target_predicate_drift(self):
        self.b["resolve"]["nodes"][0]["deps"][0]["dep_kinds"][0]["target"]="cfg(unix)"
        with self.assertRaisesRegex(ValueError,"UNEXPECTED_SELECTED_GRAPH_DELTA"):self.check()
    def test_duplicate_json_key(self):
        with self.assertRaisesRegex(ValueError,"DUPLICATE_JSON_KEY"):
            json.loads('{"same":1,"same":2}',object_pairs_hook=m.unique)

class ArchiveTests(unittest.TestCase):
    def test_archive_notice(self):
        with tempfile.TemporaryDirectory() as d:
            cache=Path(d); folder=cache/"official-index";folder.mkdir()
            p=folder/"x-1.0.crate"
            with tarfile.open(p,"w:gz") as t:
                data=b"fixture notice"
                member=tarfile.TarInfo("x-1.0/LICENSE");member.size=len(data)
                t.addfile(member,io.BytesIO(data))
                manifest=b'[package]\nname="x"\nversion="1.0"\nlicense="MIT"\n'
                member=tarfile.TarInfo("x-1.0/Cargo.toml");member.size=len(manifest)
                t.addfile(member,io.BytesIO(manifest))
            digest=hashlib.sha256(p.read_bytes()).hexdigest()
            result=m.archive_candidate(cache,"x","1.0",digest)
            self.assertEqual(result["noticeCandidates"][0]["sha256"],m.sha(data))
            self.assertFalse(result["rightsApproved"])
            with self.assertRaisesRegex(ValueError,"PATCH_ARCHIVE_CHECKSUM"):
                m.archive_candidate(cache,"x","1.0","a"*64)
    def test_bad_member_path(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);folder=root/"official-index";folder.mkdir();p=folder/"x-1.0.crate"
            with tarfile.open(p,"w:gz") as tar:
                data=b"x";row=tarfile.TarInfo("x-1.0/../LICENSE");row.size=1
                tar.addfile(row,io.BytesIO(data))
            with self.assertRaisesRegex(ValueError,"PATCH_ARCHIVE_MEMBER"):
                m.archive_candidate(root,"x","1.0",m.sha(p.read_bytes()))

if __name__=="__main__":unittest.main()
