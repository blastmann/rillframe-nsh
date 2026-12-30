import copy,importlib.util,json,pathlib,unittest
s=importlib.util.spec_from_file_location("r",pathlib.Path(__file__).with_name("run-windows-0111-patch-regression.py"));m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
def locks():
 p=[{"name":n,"version":v,"source":m.REG,"checksum":"a"*64} for n,v in m.VERSIONS["new"].items()]
 return {"package":p},{"package":p+[{"name":m.FIXTURE,"version":"0.0.0"}]}
def stdout():
 return ("\n".join("test "+n+" ... "+("RF_CPU sse42=true sse2=true avx2=true avx512bw=false avx512vl=false\nok" if n==m.TESTS[0] else "ok") for n in m.TESTS)+"\ntest result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n").encode()
class Gate(unittest.TestCase):
 def test_subset(self):a,b=locks();self.assertEqual(len(m.validate_subset(a,b,"new")),5)
 def test_changed_hash(self):
  a,b=locks();b=copy.deepcopy(b);b["package"][0]["checksum"]="b"*64
  with self.assertRaises(ValueError):m.validate_subset(a,b,"new")
 def test_wrong_version(self):
  a,b=locks()
  with self.assertRaises(ValueError):m.validate_subset(a,b,"old")
 def test_non_registry(self):
  a,b=locks();b=copy.deepcopy(b);b["package"][0]["source"]="git+https://example.invalid"
  with self.assertRaises(ValueError):m.validate_subset(a,b,"new")
 def test_unknown_root(self):
  a,b=locks();b["package"].append({"name":"bad","version":"0.0.0"})
  with self.assertRaises(ValueError):m.validate_subset(a,b,"new")
 def test_cpu(self):
  r=m.test_receipt(stdout());self.assertEqual(r["passed"],4);self.assertEqual(r["dispatchExpected"],{"crc":"SSE4.2","json":"AVX2"})
 def test_cpu_missing(self):
  with self.assertRaises(ValueError):m.test_receipt(stdout().replace(b"RF_CPU",b"bad"))
 def test_failed_summary(self):
  with self.assertRaises(ValueError):m.test_receipt(stdout().replace(b"0 failed",b"1 failed"))
 def test_duplicate_name(self):
  with self.assertRaises(ValueError):m.test_receipt(stdout()+b"test cpu_capability_report ... ok\n")
 def metadata(self):
  root={"id":"root","name":m.FIXTURE,"version":"0.0.0","source":None}
  pk=[{"id":n,"name":n,"version":v,"source":m.REG} for n,v in m.VERSIONS["new"].items()]
  leaf=[{"id":p["id"],"dependencies":[],"deps":[]} for p in pk]
  edges=[{"pkg":p["id"],"dep_kinds":[{"kind":None,"target":None}]} for p in pk]
  return {"packages":[root]+pk,"resolve":{"root":"root","nodes":[{"id":"root","dependencies":[p["id"] for p in pk],"deps":edges}]+leaf}}
 def select(self,meta):
  a,b=locks();return m.selected_rows(json.dumps(meta).encode(),m.validate_subset(a,b,"new"),"new")
 def test_metadata_selected(self):
  self.assertEqual(len(self.select(self.metadata())),5)
 def test_metadata_empty(self):
  v=self.metadata();v["resolve"]["nodes"]=[]
  with self.assertRaises(ValueError):self.select(v)
 def test_metadata_missing_root(self):
  v=self.metadata();v["resolve"].pop("root")
  with self.assertRaises(ValueError):self.select(v)
 def test_metadata_missing_direct(self):
  v=self.metadata();v["resolve"]["nodes"][0]["dependencies"].pop();v["resolve"]["nodes"][0]["deps"].pop()
  with self.assertRaises(ValueError):self.select(v)
 def test_metadata_unknown_dep(self):
  v=self.metadata();v["resolve"]["nodes"][0]["dependencies"].append("ghost");v["resolve"]["nodes"][0]["deps"].append({"pkg":"ghost","dep_kinds":[{"kind":None,"target":None}]})
  with self.assertRaises(ValueError):self.select(v)
 def test_metadata_unreachable(self):
  v=self.metadata();v["packages"].append({"id":"extra","name":"extra","version":"1","source":m.REG});v["resolve"]["nodes"].append({"id":"extra","dependencies":[],"deps":[]})
  with self.assertRaises(ValueError):self.select(v)
 def test_metadata_duplicate_node(self):
  v=self.metadata();v["resolve"]["nodes"].append(v["resolve"]["nodes"][1])
  with self.assertRaises(ValueError):self.select(v)
 def test_metadata_duplicate_identity(self):
  v=self.metadata();p=copy.deepcopy(v["packages"][1]);p["id"]="dup";v["packages"].append(p);v["resolve"]["nodes"].append({"id":"dup","dependencies":[],"deps":[]});v["resolve"]["nodes"][1]["dependencies"].append("dup");v["resolve"]["nodes"][1]["deps"].append({"pkg":"dup","dep_kinds":[{"kind":"build","target":None}]})
  with self.assertRaises(ValueError):self.select(v)
 def test_fake_ok_prefix(self):
  with self.assertRaises(ValueError):m.test_receipt(stdout().replace(b"source_map_json_escaping_roundtrip ... ok",b"source_map_json_escaping_roundtrip ... FAILED"))
 def test_duplicate_summary(self):
  with self.assertRaises(ValueError):m.test_receipt(stdout()+stdout().splitlines()[-1]+b"\n")
 def test_fixture_pins(self):
  self.assertIn('crc32c = "=0.6.8"',m.manifest("old"));self.assertIn('crc32c = "=0.6.9"',m.manifest("new"));self.assertIn('features = ["json"]',m.manifest("new"))
 def test_workflow_guard(self):
  local=pathlib.Path(__file__).with_name("rillframe-windows-desktop-release-r2.yml");remote=pathlib.Path(__file__).parents[1]/".github/workflows/rillframe-windows-desktop-release-r2.yml"
  y=(local if local.is_file() else remote).read_text(encoding="utf8")
  self.assertIn("run_three_0111_patch_regression:",y);self.assertIn("default: false",y)
  self.assertIn("inputs.observe_0111_producer && !inputs.run_three_0111_patch_regression",y)
  self.assertIn("inputs.run_three_0111_patch_regression && !inputs.observe_0111_producer",y)
  lane=y.split("  run-three-0111-patch-regression:",1)[1]
  self.assertIn("refs/heads/dot/windows-0111-three-patch-regression",lane);self.assertIn("contents: read",lane)
  self.assertNotIn("cargo build",lane);self.assertNotIn("gh release",lane);self.assertEqual(lane.count("/evidence/"),2)
if __name__=="__main__":unittest.main()
