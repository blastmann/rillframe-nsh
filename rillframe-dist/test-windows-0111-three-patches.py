import copy, importlib.util, pathlib, unittest
s=importlib.util.spec_from_file_location("resolver",pathlib.Path(__file__).with_name("resolve-windows-0111-three-patches.py"));m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
def fixture():
 p=[{"name":n,"version":v[0],"checksum":v[1],"source":m.REG} for n,v in m.ROWS.items()]
 p+=[{"name":"consumer","version":"1.0","dependencies":["crc32c 0.6.8","escape-simd","json-escape-simd 3.1.2"]}]
 return {"version":4,"package":p}
def upgraded(l):
 d=copy.deepcopy(l)
 for p in d["package"]:
  if p["name"] in m.ROWS:
   row=m.ROWS[p["name"]];p["version"],p["checksum"]=row[2:4]
  else:p["dependencies"]=["crc32c 0.6.9","escape-simd","json-escape-simd 3.1.3"]
 return d
class Resolver(unittest.TestCase):
 def test_exact_delta(self):m.validate_delta(fixture(),upgraded(fixture()))
 def test_wrong_checksum(self):
  b=upgraded(fixture());b["package"][0]["checksum"]="a"*64
  with self.assertRaises(ValueError):m.validate_delta(fixture(),b)
 def test_other_upgrade(self):
  b=upgraded(fixture());b["package"][-1]["version"]="1.1"
  with self.assertRaises(ValueError):m.validate_delta(fixture(),b)
 def test_extra_edge(self):
  b=upgraded(fixture());b["package"][-1]["dependencies"].append("unexpected")
  with self.assertRaises(ValueError):m.validate_delta(fixture(),b)
 def test_duplicate(self):
  b=upgraded(fixture());b["package"].append(copy.deepcopy(b["package"][0]))
  with self.assertRaises(ValueError):m.validate_delta(fixture(),b)
 def test_partial_can_be_checked_but_not_final(self):
  m.validate_delta(fixture(),fixture(),complete=False)
  with self.assertRaises(ValueError):m.validate_delta(fixture(),fixture())
 def graph(self):
  return "\n".join(n+" v"+v[0] for n,v in m.ROWS.items())+"\n","\n".join(n+" v"+v[2] for n,v in m.ROWS.items())+"\n"
 def test_exact_graph(self):
  a,b=self.graph();m.graph_delta(a,b);m.validate_flat(a,b,3)
 def test_changed_edge(self):
  a,b=self.graph()
  with self.assertRaises(ValueError):m.graph_delta(a,b.replace("escape-simd","  escape-simd"))
 def test_changed_node(self):
  a,b=self.graph()
  with self.assertRaises(ValueError):m.validate_flat(a,b+"extra v1.0\n",3)
 def test_wrong_graph_count(self):
  a,b=self.graph()
  with self.assertRaises(ValueError):m.validate_flat(a,b,4)
 def test_graph_path_sanitization(self):
  self.assertEqual(m.graph_normalize(b"pkg v1.0 (C:\\repo\\pkg)",pathlib.Path("C:/repo")),"pkg v1.0 (<checkout>/pkg)\n")
 def test_unknown_absolute_path_rejected(self):
  with self.assertRaises(ValueError):m.graph_normalize(b"pkg v1.0 (D:\\other)",pathlib.Path("C:/repo"))
 def test_workflow_opt_in_and_separate_lanes(self):
  local=pathlib.Path(__file__).with_name("rillframe-windows-desktop-release-r2.yml")
  remote=pathlib.Path(__file__).parents[1]/".github/workflows/rillframe-windows-desktop-release-r2.yml"
  y=(local if local.is_file() else remote).read_text(encoding="utf8")
  self.assertIn("resolve_three_0111_patch_locks:\n        description:",y)
  self.assertIn("type: boolean\n        default: false\n        required: true",y)
  self.assertIn("inputs.observe_0111_producer && !inputs.resolve_three_0111_patch_locks",y)
  self.assertIn("inputs.resolve_three_0111_patch_locks && !inputs.observe_0111_producer",y)
  lane=y.split("  resolve-three-0111-patch-locks:",1)[1]
  self.assertIn("refs/heads/dot/windows-0111-three-patch-lock-resolver",lane)
  self.assertIn("contents: read",lane)
  self.assertNotIn("cargo build",lane)
  self.assertNotIn("cargo publish",lane)
  self.assertNotIn("gh release",lane)
  self.assertEqual(lane.count("/evidence/"),3)
if __name__=="__main__":unittest.main()
