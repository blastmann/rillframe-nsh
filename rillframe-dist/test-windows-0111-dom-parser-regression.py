import importlib.util,json,pathlib,tempfile,unittest,hashlib
s=importlib.util.spec_from_file_location("r",pathlib.Path(__file__).with_name("run-windows-0111-dom-parser-regression.py"));m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
class Gate(unittest.TestCase):
 def test_exact_inventory(self):
  rows=m.inventory(m.clean_bytes(pathlib.Path(__file__).with_name("dom-parser-test-inventory.json")));self.assertEqual(sum(len(x["expectedExactNamedTests"]) for x in rows),151)
 def test_inventory_mutation(self):
  with self.assertRaises(ValueError):m.inventory(b"{}")
 def test_discovery_good(self):
  x=["a::x","a::y"];self.assertEqual(m.discovery(b'{"reason":"build-finished"}\na::x: test\na::y: test\n2 tests, 0 benchmarks\n',x),x)
 def test_discovery_missing(self):
  with self.assertRaises(ValueError):m.discovery(b'a::x: test\n1 test, 0 benchmarks\n',["a::x","a::y"])
 def test_discovery_duplicate(self):
  with self.assertRaises(ValueError):m.discovery(b'a::x: test\na::x: test\n2 tests, 0 benchmarks\n',["a::x","a::y"])
 def test_real_ok_names(self):
  x=["a::x","a::y"];raw=b'{"reason":"compiler-artifact"}\nrunning 2 tests\ntest a::x ... ok\ntest a::y ... ok\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 10 filtered out; finished in 0.02s\n'
  self.assertEqual(m.results(raw,x),x)
 def test_failed_named_case(self):
  with self.assertRaises(ValueError):m.results(b'test a::x ... FAILED\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n',["a::x"])
 def test_wrong_named_case(self):
  with self.assertRaises(ValueError):m.results(b'test a::z ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n',["a::x"])
 def test_duplicate_summary(self):
  raw=b'test a::x ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n'
  with self.assertRaises(ValueError):m.results(raw+raw.splitlines()[-1]+b"\n",["a::x"])
 def test_sanitized_compiler_codes(self):
  b=b'{"reason":"compiler-message","message":{"level":"error","code":{"code":"E0308"},"message":"personal path omitted"}}\n'
  self.assertEqual(m.error_codes(b),["E0308"])
 def test_append_exact_fixture(self):
  with tempfile.TemporaryDirectory() as t:
   r=pathlib.Path(t);a=r/"old";b=r/"new";a.mkdir();b.mkdir();path=next(iter(m.APPENDS));old=b"old test\n";new=old+b"#[test]\n#[test]\n#[test]\n"
   for base,body in ((a,old),(b,new)):
    f=base/path;f.parent.mkdir(parents=True);f.write_bytes(body)
   group={"path":path,"oldSourceSha256":m.sha(old),"newSourceSha256":m.sha(new),"baselineFixtureAppendOnly":True}
   m.append_verified(a,b,group);self.assertEqual((a/path).read_bytes(),new)
 def test_append_bad_prefix(self):
  with tempfile.TemporaryDirectory() as t:
   r=pathlib.Path(t);a=r/"old";b=r/"new";a.mkdir();b.mkdir();path=next(iter(m.APPENDS));old=b"old\n";new=b"wrong\n#[test]\n#[test]\n#[test]\n"
   for base,body in ((a,old),(b,new)):
    f=base/path;f.parent.mkdir(parents=True);f.write_bytes(body)
   group={"path":path,"oldSourceSha256":m.sha(old),"newSourceSha256":m.sha(new),"baselineFixtureAppendOnly":True}
   with self.assertRaises(ValueError):m.append_verified(a,b,group)
 def test_workflow_guard(self):
  local=pathlib.Path(__file__).with_name("rillframe-windows-desktop-release-r2.yml");remote=pathlib.Path(__file__).parents[1]/".github/workflows/rillframe-windows-desktop-release-r2.yml"
  y=(local if local.is_file() else remote).read_text(encoding="utf8")
  self.assertIn("run_0111_dom_parser_regression:",y)
  self.assertIn("inputs.observe_0111_producer && !inputs.run_0111_dom_parser_regression",y)
  self.assertIn("inputs.run_0111_dom_parser_regression && !inputs.observe_0111_producer",y)
  lane=y.split("  run-0111-dom-parser-regression:",1)[1]
  self.assertIn("refs/heads/dot/windows-0111-dom-parser-regression",lane);self.assertIn("contents: read",lane)
  self.assertNotIn("cargo build",lane);self.assertNotIn("gh release",lane);self.assertEqual(lane.count("/evidence/"),2)
if __name__=="__main__":unittest.main()
