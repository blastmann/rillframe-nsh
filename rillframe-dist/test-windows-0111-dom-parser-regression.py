import importlib.util,json,pathlib,tempfile,unittest,hashlib
s=importlib.util.spec_from_file_location("r",pathlib.Path(__file__).with_name("run-windows-0111-dom-parser-regression.py"));m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
class Gate(unittest.TestCase):
 def lineage(self,mutation=None):
  head="a"*40
  answers={ ("rev-parse","HEAD"):head+"\n",("rev-list","--parents","-n","1",head):head+" "+m.PR64_PARENT+"\n",("rev-list","--parents","-n","1",m.PR64_PARENT):m.PR64_PARENT+" "+m.PR64_TIMING+"\n",("rev-list","--parents","-n","1",m.PR64_TIMING):m.PR64_TIMING+" "+m.PR64_PRIOR+"\n",("rev-list","--parents","-n","1",m.PR64_PRIOR):m.PR64_PRIOR+" "+m.CANDIDATE+"\n",("rev-parse",m.CANDIDATE+"^{tree}"):m.CANDIDATE_TREE+"\n",("diff","--name-only","-z",m.CANDIDATE,head):"\0".join(sorted(m.EVIDENCE_PATHS))+"\0"}
  if mutation:mutation(answers,head)
  m.exact_candidate_lineage(lambda *args:answers[args].encode())
 def test_pr64_lineage_exact(self):self.lineage()
 def test_pr64_lineage_wrong_direct_parent(self):
  with self.assertRaises(ValueError):self.lineage(lambda a,h:a.__setitem__(("rev-list","--parents","-n","1",h),h+" "+m.CANDIDATE))
 def test_pr64_lineage_merge_parent(self):
  with self.assertRaises(ValueError):self.lineage(lambda a,h:a.__setitem__(("rev-list","--parents","-n","1",h),h+" "+m.PR64_PARENT+" "+m.CANDIDATE))
 def test_pr64_lineage_wrong_source_ancestor(self):
  with self.assertRaises(ValueError):self.lineage(lambda a,h:a.__setitem__(("rev-list","--parents","-n","1",m.PR64_PRIOR),m.PR64_PRIOR+" "+h))
 def test_pr64_lineage_wrong_candidate_tree(self):
  with self.assertRaises(ValueError):self.lineage(lambda a,h:a.__setitem__(("rev-parse",m.CANDIDATE+"^{tree}"),h))
 def test_pr64_lineage_changed_product_source(self):
  with self.assertRaises(ValueError):self.lineage(lambda a,h:a.__setitem__(("diff","--name-only","-z",m.CANDIDATE,h),a[("diff","--name-only","-z",m.CANDIDATE,h)]+"Cargo.lock\0"))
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
  self.assertEqual(m.results(raw,x),(x,[]))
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
  self.assertIn("refs/heads/dot/windows-0111-dom-parser-regression-followup",lane);self.assertIn("contents: read",lane)
  self.assertIn("fetch-depth: 8",lane);self.assertNotIn("fetch-depth: 0",lane)
  self.assertNotIn("cargo build",lane);self.assertNotIn("gh release",lane);self.assertEqual(lane.count("/evidence/"),2)
 def test_actual_markdown_split_discovery(self):
  rows=m.inventory(m.clean_bytes(pathlib.Path(__file__).with_name("dom-parser-test-inventory.json")))
  for suffix,count in (("markdown::tests::",74),("markdown::part_tests::",3)):
   group=next(g for g in rows if g["testFilter"].endswith(suffix))
   names=group["expectedExactNamedTests"];self.assertEqual(len(names),count)
   raw=("".join(n+": test\n" for n in names)+f"{count} tests, 0 benchmarks\n").encode()
   self.assertEqual(m.discovery(raw,names),sorted(names))
 def test_actual_prior_receipt_reuse_only_74(self):
  p=pathlib.Path(__file__).parent
  groups=m.inventory(m.clean_bytes(p/"dom-parser-test-inventory.json"));old=m.prior_groups(m.clean_bytes(p/"dom-parser-prior-evidence.json"),groups)
  self.assertEqual(len(old),3);self.assertEqual(sum(x["count"] for x in old),74);self.assertTrue(all(x["mode"]=="old" and x["evidenceOrigin"]=="prior-hosted-run52666014820" for x in old))
 def test_prior_digest_mutated(self):
  p=pathlib.Path(__file__).parent;groups=m.inventory(m.clean_bytes(p/"dom-parser-test-inventory.json"))
  with self.assertRaises(ValueError):m.prior_groups(b"{}",groups)
 def test_discovery_sanitizes_unknown(self):
  expected=["a::known"];known=expected+["b::public"]
  with self.assertRaises(m.NamedMismatch) as cm:m.discovery(b"b::public: test\nunknown::do_not_export: test\n2 tests, 0 benchmarks\n",expected,known)
  d=cm.exception.detail;self.assertEqual(d["missingExpectedNames"],expected);self.assertEqual(d["unexpectedKnownPublicNames"],["b::public"]);self.assertEqual(d["unknownUnexpectedCount"],1);self.assertNotIn("do_not_export",json.dumps(d))
 def test_discovery_old_unsplit_inventory_fails(self):
  p=pathlib.Path(__file__).parent;rows=m.inventory(m.clean_bytes(p/"dom-parser-test-inventory.json"));main=next(g for g in rows if g["testFilter"].endswith("markdown::tests::"))["expectedExactNamedTests"];parts=next(g for g in rows if g["testFilter"].endswith("markdown::part_tests::"))["expectedExactNamedTests"]
  mislabeled=[n.replace("::part_tests::","::tests::") for n in parts];raw=("".join(n+": test\n" for n in main)+"74 tests, 0 benchmarks\n").encode()
  with self.assertRaises(m.NamedMismatch) as cm:m.discovery(raw,main+mislabeled,main+parts)
  self.assertEqual(cm.exception.detail["actualCount"],74);self.assertEqual(cm.exception.detail["expectedCount"],77)
 def test_complete_prior150_actual(self):
  d=pathlib.Path(__file__).parent;groups=m.inventory(m.clean_bytes(d/"dom-parser-test-inventory.json"));old=m.complete_prior_groups(m.clean_bytes(d/"dom-parser-prior-evidence.json"),m.clean_bytes(d/"dom-parser-followup-prior-evidence.json"),groups)
  self.assertEqual(sum(x["count"] for x in old),150);self.assertEqual(len(old),5);self.assertEqual(old[-1]["namedExpectedIgnored"],[m.TIMING_POLICY]);self.assertEqual(old[-1]["evidenceOrigin"],"prior-hosted-run52667340132-derived-exact-set-difference")
 def test_second_receipt_digest(self):
  d=pathlib.Path(__file__).parent;groups=m.inventory(m.clean_bytes(d/"dom-parser-test-inventory.json"))
  with self.assertRaises(ValueError):m.complete_prior_groups(m.clean_bytes(d/"dom-parser-prior-evidence.json"),b"{}",groups)
 def test_exact_expected_ignore_distinct(self):
  names=["a::ok",m.TIMING];raw=("test a::ok ... ok\ntest "+m.TIMING+" ... ignored, "+m.TIMING_REASON+"\ntest result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.02s\n").encode()
  self.assertEqual(m.results(raw,names,names,[m.TIMING_POLICY]),(["a::ok"],[m.TIMING]))
 def test_unexpected_ignore(self):
  raw=b"test a::ok ... ignored\ntest result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
  with self.assertRaises(m.NamedMismatch):m.results(raw,["a::ok"])
 def test_wrong_intentional_reason(self):
  raw=("test "+m.TIMING+" ... ignored, incorrect reason\ntest result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s\n").encode()
  with self.assertRaises(m.NamedMismatch):m.results(raw,[m.TIMING],[m.TIMING],[m.TIMING_POLICY])
 def test_timing_pass_not_counted(self):
  raw=("test "+m.TIMING+" ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n").encode()
  with self.assertRaises(m.NamedMismatch):m.results(raw,[m.TIMING],[m.TIMING],[m.TIMING_POLICY])
if __name__=="__main__":unittest.main()
