import copy,importlib.util,pathlib,unittest
s=importlib.util.spec_from_file_location("r",pathlib.Path(__file__).with_name("resolve-windows-0111-dom038.py"));m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
def pkg(n,v,deps=(),h="a"*64,source=m.REG):
 p={"name":n,"version":v,"dependencies":list(deps)}
 if source:p.update(source=source,checksum=h)
 return p
def locks():
 old={"version":4,"package":[pkg("nsh-platform-windows","0.11.1",["nsh-base"],source=None),pkg("nsh-base","0.11.1",["html5ever","markup5ever_rcdom"],source=None),pkg("html5ever","0.27.0",["mac","markup5ever"]),pkg("markup5ever","0.12.1"),pkg("markup5ever_rcdom","0.3.0",["xml5ever","tendril"]),pkg("xml5ever","0.18.1",["mac"]),pkg("tendril","0.4.3",["futf"]),pkg("futf","0.1.5",["mac"]),pkg("mac","0.1.1"),pkg("independent","1")]}
 new={"version":4,"package":[pkg("nsh-platform-windows","0.11.1",["nsh-base"],source=None),pkg("nsh-base","0.11.1",["html5ever","markup5ever_rcdom"],source=None),pkg("independent","1")]}
 for n,(v,h) in m.FAMILY.items():
  deps={"html5ever":["markup5ever"],"xml5ever":["markup5ever"],"markup5ever":["tendril"],"markup5ever_rcdom":["html5ever","xml5ever","tendril"],"tendril":[]}[n]
  new["package"].append(pkg(n,v,deps,h))
 return old,new
class Gate(unittest.TestCase):
 def test_expected(self):
  a,b=locks();x=m.analyze(a,b);self.assertFalse(x["reviewRequired"]);self.assertEqual(len(x["added"]),5);self.assertEqual(len(x["removed"]),7)
 def test_unrelated_upgrade(self):
  a,b=locks();next(p for p in b["package"] if p["name"]=="independent")["version"]="2";self.assertTrue(m.analyze(a,b)["reviewRequired"])
 def test_shared_boundary(self):
  a,b=locks();a["package"][-1]["dependencies"]=["mac"];next(p for p in b["package"] if p["name"]=="independent")["dependencies"]=["tendril"];self.assertTrue(m.analyze(a,b)["reviewRequired"])
 def test_bad_family_hash(self):
  a,b=locks();b["package"][-1]["checksum"]="c"*64
  with self.assertRaises(ValueError):m.analyze(a,b)
 def test_unknown_edge(self):
  a,b=locks();next(p for p in b["package"] if p["name"]=="independent")["dependencies"]=["missing"]
  with self.assertRaises(ValueError):m.analyze(a,b)
 def test_duplicate_identity(self):
  a,b=locks();b["package"].append(copy.deepcopy(b["package"][0]))
  with self.assertRaises(ValueError):m.analyze(a,b)
 def test_wrong_source(self):
  a,b=locks();next(p for p in b["package"] if p["name"]=="independent")["source"]="git+https://example.invalid"
  with self.assertRaises(ValueError):m.analyze(a,b)
 def test_selected_delta(self):
  a,b=locks();old={k[:2] for k in m.index(a)};new={k[:2] for k in m.index(b)}
  self.assertFalse(m.selected_delta(old,new,m.index(a),m.index(b),m.analyze(a,b))["reviewRequired"])
 def test_selected_unrelated(self):
  a,b=locks();old={k[:2] for k in m.index(a)}-{("independent","1")};new={k[:2] for k in m.index(b)}
  self.assertTrue(m.selected_delta(old,new,m.index(a),m.index(b),m.analyze(a,b))["reviewRequired"])
 def test_mac_persist(self):
  a,b=locks();old={k[:2] for k in m.index(a)};new={k[:2] for k in m.index(b)}|{("mac","0.1.1")}
  with self.assertRaises(ValueError):m.selected_delta(old,new,m.index(a),m.index(b),m.analyze(a,b))
 def test_missing_family(self):
  a,b=locks();old={k[:2] for k in m.index(a)};new={k[:2] for k in m.index(b)}-{("tendril","0.5.1")}
  with self.assertRaises(ValueError):m.selected_delta(old,new,m.index(a),m.index(b),m.analyze(a,b))
 def test_common_registry_checksum_mutation_inside_dom(self):
  a,b=locks()
  # A preserved common registry member lies inside both DOM closures.
  a["package"].append(pkg("shared-dom","1"))
  b["package"].append(pkg("shared-dom","1",h="b"*64))
  next(p for p in a["package"] if p["name"]=="html5ever")["dependencies"].append("shared-dom")
  next(p for p in b["package"] if p["name"]=="html5ever")["dependencies"].append("shared-dom")
  with self.assertRaises(ValueError):m.analyze(a,b)
 def test_invalid_registry_checksum(self):
  a,b=locks();b["package"][-1]["checksum"]="ABC"
  with self.assertRaises(ValueError):m.analyze(a,b)
 def test_workspace_identity_changed(self):
  a,b=locks();b["package"].append(pkg("other","0.1",source=None))
  with self.assertRaises(ValueError):m.analyze(a,b)
 def test_missing_intended_root(self):
  a,b=locks();b["package"]=[p for p in b["package"] if p["name"]!="nsh-platform-windows"]
  with self.assertRaises(ValueError):m.analyze(a,b)
 def test_family_outside_closure(self):
  a,b=locks()
  next(p for p in b["package"] if p["name"]=="markup5ever_rcdom")["dependencies"].remove("xml5ever")
  with self.assertRaises(ValueError):m.analyze(a,b)
 def test_old_unknown_selected(self):
  a,b=locks();old={k[:2] for k in m.index(a)}|{("ghost","1")};new={k[:2] for k in m.index(b)}
  with self.assertRaises(ValueError):m.selected_delta(old,new,m.index(a),m.index(b),m.analyze(a,b))
 def test_old_missing_selected_root(self):
  a,b=locks();old={k[:2] for k in m.index(a)}-{m.PLATFORM[:2]};new={k[:2] for k in m.index(b)}
  with self.assertRaises(ValueError):m.selected_delta(old,new,m.index(a),m.index(b),m.analyze(a,b))
 def test_new_missing_selected_root(self):
  a,b=locks();old={k[:2] for k in m.index(a)};new={k[:2] for k in m.index(b)}-{m.NSH_BASE[:2]}
  with self.assertRaises(ValueError):m.selected_delta(old,new,m.index(a),m.index(b),m.analyze(a,b))
 def test_workflow_guard(self):
  local=pathlib.Path(__file__).with_name("rillframe-windows-desktop-release-r2.yml");remote=pathlib.Path(__file__).parents[1]/".github/workflows/rillframe-windows-desktop-release-r2.yml"
  y=(local if local.is_file() else remote).read_text(encoding="utf8")
  if "resolve_0111_dom038:" not in y:
   # Actual combined resolver mode was retired after its lock and exact receipt were retained.
   import subprocess
   self.assertIn("observe_0111_producer:",y);self.assertNotIn("resolve-0111-dom038:",y)
   self.assertEqual(y.count("actions/upload-artifact@"),1)
   raw=subprocess.check_output(["git","-C",str(pathlib.Path(__file__).parents[1]),"show","ee8f265e9743a406184483cdd0848e7f1bf51e50:.github/workflows/rillframe-windows-desktop-release-r2.yml"])
   y=raw.decode("utf8")
  self.assertIn("resolve_0111_dom038:",y)
  self.assertIn("inputs.observe_0111_producer && !inputs.resolve_0111_dom038",y)
  self.assertIn("inputs.resolve_0111_dom038 && !inputs.observe_0111_producer",y)
  lane=y.split("  resolve-0111-dom038:",1)[1]
  self.assertIn("refs/heads/dot/windows-0111-notice-candidate-intake",lane)
  self.assertIn("contents: read",lane);self.assertIn("fetch-depth: 8",lane)
  self.assertNotIn("cargo build",lane);self.assertNotIn("gh release",lane)
  self.assertEqual(lane.count("/evidence/"),3)
 def actual_priors(self):
  d=pathlib.Path(__file__).parent
  def prior_bytes(name):
   if (d.parent/".git").exists():return __import__("subprocess").check_output(["git","-C",str(d.parent),"show","HEAD:rillframe-dist/"+name])
   return (d/name).read_bytes()
  return m.prior_evidence(prior_bytes("unified-windows-0111-prior-patch-receipt.json"),prior_bytes("unified-windows-0111-prior-dom-receipt.json"))
 def test_combined_selected_json_nonempty_roundtrip(self):
  import json
  a,b=locks();p,d=self.actual_priors()
  for row in p["candidates"]:
   a["package"].append(pkg(row["name"],row["version"],h=row["archiveSha256"]));b["package"].append(pkg(row["name"],row["version"],h=row["archiveSha256"]))
  ai,bi=m.index(a),m.index(b);old={k[:2] for k in ai};new={k[:2] for k in bi};analysis=m.analyze(a,b)
  actual=m.selected_delta(old,new,ai,bi,analysis);self.assertTrue(actual["added"] and actual["removed"])
  self.assertEqual(actual,json.loads(json.dumps(actual)))
  expected={"selectedGraphs":{"normal":json.loads(json.dumps(actual))}}
  self.assertEqual(m.combined_selected(old,new,ai,bi,analysis,"normal",p,expected),actual)
  expected["selectedGraphs"]["normal"]["removed"].pop()
  with self.assertRaises(ValueError):m.combined_selected(old,new,ai,bi,analysis,"normal",p,expected)
 def test_actual_prior_receipts(self):
  p,d=self.actual_priors();self.assertEqual(len(p["candidates"]),3);self.assertEqual(len(d["addedSelectedNoticeCandidates"]),12)
 def test_prior_tampered(self):
  with self.assertRaises(ValueError):m.prior_evidence(b"{}",b"{}")
 def test_patch_check_exact(self):
  p,d=self.actual_priors();idx={ (x["name"],x["version"],m.REG):{"checksum":x["archiveSha256"]} for x in p["candidates"]}
  m.patch_check(idx,p,{k[:2] for k in idx})
  with self.assertRaises(ValueError):m.patch_check(idx,p,set())
  first=next(iter(idx));idx[first]["checksum"]="a"*64
  with self.assertRaises(ValueError):m.patch_check(idx,p)
 def test_archive_mutation(self):
  p,d=self.actual_priors();expected=[{"name":x["name"],"version":x["version"],"archiveSha256":x["archiveSha256"],"license":x["declaredLicense"],"notices":x["notices"],"status":"candidate-review-required"} for x in p["candidates"]]
  m.verify_combined_archives(d["addedSelectedNoticeCandidates"],expected,p,d)
  with self.assertRaises(ValueError):m.verify_combined_archives(d["addedSelectedNoticeCandidates"][:-1],expected,p,d)
  with self.assertRaises(ValueError):m.verify_combined_archives(d["addedSelectedNoticeCandidates"],expected[:-1],p,d)
if __name__=="__main__":unittest.main()
