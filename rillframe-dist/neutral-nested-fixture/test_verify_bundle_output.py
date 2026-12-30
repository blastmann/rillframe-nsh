import json,tempfile,unittest
from pathlib import Path
from verify_bundle_output import validate
def output(root,side):
 p=root/"out";p.mkdir();(p/"bundle.js").write_text("function f(){}");(p/"bundle.js.map").write_text("{}");(p/"bundle.nshc").write_bytes(b"synthetic bytecode")
 (p/"app.json").write_text(json.dumps({"id":"org.example.nsh.nestedvideo."+side}))
 expected={"network":{"hosts":[],"http":[]},"process":{"execute":[],"exit":False,"env":[]},"fs":{"read":[],"write":[]},"statusBar":False,"clipboard":False,"picker":False,"host":["fixture.parent" if side=="parent" else "fixture.player"],"openUrl":False}
 (p/"capabilities.json").write_text(json.dumps(expected));return p
class Tests(unittest.TestCase):
 def test_both_sides_exact_only_js_app(self):
  for side in ("parent","child"):
   with self.subTest(side=side),tempfile.TemporaryDirectory() as d:
    root=Path(d);out=output(root,side);dest=root/"assets"
    self.assertEqual(set(validate(out,side,dest)),{"bundle.js","app.json","capabilities.json","bundle.js.map","bundle.nshc"});self.assertEqual({p.name for p in dest.iterdir()},{"bundle.js","app.json"})
 def test_optional_empty_source_map_not_packaged(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);out=output(root,"parent");dest=root/"assets";(out/"bundle.js.map").write_bytes(b"")
   self.assertEqual(validate(out,"parent",dest)["bundle.js.map"],"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
   self.assertEqual({p.name for p in dest.iterdir()},{"bundle.js","app.json"})
 def test_wrong_or_missing_output(self):
  for mode in ("missing","unexpected","empty","wrong_id","duplicate","broad"):
   with self.subTest(mode=mode),tempfile.TemporaryDirectory() as d:
    root=Path(d);out=output(root,"child");dest=root/"assets"
    if mode=="missing":(out/"app.json").unlink()
    elif mode=="unexpected":(out/"extra").write_text("bad")
    elif mode=="empty":(out/"bundle.js").write_text("")
    elif mode=="wrong_id":(out/"app.json").write_text('{"id":"wrong"}')
    elif mode=="duplicate":(out/"app.json").write_text('{"id":"wrong","id":"org.example.nsh.nestedvideo.child"}')
    else:(out/"capabilities.json").write_text('{"host":["*"]}')
    with self.assertRaises(ValueError):validate(out,"child",dest)
    self.assertFalse(dest.exists())
 def test_no_broad_or_additional_normalized_grants(self):
  for key,value in (("host",["*"]),("statusBar",True),("network",{"hosts":["*"],"http":[]}),("application",True)):
   with self.subTest(key=key),tempfile.TemporaryDirectory() as d:
    root=Path(d);out=output(root,"child");dest=root/"assets";p=out/"capabilities.json";caps=json.loads(p.read_text());caps[key]=value;p.write_text(json.dumps(caps))
    with self.assertRaisesRegex(ValueError,"unexpected static capability declaration"):validate(out,"child",dest)
    self.assertFalse(dest.exists())
 def test_assembler_fresh_output_path_before_cli(self):
  text=Path(__file__).with_name("assemble_fixture.sh").read_text()
  anchors=('for b in parent child; do','mkdir "$root/build/$b"','out="$root/build/$b/out"','[[ ! -e "$out" && ! -L "$out" ]]','build . --release --offline --out "$out"','verify_bundle_output.py" "$out" "$b"')
  pos=-1
  for anchor in anchors:
   next_pos=text.index(anchor,pos+1);self.assertGreater(next_pos,pos);pos=next_pos
 def test_no_overwrite_stale_destination(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);out=output(root,"parent");dest=root/"assets";dest.mkdir();(dest/"bundle.js").write_text("old")
   with self.assertRaises(FileExistsError):validate(out,"parent",dest)
   self.assertEqual((dest/"bundle.js").read_text(),"old")
if __name__=="__main__":unittest.main(verbosity=2)
