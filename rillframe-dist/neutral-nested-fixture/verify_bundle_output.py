"""Validate exact fresh CLI JS output before copying two APK assets."""
import hashlib,json,stat,sys
from pathlib import Path
BUILT_FILES={"bundle.js","bundle.js.map","bundle.nshc","app.json","capabilities.json"}
def need(ok,label):
 if not ok:raise ValueError(label)
def ordinary(p,limit,allow_empty=False):
 i=p.lstat();need(stat.S_ISREG(i.st_mode) and i.st_nlink==1 and (0 if allow_empty else 1)<=i.st_size<=limit,"invalid output "+p.name)
 with p.open("rb") as f:data=f.read(limit+1)
 need(len(data)==i.st_size and len(data)<=limit,"output length changed "+p.name)
 return data
def unique_json(data):
 def pairs(items):
  result={}
  for k,v in items:
   need(k not in result,"duplicate JSON key");result[k]=v
  return result
 return json.loads(data,object_pairs_hook=pairs)
def validate(output,side,destination):
 need(side in ("parent","child"),"fixture side")
 need(output.is_dir() and not output.is_symlink(),"CLI output directory unavailable")
 need({p.name for p in output.iterdir()}==BUILT_FILES,"unexpected CLI output layout")
 js=ordinary(output/"bundle.js",1<<20);app=ordinary(output/"app.json",4096)
 caps=ordinary(output/"capabilities.json",16384)
 # Source maps and bytecode are verified as ordinary bounded outputs but
 # deliberately never shipped or used by this dynamic authorization fixture.
 source_map=ordinary(output/"bundle.js.map",1<<20,allow_empty=True);bytecode=ordinary(output/"bundle.nshc",1<<20)
 need(js.decode("utf8").strip()!="","empty JS bundle")
 need(unique_json(app)=={"id":"org.example.nsh.nestedvideo."+side},"wrong app metadata")
 channel="fixture.parent" if side=="parent" else "fixture.player"
 expected={"network":{"hosts":[],"http":[]},"process":{"execute":[],"exit":False,"env":[]},"fs":{"read":[],"write":[]},"statusBar":False,"clipboard":False,"picker":False,"host":[channel],"openUrl":False}
 need(unique_json(caps)==expected,"unexpected static capability declaration")
 # Child capabilities.json is NOT copied; runtime native host writes exact
 # dynamic per-lease declaration and ceiling before loading this JS.
 destination.mkdir(parents=False,exist_ok=False)
 for name,data in (("bundle.js",js),("app.json",app)):
  with (destination/name).open("xb") as f:f.write(data)
 return {name:hashlib.sha256(data).hexdigest() for name,data in (("bundle.js",js),("app.json",app),("capabilities.json",caps),("bundle.js.map",source_map),("bundle.nshc",bytecode))}
if __name__=="__main__":
 try:
  print("VERIFIED_FRESH_JS_BUNDLE",sys.argv[2],json.dumps(validate(Path(sys.argv[1]),sys.argv[2],Path(sys.argv[3])),sort_keys=True))
 except (OSError,ValueError) as e:
  print("BUNDLE_OUTPUT_BLOCKED",str(e) if isinstance(e,ValueError) else type(e).__name__,file=sys.stderr);sys.exit(2)
