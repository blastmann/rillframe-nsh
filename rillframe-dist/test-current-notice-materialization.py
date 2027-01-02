import gzip,hashlib,io,json,os,pathlib,runpy,tarfile,unittest
T=pathlib.Path(os.environ["TEMP"])
M=runpy.run_path(str(pathlib.Path(__file__).with_name("windows-0111-current-notice-materialization.py")))
A=runpy.run_path(str(T/"rf-nsh-win0111-source-adapter-462-20261231"/"windows-0111-source-census-adapter.py"))
S=T/"rf-nsh-0111-same-run-native-cohesive-20261230"/"rillframe-dist"
R=T/"rf-windows-0111-native-producer-actual-52766896137-d042099b0be04197985a0a2f40015b4b"/"cargo-review.json"
REPORT=json.loads(R.read_bytes())
PROOF=(S/"current14-actual-source-notice-proof.json").read_bytes()
CUR=S/"windows-0111-notice-candidate-intake"
MANIFEST=(CUR/"curated-notice-manifest.json").read_bytes()
CACHE=T/"rf-nsh-0111-registry-scope-a-e7799158b67b49b09b2f60e3b83e08e1"/"registry-0ddbea34b485bb24-attempt2-fd89cc429c94468ea38ac2e5cf3a58f5"
C={"observedUnmatched":[p["name"]+"@"+p["version"] for p in REPORT["packages"] if p["status"]=="unmatched"],
 "archives":[{"name":p["name"],"version":p["version"],"source":p["source"],"sha256":p["sourceArchiveSha256"]} for p in REPORT["packages"] if p["source"]]}
def tar_gzip(names):
    b=io.BytesIO()
    with tarfile.open(fileobj=b,mode="w") as f:
        for n,raw in names:
            info=tarfile.TarInfo(n);info.size=len(raw);f.addfile(info,io.BytesIO(raw))
    return gzip.compress(b.getvalue())
def sha(b):return hashlib.sha256(b).hexdigest()
class Tests(unittest.TestCase):
 def test_current14_exact(self):
    rows=M["current14"](C,PROOF,MANIFEST,A["parse"])
    self.assertEqual(len(rows),14)
    for p in rows.values():
        for role,r in p["rows"]:M["checked_row"](r,(CUR/r["path"]).read_bytes())
 def test_small_actual_archives(self):
    rows=M["current14"](C,PROOF,MANIFEST,A["parse"])
    for name,version in (("quickjs-jit-macro","0.15.3"),("quickjs-jit-core","0.15.3"),("wuff","0.2.10"),("adler2","2.0.1")):
        a=next(p for p in C["archives"] if (p["name"],p["version"])==(name,version))
        r=next(p for p in REPORT["packages"] if (p["name"],p["version"])==(name,version))
        refs=[{"path":path,"bytes":n["size"],"sha256":n["sha256"]} for path,n in r["notices"].items()]
        raw=(CACHE/f"{name}-{version}.crate").read_bytes()
        result,size=M["archive_notices"](raw,a,refs,rows.get(name+"@"+version),M["MAX_ALL_PLAIN"])
        self.assertGreater(size,0);self.assertEqual(set(result),{n["path"] for n in refs})
 def test_curated_mutation(self):
    for p,m in ((PROOF+b" ",MANIFEST),(PROOF,MANIFEST+b" ")):
        with self.assertRaises(ValueError):M["current14"](C,p,m,A["parse"])
    with self.assertRaises(ValueError):M["current14"]({**C,"observedUnmatched":C["observedUnmatched"][:-1]},PROOF,MANIFEST,A["parse"])
 def test_synthetic_positive(self):
    raw=b"terms"; gz=tar_gzip([("x-1/LICENSE",raw)])
    out,size=M["archive_notices"](gz,{"name":"x","version":"1","sha256":sha(gz)},[{"path":"LICENSE","bytes":len(raw),"sha256":sha(raw)}],None,1<<20)
    self.assertEqual(out,{"LICENSE":raw});self.assertGreater(size,0)
 def test_tar_negative(self):
    for names in ([("x-1/LICENSE",b"a"),("x-1/LICENSE",b"b")],[("x-1/../LICENSE",b"a")],[("other/LICENSE",b"a")],[("x-1/a:evil",b"a")]):
        gz=tar_gzip(names)
        with self.assertRaises(ValueError):M["archive_notices"](gz,{"name":"x","version":"1","sha256":sha(gz)},[],None,1<<20)
 def test_caps_and_digest(self):
    gz=tar_gzip([("x-1/LICENSE",b"a")])
    for digest,remaining,raw in (("0"*64,1<<20,gz),(sha(gz),1,gz),(sha(gz+gz),1<<20,gz+gz)):
        with self.assertRaises(ValueError):M["archive_notices"](raw,{"name":"x","version":"1","sha256":digest},[],None,remaining)
 def test_missing_or_wrong_notice(self):
    gz=tar_gzip([("x-1/LICENSE",b"a")]);a={"name":"x","version":"1","sha256":sha(gz)}
    for path,digest in (("OTHER",sha(b"a")),("LICENSE","0"*64)):
        with self.assertRaises(ValueError):M["archive_notices"](gz,a,[{"path":path,"bytes":1,"sha256":digest}],None,1<<20)
 def test_dormant_blocks_before_os_api(self):
    from unittest.mock import patch
    with patch("runpy.run_path",return_value=A) as p:
        with self.assertRaises(ValueError):M["collect"]("x",None,None,None,None,source=None,tree=None,source_root=None,cache_index=None)
        self.assertEqual(p.call_count,1)
 def test_held_reader_mismatch(self):
    from contextlib import contextmanager
    events=[]
    @contextmanager
    def parents(api,paths):
        events.append("parents-enter");yield;events.append("parents-exit")
    @contextmanager
    def held(api,path,limit):
        events.append("file-enter")
        try:yield {"chunks":lambda:iter([b"a"]),"meta":{"bytes":1,"sha256":sha(b"b")}}
        finally:events.append("file-exit")
    with self.assertRaises(ValueError):
        with M["held_bytes"]({"held_parents":parents,"held_identity":held},None,pathlib.Path("x"),1):self.fail("wrong bytes accepted")
    self.assertEqual(events,["parents-enter","file-enter","file-exit"])
if __name__=="__main__":unittest.main()
