import gzip,hashlib,io,json,tarfile,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import android_0111_link_observer as O
import android_0111_material_observation as M

class ObserverTests(unittest.TestCase):
    def test_only_exact_output_targets(self):
        a=["--crate-name","nsh","--crate-type","cdylib,rlib","--target","aarch64-linux-android"]
        self.assertEqual(O.final_target("android","nsh-platform-android",a),"aarch64-linux-android")
        self.assertEqual(O.final_target("android","nsh-platform-android",["--crate-name=nsh","--crate-type=rlib","--crate-type","cdylib","--target=aarch64-linux-android"]),"aarch64-linux-android")
        for part,pkg,argv in (("android","nsh-cli",a),("android","nsh-platform-android",a[:-1]+["x86_64-unknown-linux-gnu"]),("linux-cli","nsh-cli",a)):
            self.assertIsNone(O.final_target(part,pkg,argv))
        self.assertEqual(O.final_target("linux-cli","nsh-cli",["--crate-name=nsh","--crate-type=bin"]),O.LINUX)
        self.assertIsNone(O.final_target("linux-cli","xtask",["--crate-name=nsh","--crate-type=bin"]))
    def test_exact_link_output_and_escape(self):
        with tempfile.TemporaryDirectory() as d:
            src=Path(d);out=src/"target"/"release"/"deps";out.mkdir(parents=True);p=out/"nsh-0123456789abcdef";p.write_bytes(b"example")
            args=["--out-dir",str(out),"-C","extra-filename=-0123456789abcdef"]
            self.assertEqual(O.linked_output(args,src,O.LINUX),p)
            for bad in (["--out-dir",str(src)],args[:-1]+["extra-filename=../outside"]):
                with self.assertRaises(RuntimeError):O.linked_output(bad,src,O.LINUX)
    def test_map_observed_not_complete(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);p=root/"libtest.rlib";p.write_bytes(b"actual mock archive")
            name=p.as_posix().split(":",1)[-1]
            result=M.map_observations(f" {name}(selected.o):(.text)\n LOAD {name}\n relative.a(unknown.o)\n /unowned/libextra.a(m.o)\n",[("target",root.resolve())])
            self.assertEqual(result["files"][0]["sha256"],M.sha(p))
            self.assertEqual(result["files"][0]["observedMemberCount"],1)
            self.assertEqual(result["observedOccurrences"],3)
            self.assertEqual(len(result["unresolvedTokenSha256"]),2)
            self.assertEqual(result["linkedClosure"],"UNREVIEWED_NOT_COMPLETE")
            with self.assertRaises(ValueError):M.map_observations("relative-only.a(m.o)",[("target",root.resolve())])
    def test_public_map_retention_exact_and_sensitive_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);p=root/"link.map";out=root/"link.map.gz";p.write_bytes(b"LOAD /home/runner/project/target/libnsh.rlib\n")
            r=M.retain_public_map(p,out);self.assertEqual(gzip.decompress(out.read_bytes()),p.read_bytes());self.assertEqual(r["rawMapSha256"],M.sha(p))
            p.write_bytes(b"LOAD /home/runner/.ssh/key\n")
            with self.assertRaises(ValueError):M.retain_public_map(p,root/"forbidden.gz")
    def test_graph_reachability_retains_build_not_dev(self):
        packages=[{"id":i,"name":i,"source":None if i=="app" else "registry+https://example.invalid"} for i in ("app","normal","build","dev")]
        nodes=[{"id":"app","deps":[{"pkg":"normal","dep_kinds":[{"kind":None}]},{"pkg":"build","dep_kinds":[{"kind":"build"}]},{"pkg":"dev","dep_kinds":[{"kind":"dev"}]}]}]+[{"id":i,"deps":[]} for i in ("normal","build","dev")]
        self.assertEqual(M.reachable({"packages":packages,"resolve":{"nodes":nodes}},"app")[2],{"app","normal","build"})
        with self.assertRaises(ValueError):M.reachable({"packages":packages,"resolve":{"nodes":nodes}},"missing")
    def test_notice_source_proof_actual_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);folder=root/"src";folder.mkdir();retained=root/"notices";retained.mkdir();license=folder/"LICENSE";license.write_bytes(b"synthetic source notice")
            archive=root/"test.crate"
            with tarfile.open(archive,"w:gz") as z:
                data=license.read_bytes();item=tarfile.TarInfo("test-1/LICENSE");item.size=len(data);z.addfile(item,io.BytesIO(data))
            proof=M.archive_notice_proof(archive,"test","1")
            observed=M.notice_candidates(folder,retained,proof);self.assertEqual(observed[0]["status"],"SOURCE_BYTES_MATCH");self.assertEqual((retained/observed[0]["sha256"]).read_bytes(),license.read_bytes())
            license.write_bytes(b"changed unpacked notice")
            observed=M.notice_candidates(folder,retained,proof);self.assertEqual(observed[0]["status"],"UNRESOLVED_SOURCE_MISMATCH");self.assertNotIn("sha256",observed[0])
    def test_cli_binding_requires_actual_byte_identity(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);folder=root/"target";folder.mkdir();linked=folder/"nsh";linked.write_bytes(b"linked");product=root/"candidate";product.write_bytes(b"linked")
            receipt={"linkedOutput":"target/nsh","linkedBytes":6,"linkedSha256":M.sha(linked)};obs={"buildId":"abcd","needed":["libc.so.6"],"readelfSha256":"a"*64}
            with patch.object(M,"elf_identity",return_value=obs):
                self.assertEqual(M.bind_binary("linux-cli",O.LINUX,receipt,root,product)["relation"],"CLI_BYTE_IDENTICAL")
                product.write_bytes(b"new artifact")
                with self.assertRaises(ValueError):M.bind_binary("linux-cli",O.LINUX,receipt,root,product)

if __name__=="__main__":unittest.main()
