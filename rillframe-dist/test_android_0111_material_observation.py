import gzip,hashlib,io,json,tarfile,tempfile,unittest,zipfile,struct,sys,os
from pathlib import Path,PurePosixPath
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
    def test_android_build_id_flag_only_exact_root(self):
        for target in sorted(O.ANDROID):
            args=["--crate-name","nsh","--crate-type","cdylib,rlib","--target",target]
            after=O.observed_arguments("android","nsh-platform-android",args,Path("map"))
            self.assertEqual(after,args+["-C","link-arg=-Wl,-Map,map","-C","link-arg=-Wl,--build-id=sha1"])
            self.assertNotIn("--build-id", " ".join(args))
            with self.assertRaises(RuntimeError):O.observed_arguments("android","dependency",args,Path("map"))
            with self.assertRaises(RuntimeError):O.observed_arguments("android","nsh-platform-android",args+["-C","link-arg=-Wl,--build-id=none"],Path("map"))
        linux=["--crate-name","nsh","--crate-type","bin"]
        self.assertEqual(O.observed_arguments("linux-cli","nsh-cli",linux,Path("map")),linux+["-C","link-arg=-Wl,-Map,map"])
    def test_readelf_identity_sha1_and_prior_absent_negative(self):
        import contextlib
        # Old exact retained three same-source DSOs independently have no
        # GNU BUILD_ID and these six actual unique needed names (see history).
        # Text below is a synthetic parser fixture, not raw hosted readelf output.
        needed=["liblog.so","libjnigraphics.so","libandroid.so","libdl.so","libm.so","libc.so"]
        rows="".join(f" 0x00000001 (NEEDED) Shared library: [{name}]\n" for name in needed)
        marker="  GNU  0x00000014\tNT_GNU_BUILD_ID (unique build ID bitstring)\t Build ID: "+"a"*40+"\n"
        output=io.StringIO()
        with contextlib.redirect_stdout(output):
            for target in M.TARGETS["android"]:
                with self.assertRaisesRegex(ValueError,"build-id"):M.readelf_identity(rows.encode(),target=target,phase="raw-linked")
                result=M.readelf_identity((marker+rows).encode(),target=target,phase="raw-linked")
                self.assertEqual(result["buildId"],"a"*40);self.assertEqual(result["needed"],needed)
                for text in (marker+marker+rows," GNU  0x00000002\tNT_GNU_BUILD_ID (unique build ID bitstring)\t Build ID: abcd\n"+rows,marker+rows+rows,marker+" 0x1 (NEEDED) Shared library: [/private/path]\n"+rows):
                    with self.assertRaises(ValueError):M.readelf_identity(text.encode(),target=target,phase="packaged")
        self.assertNotIn("/private/path",output.getvalue())
        events=[json.loads(x.split(" ",1)[1]) for x in output.getvalue().splitlines()]
        self.assertEqual(events[0]["status"],"BUILD_ID_MISSING_OR_DUPLICATE")
        self.assertEqual(events[1]["status"],"IDENTITY_OBSERVED")
        self.assertEqual(events[3]["status"],"ANDROID_BUILD_ID_NOT_SHA1")
        self.assertEqual(events[4]["status"],"NEEDED_MISSING_DUPLICATE_OR_MALFORMED")
    def test_exact_wide_and_narrow_note_grammar_reject_forgery(self):
        digest="a"*40
        header=" GNU  0x00000014\tNT_GNU_BUILD_ID (unique build ID bitstring)"
        wide=header+"\t Build ID: "+digest+"\n"
        narrow=header+"\n    Build ID: "+digest+"\n"
        for text in (wide,narrow):
            self.assertEqual(M.gnu_note_ids(text),([digest],0))
        for text in ("    Build ID: "+digest,wide.replace("GNU  ","OTHER  "),
                     wide.replace("0x00000014","0x00000015"),wide.replace(digest,digest.upper()),
                     wide+"Build ID: "+digest,wide.replace("Build ID:","Build ID: invalid")):
            ids,bad=M.gnu_note_ids(text);self.assertGreater(bad,0)
        self.assertEqual(M.gnu_note_ids(wide+wide),([digest,digest],0))

    def test_raw_elf_note_physical_alias_and_distinct_duplicates(self):
        def image(target,*,repeat=False,typ=3,name=b"GNU\0",desc=b"a"*20):
            machine,cl={"aarch64-linux-android":(183,2),"armv7-linux-androideabi":(40,1),"x86_64-linux-android":(62,2)}[target]
            ident=b"\x7fELF"+bytes((cl,1,1))+b"\0"*9
            note=struct.pack("<III",len(name),len(desc),typ)+name+b"\0"*((-len(name))%4)+desc+b"\0"*((-len(desc))%4)
            if repeat:note+=note
            ehfmt="<HHIQQQIHHHHHH" if cl==2 else "<HHIIIIIHHHHHH"
            phfmt="<IIQQQQQQ" if cl==2 else "<IIIIIIII"
            shfmt="<IIQQQQIIQQ" if cl==2 else "<IIIIIIIIII"
            ehsize=16+struct.calcsize(ehfmt);phsize=struct.calcsize(phfmt);shsize=struct.calcsize(shfmt)
            shoff=ehsize+phsize;off=shoff+shsize
            header=ident+struct.pack(ehfmt,3,machine,1,0,ehsize,shoff,0,ehsize,phsize,1,shsize,1,0)
            ph=struct.pack(phfmt,*((4,0,off,0,0,len(note),len(note),4) if cl==2 else (4,off,0,0,len(note),len(note),0,4)))
            sh=struct.pack(shfmt,0,7,0,0,off,len(note),0,0,4,0)
            return header+ph+sh+note
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"elf"
            for target in M.TARGETS["android"]:
                path.write_bytes(image(target))
                result=M.raw_gnu_note(path,target=target)
                self.assertEqual(result["buildId"],(b"a"*20).hex())
                self.assertEqual(result["descriptorOffset"],result["noteOffset"]+16)
                for bad in (image(target,repeat=True),image(target,typ=2),image(target,name=b"GNU"),image(target,desc=b"a"*16),image(target)[:-1]):
                    path.write_bytes(bad)
                    with self.assertRaises(ValueError):M.raw_gnu_note(path,target=target)
            path.write_bytes(image("x86_64-linux-android"))
            note=M.raw_gnu_note(path,target="x86_64-linux-android")
            wide=(" GNU  0x00000014\tNT_GNU_BUILD_ID (unique build ID bitstring)\t Build ID: "+note["buildId"]+"\n 0x1 (NEEDED) Shared library: [libc.so]\n").encode()
            with patch.object(M,"bounded_readelf",return_value=wide):
                self.assertEqual(M.elf_identity(path,Path(d),target="x86_64-linux-android",phase="raw-linked")["buildId"],note["buildId"])
            with patch.object(M,"bounded_readelf",return_value=wide.replace(note["buildId"].encode(),b"b"*40)):
                with self.assertRaisesRegex(ValueError,"mismatched"):M.elf_identity(path,Path(d),target="x86_64-linux-android",phase="packaged")

    @unittest.skipUnless(sys.platform=="linux" and os.environ.get("GITHUB_ACTIONS")=="true","actual GNU hosted fixture only")
    def test_actual_gnu_wide_system_elf_preflight(self):
        # Existing Ubuntu ELF, no compile/SDK/network. Fail early if actual GNU
        # formatting or raw note parser does not agree before the costly build.
        print("GNU_WIDE_SYSTEM_ELF_FIXTURE_ONLY_BEGIN",flush=True)
        path=Path("/usr/bin/ls").resolve()
        result=M.elf_identity(path,path.parent,target="x86_64-linux-android",phase="raw-linked")
        self.assertEqual(len(result["buildId"]),40)
        self.assertEqual(M.raw_gnu_note(path,target="x86_64-linux-android")["buildId"],result["buildId"])
        print("GNU_WIDE_SYSTEM_ELF_FIXTURE_ONLY_PASS",flush=True)

    def test_all_abi_failures_still_observe_remaining(self):
        import contextlib
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);called=[]
            for target in M.TARGETS["android"]:(root/(target+".json")).write_text("{}")
            def bind(part,target,receipt,src,product):
                called.append(target)
                if target!=M.TARGETS["android"][-1]:raise ValueError("raw private path should not be emitted")
                return {"relation":"successful fixture"}
            with patch.object(M,"verify_map_receipt"),patch.object(M,"bind_binary",side_effect=bind),contextlib.redirect_stdout(io.StringIO()) as out:
                with self.assertRaisesRegex(ValueError,"per-target ELF bindings"):M.bind_all_targets("android",root,root,root/"aar")
            self.assertEqual(called,list(M.TARGETS["android"]));self.assertNotIn("private path",out.getvalue())
    def test_first_abi_corrupt_zip_member_continues_other_two(self):
        import contextlib
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);called=[]
            for target in M.TARGETS["android"]:(root/(target+".json")).write_text("{}")
            def bind(part,target,receipt,src,product):
                called.append(target)
                if len(called)==1:raise zipfile.BadZipFile("CRC or member corruption with raw path")
                print("fixture ABI diagnostic "+target)
                return {"relation":"successful fixture"}
            with patch.object(M,"verify_map_receipt"),patch.object(M,"bind_binary",side_effect=bind),contextlib.redirect_stdout(io.StringIO()) as out:
                with self.assertRaisesRegex(ValueError,"per-target ELF bindings"):M.bind_all_targets("android",root,root,root/"aar")
            self.assertEqual(called,list(M.TARGETS["android"]))
            self.assertEqual(out.getvalue().count("fixture ABI diagnostic"),2)
            self.assertIn("BINDING_FAILED",out.getvalue());self.assertNotIn("raw path",out.getvalue())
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
            roots=[("workspace",PurePosixPath("/home/runner/project"))];r=M.retain_public_map(p,out,roots);self.assertEqual(gzip.decompress(out.read_bytes()),p.read_bytes());self.assertEqual(r["rawMapSha256"],M.sha(p))
            p.write_bytes(b"LOAD /home/runner/.ssh/key\n")
            with self.assertRaises(ValueError):M.retain_public_map(p,root/"forbidden.gz",roots)
            self.assertTrue(r["rawMapExported"]);self.assertEqual(r["redactedLineCount"],0);self.assertEqual(r["exportedMapSha256"],r["rawMapSha256"])
            known=b"LOAD /home/runner/project/target/libnsh.rlib\n";unknown=b"LOAD /unreviewed/media/file.a and unrelated content\r\n"
            p.write_bytes(known+unknown+unknown);san=root/"sanitized.gz";r=M.retain_public_map(p,san,roots);exported=gzip.decompress(san.read_bytes());line_hash=hashlib.sha256(unknown).hexdigest()
            self.assertFalse(r["rawMapExported"]);self.assertEqual(r["rawMapSha256"],M.sha(p));self.assertEqual(r["rawMapBytes"],len(known+unknown+unknown));self.assertEqual(r["redactedLineCount"],2);self.assertEqual(r["redactedLineSha256"],[line_hash,line_hash]);self.assertEqual(r["exportedMapSha256"],hashlib.sha256(exported).hexdigest());self.assertEqual(r["exportedMapBytes"],len(exported));self.assertTrue(exported.startswith(known));self.assertNotIn(b"unreviewed/media",exported);self.assertNotIn(b"unrelated content",exported)
            for raw in (b"ghu_"+b"a"*30,b"ghr_"+b"b"*30,b"Bearer secretTOKEN1234",unknown+b"/home/runner/.aws/credentials"):
                p.write_bytes(raw)
                with self.assertRaises(ValueError):M.retain_public_map(p,root/"forbidden.gz",roots)
                self.assertFalse((root/"forbidden.gz").exists())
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

    def test_android_packaged_requires_exact_bytes_even_same_id_needed(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);folder=root/"target";folder.mkdir();linked=folder/"libnsh.so";linked.write_bytes(b"linked");product=root/"candidate.aar"
            receipt={"linkedOutput":"target/libnsh.so","linkedBytes":6,"linkedSha256":M.sha(linked)};obs={"buildId":"abcd","needed":["libc.so"],"readelfSha256":"a"*64}
            target="aarch64-linux-android";name="jni/arm64-v8a/libnsh.so"
            with patch.object(M,"elf_identity",return_value=obs):
                with zipfile.ZipFile(product,"w") as z:z.writestr(name,b"linked")
                self.assertEqual(M.bind_binary("android",target,receipt,root,product)["relation"],"AAR_MEMBER_BYTE_IDENTICAL")
                # Failure at raw metadata must still inspect packaged metadata;
                # an invalid identity may not be approved via byte equality.
                with patch.object(M,"elf_identity",side_effect=[ValueError("missing ID"),obs]) as probe:
                    with self.assertRaisesRegex(ValueError,"build-id"):M.bind_binary("android",target,receipt,root,product)
                    self.assertEqual([x.kwargs["phase"] for x in probe.call_args_list],["raw-linked","packaged"])
                # Same size and mocked same build-id/NEEDED are not a byte witness.
                with zipfile.ZipFile(product,"w") as z:z.writestr(name,b"differ")
                with self.assertRaisesRegex(ValueError,"not byte-identical"):M.bind_binary("android",target,receipt,root,product)
                with zipfile.ZipFile(product,"w") as z:z.writestr(name,b"linked");z.writestr(name.upper(),b"linked")
                with self.assertRaisesRegex(ValueError,"duplicate"):M.bind_binary("android",target,receipt,root,product)
    def test_android_only_locked_fetch_workflow(self):
        root=Path(__file__).resolve().parents[1]
        recipe=root/"rillframe-dist/android-0111-material-observation.yml.in"
        actual=root/".github/workflows/rillframe-promote.yml"
        self.assertEqual(recipe.read_bytes(),actual.read_bytes())
        text=recipe.read_text(encoding="utf8")
        self.assertIn("inputs.candidate == true && inputs.android_only == true",text)
        self.assertIn("part: [android]",text);self.assertNotIn("part: [android, linux-cli]",text)
        self.assertIn("android_only:\n        description: Android-only continuation; preserve completed Linux evidence\n        type: boolean\n        default: false",text)
        self.assertIn("timeout 600s cargo fetch --locked\n",text);self.assertNotIn("cargo fetch --locked --target",text)
        self.assertLess(text.index("timeout 600s cargo fetch --locked"),text.index("timeout 120s cargo metadata --locked --offline"))
        self.assertIn("targets=(aarch64-linux-android armv7-linux-androideabi x86_64-linux-android)",text)
        self.assertIn("len(p)==852 and len(a)==809",text)
        self.assertNotIn("sdkmanager",text);self.assertNotIn("--licenses",text)
        android_job=text.split("  observe:\n",1)[1].split("  resolve_reviewed_candidate_locks:\n",1)[0]
        self.assertNotIn("candidate/cli.py",android_job)
        self.assertIn('"$RUNNER_ENVIRONMENT" = github-hosted',text);self.assertIn('"$GITHUB_RUN_ATTEMPT" = 1',text)

    def test_exact_map_receipt_root_package_version_target(self):
        with tempfile.TemporaryDirectory() as d:
            m=Path(d)/"actual.map";m.write_bytes(b"map");t="aarch64-linux-android";r=dict(target=t,package="nsh-platform-android",version="0.11.1",mapSha256=M.sha(m),mapBytes=3,rootExit=0,linkedOutput="target/libnsh.so",linkedBytes=6,linkedSha256="a"*64)
            M.verify_map_receipt(r,t,"android",m)
            for k,v in (("package","nsh-cli"),("version","0.9.0"),("target","x86_64-linux-android"),("rootExit",True)):
                with self.assertRaises(ValueError):M.verify_map_receipt({**r,k:v},t,"android",m)

if __name__=="__main__":unittest.main()
