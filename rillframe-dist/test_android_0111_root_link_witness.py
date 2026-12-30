import contextlib,copy,json,os,struct,tempfile,unittest
from unittest.mock import patch
from pathlib import Path
import android_0111_root_link_witness as W
import android_0111_material_observation as M

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve();self.src=self.root/"source";self.audit=self.root/"audit";self.out=self.src/"target/aarch64-linux-android/release/deps"
        self.audit.mkdir();self.out.mkdir(parents=True)
        self.target="aarch64-linux-android";self.map=self.audit/(self.target+".map");self.output=self.out/"libnsh.so"
        self.driver=self.root/"aarch64-linux-android28-clang";self.driver.write_bytes(b"synthetic driver")
        with contextlib.ExitStack() as stack:self.pin=W.actual_driver_pin(self.driver,W.Held(stack,self.driver,256<<20))
        self.objs=[self.out/"nsh.nsh.2f78ad6ce9faaf22-cgu.0.rcgu.o",self.out/"nsh.0qvebi35yymqbpqeq4v9cio9d.rcgu.o"]
        for q in self.objs:self.make_obj(q)
        self.argv=[str(q) for q in self.objs]+["-Wl,-Map,"+str(self.map),"-o",str(self.output)]
    def make_obj(self,q,cls=2,mach=183):
        raw=bytearray(64);raw[:6]=b"\x7fELF"+bytes([cls,1]);struct.pack_into("<HH",raw,16,1,mach);q.write_bytes(raw)
    def run_ok(self,argv):
        self.assertEqual(argv,[str(self.driver),*self.argv])
        self.output.write_bytes(b"linked")
        self.map.write_text("\n".join("0 1 "+str(q)+":(.text)" for q in self.objs)+"\n")
        return 0
    def observe(self,run=None):
        return W.witness(self.argv,self.src,self.out,self.audit,self.target,self.map,self.driver,self.pin,run or self.run_ok)
    def test_actual_scope_candidate_and_hashes(self):
        code,r=self.observe();self.assertEqual(code,0);self.assertEqual(r["argvSha256"],W.sha(W.pack(self.argv)))
        self.assertEqual(r["map"]["sha256"],W.sha(self.map.read_bytes()))
        self.assertEqual(r["linkedOutput"]["sha256"],W.sha(self.output.read_bytes()))
        self.assertEqual({x["pathTokenSha256"] for x in r["rootObjects"]},{W.sha(str(q).encode()) for q in self.objs})
        self.assertEqual(len(r["rootObjects"]),2);self.assertTrue(all(x["heldPreAndPost"] for x in r["rootObjects"]))
        self.assertNotIn(str(self.root),json.dumps(r));self.assertIs(r["releaseAuthorized"],False);self.assertEqual(r["relinkStatus"],"NOT_RUN")
        linked={"mapBytes":r["map"]["bytes"],"mapSha256":r["map"]["sha256"],"linkedOutput":r["linkedOutput"]["identity"].removeprefix("workspace/"),"linkedBytes":r["linkedOutput"]["bytes"],"linkedSha256":r["linkedOutput"]["sha256"]}
        self.assertEqual(len(W.validate_root_receipt(r,self.target,self.src,linked,self.pin)),2)
        for key,val in [("linkedSha256","0"*64),("mapSha256","0"*64)]:
            with self.assertRaises(ValueError):W.validate_root_receipt(r,self.target,self.src,{**linked,key:val},self.pin)
        for key,val in [("releaseAuthorized",True),("relinkStatus","PASS"),("target","x86_64-linux-android")]:
            with self.assertRaises(ValueError):W.validate_root_receipt({**r,key:val},self.target,self.src,linked,self.pin)
    def test_report_preserves_historical_shape_and_unknown_disposition(self):
        _,r=self.observe()
        linked={"target":self.target,"package":"nsh-platform-android","version":"0.11.1","rootExit":0,"mapBytes":r["map"]["bytes"],"mapSha256":r["map"]["sha256"],"linkedOutput":r["linkedOutput"]["identity"].removeprefix("workspace/"),"linkedBytes":r["linkedOutput"]["bytes"],"linkedSha256":r["linkedOutput"]["sha256"]}
        M.verify_map_receipt(linked,self.target,"android",self.map)
        raw=W.pack(r);(self.audit/(self.target+".root-link.json")).write_bytes(raw);bound={**linked,"rootCodegenWitnessSha256":W.sha(raw),"rootDriverPin":self.pin}
        self.enterContext(patch.dict(os.environ,{"NSH_AUDIT_ROOT_DRIVER_PINS":json.dumps({self.target:self.pin})}))
        with self.assertRaises(ValueError):M.verify_map_receipt(bound,self.target,"android",self.map)
        M.verify_map_receipt(bound,self.target,"android",self.map,True)
        unresolved=[x["pathTokenSha256"] for x in r["rootObjects"]]+["0"*64]
        obs={"unresolvedTokenSha256":unresolved,"files":[]};ret=M.verify_root_observation(bound,self.target,self.src,self.audit,obs)
        self.assertEqual(ret["otherUnresolvedTokenSha256"],["0"*64]);self.assertEqual(len(ret["matchedUnresolvedRootTokenSha256"]),2);self.assertEqual(obs["unresolvedTokenSha256"],unresolved)
        self.assertIs(ret["releaseAuthorized"],False);self.assertEqual(ret["relinkStatus"],"NOT_RUN")
        with self.assertRaises(ValueError):M.verify_root_observation({**bound,"rootCodegenWitnessSha256":"0"*64},self.target,self.src,self.audit,obs)
        with self.assertRaises(ValueError):M.verify_root_observation(bound,self.target,self.src,self.audit,{"unresolvedTokenSha256":[],"files":[]})
    def test_missing_input(self):
        self.objs[0].unlink()
        with self.assertRaises((OSError,ValueError)):self.observe()
    def test_root_object_lexical_aliases_before_hashing(self):
        original=str(self.objs[0])
        for alias in (str(self.out)+"/./"+self.objs[0].name,str(self.out)+"//"+self.objs[0].name,str(self.out)+"/../deps/"+self.objs[0].name,str(self.out)+"/\t"+self.objs[0].name):
            self.argv[0]=alias
            with self.subTest(alias=repr(alias)),self.assertRaisesRegex(ValueError,"ROOT_OBJECT_LEXICAL"):
                self.observe()
        self.argv[0]=original
        _,r=self.observe()
        linked={"mapBytes":r["map"]["bytes"],"mapSha256":r["map"]["sha256"],"linkedOutput":r["linkedOutput"]["identity"].removeprefix("workspace/"),"linkedBytes":r["linkedOutput"]["bytes"],"linkedSha256":r["linkedOutput"]["sha256"]}
        for alias in ("target//","target/./","target/../target/","target/\x01"):
            q=copy.deepcopy(r);row=q["rootObjects"][0];row["identity"]=row["identity"].replace("target/",alias,1)
            # The first three aliases normalize to the exact same object/token.
            # Lexical rejection must precede the canonical path-token comparison.
            row["pathTokenSha256"]=W.sha(str(self.src/Path(row["identity"].removeprefix("workspace/"))).encode())
            with self.subTest(alias=repr(alias)),self.assertRaisesRegex(ValueError,"RECEIPT_OBJECT_LEXICAL"):
                W.validate_root_receipt(q,self.target,self.src,linked,self.pin)
    def test_foreign_scope(self):
        other=self.root/self.objs[0].name;self.make_obj(other);self.argv[0]=str(other)
        with self.assertRaisesRegex(ValueError,"ROOT_OBJECT_SCOPE"):self.observe()
    def test_alias(self):
        # Symlink alias in governed exact directory is still not a valid input.
        other=self.out/"nsh.abcde1234567890.rcgu.o";other.symlink_to(self.objs[0]);self.argv[0]=str(other)
        with self.assertRaisesRegex(ValueError,"NONCANONICAL_PATH"):self.observe()
    def test_duplicate_input(self):
        self.argv[1]=self.argv[0]
        with self.assertRaisesRegex(ValueError,"ROOT_OBJECT_INVENTORY"):self.observe()
    def test_bad_elf_target(self):
        self.make_obj(self.objs[0],2,62)
        with self.assertRaisesRegex(ValueError,"OBJECT_ELF"):self.observe()
    def test_missing_root_object_count(self):
        self.argv.pop(0)
        with self.assertRaisesRegex(ValueError,"ROOT_OBJECT_INVENTORY"):self.observe()
    def test_stale_output(self):
        self.output.write_bytes(b"old")
        with self.assertRaisesRegex(ValueError,"OUTPUT_NOT_FRESH"):self.observe()
    def test_modified_object_after_link(self):
        def mutate(argv):
            self.run_ok(argv);self.objs[0].write_bytes(b"changed");return 0
        with self.assertRaisesRegex(ValueError,"INPUT_CHANGED"):self.observe(mutate)
    def test_replace_while_held(self):
        def mutate(argv):
            self.run_ok(argv);self.objs[0].rename(self.out/"old");self.make_obj(self.objs[0]);return 0
        with self.assertRaisesRegex(ValueError,"INPUT_CHANGED"):self.observe(mutate)
    def test_map_foreign_root(self):
        def bad(argv):
            self.run_ok(argv)
            with self.map.open("a") as f:f.write(str(self.root/"nsh.abcde1234567890.rcgu.o")+"\n")
            return 0
        with self.assertRaisesRegex(ValueError,"MAP_FOREIGN_ROOT"):self.observe(bad)
    def test_map_omits_root(self):
        def bad(argv):
            self.run_ok(argv);self.map.write_text(str(self.objs[0])+"\n");return 0
        with self.assertRaisesRegex(ValueError,"MAP_ROOT_SET"):self.observe(bad)
    def test_map_missing_and_failed_driver(self):
        self.assertEqual(self.observe(lambda _:7),(7,None))
        with self.assertRaisesRegex(ValueError,"MAP_MISSING"):self.observe(lambda _:0)
    def test_response_exact_held_and_original_driver_args(self):
        rsp=self.audit/"root.rsp";rsp.write_text(" ".join(self.argv))
        self.argv=["@"+str(rsp)];rc,r=self.observe();self.assertEqual(rc,0);self.assertEqual(r["responseFiles"][0]["sha256"],W.sha(rsp.read_bytes()))
    def test_response_nested_rejected(self):
        rsp=self.audit/"root.rsp";rsp.write_text("@/somewhere");self.argv=["@"+str(rsp)]
        with self.assertRaisesRegex(ValueError,"RESPONSE_NESTED"):self.observe()
    def test_replace_driver_preserves_other_args_and_default_off(self):
        env={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","NSH_AUDIT_ROOT_WITNESS":"1","NSH_AUDIT_ROOT_DRIVER_PINS":json.dumps({self.target:self.pin})}
        args=["--crate-name","nsh","-C","linker="+str(self.driver),"-C","opt-level=3"]
        x,e,pin=W.prepare(args,"android",self.target,self.src,self.out,self.audit,self.map,env);self.assertEqual(pin,self.pin)
        self.assertEqual(x[:3],args[:3]);self.assertEqual(x[4:],args[4:]);self.assertEqual(Path(x[3].split("=",1)[1]).name,self.driver.name);self.assertEqual(e["NSH_WITNESS_DRIVER"],str(self.driver))
        with self.assertRaises(ValueError):W.hosted({})
        with self.assertRaisesRegex(ValueError,"AMBIGUOUS_DRIVER"):W.replace_driver(args+["-Clinker="+str(self.driver)],"android")
        with self.assertRaisesRegex(ValueError,"MISSING_EXPLICIT_DRIVER"):W.replace_driver(["--crate-name","nsh"],"android")
        with self.assertRaisesRegex(ValueError,"MISSING_EXPLICIT_DRIVER"):W.replace_driver(["--crate-name","nsh"],"linux-cli")
    def test_explicit_linux_driver_and_pin(self):
        linux="x86_64-unknown-linux-gnu";drv=self.root/"cc";drv.write_bytes(b"linux pinned driver")
        with contextlib.ExitStack() as stack:pin=W.actual_driver_pin(drv,W.Held(stack,drv,256<<20))
        env={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_REPOSITORY":"blastmann/rillframe-nsh","NSH_AUDIT_ROOT_WITNESS":"1","NSH_AUDIT_ROOT_DRIVER_PINS":json.dumps({linux:pin})}
        args=["--crate-name","nsh","-Clinker="+str(drv),"-C","opt-level=3"]
        linux_out=self.src/"target/release/deps";linux_out.mkdir(parents=True)
        linux_map=self.audit/(linux+".map")
        x,e,p=W.prepare(args,"linux-cli",linux,self.src,linux_out,self.audit,linux_map,env)
        self.assertEqual(x[:2],args[:2]);self.assertEqual(x[3:],args[3:]);self.assertTrue(x[2].startswith("-Clinker="));self.assertEqual(Path(x[2].split("=",1)[1]).name,"cc");self.assertEqual(p,pin);self.assertEqual(e["NSH_WITNESS_DRIVER"],str(drv))
        bad={**env,"NSH_AUDIT_ROOT_DRIVER_PINS":json.dumps({linux:{**pin,"sha256":"0"*64}})}
        with self.assertRaisesRegex(ValueError,"DRIVER_PIN_MISMATCH"):W.prepare(args,"linux-cli",linux,self.src,linux_out,self.audit,linux_map,bad)
        with self.assertRaisesRegex(ValueError,"DRIVER_PINS_REQUIRED"):W.expected_driver_pin({},linux)
        with self.assertRaisesRegex(ValueError,"DUPLICATE_DRIVER_PIN"):W.expected_driver_pin({"NSH_AUDIT_ROOT_DRIVER_PINS":"{"+json.dumps(linux)+":"+json.dumps(pin)+","+json.dumps(linux)+":"+json.dumps(pin)+"}"},linux)
    def test_lexical_driver_and_alias_options(self):
        path=str(self.driver)
        for alias in (str(self.driver.parent)+"/./"+self.driver.name,str(self.driver.parent)+"//"+self.driver.name,str(self.driver.parent)+"/../"+self.driver.parent.name+"/"+self.driver.name,"/"+path,path+"/"):
            with self.subTest(alias=alias),self.assertRaisesRegex(ValueError,"DRIVER_LEXICAL_PATH"):
                W.replace_driver(["-C","linker="+alias],"android")
        for control in ("/usr/bi\tn/cc","/usr/bi\x01n/cc","/usr/bi\x7fn/cc"):
            with self.subTest(control=repr(control)),self.assertRaisesRegex(ValueError,"DRIVER_LEXICAL_PATH"):
                W.replace_driver(["-C","linker="+control],"linux-cli")
        for alias in (["--codegen=linker="+path],["--codegen","linker="+path],["-C=linker="+path],["-Clinker"],["-C","linker"]):
            for original in ([],["-Clinker="+path]):
                with self.subTest(alias=alias,original=original),self.assertRaisesRegex(ValueError,"DRIVER_OPTION_ALIAS"):
                    W.replace_driver(original+alias,"android")
        self.assertEqual(W.replace_driver(["--codegen=opt-level=3","-Clinker="+path],"android")[1],self.driver)
    def test_exact_historical_target_layout(self):
        self.assertEqual(W.expected_outdir(self.src,self.target),self.out)
        self.assertEqual(W.expected_outdir(self.src,"x86_64-unknown-linux-gnu"),self.src/"target/release/deps")
        for target,path in ((self.target,self.src/"target/x86_64-linux-android/release/deps"),(self.target,self.src/"target/aarch64-linux-android/debug/deps"),("x86_64-unknown-linux-gnu",self.src/"target/x86_64-unknown-linux-gnu/release/deps")):
            path.mkdir(parents=True,exist_ok=True)
            with self.subTest(target=target,path=path),contextlib.ExitStack() as stack,self.assertRaisesRegex(ValueError,"ROOT_OUTDIR"):
                W.binding([],stack,self.src,path,self.audit,target,self.map)
        _,r=self.observe();linked={"mapBytes":r["map"]["bytes"],"mapSha256":r["map"]["sha256"],"linkedOutput":r["linkedOutput"]["identity"].removeprefix("workspace/"),"linkedBytes":r["linkedOutput"]["bytes"],"linkedSha256":r["linkedOutput"]["sha256"]}
        for target,bad in ((self.target,"target/x86_64-linux-android/release/deps/libnsh.so"),(self.target,"target/aarch64-linux-android/debug/deps/libnsh.so"),("x86_64-unknown-linux-gnu","target/x86_64-unknown-linux-gnu/release/deps/nsh-9c4320f24f687e05")):
            q=copy.deepcopy(r);q["target"]=target;q["linkedOutput"]["identity"]="workspace/"+bad
            with self.subTest(target=target,bad=bad),self.assertRaisesRegex(ValueError,"RECEIPT_ROOT_OUTDIR"):
                W.validate_root_receipt(q,target,self.src,{**linked,"linkedOutput":bad},self.pin)
    def test_driver_and_reader_caps_mutation(self):
        _,r=self.observe()
        linked={"mapBytes":r["map"]["bytes"],"mapSha256":r["map"]["sha256"],"linkedOutput":r["linkedOutput"]["identity"].removeprefix("workspace/"),"linkedBytes":r["linkedOutput"]["bytes"],"linkedSha256":r["linkedOutput"]["sha256"]}
        for key,val in (("name","cc"),("bytes",self.pin["bytes"]+1),("sha256","0"*64),("pathTokenSha256","0"*64),("resolvedPathTokenSha256","0"*64)):
            q=copy.deepcopy(r);q["driver"][key]=val
            with self.assertRaisesRegex(ValueError,"RECEIPT_DRIVER_PIN"):W.validate_root_receipt(q,self.target,self.src,linked,self.pin)
        q=copy.deepcopy(r);q["rootObjects"][0]["bytes"]=(128<<20)+1
        with self.assertRaisesRegex(ValueError,"RECEIPT_OBJECT"):W.validate_root_receipt(q,self.target,self.src,linked,self.pin)
        q=copy.deepcopy(r);q["responseFiles"]=[{"pathTokenSha256":"a"*64,"sha256":"b"*64,"bytes":(4<<20)+1}]
        with self.assertRaisesRegex(ValueError,"RECEIPT_RESPONSE"):W.validate_root_receipt(q,self.target,self.src,linked,self.pin)
        # 17 otherwise valid Linux rows can exceed the aggregate cap without
        # exceeding the individual cap. Synthetic reader-only proof.
        q=copy.deepcopy(r);linux="x86_64-unknown-linux-gnu";q["target"]=linux;q["rootObjects"]=[]
        linux_out=self.src/"target/release/deps";linux_linked={**linked,"linkedOutput":"target/release/deps/nsh-9c4320f24f687e05"};q["linkedOutput"]={**q["linkedOutput"],"identity":"workspace/"+linux_linked["linkedOutput"]}
        for i in range(17):
            name="nsh-9c4320f24f687e05.nsh.c52fdb4b55fca61a-cgu.%02d.rcgu.o"%i
            p=linux_out/name
            q["rootObjects"].append({"identity":"workspace/"+p.relative_to(self.src).as_posix(),"pathTokenSha256":W.sha(str(p).encode()),"bytes":64<<20,"sha256":"a"*64,"heldPreAndPost":True})
        with self.assertRaisesRegex(ValueError,"RECEIPT_OBJECT_TOTAL"):W.validate_root_receipt(q,linux,self.src,linux_linked,self.pin)
if __name__=="__main__":unittest.main()
