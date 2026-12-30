import copy,io,json,unittest
from pathlib import PurePosixPath
from unittest.mock import patch
from android_0111_root_driver_pins import SDK,TOOLCHAIN,PINS,DRIVERS
from android_0111_root_link_witness import sha,pack
from android_0111_relink_witness_plan import plan
from android_0111_relink_trusted_caller import (TrustedCall,effective_environment,expand_held,recompute,effective_pair,verify_effective_inputs,require_toolchain)
T="aarch64-linux-android";S="/runner/source";A="/runner/audit";OUT=S+"/target/"+T+"/release/deps/libnsh.so";MAP=A+"/"+T+".map";P=PurePosixPath
ROOTS=[S+"/target/"+T+"/release/deps/"+n for n in ("nsh.nsh.7608eb93fdf002d-cgu.0.rcgu.o","nsh.4db671gy6zdvsxooznvhntyyr.rcgu.o")]
SCRIPT=A+"/version.script";RSP=A+"/root.rsp";DRIVER=P(SDK+"/"+DRIVERS[T]["name"]);LLD=P(SDK+"/"+TOOLCHAIN[1]["name"])
ENV={"PATH":"/usr/bin:/tool/bin","HOME":A+"/home","TMPDIR":A+"/tmp","LANG":"C","LC_ALL":"C"}
ARGV=["--no-default-config","--target=aarch64-linux-android28","-o",OUT,"@"+RSP,"-Wl,-Map,"+MAP]
class Hold:
    def __init__(self,path,data=b"\x7fELFfixture",size=None,digest=None):self.path=P(path);self.data=data;self.size=len(data) if size is None else size;self.digest=sha(data) if digest is None else digest;self.good=True;self.file=io.BytesIO(data)
    def recheck(self):
        if not self.good:raise ValueError("INPUT_CHANGED")
    def read(self):self.recheck();return self.data

def fixture():
    r=Hold(RSP,(" ".join(ROOTS)+" -Wl,--version-script="+SCRIPT).encode());rs=[r];expanded=expand_held(ARGV,rs,S,A);new,rec=plan(ARGV,expanded,S,A,T,OUT,MAP)
    first=[str(LLD),"-o",OUT,"-Map",MAP,*ROOTS,"--version-script="+SCRIPT,"-L/usr/lib","-m","aarch64linux"]
    second=list(first);second[2]=A+"/"+T+".relink.so";second[4]=A+"/"+T+".relink.map"
    def raw(args):return ("Android (fixture) clang version 21\nTarget: aarch64-linux-android28\n "+" ".join(json.dumps(x) for x in args)+"\n").encode()
    f,s=raw(first),raw(second)
    def record(raw,args):return {"argvSha256":sha(pack([str(DRIVER),*args,"-###"])),"envSha256":sha(pack(ENV)),"rawSha256":sha(raw),"exitCode":0}
    rr=[Hold(x) for x in ROOTS];held=rr+[Hold(SCRIPT,b"{ global: JNI_OnLoad; local: *; };")];tool=[Hold(DRIVER,size=PINS[T]["bytes"],digest=PINS[T]["sha256"]),*(Hold(SDK+"/"+x["resolved"],size=x["bytes"],digest=x["sha256"]) for x in TOOLCHAIN)]
    return dict(argv=ARGV,responses=rs,source=S,audit=A,target=T,output=OUT,mapfile=MAP,claimed_argv=new,claimed_plan=rec,actual_env=ENV,reviewed_env=ENV,first_probe=f,second_probe=s,first_probe_record=record(f,ARGV),second_probe_record=record(s,new),expected_linker=LLD,held_files=held,held_dirs=[Hold(x) for x in ("/usr/lib","/usr/bin","/tool/bin",A+"/home",A+"/tmp")],allowed_roots=[S,A,"/usr/lib"],retained_toolchain=tool,root_objects=rr,driver=DRIVER,expected_driver=PINS[T]),first,second
class TrustedTests(unittest.TestCase):
    def setUp(self):
        # Source-only synthetic host assumptions, never real SDK alias I/O.
        self.alias=patch("android_0111_relink_trusted_caller.require_alias");self.alias_mock=self.alias.start();self.addCleanup(self.alias.stop)
    def test_valid_wrong_bounded_index_resealed_is_rejected(self):
        k,_,_=fixture();k["claimed_plan"]["changedArgumentIndexes"]=[1,5]
        with self.assertRaisesRegex(ValueError,"RELINK_RECOMPUTED_PLAN_DIFFERS"):TrustedCall(**k)
    def test_held_expansion_and_config(self):
        k,_,_=fixture();v,rec,expanded=recompute(k["argv"],k["responses"],S,A,T,OUT,MAP,k["claimed_argv"],k["claimed_plan"]);self.assertEqual(v,k["claimed_argv"]);self.assertIn(ROOTS[0],expanded)
        with self.assertRaisesRegex(ValueError,"DEFAULT_CONFIG_NOT_DISABLED"):recompute([x for x in k["argv"] if x!="--no-default-config"],k["responses"],S,A,T,OUT,MAP,k["claimed_argv"],k["claimed_plan"])
        k["responses"][0].data+=b" --config=/unknown"
        with self.assertRaisesRegex(ValueError,"RESPONSE_PIN"):expand_held(k["argv"],k["responses"],S,A)
    def test_explicit_environment(self):
        self.assertEqual(effective_environment(ENV,ENV,A),ENV)
        for extra in ({"CLANG_CONFIG_FILE":"/unknown"},{"LD_PRELOAD":"/unknown"},{"PATH":"/usr/bin:relative"},{"HOME":"/foreign"}):
            e=dict(ENV,**extra)
            with self.subTest(extra=extra),self.assertRaises(ValueError):effective_environment(e,e,A)
    def test_effective_probe_mutation_and_config(self):
        k,_,_=fixture();a=k["first_probe"]
        for replacement in (b'Configuration file: /foreign\n'+a,a.replace(b'--version-script=',b'--unknown='),a+b' "/usr/bin/other" "foo"\n'):
            with self.subTest(replacement=replacement[:48]),self.assertRaises(ValueError):effective_pair(replacement,k["second_probe"],LLD,OUT,MAP,A,T)
        k["first_probe_record"]["exitCode"]=1
        with self.assertRaisesRegex(ValueError,"PROBE_BINDING"):TrustedCall(**k)
    def test_implicit_lookup_or_unaccounted_path_blocks_before_first(self):
        k,f,_=fixture()
        for x in ("-lfoo","relative-input","/foreign/input.o","--script=/unheld","-Trelative","--just-symbols=hidden","--default-script=hidden"):
            with self.subTest(x=x),self.assertRaises(ValueError):verify_effective_inputs(f+[x],OUT,MAP,k["held_files"],k["held_dirs"],k["allowed_roots"])
    def test_unheld_script_transitives(self):
        k,f,_=fixture()
        for text in (b"INPUT(/foreign/libbad.a)",b"INCLUDE /foreign/other.ld",b"{ global: x; local: *; }; INCLUDE /foreign/other.ld"):
            k["held_files"][-1]=Hold(SCRIPT,text)
            with self.subTest(text=text),self.assertRaises(ValueError):verify_effective_inputs(f,OUT,MAP,k["held_files"],k["held_dirs"],k["allowed_roots"])
        k,f,_=fixture();k["held_files"][-1]=Hold(SCRIPT,b"INPUT(/foreign/libbad.a)");f=[x.replace("--version-script=","--script=") for x in f]
        with self.assertRaises(ValueError):verify_effective_inputs(f,OUT,MAP,k["held_files"],k["held_dirs"],k["allowed_roots"])
        for data in (b"INPUT(/foreign/libbad.a)",b"!<thin>\nfoo"):
            k,f,_=fixture();k["held_files"][0]=Hold(ROOTS[0],data)
            with self.subTest(data=data),self.assertRaisesRegex(ValueError,"TRANSITIVES_UNPROVEN"):verify_effective_inputs(f,OUT,MAP,k["held_files"],k["held_dirs"],k["allowed_roots"])
    def test_pinned_toolchain(self):
        k,_,_=fixture();require_toolchain(T,DRIVER,k["retained_toolchain"],PINS[T],LLD);k["retained_toolchain"][1].digest="0"*64
        with self.assertRaisesRegex(ValueError,"TOOLCHAIN_PIN_MISMATCH"):TrustedCall(**k)
    def test_mock_exact_two_calls_and_first_output_recheck(self):
        k,_,_=fixture();c=TrustedCall(**k);calls=[];fo=Hold(OUT);fm=Hold(MAP)
        def fake(argv,env):calls.append((argv,env));return 0
        with patch("android_0111_relink_trusted_caller.require_fresh") as fresh:
            self.assertEqual(c.first(fake),0);self.assertEqual(c.second(fake,fo,fm),0)
            self.assertEqual(fresh.call_count,2)
            with self.assertRaises(ValueError):c.second(fake,fo,fm)
        self.assertEqual(calls,[( [str(DRIVER),*ARGV],ENV),([str(DRIVER),*k["claimed_argv"]],ENV)])
    def test_alias_and_held_env_dir_fail_closed(self):
        k,_,_=fixture();self.alias_mock.side_effect=ValueError("RELINK_TOOLCHAIN_ALIAS_CHANGED")
        with self.assertRaisesRegex(ValueError,"ALIAS_CHANGED"):TrustedCall(**k)
        self.alias_mock.side_effect=None;k["held_dirs"].pop()
        with self.assertRaisesRegex(ValueError,"ENV_DIRECTORY_NOT_HELD"):TrustedCall(**k)
    def test_mock_root_and_output_change_blocks_second(self):
        k,_,_=fixture();c=TrustedCall(**k);calls=[]
        with patch("android_0111_relink_trusted_caller.require_fresh"):
            c.first(lambda a,e:0);k["root_objects"][0].good=False
            with self.assertRaisesRegex(ValueError,"INPUT_CHANGED"):c.second(lambda a,e:calls.append(a),Hold(OUT),Hold(MAP))
        self.assertEqual(calls,[])
if __name__=="__main__":unittest.main()
