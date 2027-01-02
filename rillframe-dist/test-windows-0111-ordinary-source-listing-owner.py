"""Source-only owner/COMCTL tests; no fixture, account, or product launch."""
import ctypes as C
import ast
import subprocess
import sys
import tempfile
from ctypes import wintypes as W
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import runpy
import struct
import unittest
from unittest.mock import patch
import zipfile

HERE=Path(__file__).resolve().parent
BASE=Path(os.environ.get('RF_SOURCE_MAPPING_REVIEW_BASE',str(HERE)))
O=runpy.run_path(str(HERE/'windows-0111-ordinary-source-listing-owner.py'))
F=runpy.run_path(str(HERE/'windows-0111-source-comctl-provenance.py'))

def load(name):
    file='windows-0111-'+name+'.py';p=HERE/file
    return runpy.run_path(str(p if p.is_file() else BASE/file))
O['exact_source_receipt'].__globals__['load']=load

class Tests(unittest.TestCase):
    def test_listing_child_bootstrap_excludes_only_direct_main_from_stdlib(self):
        # Exercise the exact census functions, without loading native helpers.
        source=(HERE/'windows-0111-standard-user-runtime.py').read_text(encoding='utf-8')
        tree=ast.parse(source)
        names={'safe_relative','stdlib_relative','imported_stdlib'}
        census='\n'.join(ast.get_source_segment(source,n) for n in tree.body
                         if isinstance(n,ast.FunctionDef) and n.name in names)
        self.assertEqual(sum(isinstance(n,ast.FunctionDef) and n.name in names for n in tree.body),3)
        fixture=("import sys,re\nfrom pathlib import Path,PurePosixPath\n"
                 "HERE=Path(__file__).resolve().parent\n"
                 "U={'canonical':lambda p:Path(p).resolve()}\n"
                 "REQUIRED_STARTUP={'Lib/required.py'}; MAX_ROWS=512\n"
                 "def need(ok):\n    if not ok: raise ValueError('fixture invariant')\n"
                 +census+"\n"
                 "def main():\n"
                 "    assert sys.argv==[str(HERE/'fixture.py'),'a'*32]\n"
                 "    assert sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode\n"
                 "    assert imported_stdlib(HERE/'runtime'/'python',{'__main__':sys.modules['__main__']},native_layout=True)==['Lib/required.py']\n"
                 "    print('EXACT_CENSUS_AND_ARGV')\n"
                 "if __name__=='__main__':\n"
                 "    try: main()\n"
                 "    except Exception: raise SystemExit(2) from None\n")
        with tempfile.TemporaryDirectory(prefix='rf-listing-bootstrap-') as folder:
            entry=Path(folder)/'fixture.py'
            entry.write_text(fixture,encoding='utf-8')
            argv=O['listing_child_argv'](sys.executable,entry,'a'*32)
            self.assertEqual(argv[:5],[sys.executable,'-I','-S','-B','-c'])
            self.assertEqual(argv[-2:],[str(entry),'a'*32])
            def call(args):
                return subprocess.run(args,capture_output=True,timeout=10,check=False)
            old=call([sys.executable,'-I','-S','-B',str(entry),'a'*32])
            self.assertEqual((old.returncode,old.stdout,old.stderr),(2,b'',b''))
            good=call(argv)
            self.assertEqual(good.returncode,0)
            self.assertEqual((good.stdout.strip(),good.stderr),(b'EXACT_CENSUS_AND_ARGV',b''))
            bad=call([*argv[:-1],'wrong'])
            self.assertEqual((bad.returncode,bad.stdout,bad.stderr),(20,b'',b''))

    def test_finite_child_phase_subprocesses_and_unknown_bootstrap(self):
        # Only synthetic phase injection; no native APIs/account/fixture.
        with tempfile.TemporaryDirectory(prefix='rf-listing-phase-') as folder:
            entry=Path(folder)/'phase.py'
            owner=str(HERE/'windows-0111-ordinary-source-listing-owner.py')
            fixture=("import runpy,sys\n"
                     f"o=runpy.run_path({owner!r})\n"
                     "def body():\n"
                     "    code=int(sys.argv[1])\n"
                     "    if code==0:return\n"
                     "    with o['listing_child_phase'](code):\n"
                     "        raise ValueError('PRIVATE_SENTINEL')\n"
                     "o['main'].__globals__['listing_child_main']=body\n"
                     "main=o['main']\n")
            entry.write_text(fixture,encoding='utf-8')
            for code in (0,*O['CHILD_EXIT_LABELS'],99):
                with self.subTest(code=code):
                    r=subprocess.run(O['listing_child_argv'](sys.executable,entry,str(code)),
                                     capture_output=True,timeout=10,check=False)
                    self.assertEqual((r.returncode,r.stdout,r.stderr),
                                     (code if code in (0,*O['CHILD_EXIT_LABELS']) else 20,b'',b''))
            entry.write_text("raise ValueError('PRIVATE_SENTINEL')\n",encoding='utf-8')
            r=subprocess.run(O['listing_child_argv'](sys.executable,entry,'0'),
                             capture_output=True,timeout=10,check=False)
            self.assertEqual((r.returncode,r.stdout,r.stderr),(20,b'',b''))

    def test_parent_exit_query_and_finite_projection(self):
        run=O['checked_listing_root_exit'];Trace=O['ListingJobTrace']
        marker=object();d=Trace()
        self.assertIs(run(d,lambda:marker,lambda:(True,0)),marker)
        self.assertIsNone(d.first)
        def fail_count():raise ValueError('PRIVATE_SENTINEL')
        for count,query,phase in ((fail_count,lambda inapplicable:None,'root-job-count'),
                                  (lambda:marker,lambda:(False,27),'root-exit-query')):
            d=Trace()
            try:run(d,count,query)
            except ValueError as e:d.capture(e)
            else:self.fail('failed query accepted')
            self.assertEqual(d.report()['first'],{'phase':phase,'category':'value','win32Error':None})
        for code in (*O['CHILD_EXIT_LABELS'],2,0xffffffff):
            d=Trace()
            try:run(d,lambda:marker,lambda:(True,code))
            except ValueError as e:d.capture(e)
            else:self.fail('nonzero exit accepted')
            expected=O['CHILD_EXIT_LABELS'].get(code,O['CHILD_EXIT_OTHER'])
            self.assertEqual(d.report()['first'],{'phase':'root-exit-status','category':'child-exit','win32Error':None,'childExit':expected})
            bad={'first':{**d.report()['first'],'childExit':'PRIVATE_SENTINEL'},'cleanup':None}
            with self.assertRaises(ValueError):O['validate_job_call_diagnostic'](bad)
            d.begin('cleanup-handles');d.capture(ValueError('PRIVATE_SENTINEL'),cleanup=True)
            self.assertEqual(d.report()['first']['childExit'],expected)
            self.assertNotIn('PRIVATE_SENTINEL',str(d.report()))

    def test_direct_owner_requires_exact_context(self):
        self.assertEqual(O['sha'](O['canon'](O['policy']())),O['APPROVED_POLICY_SHA'])
        for env in ({},{O['MODE']:'true'}):
            with self.assertRaises(ValueError):O['require_admission'](env)
        with self.assertRaises(ValueError):O['bind_listing_claim']({}, {}, {}, {})
        with self.assertRaises(ValueError):O['capture_class']()
        with self.assertRaises(ValueError):O['capture_inner']([],HERE,{},None,None,{})

    def test_exact_policy_positive_and_negative_without_process(self):
        l=load('listing-only');g=load('standard-user-contract');env={k:'false' for k in l['OTHERS']}
        env.update(RF_SOURCE_LISTING_ONLY_0111='true',RF_STANDARD_USER_NATIVE_0111='true',RF_PRODUCT_MANAGED_LINK_PROBE_0111='off',RF_SOURCE_MAPPING_ONLY_0111='false',RF_SOURCE_ORDINARY_MAPPING_ONLY_0111='true',GITHUB_ACTIONS='true',RUNNER_ENVIRONMENT='github-hosted',RUNNER_OS='Windows',GITHUB_REPOSITORY=g['REPO'],GITHUB_EVENT_NAME='workflow_dispatch',GITHUB_RUN_ATTEMPT='1',GITHUB_REF=g['REF'],GITHUB_WORKFLOW_REF=g['WORKFLOW'],RF_EXPECTED_RECIPE_SHA='a'*40,GITHUB_SHA='a'*40,RF_EXPECTED_RECIPE_TREE='b'*40,GITHUB_RUN_ID='1')
        self.assertEqual(O['require_admission'](env),O['policy']())
        self.assertEqual(O['policy']()['outerActiveLimit'],3)
        self.assertEqual(O['policy']()['outerExpectedTotal'],3)
        for change in ({'GITHUB_RUN_ATTEMPT':'2'},{'GITHUB_REPOSITORY':'other/repo'},{'GITHUB_SHA':'c'*40},{'GITHUB_REF':'refs/heads/main'},{'RF_FULL_NATIVE_REQUEST_0111':'true'},{'RF_SOURCE_MAPPING_ONLY_0111':'true'},{'RUNNER_ENVIRONMENT':'self-hosted'},{'RF_SOURCE_ORDINARY_MAPPING_ONLY_0111':'false'}):
            with self.subTest(change=change),self.assertRaises(ValueError):O['require_admission']({**env,**change})
        with patch.dict(O['require_admission'].__globals__,APPROVED_POLICY_SHA='0'*64):
            with self.assertRaises(ValueError):O['require_admission'](env)

    def test_held_source_bytes_exact_actual_git(self):
        f='windows-0111-same-run-native.py';raw=(BASE/f).read_bytes();head='48732203d8abcae4b3d4bd0ed725ad5781e2b0ec';ns=O['source_git_raw'].__globals__
        with patch.dict(ns,HERE=BASE):
            self.assertEqual(O['source_git_raw'](f,head,raw),O['sha'](raw))
            with self.assertRaises(ValueError):O['source_git_raw'](f,head,raw+b' ')
            with self.assertRaises(ValueError):O['source_git_raw']('../'+f,head,raw)

    @unittest.skipUnless(os.environ.get('RF_SOURCE_MAPPING_REVIEW_ARCHIVE'),'actual retained archive required')
    def test_exact_current_source_receipt(self):
        with zipfile.ZipFile(os.environ['RF_SOURCE_MAPPING_REVIEW_ARCHIVE']) as z:raw=z.read('standard-source-first.json')
        n=load('same-run-native');q=n['strict_json'](raw);expected={k:q[k] for k in ('recipeHeadSha','recipeTree','runId','runAttempt')};meta=q['compile']['actualTestExe']
        result,imports=O['exact_source_receipt'](raw,expected,meta);self.assertEqual(result,q);self.assertEqual(len(imports),47);self.assertIn('comctl32.dll',imports)
        slots=F['comctl_slots'].__globals__ # Actual fixture bytes unavailable; no IAT claim.
        self.assertIn('pe_layout',slots)
        for bad in ({**expected,'runAttempt':2},{**expected,'runId':q['runId']+1}):
            with self.assertRaises(ValueError):O['exact_source_receipt'](raw,bad,meta)
        with self.assertRaises(ValueError):O['exact_source_receipt'](raw,expected,{**meta,'sha256':'0'*64})

    def test_exact_outer_three_rejects_unknown_and_mismatch(self):
        M=load('standard-user-cpwl-diagnostic');root={'pid':1,'creation':'10'};childroot={'pid':2,'creation':'20'};claim={'supervisorRoot':root,'pins':{'exe':{'sha256':'a'*64,'bytes':100}},'harmlessClaim':{'token':{'sessionId':4}}}
        def row(role,pin,identity):return {'identitySha256':identity,'role':role,**pin,'ownerTokenMatched':True,'tokenSession':4,'tokenType':1,'tokenStateSha256':'b'*64,'adminEnabled':False,'restricted':False,'exitCode':0,'newObserved':True}
        roots=[row('ROOT',M['ROOT_PIN'],O['sha'](O['canon']([1,'10']))),row('SYSTEM32_CONHOST',M['CONHOST_PIN'],'c'*64),row('LISTING_ROOT',{'executableSha256':'a'*64,'size':100},O['sha'](O['canon']([2,'20'])))]
        obs={'schema':1,'total':3,'active':0,'members':roots,'reasons':[],'coverageComplete':True,'authority':False};child={'mapping':{'rootIdentitySha256':roots[2]['identitySha256']},'listing':{'rootPid':2,'rootCreation':'20'}}
        self.assertEqual(O['validate_outer_members'](obs,claim,child),obs)
        for change in ({'role':'UNKNOWN'},{'identitySha256':'d'*64},{'executableSha256':'e'*64},{'size':101},{'tokenStateSha256':'f'*64},{'tokenSession':5},{'adminEnabled':True},{'newObserved':False},{'exitCode':1}):
            with self.subTest(change=change),self.assertRaises(ValueError):O['validate_outer_members']({**obs,'members':[*roots[:2],{**roots[2],**change}]},claim,child)
        for bad in ({'total':2},{'active':1},{'reasons':['UNRESOLVED_MEMBER']},{'authority':True}):
            with self.assertRaises(ValueError):O['validate_outer_members']({**obs,**bad},claim,child)

    def test_static_pe_manifest_classes(self):
        # Minimal synthetic PE32+ resource tree, never written/executed. Use
        # exact RT_MANIFEST/id1/lang1033 and raw directory bounds.
        def pe(manifest=None,*,other=False):
            p=bytearray(4096);p[:2]=b'MZ';struct.pack_into('<I',p,0x3c,0x80);p[0x80:0x84]=b'PE\0\0'
            struct.pack_into('<HHIIIHH',p,0x84,0x8664,1,0,0,0,0xf0,2);opt=0x98
            struct.pack_into('<H',p,opt,0x20b);struct.pack_into('<I',p,opt+108,16)
            struct.pack_into('<IIII',p,opt+0xf0+8,0x800,0x1000,0x800,0x400)
            if manifest is not None or other:
                struct.pack_into('<II',p,opt+112+2*8,0x1000,0x800);base=0x400
                for off in (0,24,48):struct.pack_into('<IIHHHH',p,base+off,0,0,0,0,0,1)
                struct.pack_into('<II',p,base+16,23 if other else 24,0x80000018)
                struct.pack_into('<II',p,base+40,1,0x80000030);struct.pack_into('<II',p,base+64,1033,72)
                raw=manifest or b'x';struct.pack_into('<IIII',p,base+72,0x1100,len(raw),0,0);p[base+256:base+256+len(raw)]=raw
            return bytes(p)
        default=b'<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"></assembly>'
        dep=b'<dependency><dependentAssembly><assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/></dependentAssembly></dependency>'
        v6=default.replace(b'</assembly>',dep+b'</assembly>')
        cases=((pe(),'absent'),(pe(other=True),'absent'),(pe(default),'default-no-common-controls'),(pe(v6),'v6'),
               (pe(v6.replace(b'6.0.0.0',b'5.0.0.0')),'unsupported'),(pe(b'<bad>'),'unsupported'),
               (pe(v6.replace(b'Microsoft.Windows.Common-Controls',b'Unknown')),'unsupported'),(b'bad','unsupported'))
        for raw,expected in cases:
            with self.subTest(expected=expected):self.assertEqual(F['classify_manifest'](raw),expected)
        for raw,_ in cases[:2]:
            with self.assertRaises(ValueError):F['embedded_manifest'](raw)
        self.assertEqual(F['embedded_manifest'](pe(v6)),(v6,1033))

    def test_static_manifest_nonpass_envelope_and_early_gate(self):
        caller=runpy.run_path(str(HERE/'windows-0111-ordinary-source-listing-caller.py'))
        identity={'runId':1,'recipeHeadSha':'a'*40,'recipeTree':'b'*40,'runAttempt':1}
        false=('externalCallerVerified','runtimeTrustAuthorized','testBodiesExecuted','testExecutionAuthorized','nativeProductAuthorized','candidateDllLoaded','foreignExecuted','releaseAuthorized')
        row={'schema':1,'scope':caller['SCOPE'],**identity,'status':'NONPASS','failedStage':'static-manifest',**dict.fromkeys(false,False)}
        for label in ('absent','default-no-common-controls','unsupported'):
            v={**row,'staticManifestClass':label};self.assertEqual(caller['validate'](v,identity),v)
            for field in false:
                with self.assertRaises(ValueError):caller['validate']({**v,field:True},identity)
        for label in ('v6','PRIVATE_SENTINEL',True,None):
            with self.assertRaises(ValueError):caller['validate']({**row,'staticManifestClass':label},identity)
        source=(HERE/'windows-0111-ordinary-source-listing-caller.py').read_text(encoding='utf8')
        self.assertLess(source.index("['classify_manifest'](image)"), source.index("O['run_provisioned_listing']"))
        self.assertLess(source.index("if classification=='v6':"),source.index("O['run_provisioned_listing']"))

    def test_manifest_xml_negative(self):
        raw=b'<?xml version="1.0" encoding="UTF-8"?><assembly xmlns="urn:schemas-microsoft-com:asm.v1"><dependency><dependentAssembly><assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="amd64" publicKeyToken="6595b64144ccf1df" language="*"/></dependentAssembly></dependency></assembly>'
        self.assertEqual(F['common_controls_manifest'](raw)['manifestSha256'],hashlib.sha256(raw).hexdigest())
        for bad in (raw.replace(b'6.0.0.0',b'5.0.0.0'),raw.replace(b'Microsoft.Windows.Common-Controls',b'other'),raw.replace(b'amd64',b'x86'),raw.replace(b'6595b64144ccf1df',b'0000000000000000'),raw.replace(b'<?xml',b'<!DOCTYPE foo [<!ENTITY a "test">]><?xml'),raw.replace(b'<dependency>',b'<?other thing?><dependency>'),raw.replace(b'language="*"',b'language="en-US"')):
            with self.assertRaises(ValueError):F['common_controls_manifest'](bad)
        self.assertEqual(F['common_controls_manifest'](raw.replace(b'<dependency>',b'<!-- harmless comment --><dependency>'))['identitySha256'],F['common_controls_manifest'](raw)['identitySha256'])

    def test_application_config_and_root_mismatch(self):
        p=(Path(os.environ['SystemRoot'])/'System32'/'charmap.exe') if os.name=='nt' else Path('/tmp/sample.exe')
        args=(p,str(p),'',str(p.parent),2,1,2)
        self.assertEqual(len(F['application_context'](*args)),64)
        for i,value in ((1,str(p.parent/'other.exe')),(2,str(p)+'.config'),(3,str(p.parent/'other')),(4,1),(5,2),(6,1)):
            wrong=list(args);wrong[i]=value
            with self.assertRaises(ValueError):F['application_context'](*wrong)
        from tempfile import TemporaryDirectory
        with TemporaryDirectory(prefix='rf-context-sidecar-') as d:
            synthetic=Path(d).resolve()/'fixture.exe';self.assertTrue(F['sidecars_absent'](synthetic));(Path(str(synthetic)+'.config')).write_bytes(b'<configuration/>');self.assertFalse(F['sidecars_absent'](synthetic))

    @unittest.skipUnless(os.name=='nt' and (Path(os.environ['SystemRoot'])/'System32'/'charmap.exe').is_file(),'local Windows image for resource query only')
    def test_local_held_resource_and_context(self):
        p=Path(os.environ['SystemRoot'])/'System32'/'charmap.exe';raw=p.read_bytes();manifest,lang=F['embedded_manifest'](raw);self.assertEqual(lang,1033);self.assertEqual(F['common_controls_manifest'](manifest)['manifestSha256'],hashlib.sha256(manifest).hexdigest())
        R=load('restricted-access-observation');api=R['APIs']()
        with ExitStack() as stack:
            r,nt,recheck=F['held_context'](api,stack,p,hashlib.sha256(raw).hexdigest());recheck();self.assertFalse(r['signatureTrustVerified']);self.assertFalse(r['runtimeTrustAuthorized']);self.assertTrue(r['applicationConfigAbsent']);self.assertTrue(r['applicationContextBound']);self.assertTrue(nt.endswith('comctl32.dll'))
        for b in (raw[:100],b'ZZ'+raw[2:]):
            with self.assertRaises(ValueError):F['embedded_manifest'](b)

    @unittest.skipUnless(os.name=='nt','Windows kernel API only')
    def test_actual_current_process_slot_backing_not_comctl(self):
        # Known synthetic slot in current Python process, points to already
        # loaded kernel32 GetCurrentProcess. Do not run target or load COMCTL32.
        k=C.WinDLL('kernel32.dll',winmode=0x800,use_last_error=True);get=k.GetCurrentProcess;get.restype=W.HANDLE;addr=C.cast(get,C.c_void_p).value;slot=C.c_uint64(addr);image_base=C.addressof(slot)-8
        mapped=F['bind'](k,'K32GetMappedFileNameW',W.DWORD,[W.HANDLE,C.c_void_p,W.LPWSTR,W.DWORD]);buf=C.create_unicode_buffer(32768);self.assertGreater(mapped(get(),C.c_void_p(addr),buf,len(buf)),0)
        r=F['read_comctl_iat'](get(),image_base,(8,),mapped,buf.value);self.assertTrue(r['allSlotsSameHeldBacking']);self.assertFalse(r['runtimeTrustAuthorized'])
        with self.assertRaises(ValueError):F['read_comctl_iat'](get(),image_base,(8,),mapped,'unknown')
        with self.assertRaises(ValueError):F['read_comctl_iat'](get(),image_base,(8,8),mapped,buf.value)

if __name__=='__main__':unittest.main()
