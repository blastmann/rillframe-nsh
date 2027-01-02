"""Pure role gates and finite NONPASS envelope; no owner or fixture launch."""
from pathlib import Path
import os
import ast
import json
import subprocess
import sys
import runpy
import unittest
from unittest.mock import patch
HERE=Path(__file__).resolve().parent;BASE=Path(os.environ.get('RF_SOURCE_MAPPING_REVIEW_BASE',str(HERE)))
C=runpy.run_path(str(HERE/'windows-0111-ordinary-source-listing-caller.py'))
def load(name):
    f='windows-0111-'+name+'.py';p=HERE/f;return runpy.run_path(str(p if p.is_file() else BASE/f))
C['selected'].__globals__['load']=load

class Tests(unittest.TestCase):
    def test_nested_job_diagnostic_preserves_first_and_cleanup(self):
        O=load('ordinary-source-listing-owner');d=O['ListingJobTrace']()
        d.begin('process-create');d.capture(ValueError('private path'))
        d.begin('cleanup-observer');d.capture(RuntimeError('private path'),cleanup=True)
        d.begin('cleanup-handles');d.capture(ValueError('must not overwrite'),cleanup=True)
        class Trace:pass
        trace=Trace();trace.first={'phase':'job-call'};trace.job=d.report()
        expected={'first':{'phase':'process-create','category':'value','win32Error':None},'cleanup':{'phase':'cleanup-observer','category':'runtime','win32Error':None}}
        projected=C['project_owner_failure']([trace]);self.assertEqual(projected['job'],expected);C['validate_owner_diagnostic'](projected)
        self.assertNotIn('private',json.dumps(projected))
        bad={**projected,'job':{**expected,'first':{**expected['first'],'phase':'private'}}}
        with self.assertRaises(ValueError):C['validate_owner_diagnostic'](bad)
        trace.job=bad['job'];self.assertNotIn('job',C['project_owner_failure']([trace]))
        d=O['ListingJobTrace']();d.begin('cleanup-capture');d.capture(ValueError('private'),cleanup=True)
        self.assertIsNone(d.report()['first'])
        d=O['ListingJobTrace']();d.begin('process-create');d.returned_cpwl_error(False,1314);d.capture(ValueError('private'));self.assertEqual(d.report()['first'],{'phase':'process-create','category':'cpwl-return','win32Error':1314})

    def test_exclusive_default_off(self):
        l=load('listing-only');env={k:'false' for k in l['OTHERS']};env.update(RF_SOURCE_LISTING_ONLY_0111='true',RF_STANDARD_USER_NATIVE_0111='true',RF_PRODUCT_MANAGED_LINK_PROBE_0111='off',RF_SOURCE_MAPPING_ONLY_0111='false')
        self.assertFalse(C['selected'](env));env[C['MODE']]='true';self.assertTrue(C['selected'](env))
        for change in ({C['MODE']:'1'},{'RF_SOURCE_LISTING_ONLY_0111':'false'},{'RF_SOURCE_MAPPING_ONLY_0111':'true'},{'RF_FULL_NATIVE_REQUEST_0111':'true'},{'RF_PRODUCT_FULLPATH_REPLAY_0111':'true'},{'RF_STANDARD_USER_CPWL_0111':'true'},{'RF_NATIVE_HOST_0111':'true'},{'RF_PRODUCT_MANAGED_LINK_PROBE_0111':'fixture'}):
            with self.subTest(change=change),self.assertRaises(ValueError):C['selected']({**env,**change})
        # Untrusted incomplete context fails before source lease, account, or build.
        with self.assertRaises(ValueError):C['require'](env)
        with patch.dict(os.environ,env):
            with self.assertRaises(ValueError):C['observe'](None,env,{},HERE)

    def test_integrated_role_is_dormant_and_never_falls_through(self):
        workflow=HERE/'rillframe-windows-desktop-release-r2.yml'
        if not workflow.is_file():workflow=HERE.parent/'.github/workflows/rillframe-windows-desktop-release-r2.yml'
        w=workflow.read_text()
        role=w.split('      observe_0111_source_ordinary_mapping_only:\n',1)[1].split('      observe_0111_source_mapping_only:',1)[0]
        self.assertIn('default: false',role)
        self.assertLess(w.index("['require'](os.environ)"),w.index('python -B rillframe-dist/observe-windows-0111-producer.py'))
        self.assertIn("inputs.observe_0111_source_ordinary_mapping_only && steps.observe.outputs.ordinary_listing_evidence_ready == 'true'",w)
        source=(HERE/'observe-windows-0111-producer.py').read_text()
        self.assertLess(source.index('ordinary_caller["require"](os.environ)'),source.index('source_first_lease=source_first["run_source_first"]'))
        self.assertLess(source.index('return ordinary_caller["observe"]'),source.index('No listing-only product fallback'))
        self.assertIn('if ordinary_mapping_only=="true":',source)
        self.assertIn('if os.environ.get("RF_SOURCE_ORDINARY_MAPPING_ONLY_0111","false")=="true":',source)

    def test_preflight_role_environment_is_process_local(self):
        workflow=HERE/'rillframe-windows-desktop-release-r2.yml'
        if not workflow.is_file():workflow=HERE.parent/'.github/workflows/rillframe-windows-desktop-release-r2.yml'
        w=workflow.read_text()
        block=w.split("          if ('${{ inputs.observe_0111_source_ordinary_mapping_only }}' -eq 'true') {",1)[1].split("          if ('${{ inputs.observe_0111_source_listing_only }}'",1)[0]
        roles={'RF_SOURCE_ORDINARY_MAPPING_ONLY_0111':'true','RF_SOURCE_LISTING_ONLY_0111':'true','RF_SOURCE_MAPPING_ONLY_0111':'false','RF_FULL_NATIVE_REQUEST_0111':'false'}
        self.assertTrue(all('$env:'+k not in block for k in roles))
        lines=[line.strip() for line in block.splitlines() if line.strip().startswith('python -B -c "')]
        self.assertEqual(len(lines),1);code=lines[0][len('python -B -c "'):-1]
        statements=ast.parse(code).body
        self.assertEqual(len(statements),3);update=statements[1].value
        self.assertEqual(ast.unparse(update.func),'os.environ.update');self.assertEqual(ast.literal_eval(update.args[0]),roles)
        self.assertEqual(ast.unparse(statements[2]),"runpy.run_path('rillframe-dist/windows-0111-ordinary-source-listing-caller.py')['require'](os.environ)")
        # Execute the literal environment update in a real subprocess. Replace
        # only the final live admission call with a pure observation so no
        # fabricated hosted run, account, build or target executes in testing.
        probe='; '.join(ast.unparse(node) for node in statements[:2])+'; import json; print(json.dumps({k:os.environ[k] for k in '+repr(roles)+'}))'
        for before in ({},{k:'prior' for k in roles}):
            env={k:v for k,v in os.environ.items() if k not in roles};env.update(before);original=dict(env)
            raw=subprocess.check_output([sys.executable,'-I','-B','-c',probe],env=env,timeout=30)
            self.assertEqual(json.loads(raw),roles);self.assertEqual(env,original)
        self.assertIn('RF_SOURCE_ORDINARY_MAPPING_ONLY_0111: ${{ inputs.observe_0111_source_ordinary_mapping_only }}',w)

    def test_ordinary_producer_invocation_satisfies_existing_isolated_policy(self):
        workflow=HERE/'rillframe-windows-desktop-release-r2.yml'
        if not workflow.is_file():workflow=HERE.parent/'.github/workflows/rillframe-windows-desktop-release-r2.yml'
        w=workflow.read_text()
        block=w.split('      - name: Observe locked graph, same-source CLI and Windows DLL/ABI evidence',1)[1].split('      - name: Upload only sanitized current-layout',1)[0]
        run=block.split('        run: |',1)[1]
        self.assertEqual([line.strip() for line in run.splitlines() if line.strip()],[
            "if ($env:RF_SOURCE_ORDINARY_MAPPING_ONLY_0111 -eq 'true') {",
            "python -I -S -B -c \"import runpy; runpy.run_path('rillframe-dist/observe-windows-0111-producer.py')['main']()\"",
            '} else {','python -B rillframe-dist/observe-windows-0111-producer.py','}','exit $LASTEXITCODE'])
        # Extract the existing exact interpreter flag predicate, and exercise
        # the real Python flags with both workflow commands. Never invoke
        # the owner, hosted account, Cargo, or production entry point.
        p=BASE/'windows-0111-standard-user-caller.py'
        func=next(n for n in ast.parse(p.read_text()).body if isinstance(n,ast.FunctionDef) and n.name=='runtime_policy')
        flags=[n.value.args[0] for n in func.body if isinstance(n,ast.Expr) and isinstance(n.value,ast.Call) and isinstance(n.value.func,ast.Name) and n.value.func.id=='need' and 'sys.flags.' in ast.unparse(n.value)]
        self.assertEqual(len(flags),1)
        predicate=ast.unparse(flags[0]);self.assertEqual(ast.dump(flags[0]),ast.dump(ast.parse('sys.flags.isolated==1 and sys.flags.no_site==1 and sys.flags.dont_write_bytecode==1',mode='eval').body))
        import_commands={
            'observe-windows-0111-producer.py':'main',
            'windows-0111-source-compile-diagnostic.py':'require_source_first_admission',
            'windows-0111-product-root-route.py':'held_source_first',
            'windows-0111-standard-user-native-caller.py':'effective_policy',
            'windows-0111-standard-user-caller.py':'runtime_policy',
            'windows-0111-ordinary-source-listing-owner.py':'run_provisioned_listing',
            'windows-0111-ordinary-source-listing-caller.py':'observe'}
        # No module is invoked as __main__. Check the real source-load boundary
        # under isolated no-site mode without executing any test body or native code.
        for line,expected in ((run.splitlines()[2],True),(run.splitlines()[4],False)):
            command=line.strip()
            options=(command.split(' -c ',1)[0] if expected else command.rsplit(' ',1)[0]).split()[1:]
            probe='import sys,json,pathlib,runpy; print(json.dumps([bool('+predicate+'), [callable(runpy.run_path(str(pathlib.Path('+repr(str(BASE))+')/n))[f]) for n,f in '+repr(import_commands)+'.items()]]))'
            actual=json.loads(subprocess.check_output([sys.executable,*options,'-c',probe],timeout=60))
            self.assertEqual(actual,[expected,[True]*len(import_commands)])

        # The producer is already in the separately pinned source inventory.
        # Do not widen the existing runtime's child/caller exclusion lists.
        producer=BASE/'observe-windows-0111-producer.py'
        caller=runpy.run_path(str(BASE/'windows-0111-standard-user-caller.py'))
        self.assertIn(producer.name,caller['DYNAMIC_SOURCE_NAMES'])
        nodes=ast.parse(producer.read_text(encoding='utf-8')).body
        guard=nodes[-1]
        self.assertEqual(ast.dump(guard),ast.dump(ast.parse('if __name__ == "__main__":\n    main()').body[0]))
        self.assertFalse(any(isinstance(n,ast.Attribute) and isinstance(n.value,ast.Name) and n.value.id=='sys' and n.attr in ('argv','modules') for n in ast.walk(ast.Module(body=nodes,type_ignores=[]))))
        # Real isolated subprocesses, exact existing stdlib inventory source
        # and a synthetic entry. No product/owner/account/Cargo/native call.
        import tempfile
        runtime=(BASE/'windows-0111-standard-user-runtime.py').read_text()
        functions='\n\n'.join(ast.get_source_segment(runtime,n) for n in ast.parse(runtime).body if isinstance(n,ast.FunctionDef) and n.name in ('safe_relative','stdlib_relative','imported_stdlib'))
        with tempfile.TemporaryDirectory() as scratch:
            fixture=Path(scratch)/producer.name
            fixture.write_text(
                "from pathlib import Path,PurePosixPath\nimport sys,json,re\n"
                "HERE=Path(__file__).resolve().parent\nREQUIRED_STARTUP=('Lib/os.py',)\nMAX_ROWS=512\n"
                "U={'canonical':lambda path:Path(path)}\n"
                "def need(ok):\n    if not ok:raise ValueError('synthetic inventory rejection')\n"
                +functions+"\n"
                "def main():\n"
                "    main_module=sys.modules['__main__'];accepted=True\n"
                "    try:imported_stdlib(HERE/'synthetic-python',{'__main__':main_module},native_layout=True)\n"
                "    except ValueError:accepted=False\n"
                "    print(json.dumps([accepted,hasattr(main_module,'__file__'),__name__,Path(__file__).resolve().parent==HERE,sys.argv[0]=='-c']))\n"
                "if __name__=='__main__':main()\n",encoding='utf-8')
            direct=json.loads(subprocess.check_output([sys.executable,'-I','-S','-B',str(fixture)],timeout=10))
            wrapped=json.loads(subprocess.check_output([sys.executable,'-I','-S','-B','-c','import runpy; runpy.run_path('+repr(str(fixture))+')['+"'main'"+']()'],timeout=10))
            self.assertEqual(direct,[False,True,'__main__',True,False])
            self.assertEqual(wrapped,[True,False,'<run_path>',True,True])

    def test_finite_nonpass_claim_no_authority(self):
        identity={'runId':1,'recipeHeadSha':'a'*40,'recipeTree':'b'*40,'runAttempt':1};false=('externalCallerVerified','runtimeTrustAuthorized','testBodiesExecuted','testExecutionAuthorized','nativeProductAuthorized','candidateDllLoaded','foreignExecuted','releaseAuthorized')
        row={'schema':1,'scope':C['SCOPE'],**identity,'status':'NONPASS','failedStage':'ordinary-owner',**dict.fromkeys(false,False)}
        C['record_owner_nonpass'](row,[])
        self.assertEqual(C['validate'](row,identity),row)
        for k in false:
            with self.subTest(k=k),self.assertRaises(ValueError):C['validate']({**row,k:True},identity)
        for change in ({'actual':{}},{'failedStage':'private path'},{'runAttempt':2},{'status':'PASS'},{'failedStage':None}):
            with self.subTest(change=change),self.assertRaises(ValueError):C['validate']({**row,**change},identity)
        self.assertNotIn('actual',row)


    def test_material_diagnostic_projection_is_bounded_and_typed(self):
        stage=load('standard-user-stage');runtime=load('standard-user-runtime')
        row=runtime['material_trace']('module-signature',1,cpwl=True)
        row['expectedSha256']='a'*64;row['observedSha256']='b'*64
        trace=stage['LifecycleTrace']();trace.begin('material');trace.capture(runtime['MaterialDiagnosticFailure'](row))
        actual=C['project_owner_failure']([trace]);expected={'stage':'module-signature','rowKind':'module','rowIndex':1,'stdlibHoldStage':None}
        self.assertEqual(actual,{'firstPhase':'material','cleanupPhase':None,'cleanupStatus':'unknown','material':expected})
        C['validate_owner_diagnostic'](actual)
        self.assertNotIn('expectedSha256',C['canon'](actual).decode())
        for change in ({'stage':'private path'},{'rowKind':'stdlib'},{'rowIndex':True},{'rowIndex':-1},{'rowIndex':79},{'stdlibHoldStage':'close'},{'reportedError':5}):
            with self.subTest(change=change),self.assertRaises(ValueError):C['validate_owner_diagnostic']({**actual,'material':{**expected,**change}})
        with self.assertRaises(ValueError):C['validate_owner_diagnostic']({**actual,'firstPhase':'profile'})
        trace.material={**row,'rowIndex':True}
        self.assertIsNone(C['project_owner_failure']([trace])['material'])
        trace.material=runtime['material_trace']('stdlib-inventory',cpwl=True)
        self.assertEqual(C['project_owner_failure']([trace])['material'],{'stage':'stdlib-inventory','rowKind':None,'rowIndex':None,'stdlibHoldStage':None})

    def test_owner_diagnostic_finite_projection_only(self):
        stage=load('standard-user-stage')
        self.assertEqual(C['TRACE_PHASES'],frozenset(stage['LIFECYCLE_PHASES']))
        self.assertEqual(C['TRACE_CLEANUP_PHASES'],frozenset(stage['LIFECYCLE_CLEANUP']))
        identity={'runId':1,'recipeHeadSha':'a'*40,'recipeTree':'b'*40,'runAttempt':1}
        false=('externalCallerVerified','runtimeTrustAuthorized','testBodiesExecuted','testExecutionAuthorized','nativeProductAuthorized','candidateDllLoaded','foreignExecuted','releaseAuthorized')
        row={'schema':1,'scope':C['SCOPE'],**identity,'status':'NONPASS','failedStage':'ordinary-owner',**dict.fromkeys(false,False)}
        trace=stage['LifecycleTrace']()
        trace.begin('material');trace.capture(ValueError('PRIVATE-EXCEPTION-MARKER'))
        trace.begin('runtime-remove-file',3);trace.api_error(5);trace.capture(OSError('PRIVATE-CLEANUP-MARKER'),cleanup=True)
        expected={'firstPhase':'material','cleanupPhase':'runtime-remove-file','cleanupStatus':'failure-observed','material':None}
        for traces,want in (([],{'firstPhase':None,'cleanupPhase':None,'cleanupStatus':'unknown','material':None}),
                            ([trace],expected),([trace,trace],{'firstPhase':None,'cleanupPhase':None,'cleanupStatus':'unknown','material':None})):
            actual=C['record_owner_nonpass'](dict(row),traces)
            self.assertEqual(actual['ordinaryOwnerDiagnostic'],want)
            self.assertEqual({k:v for k,v in actual.items() if k!='ordinaryOwnerDiagnostic'},row)
            self.assertEqual(C['validate'](actual,identity),actual)
            self.assertNotIn('PRIVATE-',C['canon'](actual).decode())
            self.assertFalse(any(actual[k] for k in false))
        exact=C['record_owner_nonpass'](dict(row),[trace])
        for change in ({'firstPhase':'private path'},{'firstPhase':'account-cleanup'},{'cleanupPhase':'material'},
                       {'cleanupStatus':'verified'},{'cleanupPhase':None},{'reportedError':5},{'identity':'private'}):
            with self.subTest(change=change),self.assertRaises(ValueError):
                C['validate']({**exact,'ordinaryOwnerDiagnostic':{**expected,**change}},identity)
        with self.assertRaises(ValueError):C['validate'](row,identity)
        for state in ('held-source','post-owner-recheck'):
            other={**row,'failedStage':state}
            self.assertEqual(C['validate'](other,identity),other)
            with self.assertRaises(ValueError):C['validate']({**other,'ordinaryOwnerDiagnostic':expected},identity)
            with self.assertRaises(ValueError):C['record_owner_nonpass'](other,[trace])
        with self.assertRaises(ValueError):C['record_owner_nonpass']({**row,'status':'PENDING_EXTERNAL_CALLER'},[trace])

if __name__=='__main__':unittest.main()
