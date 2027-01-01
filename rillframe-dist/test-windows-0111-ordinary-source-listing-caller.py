"""Pure role gates and finite NONPASS envelope; no owner or fixture launch."""
from pathlib import Path
import os
import runpy
import unittest
from unittest.mock import patch
HERE=Path(__file__).resolve().parent;BASE=Path(os.environ.get('RF_SOURCE_MAPPING_REVIEW_BASE',str(HERE)))
C=runpy.run_path(str(HERE/'windows-0111-ordinary-source-listing-caller.py'))
def load(name):
    f='windows-0111-'+name+'.py';p=HERE/f;return runpy.run_path(str(p if p.is_file() else BASE/f))
C['selected'].__globals__['load']=load

class Tests(unittest.TestCase):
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

    def test_finite_nonpass_claim_no_authority(self):
        identity={'runId':1,'recipeHeadSha':'a'*40,'recipeTree':'b'*40,'runAttempt':1};false=('externalCallerVerified','runtimeTrustAuthorized','testBodiesExecuted','testExecutionAuthorized','nativeProductAuthorized','candidateDllLoaded','foreignExecuted','releaseAuthorized')
        row={'schema':1,'scope':C['SCOPE'],**identity,'status':'NONPASS','failedStage':'ordinary-owner',**dict.fromkeys(false,False)}
        self.assertEqual(C['validate'](row,identity),row)
        for k in false:
            with self.subTest(k=k),self.assertRaises(ValueError):C['validate']({**row,k:True},identity)
        for change in ({'actual':{}},{'failedStage':'private path'},{'runAttempt':2},{'status':'PASS'},{'failedStage':None}):
            with self.subTest(change=change),self.assertRaises(ValueError):C['validate']({**row,**change},identity)
        self.assertNotIn('actual',row)

if __name__=='__main__':unittest.main()
