"""Exact profile selection, unchanged r2 contract, additive r3 package scope."""
import json
from pathlib import Path
import runpy
import unittest

HERE=Path(__file__).resolve().parent

class R3(unittest.TestCase):
    def profile(self):
        module=runpy.run_path(str(HERE/'build-windows-desktop-r2-release.py'))
        fn=module['select_profile']
        fn('r3')
        return fn.__globals__

    def test_exact_reviewed_profile_and_immutable_r2(self):
        r2=runpy.run_path(str(HERE/'build-windows-desktop-r2-release.py'))
        m=self.profile()
        self.assertEqual(m['SOURCE'],'1dea92f4cba2f37a13fe622f4e74a39ddf780dba')
        self.assertEqual(m['TREE'],'4a6a45ea8a298f732f7d00d8f1a4e728dfc838ac')
        self.assertEqual(m['ENGINE_REF'],'refs/remotes/origin/codex/windows-desktop-release-source-r3')
        self.assertEqual(m['TAG'],'nsh-windows-desktop-v1-r3')
        self.assertEqual(len(m['EXPORTS']),6)
        self.assertEqual(set(m['EXPORTS'])-set(r2['EXPORTS']),{'nsh_desktop_embed_query_v3'})
        self.assertEqual(set(m['HEADERS'])-set(r2['HEADERS']),{'include/nsh_desktop_embed_v3.h'})
        self.assertEqual(m['NEW_MANIFEST'],r2['NEW_MANIFEST'])
        self.assertEqual(m['B']['LOCK'],r2['B']['LOCK'])
        self.assertEqual(m['WORKFLOW'],r2['WORKFLOW'])
        self.assertEqual(r2['TAG'],'nsh-windows-desktop-v1-r2')
        self.assertEqual(r2['SOURCE'],'10883202d54a918ff24d9b5abda280c2509b897e')
        for bad in ('r2','r4','unknown'):
            with self.assertRaises(ValueError):m['select_profile'](bad)

    def test_exact_r3_license_static_policy_preserves_all_r2_notices(self):
        m=self.profile(); n=m['N']; r2=runpy.run_path(str(HERE/'build-windows-desktop-r2-release.py'))
        bom, policy, notice=m['update_reviewed_manifest'](n['BOM'].read_bytes(),n['POLICY'].read_bytes())
        self.assertEqual(bom,m['BOM'].read_bytes());self.assertEqual(policy,m['POLICY'].read_bytes())
        self.assertEqual(m['sha'](bom),'d052619e7f226975f87f4d9baaa5c40afb9c832a707831e3ab9322050290476a')
        self.assertEqual(m['sha'](policy),'fd6f6177845a9243bb8dd452423aaace3d1c3b80826c8a73805a6e9ed1f051b2')
        old=json.loads(r2['POLICY'].read_bytes())['staticMembers']; new=json.loads(policy)['staticMembers']
        self.assertEqual((len(old),len(new)),(855,856))
        self.assertEqual(set(new)-set(old),{'include/nsh_desktop_embed_v3.h'})
        self.assertEqual({k for k in old if old[k]!=new[k]},{m['SOURCE_NOTICE']})
        self.assertEqual(new['include/nsh_desktop_embed_v3.h'],'108d9a460466fd6ddc8ab3ed3963de7bf895de0d21f7596f01ee2eb48508cce9')
        self.assertIn(m['SOURCE'].encode(),notice)
        self.assertNotIn(r2['SOURCE'].encode(),notice)
        self.assertEqual(json.loads(bom)['packages'],json.loads(r2['BOM'].read_bytes())['packages'])

    def test_r3_audit_only_normalizes_exact_source_and_unchanged_manifest(self):
        m=self.profile(); b=m['B']
        raw={'sourceRevision':m['SOURCE'],'sourceTree':m['TREE'],'packages':[
            {'name':'nsh-platform-windows','source':None,'manifestSha256':m['NEW_MANIFEST']},
            {'name':'other','source':'registry'}]}
        old=json.loads(m['normalize_audit'](m['canonical'](raw)))
        self.assertEqual((old['sourceRevision'],old['sourceTree']),(b['SOURCE'],b['TREE']))
        self.assertEqual(old['packages'][0]['manifestSha256'],m['OLD_MANIFEST'])
        self.assertEqual(old['packages'][1],raw['packages'][1])
        for bad in ({**raw,'sourceRevision':'10883202d54a918ff24d9b5abda280c2509b897e'},
                    {**raw,'sourceTree':'13d609a103f41f3364245585c2e5df8b2aab21f7'}):
            with self.assertRaises(ValueError):m['normalize_audit'](m['canonical'](bad))

    def test_actual_native_gates_and_one_existing_workflow(self):
        m=self.profile()
        self.assertEqual(len(m['HOST_TESTS']),4)
        self.assertEqual(len(m['V3_TESTS']),3)
        body=(HERE/'build-windows-desktop-r2-release.py').read_text(encoding='utf-8')
        self.assertIn('test-desktop-host-r3.py',body)
        self.assertIn('test-desktop-v3-source.py',body)
        self.assertIn('native_tests.append(("desktop_embed::v3_tests", V3_TESTS, []))',body)
        wf=(HERE.parent/m['WORKFLOW']).read_text(encoding='utf-8')
        self.assertEqual(wf.count('!inputs.package_reviewed_r2 && inputs.package_reviewed_r3 && !inputs.package_reviewed_r4'),2)
        self.assertEqual(wf.count('attestations: write'),1)
        self.assertEqual(wf.count('/release-input/'),4)
        self.assertIn("'nsh-windows-desktop-v1-r3-package-candidate'",wf)
        self.assertIn("'nsh-windows-desktop-v1-r2-package-candidate'",wf)
        self.assertIn('--profile "$NSH_REVIEWED_PROFILE" verify',wf)
        self.assertNotIn('gh release',wf)
        fixture=runpy.run_path(str(HERE/'test-desktop-host-r3.py'))
        self.assertEqual(fixture['c'].sizeof(fixture['V3']),64)
        self.assertEqual(fixture['V3'].take_close_request.offset,48)
        self.assertEqual(fixture['V3'].snapshot_hidden_bgra.offset,56)

if __name__=='__main__': unittest.main()
