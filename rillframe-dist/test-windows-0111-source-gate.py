"""Synthetic parser/admission tests; never launch Cargo or an application."""
import pathlib, runpy, unittest
M = runpy.run_path(str(pathlib.Path(__file__).with_name('check-windows-0111-source.py')))
SHA = 'a' * 40
TREE = 'b' * 40
ENV = dict(GITHUB_REPOSITORY='blastmann/rillframe-nsh', GITHUB_EVENT_NAME='workflow_dispatch', RUNNER_OS='Windows',
           GITHUB_RUN_ATTEMPT='1', GITHUB_REF='refs/heads/dot/nsh-0111-candidate', GITHUB_SHA=SHA,
           RF_EXPECTED_SOURCE_SHA=SHA, RF_EXPECTED_SOURCE_TREE=TREE)
class SourceGate(unittest.TestCase):
    def test_scope(self):
        M['source_gate'](ENV, SHA, TREE)
        for k,v in dict(GITHUB_REPOSITORY='other/repo', GITHUB_EVENT_NAME='push', RUNNER_OS='Linux',
                        GITHUB_RUN_ATTEMPT='2', GITHUB_REF='refs/heads/main', GITHUB_SHA='c'*40,
                        RF_EXPECTED_SOURCE_SHA='', RF_EXPECTED_SOURCE_TREE='c'*40).items():
            with self.subTest(k=k), self.assertRaises(ValueError): M['source_gate'](dict(ENV, **{k:v}), SHA, TREE)
    def test_exact_listing(self):
        names=(*M['TESTS'],M['D3D_FIXTURE_TEST']); self.assertEqual(len(set(names)), len(names))
        M['verify_listing']('\n'.join(f'{n}: test' for n in names))
        for bad in (names[:-1], (*names,names[0])):
            with self.assertRaises(ValueError): M['verify_listing']('\n'.join(f'{n}: test' for n in bad))
    def test_single_actual_pass(self):
        name=M['TESTS'][0]; good=f'test {name} ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 12 filtered out\n'
        M['verify_test'](good,name)
        for bad in (good.replace('... ok','... ignored'),good.replace('1 passed','0 passed'),good+good,good.replace(name,'wrong::test')):
            with self.assertRaises(ValueError): M['verify_test'](bad,name)
if __name__=='__main__': unittest.main()
