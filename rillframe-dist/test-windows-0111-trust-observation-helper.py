import importlib.util,unittest,os
from pathlib import Path
from unittest.mock import patch
p=Path(__file__).with_name("windows-0111-trust-observation-helper.py")
sp=importlib.util.spec_from_file_location("helper",p); m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m)
SHA="a"*40;RUN="123";DIGEST="b"*64
ENV={"GITHUB_ACTIONS":"true","RUNNER_OS":"Windows","GITHUB_EVENT_NAME":"workflow_dispatch","RF_EXPECTED_RECIPE_SHA":SHA,"RF_EXPECTED_RECIPE_TREE":"b"*40,"GITHUB_WORKFLOW_REF":"blastmann/rillframe-nsh/.github/workflows/rillframe-windows-desktop-release-r2.yml@refs/heads/dot/windows-0111-notice-candidate-intake","GITHUB_SHA":SHA,"GITHUB_RUN_ID":RUN,"GITHUB_REPOSITORY":"blastmann/rillframe-nsh","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_RUN_ATTEMPT":"1","GITHUB_REF":"refs/heads/dot/windows-0111-notice-candidate-intake"}
class Tests(unittest.TestCase):
    def test_exact_hosted(self):
        with patch.dict(os.environ,ENV,clear=True):
            self.assertEqual(m.prepare(["signature",SHA,RUN]),("signature",SHA,RUN))
            self.assertEqual(m.prepare(["access",SHA,RUN,"C:/scratch/candidate.dll",DIGEST]),("access",SHA,RUN))
    def test_wrong_host_identity(self):
        for k in ENV:
            env={**ENV,k:"wrong"}
            with patch.dict(os.environ,env,clear=True),self.assertRaises(ValueError):m.prepare(["signature",SHA,RUN])
    def test_no_child_mode_or_relative_candidate(self):
        with patch.dict(os.environ,ENV,clear=True):
            for args in (["child",SHA,RUN],["access",SHA,RUN,"candidate.dll",DIGEST],["access",SHA,RUN,"C:/scratch/candidate.dll","d"]):
                with self.assertRaises(ValueError):m.prepare(args)
if __name__=="__main__":unittest.main()
