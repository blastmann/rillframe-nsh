import unittest
from workflow_gate import validate,REPO,BRANCH
H="a"*40; T="b"*40
GOOD=dict(GITHUB_ACTIONS="true",RUNNER_ENVIRONMENT="github-hosted",GITHUB_REPOSITORY=REPO,GITHUB_EVENT_NAME="workflow_dispatch",GITHUB_REF=BRANCH,GITHUB_RUN_ATTEMPT="1",CANDIDATE="true",EXPECTED_HEAD=H,EXPECTED_TREE=T,GITHUB_SHA=H)
class GateTests(unittest.TestCase):
 def test_positive(self):validate(GOOD,H,T)
 def test_each_context_fails(self):
  for key,value in dict(GITHUB_ACTIONS="false",RUNNER_ENVIRONMENT="self-hosted",GITHUB_REPOSITORY="some/other",GITHUB_EVENT_NAME="push",GITHUB_REF="refs/heads/main",GITHUB_RUN_ATTEMPT="2",CANDIDATE="false",EXPECTED_HEAD="c"*40,EXPECTED_TREE="d"*40,GITHUB_SHA="e"*40).items():
   with self.subTest(key=key),self.assertRaises(ValueError):validate({**GOOD,key:value},H,T)
 def test_missing_runner_environment(self):
  with self.assertRaises(ValueError):validate({k:v for k,v in GOOD.items() if k!="RUNNER_ENVIRONMENT"},H,T)
 def test_actual_git_mismatch(self):
  for h,t in [("c"*40,T),(H,"d"*40)]:
   with self.assertRaises(ValueError):validate(GOOD,h,t)
if __name__=="__main__":unittest.main(verbosity=2)
