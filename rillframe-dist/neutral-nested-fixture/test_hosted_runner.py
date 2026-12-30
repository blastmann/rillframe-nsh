import unittest
from run_hosted_fixture import oracle,validate_ports,empty_ports,EXPECTED
GOOD="INSTRUMENTATION_RESULT: stream=NestedFixture PASS ["+", ".join(EXPECTED)+"]\n\nINSTRUMENTATION_CODE: -1\n"
class RunnerTests(unittest.TestCase):
 def test_exact_markers(self):oracle(GOOD)
 def test_false_success(self):
  for result in (GOOD.replace(EXPECTED[0],"wrong"),GOOD.replace("CODE: -1","CODE: 0"),GOOD+"INSTRUMENTATION_FAILED\n",GOOD+"NestedFixture FAIL []\n"):
   with self.assertRaises(RuntimeError):oracle(result)
 def test_listener_collision(self):
  good={15066:[("127.0.0.1:15066",[42])]}
  validate_ports(good,42)
  for bad in ({5037:[("127.0.0.1:5037",[9])],**good},{15066:[("0.0.0.0:15066",[42])]},{15066:[("127.0.0.1:15066",[43])]},{}):
   with self.assertRaises(RuntimeError):validate_ports(bad,42)
  with self.assertRaises(RuntimeError):empty_ports(good)
if __name__=="__main__":unittest.main(verbosity=2)
