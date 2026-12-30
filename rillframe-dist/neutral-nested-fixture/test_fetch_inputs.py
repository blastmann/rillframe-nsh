import io,zipfile,unittest
from fetch_exact_inputs import members,ARTS,AAR_SHA,STDLIB_SHA,WHEEL_SHA
def make(rows):
 b=io.BytesIO()
 with zipfile.ZipFile(b,"w") as z:
  for n,v in rows:z.writestr(n.replace(chr(92),"/"),v)
 raw=b.getvalue();
 for n,v in rows:
  if chr(92) in n:raw=raw.replace(n.replace(chr(92),"/").encode(),n.encode())
 return zipfile.ZipFile(io.BytesIO(raw))
class InputTests(unittest.TestCase):
 def test_exact_artifacts(self):
  self.assertEqual(ARTS["android"][:3],(18167519368,"candidate-0.11.1-android-1",75581229))
  self.assertEqual(ARTS["cli"][:3],(18168830135,"candidate-0.11.1-linux-cli-1",44686272))
  for h in (AAR_SHA,STDLIB_SHA,WHEEL_SHA):self.assertRegex(h,r"^[0-9a-f]{64}$")
 def test_archive_safe(self):
  with make([("nsh",b"a"),("receipt.json",b"{}")]) as z:self.assertEqual(members(z,3,2),{"nsh","receipt.json"})
 def test_refuses_tampering(self):
  for rows,limit,count in [([("../outside",b"a")],10,3),([("a\\b",b"a")],10,3),([("A",b"a"),("a",b"a")],10,3),([("a",b"aaa")],2,3),([("a",b"a"),("b",b"b")],10,1)]:
   with self.subTest(rows=rows),make(rows) as z,self.assertRaises(ValueError):members(z,limit,count)
if __name__=="__main__":unittest.main(verbosity=2)
