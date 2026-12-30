import io,zipfile,unittest
from fetch_exact_inputs import members,PINS,AAR_SHA,STDLIB_SHA,WHEEL_SHA,CLI_SHA,exact_zip,InputError,safe_error_label,pair_marker,P,verify_lifecycle_receipt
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
  self.assertEqual(PINS["android"]["artifactId"],18220410299)
  self.assertEqual(PINS["linux"]["artifactId"],18214056730)
  self.assertNotEqual(PINS["android"]["run"],PINS["linux"]["run"])
  self.assertEqual(pair_marker(),{"producerPairSha256":P.sha(P.pack({"upstream":P.UPSTREAM,"producers":PINS})),"androidAarSha256":AAR_SHA,"linuxCliSha256":CLI_SHA,"androidArtifactId":18220410299,"linuxArtifactId":18214056730})
  for h in (AAR_SHA,STDLIB_SHA,WHEEL_SHA):self.assertRegex(h,r"^[0-9a-f]{64}$")
 def test_exact_wrapper_and_sizes(self):
  with make([("android/nsh.aar",b"aar"),("android/candidate.json",b"{}"),("android/LICENSE-APACHE",b"L")]) as z:
   exact_zip(z,{"android/nsh.aar":3,"android/candidate.json":2,"android/LICENSE-APACHE":1},6,"Android")
   with self.assertRaisesRegex(InputError,"Android member sizes"):exact_zip(z,{"android/nsh.aar":4,"android/candidate.json":2,"android/LICENSE-APACHE":1},6,"Android")
  with make([("nsh.aar",b"aar"),("candidate.json",b"{}"),("LICENSE-APACHE",b"L")]) as z:
   with self.assertRaisesRegex(InputError,"Android inventory"):exact_zip(z,{"android/nsh.aar":3,"android/candidate.json":2,"android/LICENSE-APACHE":1},6,"Android")
  self.assertEqual(PINS["linux"]["productBytes"],146509416)
  self.assertRegex(CLI_SHA,r"^[0-9a-f]{64}$")
 def test_patched_lifecycle_receipt_fail_closed(self):
  good=dict(patchesSha256=dict(P.PATCHES),checks=["packaged-lifecycle-jvm"],classes=["com/longbridge/nsh/ViewLifetime.class"])
  verify_lifecycle_receipt(good)
  for key,val in (("patchesSha256",{"video.patch":"0"*64}),("checks",[]),("classes",[])):
   with self.assertRaisesRegex(InputError,"patched lifecycle receipt mismatch"):verify_lifecycle_receipt({**good,key:val})
  for pin in (PINS["android"]["receiptSha256"],PINS["linux"]["receiptSha256"]):self.assertRegex(pin,r"^[0-9a-f]{64}$")
 def test_safe_diagnostic_does_not_expose_external_errors(self):
  self.assertEqual(safe_error_label(InputError("Android inventory")),"Android inventory")
  self.assertEqual(safe_error_label(ValueError("https://example.invalid/?secret=abc")),"ValueError")
  self.assertEqual(safe_error_label(InputError("https://example.invalid/?secret=abc")),"InputError")
 def test_archive_safe(self):
  with make([("nsh",b"a"),("receipt.json",b"{}")]) as z:self.assertEqual(members(z,3,2),{"nsh","receipt.json"})
 def test_refuses_tampering(self):
  for rows,limit,count in [([("../outside",b"a")],10,3),([("a\\b",b"a")],10,3),([("A",b"a"),("a",b"a")],10,3),([("a",b"aaa")],2,3),([("a",b"a"),("b",b"b")],10,1)]:
   with self.subTest(rows=rows),make(rows) as z,self.assertRaises(ValueError):members(z,limit,count)
if __name__=="__main__":unittest.main(verbosity=2)
