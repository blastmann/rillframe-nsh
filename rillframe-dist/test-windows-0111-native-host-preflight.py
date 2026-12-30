import copy,os,runpy,unittest
from pathlib import Path
from unittest.mock import patch
HERE=Path(__file__).resolve().parent
M=runpy.run_path(str(HERE/"windows-0111-native-host-preflight.py"));P=M["baseline"]();H="a"*64
def receipt():
    return {"schema":"windows-0111-native-host-preflight-v1","recipeHead":"a"*40,"recipeTree":"b"*40,"runId":1,"runAttempt":1,"priorReceiptSha256":M["PRIOR_SHA"],"status":"REVIEW_REQUIRED","stage":"NONPASS_toolchain","tools":{},"modules":[],"unknownMapped":0,"unknownMappedRows":[],"virtualImports":[n for n in P["directImports"] if n.startswith("api-ms-")],"comparison":{},"nativeCandidateLoaded":False,"cargoInvoked":False,"hardwareAcceptance":False,"nativeLoadAuthorized":False,"releaseAuthorized":False,"retentionAuthorized":False,"moduleInventoryComplete":False,"d3dCapability":"NOT_RUN_STATIC_FILE_ONLY"}
def observed():
    return {"sha256":H,"identitySha256":H,"size":10,"machine":"AMD64","restrictedAccess":{"securityDescriptorSha256":H,"accessCheckApiSuccess":True,"accessStatus":True,"maximumAllowedMappedAccess":1,"readOnlyCandidate":False},"signature":{"status":"NOT_RUN"},"mappedBackingVerified":False}
class Tests(unittest.TestCase):
    def test_actual_prior(self):
        self.assertEqual(P["priorRun"],52686722349)
        self.assertEqual(len(P["directImports"]),43)
        self.assertEqual(P["runtime"]["sha256"],"a14b4a42a2c6df04d6d53a8340816023d953406f7f3d94996c7cab30c414ff63")
        self.assertEqual(P["toolchain"]["tools"]["link.exe"]["sha256"],"5aaf9365fabd86eb2a7f3fccd85c835e1453c462a93d44270058ba583414c276")
        self.assertEqual(P["runtime"]["signature"]["signer"]["derSha256"][-1],"847df6a78497943f27fc72eb93f9a637320a02b561d0a91b09e87a7807ed7c61")
    def test_role_scope(self):
        system=Path("C:/Windows/System32");python=Path("C:/Hosted/Python")
        self.assertEqual(M["role_for"](system/"D3D11.dll",system,python),("system32","d3d11.dll"))
        self.assertEqual(M["role_for"](python/"DLLs"/"_ctypes.pyd",system,python),("python","dlls/_ctypes.pyd"))
        for p in (Path("C:/Users/person/private.dll"),system/"sub"/"unexpected.dll",python/"not-pe.txt"):
            self.assertIsNone(M["role_for"](p,system,python))
    def test_host_only_exclusive(self):
        for env in ({},{"RF_NATIVE_HOST_0111":"true","RF_NATIVE_0111":"true"},{"RF_NATIVE_HOST_0111":"TRUE","RF_NATIVE_0111":"false"}):
            with self.assertRaises(ValueError):M["identity"](env)
    def test_partial_authority(self):
        r=receipt();self.assertEqual(M["validate"](r,P),r)
        for key in ("cargoInvoked","nativeCandidateLoaded","nativeLoadAuthorized","moduleInventoryComplete","releaseAuthorized","retentionAuthorized"):
            with self.assertRaises(ValueError):M["validate"](dict(r,**{key:True}),P)
        with self.assertRaises(ValueError):M["validate"](dict(r,stage="complete"),P)
        with self.assertRaises(ValueError):M["validate"](dict(r,unknownMapped=1,unknownMappedRows=[{"basename":"c:/private.dll","pathSha256":H,"mappedNtPathSha256":H}]),P)
    def test_rows_no_path_or_false_backing(self):
        r=receipt();z=observed();row={"base":"system32","relative":"d3d11.dll","status":"OBSERVED","directImport":True,"ownMapped":False,"observation":z};r["modules"]=[row]
        self.assertEqual(M["validate"](r,P),r)
        for key,value in (("relative","c:/private.dll"),("relative","../other.dll"),("ownMapped",True),("status","MISSING"),("base","ambient")):
            b=copy.deepcopy(r);b["modules"][0][key]=value
            with self.assertRaises(ValueError):M["validate"](b,P)
        b=copy.deepcopy(r);b["modules"].append(copy.deepcopy(row))
        with self.assertRaises(ValueError):M["validate"](b,P)
        b=copy.deepcopy(r);b["modules"][0]["observation"]["signature"]={"status":"NOT_RUN","rawPath":"secret"}
        with self.assertRaises(ValueError):M["validate"](b,P)
    def test_signature_projection_is_finite(self):
        sig=P["runtime"]["signature"]
        z=observed();z["signature"]=sig;r=receipt();r["tools"]={"python":z}
        self.assertEqual(M["validate"](r,P),r)
        for mutation in (dict(sig,subjectMode="anything"),dict(sig,noUI=False),dict(sig,catalog={"rawPath":"secret"})):
            b=copy.deepcopy(r);b["tools"]["python"]["signature"]=mutation
            with self.assertRaises(ValueError):M["validate"](b,P)
if __name__=="__main__":unittest.main()
