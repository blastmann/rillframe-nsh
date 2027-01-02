import copy,os,runpy,unittest
from pathlib import Path
from unittest.mock import patch
HERE=Path(__file__).resolve().parent
M=runpy.run_path(str(HERE/"windows-0111-native-host-preflight.py"));P=M["baseline"]();H="a"*64
def receipt():
    return compare({"schema":"windows-0111-native-host-preflight-v3","recipeHead":"a"*40,"recipeTree":"b"*40,"runId":1,"runAttempt":1,"priorReceiptSha256":M["PRIOR_SHA"],"status":"REVIEW_REQUIRED","stage":"NONPASS_toolchain","toolchainObservation":None,"toolchainObservationSha256":None,"tools":{},"modules":[],"ownMappedCount":None,"unknownMapped":0,"unknownMappedRows":[],"virtualImports":[n for n in P["directImports"] if n.startswith("api-ms-")],"comparison":dict.fromkeys(M["COMPARISON_NAMES"],False),"bannerObservation":None,"helperScope":None,"setupActionProbeScope":M["SETUP_PROBE_SCOPE"],"nativeCandidateLoaded":False,"cargoInvoked":False,"hardwareAcceptance":False,"nativeLoadAuthorized":False,"releaseAuthorized":False,"retentionAuthorized":False,"moduleInventoryComplete":False,"d3dCapability":"NOT_RUN_STATIC_FILE_ONLY"})
def observed():
    return {"sha256":H,"identitySha256":H,"size":10,"machine":"AMD64","restrictedAccess":{"securityDescriptorSha256":H,"accessCheckApiSuccess":True,"accessStatus":True,"maximumAllowedMappedAccess":1,"readOnlyCandidate":False},"signature":{"status":"NOT_RUN"},"mappedBackingVerified":False}
def seal(r):
    # A forged receipt may recompute hashes; this makes each test exercise
    # semantic validation rather than merely a stale hash rejection.
    return M["OBS"]["exact_json"](M["canonical"](r))
def project(r):
    tc=copy.deepcopy(P["toolchain"])
    r.update(toolchainObservation=tc,toolchainObservationSha256=M["sha"](M["canonical"](tc)),stage="NONPASS_held-host-identity")
    return r
def compare(r):
    r["comparison"]=M["derive_comparison"](r,P)
    r["bannerObservation"]=M["derive_banner_observation"](r,P)
    r["helperScope"]=M["derive_helper_scope"](r)
    return seal(r)
def complete():
    r=project(receipt());r.update(stage="complete",ownMappedCount=2)
    a=observed();a["restrictedAccess"].update(maximumAllowedMappedAccess=0x1200a9,readOnlyCandidate=True)
    a["signature"]=copy.deepcopy(P["runtime"]["signature"])
    for n in M["HELD_TOOL_NAMES"]:
        z=copy.deepcopy(a)
        if n in M["TOOL_NAMES"]:z.update({k:P["toolchain"]["tools"][n][k] for k in ("sha256","size")})
        r["tools"][n]=z
    for name in P["directImports"]:
        if name.startswith("api-ms-"):continue
        z=copy.deepcopy(a)
        if name=="vcruntime140_1.dll":z.update(P["runtime"])
        if name=="d3d11.dll":z["mappedBackingVerified"]=True
        r["modules"].append({"base":"system32","relative":name,"status":"OBSERVED","directImport":True,"ownMapped":name=="d3d11.dll","observation":z})
    z=copy.deepcopy(r["tools"]["python"]);z["mappedBackingVerified"]=True
    r["modules"].append({"base":"python","relative":"python.exe","status":"OBSERVED","directImport":False,"ownMapped":True,"observation":z})
    return compare(r)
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
        r=project(receipt());r.update(stage="NONPASS_held-module-baseline",ownMappedCount=1);z=observed();row={"base":"system32","relative":"d3d11.dll","status":"OBSERVED","directImport":True,"ownMapped":False,"observation":z};r["modules"]=[row]
        r=compare(r);self.assertEqual(M["validate"](r,P),r)
        for key,value in (("relative","c:/private.dll"),("relative","../other.dll"),("ownMapped",True),("status","MISSING"),("base","ambient")):
            b=copy.deepcopy(r);b["modules"][0][key]=value
            with self.assertRaises(ValueError):M["validate"](b,P)
        b=copy.deepcopy(r);b["modules"].append(copy.deepcopy(row))
        with self.assertRaises(ValueError):M["validate"](b,P)
        b=copy.deepcopy(r);b["modules"][0]["observation"]["signature"]={"status":"NOT_RUN","rawPath":"secret"}
        with self.assertRaises(ValueError):M["validate"](b,P)
    def test_signature_projection_is_finite(self):
        sig=P["runtime"]["signature"]
        z=observed();z["signature"]=sig;r=project(receipt());r["tools"]={"python":z}
        r=compare(r);self.assertEqual(M["validate"](r,P),r)
        for mutation in (dict(sig,subjectMode="anything"),dict(sig,noUI=False),dict(sig,catalog={"rawPath":"secret"})):
            b=copy.deepcopy(r);b["tools"]["python"]["signature"]=mutation
            with self.assertRaises(ValueError):M["validate"](b,P)
    def test_complete_comparison_positive_and_resealed_missing_unknown(self):
        r=complete();self.assertTrue(all(r["comparison"].values()));self.assertEqual(M["validate"](r,P),r)
        b=copy.deepcopy(r);b["modules"]=[{k:v for k,v in x.items() if k!="observation"} for x in b["modules"] if x["directImport"]]
        for x in b["modules"]:x.update(status="MISSING",ownMapped=False)
        b["ownMappedCount"]=1;b["unknownMapped"]=1;b["unknownMappedRows"]=[{"basename":"foreign.dll","pathSha256":H,"mappedNtPathSha256":H}]
        with self.assertRaisesRegex(ValueError,"comparisons do not derive"):M["validate"](seal(b),P)
        actual=compare(b);self.assertFalse(actual["comparison"]["runtimeMatchesPrior"]);self.assertFalse(actual["comparison"]["exactDirectBaselineObserved"]);self.assertFalse(actual["comparison"]["ownMappedPathsRecognized"]);self.assertFalse(actual["comparison"]["directBaselineTrustCoherent"])
        self.assertEqual(M["validate"](actual,P),actual)
    def test_complete_resealed_individual_comparison_drift(self):
        r=complete()
        for flag,mut in (
            ("toolchainMatchesPrior",lambda b:b["toolchainObservation"].update(locatorSha256="b"*64)),
            ("linkerMatchesPrior",lambda b:b["tools"]["link.exe"].update(sha256="b"*64)),
            ("runtimeMatchesPrior",lambda b:next(x for x in b["modules"] if x["relative"]=="vcruntime140_1.dll")["observation"].update(size=123)),
            ("directBaselineTrustCoherent",lambda b:next(x for x in b["modules"] if x["relative"]=="d3d11.dll")["observation"].update(signature={"status":"NONPASS_UNAVAILABLE"})),
        ):
            b=copy.deepcopy(r);mut(b);b["toolchainObservationSha256"]=M["sha"](M["canonical"](b["toolchainObservation"]))
            with self.subTest(flag=flag),self.assertRaisesRegex(ValueError,"comparisons do not derive"):M["validate"](seal(b),P)
            honest=compare(b);self.assertFalse(honest["comparison"][flag]);self.assertEqual(M["validate"](honest,P),honest)
    def test_complete_role_access_and_census_negative(self):
        r=complete()
        for change in (
            lambda b:b["modules"][0].update(base="python"),
            lambda b:b["modules"][0].update(directImport=False),
            lambda b:b["modules"][0].update(relative="sub/"+b["modules"][0]["relative"]),
            lambda b:b["modules"].append(copy.deepcopy(b["modules"][0])),
            lambda b:b.update(ownMappedCount=3),
            lambda b:b["modules"][0]["observation"]["restrictedAccess"].update(maximumAllowedMappedAccess=0x2),
            lambda b:b["toolchainObservation"]["tools"]["cl.exe"].update(rawPath="C:/private"),
            lambda b:b.update(toolchainObservationSha256="0"*64),
        ):
            b=copy.deepcopy(r);change(b)
            with self.assertRaises(ValueError):M["validate"](seal(b),P)
    def test_banner_only_drift_requires_explicit_review(self):
        r=complete();r["toolchainObservation"]["tools"]["cl.exe"]["bannerSha256"]="b"*64
        r["toolchainObservationSha256"]=M["sha"](M["canonical"](r["toolchainObservation"]))
        # Exact legacy whole-projection match cannot be asserted merely because
        # the stable identity matches; raw presentation remains review-required.
        with self.assertRaises(ValueError):M["validate"](seal(r),P)
        r=compare(r);self.assertTrue(r["comparison"]["toolchainStableIdentityMatchesPrior"]);self.assertFalse(r["comparison"]["toolchainMatchesPrior"])
        self.assertTrue(r["bannerObservation"]["bannerChanged"]);self.assertTrue(r["bannerObservation"]["reviewRequired"])
        self.assertTrue(r["bannerObservation"]["tools"]["cl.exe"]["changed"]);self.assertFalse(r["bannerObservation"]["tools"]["link.exe"]["changed"])
        self.assertEqual(M["validate"](r,P),r)
        b=copy.deepcopy(r);b["bannerObservation"]["reviewRequired"]=False
        with self.assertRaisesRegex(ValueError,"banner comparison"):M["validate"](seal(b),P)
        b=copy.deepcopy(r);b["toolchainObservation"]["tools"]["cl.exe"]["version"]="19.52.99999";b["toolchainObservationSha256"]=M["sha"](M["canonical"](b["toolchainObservation"]))
        self.assertFalse(compare(b)["comparison"]["toolchainStableIdentityMatchesPrior"])
    def test_restricted_helper_exact_python_not_build_tools(self):
        r=complete()
        for n in ("cargoActual","cargoProxy","rustc"):
            r["tools"][n]["signature"]={"status":"NONPASS","winVerifyTrustStatus":0x800B0100}
            r["tools"][n]["restrictedAccess"].update(accessStatus=False,maximumAllowedMappedAccess=0,readOnlyCandidate=False)
        r=compare(r);self.assertTrue(r["helperScope"]["restrictedHelperStaticCoherent"]);self.assertFalse(r["helperScope"]["restrictedHelperAuthorized"])
        self.assertEqual(M["validate"](r,P),r)
        b=copy.deepcopy(r);b["helperScope"]["restrictedHelperAuthorized"]=True
        with self.assertRaisesRegex(ValueError,"helper and setup"):M["validate"](seal(b),P)
        b=copy.deepcopy(r);next(x for x in b["modules"] if x["base"]=="python")["observation"]["identitySha256"]="b"*64
        with self.assertRaisesRegex(ValueError,"comparisons do not derive"):M["validate"](seal(b),P)
        b=compare(b);self.assertFalse(b["helperScope"]["restrictedHelperStaticCoherent"]);self.assertEqual(M["validate"](b,P),b)
    def test_actual_v2_nonpass_retained_not_relabelled(self):
        raw=(HERE/"producer-evidence-history/52704752875/host-pins.json").read_bytes()
        self.assertEqual(len(raw),124720);self.assertEqual(M["sha"](raw),"18fea416a796dfeb2cd06e75416a9a20cf77af586452782f333c82ffbd4ba240")
        old=M["OBS"]["exact_json"](raw)
        self.assertEqual(old["schema"],"windows-0111-native-host-preflight-v2");self.assertEqual(old["runId"],52704752875);self.assertEqual(old["runAttempt"],1)
        self.assertEqual(old["comparison"],{"directBaselineTrustCoherent":True,"exactDirectBaselineObserved":True,"linkerMatchesPrior":True,"ownMappedPathsRecognized":True,"runtimeMatchesPrior":True,"toolchainMatchesPrior":False})
        self.assertFalse(all(old["comparison"].values()));self.assertFalse(old["nativeLoadAuthorized"])
        # Evaluate new source policy on exact historical observations in memory
        # only; the historical receipt remains v2 NONPASS, not a v3 run.
        new=M["derive_comparison"](old,P);self.assertTrue(new["toolchainStableIdentityMatchesPrior"]);self.assertFalse(new["toolchainMatchesPrior"])
        banner=M["derive_banner_observation"](old,P);self.assertEqual([n for n,v in banner["tools"].items() if v["changed"]],["cl.exe"])
        self.assertEqual(banner["tools"]["cl.exe"]["observedSha256"],"dc29162569fba022b876cbb6c912e58da4ea291b8e76c957e0d174f88d4fa796")
        self.assertTrue(banner["reviewRequired"]);scope=M["derive_helper_scope"](old);self.assertTrue(scope["restrictedHelperStaticCoherent"]);self.assertFalse(scope["restrictedHelperAuthorized"])
        for n in ("cargoActual","cargoProxy","rustc"):
            self.assertEqual(old["tools"][n]["signature"]["winVerifyTrustStatus"],0x800B0100);self.assertFalse(old["tools"][n]["restrictedAccess"]["readOnlyCandidate"])
        self.assertEqual(M["canonical"](old),raw)
if __name__=="__main__":unittest.main()
