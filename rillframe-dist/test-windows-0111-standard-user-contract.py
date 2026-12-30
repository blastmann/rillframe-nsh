import copy,hashlib,runpy,unittest
from pathlib import Path
from unittest.mock import patch
M=runpy.run_path(str(Path(__file__).with_name("windows-0111-standard-user-contract.py")))
H=lambda x:hashlib.sha256(x.encode()).hexdigest()
class Contract(unittest.TestCase):
    def setUp(self):
        self.scope={"recipeHead":"d"*40,"recipeTree":"e"*40,"runId":123,"nonce":"1"*32,"policySha256":"f"*64}
        token={"userSidSha256":H("user"),"logonSidSha256":H("logon"),"sessionId":2,"tokenType":1,"integrityRid":0x2000,"elevationType":1,"elevated":False,"administratorsPresent":False,"administratorsEnabled":False,"administratorsDenyOnly":False,"builtinUsersEnabled":True,"restrictingSidCount":0,"privilegeRowsSha256":hashlib.sha256(M["canonical"](M["PRIVILEGE_ROWS"])).hexdigest(),"privilegePolicyVerified":True}
        self.row={"schema":2,"status":"STANDARD_USER_PREFLIGHT_PENDING_EXTERNAL_CALLER",**self.scope,"restrictedBaseline":{"status":"NOT_PASS","runId":M["RESTRICTED_RUN"],"jobId":M["RESTRICTED_JOB"],"artifactId":M["RESTRICTED_ARTIFACT"],"receiptSha256":M["RESTRICTED_RECEIPT"]},"account":{"newAccount":True,"createdByOwner":True,"userSidSha256":H("user"),"localAccount":True,"nonexistingBefore":True,"builtinUsersOnly":True,"credentialRedacted":True},"token":token,"actualChildToken":copy.deepcopy(token),"ownedUI":{"stationIdentitySha256":H("st"),"desktopIdentitySha256":H("desk"),"stationDescriptorSha256":H("sdesc"),"desktopDescriptorSha256":H("ddesc"),"childStationIdentitySha256":H("st"),"childDesktopIdentitySha256":H("desk"),"ownedNonceMatched":True,"noninteractive":True,"explicitDesktop":True,"originalUnchanged":True},"job":{"rootIdentitySha256":H("root"),"executableSha256":H("exe"),"assignedBeforeResume":True,"rootExit":0,"totalProcesses":1,"activeProcesses":0,"naturalDrain":True,"timeout":False,"forcedTermination":False,"stdoutEof":True,"stderrEof":True},"outputs":{"stdoutSize":len(b"STANDARD_USER_PREFLIGHT_CHILD\n"),"stdoutSha256":H("STANDARD_USER_PREFLIGHT_CHILD\n"),"stderrSize":0,"stderrSha256":H("")},"cleanup":dict.fromkeys("accountDeletedExactSid accountAbsent profileOwned profileRemoved stageOwned stageRemoved stationClosed desktopClosed originalStationRestored originalDesktopRestored allHandlesClosed".split(),True),**dict.fromkeys("externalCallerVerified cargoInvoked candidateLoaded nativeLoadAuthorized releaseAuthorized retentionAuthorized".split(),False)}
        u=self.row["ownedUI"]
        proof={"marker":"STANDARD_USER_PREFLIGHT_CHILD","nonce":self.scope["nonce"],"token":copy.deepcopy(token),"stationIdentitySha256":u["stationIdentitySha256"],"desktopIdentitySha256":u["desktopIdentitySha256"],"stationDescriptorSha256":u["stationDescriptorSha256"],"desktopDescriptorSha256":u["desktopDescriptorSha256"],"profileIdentitySha256":H("profile"),"profileEnvironmentMatched":True}
        r=runpy.run_path(str(Path(__file__).with_name("windows-0111-standard-user-runtime.py")))
        stdlib=[{"relative":name,"sha256":H(name),"size":100} for name in sorted(r["REQUIRED_STARTUP"],key=str.casefold)]
        modules=r["historical_module_pins"]();manifest={"schema":2,"stdlib":stdlib,"modules":modules,"sources":[{"relative":n,"sha256":hashlib.sha256((Path(__file__).parent/n).read_bytes()).hexdigest(),"size":(Path(__file__).parent/n).stat().st_size} for n in r["source_inventory_names"]()],"provenance":"CURRENT_HOST_OWNED_READONLY_COPY_ONLY"}
        ix=[i for i,row in enumerate(modules) if row["base"]=="python" and row["relative"] in ("python.exe","python312.dll")]
        proof.update(sourceMaterialSha256=hashlib.sha256(M["canonical"](manifest["sources"])).hexdigest(),runtimeManifestSha256=hashlib.sha256(M["canonical"](manifest)).hexdigest(),stdlibSubset={"indexes":list(range(len(stdlib))),"count":len(stdlib),"sha256":hashlib.sha256(M["canonical"](stdlib)).hexdigest()},moduleSubset={"indexes":ix,"count":len(ix),"sha256":hashlib.sha256(M["canonical"]([modules[i] for i in ix])).hexdigest()})
        empty_group=lambda flag:{"flags":flag,"netStatus":0,"entriesRead":0,"totalEntries":0,"bufferPresent":False,"bufferSizeStatus":None,"bufferBytes":None,"groups":[],"freed":True}
        empty={"schema":1,"direct":empty_group(0),"includingIndirect":empty_group(1),"usersAliasLookup":{"stage":"complete","win32Error":None,"sidUse":4,"matched":False}}
        sole=copy.deepcopy(empty)
        for k in ("direct","includingIndirect"):
            sole[k].update(entriesRead=1,totalEntries=1,bufferPresent=True,bufferSizeStatus=0,bufferBytes=100,groups=[{"sidClass":"BUILTIN_USERS","sidUse":4,"lookupErrorCodes":[]}])
        sole["usersAliasLookup"]["matched"]=True
        self.row["membershipProvisioning"]={"schema":1,"scope":"FRESH_OWNED_ACCOUNT_EXACT_BUILTIN_USERS_ADD_REMOVE","initial":empty,"addStatus":0,"post":sole,"removeStatus":0,"afterRemoval":empty,"accountDeletedAbsent":True}
        self.row["runtimeManifest"]=manifest
        self.row["childProof"]=proof;self.row["profileIdentitySha256"]=H("profile")
        self.row["outputs"]["stdoutSize"]=len(M["canonical"](proof));self.row["outputs"]["stdoutSha256"]=hashlib.sha256(M["canonical"](proof)).hexdigest()
    def reject(self,path,value):
        row=copy.deepcopy(self.row);ref=row
        for k in path[:-1]:ref=ref[k]
        ref[path[-1]]=value
        with self.assertRaises(ValueError):M["validate_preflight"](row,self.scope)
    def test_pending_shape_only(self):self.assertEqual(self.row,M["validate_preflight"](self.row,self.scope))
    def test_actual_child_admin_rejected(self):
        for name,value in (("administratorsPresent",True),("administratorsEnabled",True),("administratorsDenyOnly",True),("elevated",True),("integrityRid",0x3000),("elevationType",2),("restrictingSidCount",1),("privilegePolicyVerified",False),("sessionId",3),("logonSidSha256",H("other"))):
            with self.subTest(name=name):self.reject(("actualChildToken",name),value)
    def test_staged_source_proof_binds_inventory(self):
        self.reject(("childProof","sourceMaterialSha256"),H("wrong"))
        self.reject(("runtimeManifest","sources"),self.row["runtimeManifest"]["sources"][:-1])
    def test_history_cannot_be_relabeled(self):self.reject(("restrictedBaseline","status"),"PASS")
    def test_authority_rejected(self):
        for k in ("externalCallerVerified","cargoInvoked","candidateLoaded","nativeLoadAuthorized","releaseAuthorized","retentionAuthorized"):self.reject((k,),True)
    def test_identity_and_cleanup(self):
        for p,v in [(("account","newAccount"),False),(("account","credentialRedacted"),False),(("ownedUI","childStationIdentitySha256"),H("wrong")),(("ownedUI","originalUnchanged"),False),(("cleanup","accountAbsent"),False),(("cleanup","profileRemoved"),False),(("cleanup","allHandlesClosed"),False),(("job","naturalDrain"),False),(("job","forcedTermination"),True),(("job","totalProcesses"),2),(("job","activeProcesses"),1),(("job","rootExit"),False),(("outputs","stderrSize"),1),(("outputs","stdoutSha256"),H("wrong"))]:self.reject(p,v)
    def test_provisioned_membership_requires_exact_add_remove(self):
        for k,v in (("addStatus",5),("removeStatus",5),("accountDeletedAbsent",False),("post",None),("afterRemoval",None)):
            self.reject(("membershipProvisioning",k),v)
    def test_exact_hosted_policy_pure_and_native_still_blocked(self):
        e={"RF_STANDARD_USER_PREFLIGHT_0111":"true","RF_NATIVE_HOST_0111":"false","RF_NATIVE_0111":"false","RF_NATIVE_BASELINE_0111":"false","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":M["REPO"],"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_REF":M["REF"],"GITHUB_WORKFLOW_REF":M["WORKFLOW"],"RF_EXPECTED_RECIPE_SHA":self.scope["recipeHead"],"GITHUB_SHA":self.scope["recipeHead"],"RF_EXPECTED_RECIPE_TREE":self.scope["recipeTree"],"GITHUB_RUN_ID":"123"}
        M["require_context"](e)
        policy=M["require_preflight_admission"](e)
        self.assertEqual(policy["scope"],"windows-0111-hosted-standard-user-harmless-preflight-only")
        self.assertFalse(policy["cargoAuthorized"]);self.assertFalse(policy["nativeLoadAuthorized"])
        with self.assertRaisesRegex(ValueError,"BACKEND_NOT_ADMITTED"):M["require_native_admission"](e)
        for k,v in (("RF_NATIVE_BASELINE_0111","true"),("RF_NATIVE_0111","true"),("RUNNER_ENVIRONMENT","self-hosted"),("GITHUB_RUN_ATTEMPT","2")):
            with self.assertRaises(ValueError):M["require_context"](dict(e,**{k:v}))
if __name__=="__main__":unittest.main()
