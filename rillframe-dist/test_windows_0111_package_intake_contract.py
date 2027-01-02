"""Synthetic metadata-only contract tests. No actual DLL or workflow."""
import copy
import unittest
from windows_0111_package_intake_contract import (
    inspect_intake, SAME_JOB, LATER, PRODUCT, TARGET, DIGEST_FIELDS
)
def h(n):return f"{n:064x}"
def g(n):return f"{n:040x}"
def f(n):return {"bytes":n+1,"sha256":h(n)}
def fixture():
    i={"sourceCommit":g(1),"sourceTree":g(2),"recipeCommit":g(3),"recipeTree":g(4),
       "runId":1,"attempt":1,"jobId":2,"target":TARGET,"lockSha256":h(5),
       "toolchainSha256":h(6),"featuresSha256":h(7),"profileSha256":h(8),
       "linkFlagsSha256":h(9),"dllSha256":h(10),"cliSha256":h(11)}
    m={"schema":1,"product":PRODUCT,"identity":copy.deepcopy(i),
       "rawCandidate":{"artifactId":20,"files":{"engineDll":f(10),"sameSourceCli":f(11)}},
       "sameJob":{role:{"artifact":name,"artifactId":30+n,"identity":copy.deepcopy(i),
         "files":{x:f(40+n*10+j) for j,x in enumerate(files)}} for n,(role,(name,files))in enumerate(SAME_JOB.items())},
       "later":{role:{"identity":copy.deepcopy(i),"proofRecipeCommit":g(100+n),
          "proofRunId":100+n,"receipt":f(100+n)}for n,role in enumerate(sorted(LATER))},
       "inputs":{key:h(200+n)for n,key in enumerate(sorted(DIGEST_FIELDS))}}
    return m,i

class Contract(unittest.TestCase):
    def check_denied(self,m,i):
        x=inspect_intake(m,i);self.assertEqual(x.state,"DENIED");self.assertFalse(x.production_authority)
        self.assertFalse(x.may_package or x.may_release or x.may_update_consumer)
    def test_matching_synthetic_still_no_authority(self):
        m,i=fixture();x=inspect_intake(m,i)
        self.assertEqual(x.state,"SHAPE_VALID_NOT_ADMITTED")
        self.assertFalse(x.production_authority or x.may_package or x.may_release or x.may_update_consumer)
    def test_expected_identity_missing_or_bool(self):
        m,i=fixture();self.check_denied(m,None);i["attempt"]=True;self.check_denied(m,i)
    def test_raw_absent_metadata_only(self):
        m,i=fixture();del m["rawCandidate"];self.check_denied(m,i)
    def test_old_or_different_subject(self):
        for key,value in (("sourceCommit",g(9)),("recipeTree",g(8)),("lockSha256",h(999)),
                         ("featuresSha256",h(999)),("runId",2),("jobId",3),("attempt",2)):
            m,i=fixture();m["identity"][key]=value;self.check_denied(m,i)
    def test_cross_job_or_candidate_receipt(self):
        m,i=fixture();m["sameJob"]["foreign_native"]["identity"]["jobId"]=7;self.check_denied(m,i)
        m,i=fixture();m["sameJob"]["source_native"]["identity"]["dllSha256"]=h(99);self.check_denied(m,i)
    def test_missing_foreign_or_substituted_artifact(self):
        m,i=fixture();del m["sameJob"]["foreign_native"]["files"]["test-desktop-host-r3.json"];self.check_denied(m,i)
        m,i=fixture();m["sameJob"]["source_native"]["artifact"]="nsh-windows-0111-standard-native-plan-only";self.check_denied(m,i)
    def test_source_first_optional_metadata_not_listing(self):
        m,i=fixture();m["sameJob"]["source_first"]["files"]["source-first-git-core-observation.json"]=f(999)
        self.assertEqual(inspect_intake(m,i).state,"SHAPE_VALID_NOT_ADMITTED")
        m["sameJob"]["source_first"]["files"]["source-ordinary-listing-only.json"]=f(999);self.check_denied(m,i)
    def test_duplicate_artifact_id(self):
        m,i=fixture();m["sameJob"]["producer"]["artifactId"]=m["rawCandidate"]["artifactId"];self.check_denied(m,i)
    def test_raw_hash_mismatch_or_alias(self):
        m,i=fixture();m["rawCandidate"]["files"]["engineDll"]["sha256"]=h(11);self.check_denied(m,i)
    def test_rights_or_relink_missing_or_foreign_subject(self):
        m,i=fixture();del m["later"]["clean_relink"];self.check_denied(m,i)
        m,i=fixture();m["later"]["notices_rights"]["identity"]["dllSha256"]=h(999);self.check_denied(m,i)
    def test_fake_pass_or_release_flag_never_accepted(self):
        m,i=fixture();m["may_release"]=True;self.check_denied(m,i)
        m,i=fixture();m["sameJob"]["producer"]["status"]="PASS";self.check_denied(m,i)
    def test_unknown_or_malformed_digest_and_sizes(self):
        m,i=fixture();m["inputs"]["bomSha256"]="unknown";self.check_denied(m,i)
        m,i=fixture();m["rawCandidate"]["files"]["engineDll"]["bytes"]=True;self.check_denied(m,i)
if __name__=="__main__":unittest.main()
