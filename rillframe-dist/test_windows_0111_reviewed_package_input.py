"""Pure synthetic tests of immutable review binding, never actual approval."""
import copy,tempfile,unittest
from pathlib import Path
from windows_0111_reviewed_package_input import *
from windows_0111_package_adapter import render_package,ARCHIVE,RECEIPT,DLL,CLI
from test_windows_0111_retained_package_job import fake_official

def reviewed_fixture():
    f,routes,archives=fake_official();d,i=f[:2]
    producer=d["sameJob"]["producer"];artifact_id=producer["artifactId"];name,raw=archives[artifact_id]
    proof={}
    # The same original producer metadata artifact can supply separately
    # reviewed receipt members, without requiring five new CI jobs.
    for role,member in zip(sorted(LATER),sorted(producer["files"])):
        rr=d["later"][role];rr.update(proofRunId=i["runId"],proofRecipeCommit=i["recipeCommit"],receipt=producer["files"][member])
        proof[role]={"status":APPROVED_STATUS,"conclusion":REVIEW_CONCLUSIONS[role],"proofRunId":i["runId"],"proofRecipeCommit":i["recipeCommit"],"attempt":1,
            "workflowId":470318517,"workflowPath":".github/workflows/rillframe-windows-desktop-release-r2.yml",
            "branch":"dot/windows-0111-notice-candidate-intake","jobId":i["jobId"],"jobName":"observe-windows-0111-producer",
            "requiredSteps":["Observe locked graph, same-source CLI and Windows DLL/ABI evidence"],"artifactId":artifact_id,
            "artifactName":name,"outer":declaration_entry(raw),"files":producer["files"],"receiptMember":member}
    record={"schema":1,"scope":"WINDOWS_0111_EXACT_RETAINED_PACKAGE_REVIEW","declaration":d,"identity":i,"laterProofSources":proof}
    return f,routes,archives,record
def parsed(record):
    raw=canonical(record);return reviewed_record(raw,sha(raw),sha(raw))
def interfaces(routes,archives):
    return lambda route:routes[route],lambda aid,size,digest:archives[aid][1]
def materials(root,f):
    base=root/"rillframe-dist"/MATERIALS_NAME;base.mkdir(parents=True)
    for filename,data in zip(("policy.json","bom.json","source-closure.json"),f[5:8]):
        (base/filename).write_bytes(data)
    for name,data in f[8].items():
        path=root/ROOT_LICENSE if name==ROOT_LICENSE else base/"static"/name
        path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data)
class Tests(unittest.TestCase):
    def test_review_record_requires_actual_code_pin_and_exact_five_roles(self):
        _,_,_,record=reviewed_fixture();raw=canonical(record);pin=sha(raw)
        self.assertEqual(reviewed_record(raw,pin,pin),record)
        for supplied,approved in ((pin,None),("0"*64,pin),(pin,"1"*64)):
            with self.assertRaises(ValueError):reviewed_record(raw,supplied,approved)
        for role in sorted(LATER):
            wrong=copy.deepcopy(record);del wrong["laterProofSources"][role]
            with self.assertRaisesRegex(ValueError,"all five"):parsed(wrong)
    def test_all_actual_reviewed_receipt_roles_reuse_original_artifact(self):
        f,routes,archives,record=reviewed_fixture();record=parsed(record)
        get,download=interfaces(routes,archives)
        receipts=later_receipts(record,get=get,download=download)
        self.assertEqual(set(receipts),LATER)
        for role,raw in receipts.items():
            self.assertEqual(declaration_entry(raw),record["declaration"]["later"][role]["receipt"])
    def test_rebound_wrong_receipt_source_and_nonpass_rejected(self):
        f,routes,archives,record=reviewed_fixture();role=sorted(LATER)[0]
        for key,value in (("status","PASS"),("conclusion","PASS"),("receiptMember","missing.json"),("proofRunId",True)):
            bad=copy.deepcopy(record);bad["laterProofSources"][role][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):parsed(bad)
        get,download=interfaces(routes,archives)
        for key,value in (("conclusion","failure"),("run_attempt",2)):
            bad=copy.deepcopy(routes);run=record["laterProofSources"][role]["proofRunId"];bad[f"actions/runs/{run}"][key]=value
            g,d=interfaces(bad,archives)
            with self.subTest(key=key),self.assertRaises(ValueError):later_receipts(parsed(record),get=g,download=d)
        bad=copy.deepcopy(routes);aid=record["laterProofSources"][role]["artifactId"];bad[f"actions/artifacts/{aid}"]["digest"]="sha256:"+"0"*64
        g,d=interfaces(bad,archives)
        with self.assertRaises(ValueError):later_receipts(parsed(record),get=g,download=d)
    def test_exact_callback_and_opaque_approval_without_duplicate_download(self):
        f,routes,archives,record=reviewed_fixture();get,download=interfaces(routes,archives)
        called=[]
        def counted(aid,size,digest):
            called.append(aid);return download(aid,size,digest)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();materials(root,f)
            pinned=parsed(record)
            inputs=verified_review_inputs(pinned,get=get,download=counted,root=root)
            self.assertEqual(len(called),len(set(called)));self.assertEqual(len(called),6)
            # Synthetic fixture proves integration, NOT actual approval.
            parts=render_package(*inputs[:-1],verify_official_review=inputs[-1])
            self.assertIn(ARCHIVE,parts);self.assertIn(RECEIPT,parts)
            callback=inputs[-1]
            with self.assertRaises(ValueError):callback(b"wrong")
            # Rebind a wrong callback subject after verification; cannot reuse
            # the earlier approved original callback with an altered receipt.
            with self.assertRaises(ValueError):callback(canonical(inputs[0]),canonical(inputs[1]),b"wrong",(),(),b"x",b"y",b"z",())
            (root/"rillframe-dist"/MATERIALS_NAME/"source-closure.json").write_bytes(b"wrong")
            with self.assertRaises(ValueError):reviewed_materials(pinned,root)

if __name__=="__main__":unittest.main()
