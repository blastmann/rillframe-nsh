"""Pure product-v2 sidecar consumer tests, no native/build/authority."""
import copy,json,pathlib,runpy,unittest
from unittest.mock import patch
HERE=pathlib.Path(__file__).resolve().parent
M=runpy.run_path(str(HERE/"windows-0111-product-replay-validation.py"));S=runpy.run_path(str(HERE/"windows-0111-product-fullpath-seam.py"));R=runpy.run_path(str(HERE/"windows-0111-product-root-route.py"));V=runpy.run_path(str(HERE/"windows-0111-v6-validation.py"));T=runpy.run_path(str(HERE/"test-product-root-route.py"));sha=M["sha"];meta=M["raw_meta"]

def fixture():
    (_,raw),_,_,_,_=T["Route"]().synthetic("PASS");side=json.loads(raw);linker=side["tinyWitness"]["linker"]
    for key,claim,tag in (("firstMembers","firstManagedClaim","1"),("secondMembers","secondManagedClaim","2")):
        side[key]=[{"identitySha256":side[claim]["rootIdentitySha256"],"role":"ROOT","imageSha256":linker["sha256"],"size":linker["bytes"],"signatureSha256":"0"*64,"exitCode":0,"newObserved":True},{"identitySha256":tag*64,"role":"TOOLSET_SIBLING","imageSha256":"3"*64,"size":1,"signatureSha256":"4"*64,"exitCode":0,"newObserved":True}]
    identity={"recipeHead":"e"*40,"recipeTree":"f"*40,"runId":42,"runAttempt":1};source={"schema":2,"status":"ACTUAL_SOURCE_COMPILE_ONLY_REVIEW_REQUIRED"};source_raw=M["body"](source)+b"\n";graph={"sourceRevision":identity["recipeHead"],"sourceTree":identity["recipeTree"],"cargoLockSha256":"a"*64};graph_raw=M["body"](graph)+b"\n";layout=b"synthetic layout";step_raw=M["body"]({"receiptSha256":sha(layout)})+b"\n"
    side["sourceFirst"]={"receiptSha256":sha(source_raw),"graphSha256":sha(graph_raw),"layoutReceiptSha256":sha(layout),"layoutStepSha256":sha(step_raw),**identity}
    resp=[{"pathSha256":"5"*64,"identitySha256":"6"*64,**meta(b"rsp1")},{"pathSha256":"7"*64,"identitySha256":"8"*64,**meta(b"rsp2")}];side["firstArgumentBinding"]["responseRows"]=resp
    direct={"schema":"windows-0111-direct-root-link-product-v2","arguments":{"argumentCount":4,"argumentEncoding":"ordered-json-string-list-v1","argumentSha256":side["firstArgumentBinding"]["argvSha256"],"responseFiles":[{"tokenizationRecognized":True,"bytes":r["bytes"],"sha256":r["sha256"]} for r in resp],"directArchiveInputs":[{"ordinal":1,"basename":"foo.rlib","bytes":8,"sha256":sha(b"foo")}],"unresolvedArchiveArguments":0,"unresolvedArchiveArgumentRows":[],"unparsedResponseFiles":0,"archiveListComplete":False,"librarySearchResolved":False},"expandedArgumentSha256":side["firstArgumentBinding"]["expandedSha256"],"linkerExecutable":{"bytes":linker["bytes"],"sha256":linker["sha256"]},"linkExitCode":0,"linkerDiagnostic":side["firstManagedClaim"]["stdout"],"rootDll":side["firstDll"],"map":side["firstMap"],"rawArgumentsIncluded":False,"rawResponseIncluded":False,"rawNativeDiagnosticsIncluded":False,"completeProvenanceVerified":False,"nativeLoadAuthorized":False,"proxyExecutable":meta(b"proxy"),"compilerExecutable":meta(b"compiler"),"compilerVersion":"rustc 1.99.1 (58cf8f9c3 2026-10-13)","verboseProjection":{"rawSha256":side["firstManagedClaim"]["stdout"]["sha256"],"searchingRows":0,"loadedRows":0,"unparsedLoadedRows":0,"loadedRowHashes":[],"fh4AdjacentCausalCandidates":0,"completeLinkedClosureVerified":False},"mapProjection":{"publicSectionObserved":True,"staticSectionObserved":False,"addressRows":1,"unparsedAddressRows":0,"rowsWithoutArchiveOrigin":1,"archiveOriginNameHashes":[],"completeLinkedClosureVerified":False}}
    receipt={"directRootLink":direct,"toolchainPreflight":{"tools":{"link.exe":{"size":linker["bytes"],"sha256":linker["sha256"],"version":linker["version"]}}},"dll":{"size":side["firstDll"]["bytes"],"sha256":side["firstDll"]["sha256"]},"recipeHeadSha":identity["recipeHead"],"recipeTree":identity["recipeTree"],"runId":42,"runAttempt":1,"cargoReviewSha256":sha(graph_raw)}
    def verify_graph(b,expected):assert b==graph_raw and expected["cargoReviewSha256"]==sha(b)
    def source_check(row,binding):assert row==source and binding["currentSameRun"]["exactGraphSha256"]==sha(graph_raw)
    D={"O":{"MAX_JSON":4<<20,"exact_json":json.loads},"M":{"SOURCE":"b"*40,"TREE":"c"*40,"LOCK":graph["cargoLockSha256"],"verify_graph":verify_graph},"validate_source_first_receipt":source_check}
    return receipt,side,source_raw,graph_raw,layout,step_raw,D

def project(x,*,reseal=True):
    receipt,side,source,graph,layout,step,D=x;raw=M["body"](side)+b"\n"
    if reseal:receipt["directRootLink"]["productReplay"]=meta(raw)
    return M["project"](receipt,raw,source,graph,layout,step,V,S,D,R)
class Consumer(unittest.TestCase):
 def test_dormant_before_input(self):
    P=runpy.run_path(str(HERE/"test-product-evidence-transport.py"))
    P["assert_product_replay_admission"](self,M,P["exact_source_variant_for_product_tests"]())
    with patch.dict(M["admit"].__globals__,{"PRODUCT_REVIEW_POLICY_SHA256":None}),self.assertRaisesRegex(ValueError,"PRODUCT_REVIEW_DORMANT"):M["verify"](*([None]*6))
 def test_positive_structural_only_and_legacy_rejected(self):
    x=fixture();result=project(x);self.assertEqual(result["scope"],"PRODUCT_REPLAY_STRUCTURAL_REVIEW_REQUIRED");self.assertTrue(result["originalArgumentDigestMatched"]);self.assertFalse(result["rawArgumentsRecomputed"]);self.assertTrue(all(result[k] is False for k in M["NEGATIVE"]))
    with self.assertRaises(ValueError):V["validate_direct_projection"](x[0]["directRootLink"],x[0]["toolchainPreflight"],x[0]["dll"])
    legacy=copy.deepcopy(x[0]["directRootLink"]);legacy.pop("productReplay");legacy["schema"]="windows-0111-direct-root-link-v1"
    V["validate_direct_projection"](legacy,x[0]["toolchainPreflight"],x[0]["dll"]) # synthetic legacy grammar only
    with self.assertRaises(ValueError):V["validate_product_direct_projection"](legacy,x[0]["toolchainPreflight"],x[0]["dll"])
 def test_digest_original_order_job_source_negatives(self):
    x=fixture();project(x);x[1]["secondMap"]["sha256"]="0"*64
    with self.assertRaisesRegex(ValueError,"sidecar digest"):project(x,reseal=False)
    for mutate in (lambda r,s:s["firstArgumentBinding"].update(argvSha256="0"*64),lambda r,s:s["firstArgumentBinding"]["responseRows"].reverse(),lambda r,s:s["secondManagedClaim"].update(rootIdentitySha256=s["firstManagedClaim"]["rootIdentitySha256"]),lambda r,s:s["secondManagedClaim"].update(executionContextSha256="0"*64),lambda r,s:s["secondManagedClaim"].update(controlledAuxiliaryDrain=True),lambda r,s:s["firstMembers"][0].update(exitCode=2),lambda r,s:s["sourceFirst"].update(receiptSha256="0"*64),lambda r,s:s["inputRows"][0].update(sourceEvidenceSha256="0"*64),lambda r,s:s.update(rightsApproved=True),lambda r,s:r["dll"].update(sha256="0"*64)):
        x=fixture();mutate(x[0],x[1]);
        with self.assertRaises(ValueError):project(x)
 def test_product_pre_signal_and_dormant_material(self):
    # Hosted gate already invokes this suite; exercise the same route tests.
    T["Route"]().test_pre_signal_product_output_projection_failclosed()
    T["Route"]().test_proposed_control_material_is_exact_but_live_gates_parked()
 def test_controlled_two_root_receipts_distinct_from_natural(self):
    ctl=M["controlled_leaf"]();pins=ctl["actual_basis"]()
    def controlled(x,tag,offset):
        side=x[1];claim=side[tag+"ManagedClaim"];role_rows=[]
        for i,(role,name) in enumerate(ctl["ROLES"].items()):
            pin=pins[name];identity=(claim["rootIdentitySha256"] if role=="ROOT" else format(offset+i,"x")*64)
            role_rows.append({"role":role,"identitySha256":identity,"imageSha256":pin["sha256"],"signatureSha256":pin["signatureSha256"],"size":pin["bytes"],"exitCode":ctl["EXIT"] if role=="TOOLSET_SIBLING" else 0,"newObserved":True})
        aux=next(m for m in role_rows if m["role"]=="TOOLSET_SIBLING")
        out={k:copy.deepcopy(side[tag+suffix]) for k,suffix in (("dll","Dll"),("map","Map"),("rsp","Rsp"))}
        proof={"identitySha256":aux["identitySha256"],"signalExitCode":ctl["EXIT"],"preJobTotal":3,"preJobActive":1,"postJobTotal":3,"postJobActive":0,"terminationHandleRebound":True,"exitEventObserved":True,"zeroObserved":True,"preOutput":out,"postOutput":copy.deepcopy(out)}
        claim.update(jobTotal=3,naturalDrain=False,forcedTermination=True,controlledAuxiliaryDrain=True,controlledAuxiliaryProof=proof,productControlledBasisSha256=ctl["RECEIPT_SHA"]);side[tag+"Members"]=role_rows
    def prepared():
        x=fixture();controlled(x,"first",3);controlled(x,"second",6);return x
    x=prepared();result=project(x);self.assertTrue(all(result[k] is False for k in M["NEGATIVE"]))
    # A natural same-job second output is distinct and independently pinned.
    x=prepared();side=x[1];claim=side["secondManagedClaim"];claim.pop("controlledAuxiliaryProof");claim.update(naturalDrain=True,forcedTermination=False,controlledAuxiliaryDrain=False)
    for m in side["secondMembers"]:m["exitCode"]=0
    project(x)
    for mutation in (
        lambda s:s["firstManagedClaim"].update(naturalDrain=True),
        lambda s:s["firstManagedClaim"].pop("productControlledBasisSha256"),
        lambda s:s["firstManagedClaim"]["controlledAuxiliaryProof"].update(zeroObserved=False),
        lambda s:s["firstManagedClaim"]["controlledAuxiliaryProof"]["postOutput"]["rsp"].update(sha256="0"*64),
        lambda s:s["firstManagedClaim"]["controlledAuxiliaryProof"].update(identitySha256=s["firstManagedClaim"]["rootIdentitySha256"]),
        lambda s:s["firstMembers"][1].update(signatureSha256="0"*64),
        lambda s:s["firstMembers"][2].update(exitCode=ctl["EXIT"]),
        lambda s:s["firstMembers"].append(copy.deepcopy(s["firstMembers"][0])),
        lambda s:s["firstRsp"].update(sha256="0"*64),
        lambda s:s.update(cleanRelinkVerified=True),
    ):
        x=prepared();mutation(x[1])
        with self.assertRaises(ValueError):project(x)
if __name__=="__main__":unittest.main()
