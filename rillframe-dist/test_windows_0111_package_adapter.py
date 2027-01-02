"""Synthetic package renderer tests. No actual official proof or distribution."""
import copy,io,json,unittest,zipfile
from pathlib import Path
from windows_0111_package_adapter import *
from test_windows_0111_package_intake_contract import fixture
def fixture_bytes():
    d,i=fixture();cli=b"synthetic CLI";dll=b"synthetic DLL"
    i["cliSha256"]=sha(cli);i["dllSha256"]=sha(dll);d["identity"]=copy.deepcopy(i)
    d["rawCandidate"]["files"]={"engineDll":declaration_entry(dll),"sameSourceCli":declaration_entry(cli)}
    same={};later={};members={"nsh.exe":cli,"nsh_platform_windows.dll":dll}
    for role,(_,names) in SAME_JOB.items():
        same[role]={n:canonical({"synthetic":role+"/"+n}) for n in names}
        d["sameJob"][role]["identity"]=copy.deepcopy(i)
        d["sameJob"][role]["files"]={n:declaration_entry(v) for n,v in same[role].items()}
        for n,v in same[role].items():members[TRANSPORT_MAP[role,n]]=v
    for role in LATER:
        later[role]=canonical({"synthetic":role})
        d["later"][role]["identity"]=copy.deepcopy(i);d["later"][role]["receipt"]=declaration_entry(later[role])
    members[RAW_MANIFEST]=canonical({"schema":1,"status":"CANDIDATE_TRANSPORT_PENDING_EXTERNAL_CALLER",
        "recipe":{"recipeHead":i["recipeCommit"],"recipeTree":i["recipeTree"],"runId":i["runId"]},
        "source":i["sourceCommit"],"sourceTree":i["sourceTree"],"lockSha256":i["lockSha256"],
        "files":{k:declaration_entry(v) for k,v in members.items()},**dict.fromkeys(FALSE_FIELDS,False)})
    transport=io.BytesIO()
    with zipfile.ZipFile(transport,"w",compression=zipfile.ZIP_STORED,allowZip64=False) as z:
        for name,raw in sorted(members.items()):
            x=zipfile.ZipInfo(name,(1980,1,1,0,0,0));x.create_system=3;x.external_attr=0o100644<<16;z.writestr(x,raw)
    raw=transport.getvalue()
    notice="licenses/native-components/SYNTHETIC.txt";static={n:("synthetic "+n).encode() for n in HEADERS|{notice}}
    static[ROOT_LICENSE]=(Path(__file__).resolve().parent.parent/ROOT_LICENSE).read_bytes()
    bom=json_bytes({"schemaVersion":2,"sourceRevision":i["sourceCommit"],"sourceTree":i["sourceTree"],
                    "target":i["target"],"packages":{"synthetic package":[notice]},"nativeNotices":[notice]})
    policy=json_bytes({"schemaVersion":2,"sourceRevision":i["sourceCommit"],"sourceTree":i["sourceTree"],
            "target":i["target"],"lockSha256":i["lockSha256"],"featuresSha256":i["featuresSha256"],"bomSha256":sha(bom),
            "staticMembers":{n:sha(v) for n,v in static.items()}})
    closure=canonical({"synthetic":"closure"});d["inputs"]={"rawTransportSha256":sha(raw),"policySha256":sha(policy),"bomSha256":sha(bom),"sourceClosureSha256":sha(closure)}
    return [d,i,raw,same,later,policy,bom,closure,static]
def rebind_transport(f, change):
    with zipfile.ZipFile(io.BytesIO(f[2])) as src:
        members={name:src.read(name) for name in src.namelist()}
    manifest=json.loads(members.pop(RAW_MANIFEST));change(members,manifest)
    members[RAW_MANIFEST]=canonical(manifest);transport=io.BytesIO()
    with zipfile.ZipFile(transport,"w",compression=zipfile.ZIP_STORED,allowZip64=False) as z:
        for name,raw in sorted(members.items()):
            x=zipfile.ZipInfo(name,(1980,1,1,0,0,0));x.create_system=3;x.external_attr=0o100644<<16;z.writestr(x,raw)
    f[2]=transport.getvalue();f[0]["inputs"]["rawTransportSha256"]=sha(f[2])

def accepted_for_synthetic_test_only(*args):
    assert len(args)==9
    return None
class PackageAdapter(unittest.TestCase):
    def test_exact_synthetic_render_keeps_original_bin_and_no_authority(self):
        f=fixture_bytes();a=render_package(*f,verify_official_review=accepted_for_synthetic_test_only)
        self.assertEqual(a,render_package(*f,verify_official_review=accepted_for_synthetic_test_only))
        self.assertEqual(set(a),{ARCHIVE,ARCHIVE+".sha256",BOM,RECEIPT})
        with zipfile.ZipFile(io.BytesIO(a[ARCHIVE])) as z:
            self.assertEqual(z.read(DLL),b"synthetic DLL");self.assertEqual(z.read(CLI),b"synthetic CLI")
            self.assertEqual(set(z.namelist()),set(f[-1])|{DLL,CLI,BOM,"provenance.json"})
            self.assertFalse(json.loads(z.read("provenance.json"))["releaseAuthorized"])
        r=json.loads(a[RECEIPT]);self.assertFalse(r["publishEligible"] or r["releaseAuthorized"] or r["consumerLockAuthorized"] or r["attestationVerified"])
        self.assertEqual(r["files"][ARCHIVE],file_entry(a[ARCHIVE]))
    def test_independent_proof_commitments_are_bound_to_both_outputs(self):
        f=fixture_bytes();base=render_package(*f,verify_official_review=accepted_for_synthetic_test_only)
        def inspect_outputs(inputs,rendered):
            d=inputs[0];expected={name:d[name] for name in ("rawCandidate","sameJob","later")}
            with zipfile.ZipFile(io.BytesIO(rendered[ARCHIVE])) as z:
                provenance=json.loads(z.read("provenance.json"));binaries={n:z.read(n) for n in (DLL,CLI)}
            receipt=json.loads(rendered[RECEIPT])
            for row in (provenance,receipt):
                self.assertEqual(row["intakeDeclarationSha256"],sha(canonical(d)))
                self.assertEqual(row["independentProofCommitments"],expected)
                self.assertIs(row["releaseAuthorized"],False)
            return provenance,receipt,binaries
        old_prov,old_receipt,old_bins=inspect_outputs(f,base)
        for role in sorted(LATER):
            with self.subTest(role=role):
                new=copy.deepcopy(f);new[4][role]=canonical({"synthetic":role,"revision":2})
                new[0]["later"][role]["receipt"]=declaration_entry(new[4][role])
                revised=render_package(*new,verify_official_review=accepted_for_synthetic_test_only)
                prov,receipt,bins=inspect_outputs(new,revised)
                self.assertNotEqual(prov,old_prov);self.assertNotEqual(receipt,old_receipt)
                self.assertNotEqual(revised[ARCHIVE],base[ARCHIVE]);self.assertEqual(bins,old_bins)
        # Same same-job evidence bytes, but distinct independently reviewed artifact identity.
        new=copy.deepcopy(f);new[0]["sameJob"]["layout"]["artifactId"]=999
        revised=render_package(*new,verify_official_review=accepted_for_synthetic_test_only)
        prov,receipt,bins=inspect_outputs(new,revised)
        self.assertNotEqual(prov,old_prov);self.assertNotEqual(receipt,old_receipt);self.assertEqual(bins,old_bins)
    def test_transport_recipe_and_size_reject_numeric_aliases(self):
        for alias in (True,1.0):
            f=fixture_bytes()
            rebind_transport(f,lambda members,manifest:manifest["recipe"].update(runId=alias))
            with self.subTest(recipe=alias),self.assertRaisesRegex(ValueError,"transport identity"):
                render_package(*f,verify_official_review=accepted_for_synthetic_test_only)
        f=fixture_bytes()
        rebind_transport(f,lambda members,manifest:manifest["files"]["nsh.exe"].update(bytes=float(len(members["nsh.exe"]))))
        with self.assertRaisesRegex(ValueError,"transport member commitments"):
            render_package(*f,verify_official_review=accepted_for_synthetic_test_only)
        # The actual one-byte member must match every declaration; only its
        # raw transport manifest byte count uses the boolean alias.
        f=fixture_bytes();role="layout";name="native-layout.json";member=TRANSPORT_MAP[role,name]
        f[3][role][name]=b"x";f[0]["sameJob"][role]["files"][name]=declaration_entry(b"x")
        def alias_size(members,manifest):
            members[member]=b"x";manifest["files"][member]={**declaration_entry(b"x"),"bytes":True}
        rebind_transport(f,alias_size)
        with self.assertRaisesRegex(ValueError,"transport member commitments"):
            render_package(*f,verify_official_review=accepted_for_synthetic_test_only)
    def test_official_verifier_required_false_and_unknown_denied(self):
        f=fixture_bytes()
        for verifier in (None,lambda *a:False,lambda *a:True,lambda *a:"PASS"):
            with self.subTest(verifier=verifier),self.assertRaises(ValueError):render_package(*f,verify_official_review=verifier)
        def denied(*a):raise ValueError("actual proof absent")
        with self.assertRaisesRegex(ValueError,"actual proof absent"):render_package(*f,verify_official_review=denied)
    def test_missing_or_changed_independent_foreign_and_rights_receipts(self):
        for index,role,key in ((3,"foreign_native","summary.json"),(3,"source_native","standard-user-source-evidence.json"),(4,"clean_relink",None),(4,"notices_rights",None)):
            f=fixture_bytes()
            if key:f[index][role][key]+=b"changed"
            else:f[index][role]+=b"changed"
            with self.assertRaises(ValueError):render_package(*f,verify_official_review=accepted_for_synthetic_test_only)
    def test_changed_raw_bytes_and_unreviewed_members_denied(self):
        f=fixture_bytes();f[2]+=b"changed"
        with self.assertRaises(ValueError):render_package(*f,verify_official_review=accepted_for_synthetic_test_only)
        f=fixture_bytes();f[-1]["bin/nsh_platform_windows.dll"]=b"replacement"
        with self.assertRaises(ValueError):render_package(*f,verify_official_review=accepted_for_synthetic_test_only)
    def test_root_license_exact_public_pin_required(self):
        f=fixture_bytes();a=render_package(*f,verify_official_review=accepted_for_synthetic_test_only)
        with zipfile.ZipFile(io.BytesIO(a[ARCHIVE])) as z:
            self.assertEqual(declaration_entry(z.read(ROOT_LICENSE)),{"bytes":ROOT_LICENSE_BYTES,"sha256":ROOT_LICENSE_SHA256})
        for missing in (True,False):
            f=fixture_bytes();policy=json.loads(f[5])
            if missing:del f[-1][ROOT_LICENSE];del policy["staticMembers"][ROOT_LICENSE]
            else:
                f[-1][ROOT_LICENSE]=b"x"*ROOT_LICENSE_BYTES
                policy["staticMembers"][ROOT_LICENSE]=sha(f[-1][ROOT_LICENSE])
            f[5]=json_bytes(policy);f[0]["inputs"]["policySha256"]=sha(f[5])
            with self.subTest(missing=missing),self.assertRaises(ValueError):render_package(*f,verify_official_review=accepted_for_synthetic_test_only)
    def test_consumer_notice_names_and_windows_aliases(self):
        # Rebind policy and BOM so rejection is genuinely the path contract.
        for names in (["licenses/a/b/c"],["licenses/_a/b"],["licenses/a/_b"],
                      ["licenses/CON.txt/b"],["licenses/a/NUL.txt"],["licenses/a/b."],
                      ["licenses/a/../b"],["licenses/"+"a"*111+"/b"],
                      ["licenses/a/"+"b"*131],["licenses/A/one","licenses/a/two"]):
            f=fixture_bytes();policy=json.loads(f[5]);bom=json.loads(f[6]);old=bom["nativeNotices"][0]
            del f[-1][old];del policy["staticMembers"][old]
            for name in names:
                f[-1][name]=b"synthetic notice";policy["staticMembers"][name]=sha(f[-1][name])
            bom["packages"]["synthetic package"]=names;bom["nativeNotices"]=names
            f[6]=json_bytes(bom);policy["bomSha256"]=sha(f[6]);f[5]=json_bytes(policy)
            f[0]["inputs"].update(policySha256=sha(f[5]),bomSha256=sha(f[6]))
            with self.subTest(names=names),self.assertRaisesRegex(ValueError,"exact notice names"):
                render_package(*f,verify_official_review=accepted_for_synthetic_test_only)
    def test_exact_policy_and_closure_bytes_required(self):
        for i in (5,6,7):
            f=fixture_bytes();f[i]+=b"changed"
            with self.assertRaises(ValueError):render_package(*f,verify_official_review=accepted_for_synthetic_test_only)
if __name__=="__main__":unittest.main()
