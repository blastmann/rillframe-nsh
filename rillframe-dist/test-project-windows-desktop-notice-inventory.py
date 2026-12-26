"""Offline projection tests; no registry, toolchain, CI or network."""
import copy
import json
from pathlib import Path
import runpy
import unittest

M = runpy.run_path(str(Path(__file__).with_name("project-windows-desktop-notice-inventory.py")))


class Inventory(unittest.TestCase):
    def setUp(self):
        h = "a"*64
        self.report = dict(sourceRevision=M["SOURCE"], sourceTree=M["TREE"], cargoLockSha256=M["LOCK"],
                           target=M["TARGET"], features=M["FEATURES"], normalCount=418,
                           normalAndBuildCount=443, claim=M["CLAIM"], supplementLockSha256=None,
                           additionalNativeEvidenceRequired=["embedded native/font and data inventories",
                               "platform/system import classification", "declared-license obligation and notice content review"],
                           packages=[])
        for i in range(443):
            row = dict(name=f"synthetic-{i}", version="1.0.0", scope="normal" if i<418 else "build-only",
                       declaredLicense="Apache-2.0", reasons=[], notices={"LICENSE-APACHE":{"sha256":h,"size":20}})
            if i<10:
                row.update(source=None, manifestSha256=h, status="workspace-source-and-notice-matched")
            else:
                row.update(source=M["REGISTRY"],sourceArchiveSha256=h,sourceArchiveVerified=True,
                           missingExpectedNoticePaths=[], status="registry-source-and-notice-candidates-matched")
                row["notices"]["LICENSE-APACHE"]["selection"]="crate-root-candidate"
            self.report["packages"].append(row)
        row=self.report["packages"][-1]
        row.update(notices={}, missingExpectedNoticePaths=["NOTICE"], status="unmatched", reasons=[M["INCOMPLETE"]])

    def run_projection(self):
        return M["projection"](json.dumps(self.report).encode())

    def test_review_inventory_no_release_claim(self):
        value=self.run_projection()
        self.assertEqual(value["registryArchiveVerifiedCount"],433)
        self.assertEqual(value["candidateNoticeCount"],442)
        self.assertEqual(value["incompleteNoticePackages"],["synthetic-442-1.0.0"])
        for field in ("linkedBomVerified","publishEligible","releaseAuthorized","noticePolicyApproved",
                      "upstreamReferenceCorpusIncluded","specificDeclarationEvidenceIncluded"):
            self.assertIs(value[field],False)

    def test_wrong_source_or_counts(self):
        for field,value in (("sourceRevision","0"*40),("cargoLockSha256","0"*64),
                            ("normalAndBuildCount",True),("normalCount",419),("supplementLockSha256","a"*64)):
            original=self.report[field]
            self.report[field]=value
            with self.assertRaises(ValueError): self.run_projection()
            self.report[field]=original

    def test_missing_archive_or_fake_status(self):
        row=self.report["packages"][10]
        row["sourceArchiveVerified"]=False
        with self.assertRaisesRegex(ValueError,"Unverified registry"): self.run_projection()
        row["sourceArchiveVerified"]=True
        self.report["packages"][-1]["status"]="registry-source-and-notice-candidates-matched"
        with self.assertRaisesRegex(ValueError,"Inconsistent"): self.run_projection()

    def test_path_or_unknown_private_metadata_denied(self):
        row=self.report["packages"][10]
        item=row["notices"].pop("LICENSE-APACHE")
        for name in (".","../NOTICE","C:/Users/private/NOTICE","/etc/NOTICE","path\\NOTICE"):
            row["notices"][name]=item
            with self.assertRaisesRegex(ValueError,"Invalid notice"): self.run_projection()
            del row["notices"][name]
        row["notices"]["LICENSE-APACHE"]=item
        row["manifest_path"]="C:/Users/private"
        with self.assertRaisesRegex(ValueError,"Unknown or incomplete"): self.run_projection()

    def test_duplicate_identity_and_json_key_denied(self):
        original=self.report["packages"][11]
        self.report["packages"][11]=copy.deepcopy(self.report["packages"][10])
        with self.assertRaisesRegex(ValueError,"Duplicate package"): self.run_projection()
        self.report["packages"][11]=original
        raw=json.dumps(self.report).encode().replace(b'"sourceRevision":',b'"sourceRevision":null,"sourceRevision":',1)
        with self.assertRaisesRegex(ValueError,"Duplicate JSON"): M["projection"](raw)


if __name__ == "__main__":
    unittest.main()
