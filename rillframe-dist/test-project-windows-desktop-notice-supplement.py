import copy
import hashlib
import gzip
import stat
from zipfile import ZipInfo, ZIP_STORED, ZIP_DEFLATED, ZIP_BZIP2
import io
import json
from pathlib import Path
import runpy
import tarfile
import unittest
from unittest.mock import patch

S=runpy.run_path(str(Path(__file__).with_name("project-windows-desktop-notice-supplement.py")))
REFS=S["catalog"]()


def fake_inventory():
    rows=[]
    for ref in REFS:
        key=ref["key"]
        # The exact prior inventory validates actual name+version. Synthetic
        # fixtures carry only test identity strings, never pretend production.
        name,version=key.rsplit("-",1)
        if key.startswith("spirv-"):
            name,version="spirv","0.4.0+sdk-1.4.341.0"
        rows.append(dict(name=name,version=version,source="registry+https://github.com/rust-lang/crates.io-index",
                         sourceArchiveVerified=True,sourceArchiveSha256=ref["archive"],
                         declaredLicense="MIT",notices={},status="unmatched"))
    rows.append(dict(name="crc32c",version="0.6.9",sourceArchiveVerified=True,
                     sourceArchiveSha256=S["CRC_ARCHIVE"],status="registry-source-and-notice-candidates-matched"))
    rows.extend(dict(name=f"fake{i}",version="1",status="workspace-source-and-notice-matched") for i in range(424))
    return dict(sourceRevision=S["SOURCE"],sourceTree=S["TREE"],cargoLockSha256=S["LOCK_SHA"],
                target="x86_64-pc-windows-msvc",normalCount=418,normalAndBuildCount=443,
                workspaceCount=10,registryArchiveVerifiedCount=433,candidateNoticeCount=815,
                upstreamReferenceCorpusIncluded=False,specificDeclarationEvidenceIncluded=False,
                linkedBomVerified=False,noticePolicyApproved=False,publishEligible=False,releaseAuthorized=False,
                incompleteNoticePackages=sorted(S["MISSING"]),packages=rows)


def raw(value):
    return json.dumps(value).encode("utf-8")


def fixture_tar(names):
    out=io.BytesIO()
    with tarfile.open(fileobj=out,mode="w:") as archive:
        for name in names:
            info=tarfile.TarInfo(name);info.size=3
            archive.addfile(info,io.BytesIO(b"abc"))
    return out.getvalue()


class SupplementalTests(unittest.TestCase):
    def test_exact_catalog_and_declaration_population(self):
        self.assertEqual(len(REFS),18)
        self.assertEqual({x["key"] for x in REFS if not x["upstream"]},S["DECLARATION_ONLY"])
        self.assertEqual(sum(len(x["upstream"]) for x in REFS),21)
        self.assertEqual(sum(len(x) for x in S["STAGE"]["DECLARATIONS"].values()),7)

    def test_inventory_exact_cohort_and_context(self):
        report=fake_inventory()
        self.assertEqual(set(S["select_inventory"](raw(report),REFS)),S["MISSING"]|{S["CRC"]})
        for key,value in [("sourceRevision","bad"),("candidateNoticeCount",816),
                          ("publishEligible",True),("incompleteNoticePackages",[])]:
            bad=copy.deepcopy(report);bad[key]=value
            with self.assertRaises(ValueError):S["select_inventory"](raw(bad),REFS)
        for key,value in [("sourceArchiveSha256","0"*64),("sourceArchiveVerified",False),
                          ("declaredLicense",None),("notices",{"wrong":{}})]:
            bad=copy.deepcopy(report);bad["packages"][0][key]=value
            with self.assertRaises(ValueError):S["select_inventory"](raw(bad),REFS)

    def test_bounded_exact_member_and_legacy_absence(self):
        get=S["archive_member"]
        self.assertEqual(get(fixture_tar(["x/README.md"]),"x","README.md"),b"abc")
        self.assertIsNone(get(fixture_tar(["x/README.md"]),"x",".cargo_vcs_info.json",optional=True))
        with self.assertRaises(ValueError):get(fixture_tar(["x/README.md","x/README.md"]),"x","README.md")
        with self.assertRaises(ValueError):get(fixture_tar(["y/README.md"]),"x","README.md")

    def test_bounded_single_gzip_rejects_bombs_and_trailing_members(self):
        plain=fixture_tar(["x/README.md"])
        compressed=gzip.compress(plain)
        bounded=S["bounded_tar"]
        self.assertEqual(bounded(compressed,len(compressed),len(plain)),plain)
        for bad,expected in (
            (gzip.compress(b"X"*1024*1024),1024),
            (compressed+b"\0",len(plain)),
            (compressed+gzip.compress(b"x"),len(plain)),
            (compressed[:-3],len(plain)),
            (b"not-gzip",len(plain)),
        ):
            with self.assertRaises(ValueError):
                bounded(bad,len(bad),expected)
        with self.assertRaises(ValueError):bounded(compressed,len(compressed)+1,len(plain))
        self.assertEqual(sum(x[1] for x in S["ARCHIVE_SIZES"].values()),10463232)

    def test_strict_prior_zip_member(self):
        validate=S["validate_prior_member"]
        def item(name="notice-review-only.json"):
            info=ZipInfo(name)
            info.create_system=3
            info.external_attr=(stat.S_IFREG|0o644)<<16
            info.file_size=S["PRIOR_JSON_SIZE"]
            info.compress_type=ZIP_DEFLATED
            return info
        validate(item())
        for manipulate in (
            lambda x:setattr(x,"flag_bits",1),
            lambda x:setattr(x,"compress_type",ZIP_BZIP2),
            lambda x:setattr(x,"external_attr",stat.S_IFLNK<<16),
            lambda x:setattr(x,"external_attr",stat.S_IFDIR<<16),
            lambda x:setattr(x,"file_size",1),
            lambda x:setattr(x,"orig_filename","notice-review-only.json\0evil"),
        ):
            info=item();manipulate(info)
            with self.assertRaises(ValueError):validate(info)
        with self.assertRaises(ValueError):validate(item("notice-review-only.json\0evil"))
        ordinary=item();ordinary.create_system=0;ordinary.external_attr=0
        ordinary.compress_type=ZIP_STORED
        validate(ordinary)
        ordinary.external_attr=0x400
        with self.assertRaises(ValueError):validate(ordinary)

    def test_notice_has_exact_bytes_and_git_blob(self):
        class Fake:
            def get(self,url,maximum):
                self.url=url
                return b"abc"
        fetch=Fake()
        identity=dict(size=3,sha256=hashlib.sha256(b"abc").hexdigest(),blob=S["blob"](b"abc"))
        run=S["verified_git_notice"]
        self.assertEqual(run(fetch,"owner/repo","a"*40,"LICENSE",identity),b"abc")
        self.assertTrue(fetch.url.endswith("/"+"a"*40+"/LICENSE"))
        with self.assertRaises(ValueError):run(fetch,"owner/repo","a"*40,"LICENSE",dict(identity,blob="0"*40))
        with self.assertRaises(ValueError):run(fetch,"owner/repo","a"*40,"../LICENSE",identity)

    def test_source_redirect_rejected(self):
        self.assertIsNone(S["NoRedirect"]().redirect_request(None,None,None,None,None))

    def test_no_prior_metadata_fabrication(self):
        fn=S["hosted_inventory"]
        with patch.dict(fn.__globals__,{"gh":lambda *args,**kwargs:raw({"id":0,"head_sha":"bad"})}):
            with self.assertRaises(ValueError):fn()


if __name__=="__main__":unittest.main()
