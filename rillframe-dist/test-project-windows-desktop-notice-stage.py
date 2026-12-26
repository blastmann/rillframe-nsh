import gzip
import io
import json
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest
from unittest.mock import patch

S=runpy.run_path(str(Path(__file__).with_name("project-windows-desktop-notice-stage.py")))


def make_tar(items):
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode="w:") as archive:
        for name,body,kind in items:
            info=tarfile.TarInfo(name)
            info.type=kind
            info.size=len(body) if kind==tarfile.REGTYPE else 0
            archive.addfile(info,io.BytesIO(body) if info.size else None)
    return stream.getvalue()


class StageTests(unittest.TestCase):
    def test_exact_registry_gzip_bound_and_digest(self):
        plain=make_tar([("crate/LICENSE",b"abc",tarfile.REGTYPE)])
        raw=gzip.compress(plain)
        self.assertEqual(S["bounded_plain"](raw,S["sha"](raw),len(plain)),plain)
        for bad,remaining in ((raw+b"\0",len(plain)),(raw+gzip.compress(b"x"),len(plain)),
                              (raw[:-1],len(plain)),(raw,len(plain)-1),(gzip.compress(b"a"*1024*1024),1024)):
            with self.assertRaises(ValueError):S["bounded_plain"](bad,S["sha"](bad),remaining)
        with self.assertRaises(ValueError):S["bounded_plain"](raw,"0"*64,len(plain))

    def test_selected_members_exact_regular_and_no_duplicate(self):
        select=S["select_members"]
        plain=make_tar([("crate/LICENSE",b"abc",tarfile.REGTYPE),("crate/other",b"x",tarfile.REGTYPE)])
        self.assertEqual(select(plain,"crate",{"LICENSE"},{"vcs"}),{"LICENSE":b"abc"})
        with self.assertRaises(ValueError):select(plain,"crate",{"missing"},set())
        with self.assertRaises(ValueError):select(make_tar([("crate/LICENSE",b"abc",tarfile.REGTYPE)]*2),"crate",{"LICENSE"},set())
        with self.assertRaises(ValueError):select(make_tar([("crate/LICENSE",b"",tarfile.SYMTYPE)]),"crate",{"LICENSE"},set())
        with self.assertRaises(ValueError):select(make_tar([("crate/LICENSE",b"",tarfile.DIRTYPE)]),"crate",{"LICENSE"},set())

    def test_private_stage_actual_files_and_separate_specific_corpus(self):
        with tempfile.TemporaryDirectory() as directory:
            stage=Path(directory)
            normal={"crate":[],"legacy":[]}
            specials={"legacy":[]}
            record=S["STAGE"]["stage_record"]
            raw=b"test notice"
            observed={"sha256":S["sha"](raw),"size":len(raw)}
            record(stage,"crate","LICENSE",raw,observed,"locked-registry-archive",normal["crate"])
            record(stage,"legacy","author/README.md",raw,observed,"requires-specific-policy-review",specials["legacy"])
            total,digest,receipts=S["validate_private_stage"](stage,normal,specials,expected_count=2)
            self.assertEqual(total,len(raw)*2)
            self.assertEqual(receipts["legacy"]["normalCount"],0)
            self.assertEqual(receipts["legacy"]["specificReviewCount"],1)
            self.assertEqual(len(digest),64)
            extra=stage/"unaccounted";extra.mkdir()
            with self.assertRaises(ValueError):S["validate_private_stage"](stage,normal,specials,expected_count=2)
            extra.rmdir()
            path=stage/normal["crate"][0]["reviewPath"]
            path.write_bytes(b"alter notice")
            with self.assertRaises(ValueError):S["validate_private_stage"](stage,normal,specials,expected_count=2)

    def test_reference_catalog_exact_existing_cohort(self):
        refs=S["SUP"]["catalog"]()
        self.assertEqual(len(refs),18)
        all_refs=S["parse"](S["SUP"]["CHECK"]["REFS"].read_bytes())
        eligible=[row for row in all_refs if row["key"]!="crc32c-0.6.8"]
        self.assertEqual({row["key"] for row in eligible},S["SUP"]["MISSING"]|{S["EXTRA"]})
        self.assertEqual(sum(len(row["upstream"]) for row in eligible),22)
        self.assertEqual(sum(len(value) for value in S["STAGE"]["DECLARATIONS"].values()),7)

    def test_all_rows_exact_synthetic_cohort_only(self):
        sup=S["SUP"]; rows=[]
        refs=sup["catalog"]()
        for ref in refs:
            name,version=ref["key"].rsplit("-",1)
            if ref["key"].startswith("spirv-"):name,version="spirv","0.4.0+sdk-1.4.341.0"
            rows.append(dict(name=name,version=version,source="registry+https://github.com/rust-lang/crates.io-index",
                             sourceArchiveVerified=True,sourceArchiveSha256=ref["archive"],declaredLicense="MIT",
                             notices={},status="unmatched"))
        catalog=S["parse"](sup["CHECK"]["REFS"].read_bytes())
        extra=next(x for x in catalog if x["key"]==S["EXTRA"])
        rows.append(dict(name="quickjs-jit-sys",version="0.14.2",source="registry+https://github.com/rust-lang/crates.io-index",
                         sourceArchiveVerified=True,sourceArchiveSha256=extra["archive"],
                         notices={"quickjs/LICENSE":{}},status="registry-source-and-notice-candidates-matched"))
        rows.append(dict(name="crc32c",version="0.6.9",source="registry+https://github.com/rust-lang/crates.io-index",
                         sourceArchiveVerified=True,sourceArchiveSha256=sup["CRC_ARCHIVE"],
                         notices={"LICENSE":{}},status="registry-source-and-notice-candidates-matched"))
        for number in range(413):
            notices={"LICENSE":{}}
            if number<390:notices["NOTICE"]={}
            rows.append(dict(name=f"fake{number}",version="1",source="registry+https://github.com/rust-lang/crates.io-index",
                             notices=notices,status="registry-source-and-notice-candidates-matched"))
        rows.extend(dict(name=name,version="0.9.0",source=None,notices={"LICENSE-APACHE":{}},
                         status="workspace-source-and-notice-matched") for name in S["WORKSPACE"])
        report=dict(sourceRevision=sup["SOURCE"],sourceTree=sup["TREE"],cargoLockSha256=sup["LOCK_SHA"],
                    target="x86_64-pc-windows-msvc",normalCount=418,normalAndBuildCount=443,
                    workspaceCount=10,registryArchiveVerifiedCount=433,candidateNoticeCount=815,
                    upstreamReferenceCorpusIncluded=False,specificDeclarationEvidenceIncluded=False,
                    linkedBomVerified=False,noticePolicyApproved=False,publishEligible=False,releaseAuthorized=False,
                    incompleteNoticePackages=sorted(sup["MISSING"]),packages=rows)
        _,workspace,registry,refs=S["all_rows"](json.dumps(report).encode())
        self.assertEqual((len(workspace),len(registry),len(refs)),(10,433,19))
        rows[-1]["notices"]={}
        with self.assertRaises(ValueError):S["all_rows"](json.dumps(report).encode())

    def test_registry_stages_only_selected_notice_from_verified_archive(self):
        raw=gzip.compress(make_tar([("crate-1/LICENSE",b"abc",tarfile.REGTYPE),
                                   ("crate-1/unrelated.rs",b"not staged",tarfile.REGTYPE)]))
        class Fetch:
            def get(self,url,limit):
                self.url=url
                return raw
        row=dict(name="crate",version="1",sourceArchiveVerified=True,sourceArchiveSha256=S["sha"](raw),
                 notices={"LICENSE":{"sha256":S["sha"](b"abc"),"size":3}})
        with tempfile.TemporaryDirectory() as directory:
            normal={"crate-1":[]};specials={};stage=Path(directory)
            fetch=Fetch()
            result,compressed,plain=S["stage_registry"](fetch,{"crate-1":row},{},stage,normal,specials)
            self.assertEqual(fetch.url,"https://static.crates.io/crates/crate/crate-1.crate")
            self.assertEqual(compressed,len(raw))
            self.assertEqual(result["crate-1"]["plainBytes"],plain)
            self.assertEqual(normal["crate-1"][0]["originalPath"],"LICENSE")
            self.assertFalse(specials)
            self.assertEqual(len([f for f in stage.rglob("*") if f.is_file()]),1)

    def test_no_redirect(self):
        self.assertIsNone(S["SUP"]["NoRedirect"]().redirect_request(None,None,None,None,None))


if __name__=="__main__":
    unittest.main()
