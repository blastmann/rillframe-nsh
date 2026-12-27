import gzip
import io
import json
import tarfile
from pathlib import Path
import runpy
import tempfile
import unittest

HERE=Path(__file__).resolve().parent
Q=runpy.run_path(str(HERE/"observe-windows-desktop-quarantine-workspace.py"))
M=Q["M"]


def fixture_rows():
    entries=[("Cargo.lock",b"lock\n"),("nested/empty",b""),("nested/dash name",b"abc\n")]
    files=[(p,"100644",M["git_oid"]("blob",body),len(body)) for p,body in entries]
    pin=M["Profile"]("a"*40,M["tree_oid"](files),M["sha"](entries[0][1]),3,1,3,0,sum(len(x[1]) for x in entries),3,{"Cargo.lock":files[0][2]})
    listing="".join(json.dumps(x,separators=(",",":"))+"\n" for x in files).encode("ascii")
    return entries,pin,listing


class SourceTests(unittest.TestCase):
    def test_pinned_tree_metadata_reconstructs_exact_tree(self):
        raw=(HERE/Q["LISTING_NAME"]).read_bytes()
        self.assertEqual((len(raw),M["sha"](raw)),(Q["LISTING_BYTES"],Q["LISTING_SHA"]))
        rows=Q["rows_from_metadata"](raw,M["PINNED"])
        self.assertEqual(len(rows),3906);self.assertEqual(M["tar_size"](rows),84602880)

    def test_actual_tracked_bytes_inventory_and_fail_closed(self):
        entries,pin,listing=fixture_rows()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();(root/"nested").mkdir()
            for p,body in entries:(root/p).write_bytes(body)
            raw,summary=Q["observe"](root,listing,pin)
            self.assertEqual(summary["inventorySha256"],M["sha"](raw))
            self.assertEqual(summary["trackedFileCount"],3)
            self.assertFalse(summary["sourceArchiveIncluded"])
            self.assertFalse(summary["sourceCorrespondenceVerified"])
            self.assertEqual(Q["observe"](root,listing,pin),(raw,summary))
            (root/"nested/dash name").write_bytes(b"xyz\n")
            with self.assertRaises(ValueError):Q["observe"](root,listing,pin)
            (root/"nested/dash name").write_bytes(b"abc\r\n")
            with self.assertRaises(ValueError):Q["observe"](root,listing,pin)
            (root/"nested/dash name").write_bytes(b"abc\n")
            (root/"nested/empty").unlink()
            with self.assertRaises(OSError):Q["observe"](root,listing,pin)
            (root/"nested/empty").hardlink_to(root/"nested/dash name")
            with self.assertRaises(ValueError):Q["observe"](root,listing,pin)

    def test_exact_bounded_gzip_tar_contains_actual_tracked_bytes(self):
        entries,pin,listing=fixture_rows()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();(root/"nested").mkdir()
            for p,body in entries:(root/p).write_bytes(body)
            # Untracked file is not read or included.
            (root/"untracked.txt").write_bytes(b"must not enter source archive")
            inventory,summary,archive,evidence=Q["observe_archive"](root,listing,pin)
            self.assertEqual(Q["observe"](root,listing,pin),(inventory,summary))
            self.assertEqual(Q["observe_archive"](root,listing,pin),(inventory,summary,archive,evidence))
            plain=gzip.decompress(archive)
            self.assertEqual((len(plain),M["sha"](plain)),(evidence["plainBytes"],evidence["plainSha256"]))
            self.assertEqual(evidence["compressedSha256"],M["sha"](archive))
            self.assertEqual(evidence["inventorySha256"],summary["inventorySha256"])
            self.assertTrue(evidence["sourceArchiveStaged"]);self.assertFalse(evidence["rawArchiveUploaded"])
            with tarfile.open(fileobj=io.BytesIO(plain),mode="r:") as tar:
                self.assertEqual(tar.getnames(),sorted(p for p,_ in entries))
                for p,body in entries:
                    info=tar.getmember(p)
                    self.assertTrue(info.isfile());self.assertEqual((info.mode,info.mtime,info.uid,info.gid),(0o644,0,0,0))
                    self.assertEqual(tar.extractfile(info).read(),body)
            for malformed in (archive[:-1],archive+b"extra",archive+archive):
                with self.assertRaises((ValueError,Q["zlib"].error)):
                    Q["verify_archive_stream"](malformed,len(plain),M["sha"](plain))
            with self.assertRaises(ValueError):Q["verify_archive_stream"](archive,len(plain)-1,M["sha"](plain))
            with self.assertRaises(ValueError):Q["verify_archive_stream"](archive,len(plain),"0"*64)
            (root/"nested/dash name").write_bytes(b"xyz\n")
            with self.assertRaises(ValueError):Q["observe_archive"](root,listing,pin)

    def test_forged_listing_refused_even_if_self_consistent_rows(self):
        _,pin,listing=fixture_rows()
        with self.assertRaises(ValueError):Q["rows_from_metadata"](listing.replace(b"dash name",b"../escape"),pin)
        with self.assertRaises(ValueError):Q["rows_from_metadata"](listing.replace(b"dash name",b"othername"),pin)
        with self.assertRaises(ValueError):Q["rows_from_metadata"](listing.replace(b",4]\n",b",true]\n"),pin)


if __name__=="__main__":unittest.main()
