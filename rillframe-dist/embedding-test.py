"""Layout regression for the optional embedding artifact, without Cargo."""
import io
from pathlib import Path
import struct
import tempfile
import unittest
import zipfile

from build import ABIS, verify_embedding


class Embedding(unittest.TestCase):
    def test_release_payload_and_negative(self):
        with tempfile.TemporaryDirectory() as d:
            for strip_bridge, alignment in ((False, 16384), (True, 16384), (False, 4096)):
                file = Path(d) / f"{strip_bridge}-{alignment}.aar"
                classes = io.BytesIO()
                with zipfile.ZipFile(classes, "w") as jar:
                    jar.writestr("com/longbridge/nsh/NshView.class", b"")
                    if not strip_bridge:
                        jar.writestr("com/longbridge/nsh/NshHostReply.class", b"")
                with zipfile.ZipFile(file, "x") as aar:
                    for name in ("AndroidManifest.xml", "proguard.txt", "R.txt"):
                        aar.writestr(name, b"")
                    aar.writestr("classes.jar", classes.getvalue())
                    aar.writestr("jni/", b"")
                    for abi, machine in zip(ABIS, (183, 40, 62)):
                        header = bytearray(128)
                        header[:6] = b"\x7fELF" + bytes([1 if machine == 40 else 2, 1])
                        struct.pack_into("<H", header, 18, machine)
                        if machine == 40:
                            struct.pack_into("<I", header, 28, 64)
                            struct.pack_into("<HH", header, 42, 32, 1)
                            struct.pack_into("<I", header, 64 + 28, alignment)
                        else:
                            struct.pack_into("<Q", header, 32, 64)
                            struct.pack_into("<HH", header, 54, 56, 1)
                            struct.pack_into("<Q", header, 64 + 48, alignment)
                        struct.pack_into("<I", header, 64, 1)
                        aar.writestr(f"jni/{abi}/", b"")
                        aar.writestr(f"jni/{abi}/libnsh.so", header)
                if strip_bridge:
                    with self.assertRaisesRegex(ValueError, "missing prebuilt host bridge"):
                        verify_embedding(file)
                elif alignment < 16384:
                    with self.assertRaisesRegex(ValueError, "no 16 KiB"):
                        verify_embedding(file)
                else:
                    verify_embedding(file)


if __name__ == "__main__":
    unittest.main()
