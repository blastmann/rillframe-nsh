"""Layout regression for the optional embedding artifact, without Cargo."""
import io
from pathlib import Path
import tempfile
import unittest
import zipfile

from build import ABIS, verify_embedding


class Embedding(unittest.TestCase):
    def test_release_payload_and_negative(self):
        with tempfile.TemporaryDirectory() as d:
            for strip_bridge in (False, True):
                file = Path(d) / f"{strip_bridge}.aar"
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
                        header = b"\x7fELF" + bytes([1 if machine == 40 else 2, 1]) + bytes(12)
                        aar.writestr(f"jni/{abi}/", b"")
                        aar.writestr(f"jni/{abi}/libnsh.so", header + machine.to_bytes(2, "little"))
                if strip_bridge:
                    with self.assertRaisesRegex(ValueError, "missing prebuilt host bridge"):
                        verify_embedding(file)
                else:
                    verify_embedding(file)


if __name__ == "__main__":
    unittest.main()
