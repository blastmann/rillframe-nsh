"""Synthetic contract checks. No SDK, native build or device required."""
import io
import struct
import unittest
import zipfile

from android_aar import BRIDGE, ELF, METADATA, verify_aar


def archive(files):
    result = io.BytesIO()
    with zipfile.ZipFile(result, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
    result.seek(0)
    return result


def elf(abi, alignment=16384):
    kind, machine = ELF[abi]
    data = bytearray(128)
    data[:6] = b"\x7fELF" + bytes([kind, 1])
    struct.pack_into("<HH", data, 16, 3, machine)
    if kind == 2:
        struct.pack_into("<Q", data, 32, 64)
        struct.pack_into("<HH", data, 54, 56, 1)
        struct.pack_into("<Q", data, 64 + 48, alignment)
    else:
        struct.pack_into("<I", data, 28, 64)
        struct.pack_into("<HH", data, 42, 32, 1)
        struct.pack_into("<I", data, 64 + 28, alignment)
    struct.pack_into("<I", data, 64, 1)
    return bytes(data)


class Contract(unittest.TestCase):
    def setUp(self):
        self.classes = {name: b"\xca\xfe\xba\xbe\x00\x00\x00\x3dtest" for name in BRIDGE}
        self.classes["META-INF/nsh_focus.kotlin_module"] = b"module"
        self.classes["com/longbridge/nsh/VideoBox.class"] += b"com/longbridge/nsh/VideoAudioFocus"
        self.classes["com/longbridge/nsh/NshView.class"] += b"com/longbridge/nsh/ViewLifetime"
        self.files = {**METADATA, "classes.jar": archive(self.classes).getvalue(),
                      **{f"jni/{abi}/libnsh.so": elf(abi) for abi in ELF}}

    def test_expected_layout(self):
        self.assertEqual(set(verify_aar(archive(self.files))), set(self.files))

    def test_missing_entry(self):
        for name in self.files:
            with self.subTest(name=name), self.assertRaises(ValueError):
                verify_aar(archive({k: v for k, v in self.files.items() if k != name}))

    def test_wrong_abi_alignment_metadata_or_extra(self):
        for name, data in [
            ("AndroidManifest.xml", METADATA["AndroidManifest.xml"].replace(b'"28"', b'"26"')),
            ("baseline-prof.txt", b"foreign"), ("proguard.txt", b""),
            ("jni/x86_64/libnsh.so", elf("arm64-v8a")),
            ("jni/armeabi-v7a/libnsh.so", elf("armeabi-v7a", 4096)),
            ("jni/arm64-v8a/libnsh.so", elf("arm64-v8a") + b"MPVLib"),
            ("jni/x86/libnsh.so", b"extra"), ("../classes.jar", b"unsafe"),
            ("CLASSES.JAR", b"duplicate"),
        ]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                verify_aar(archive({**self.files, name: data}))

    def test_packaged_focus(self):
        for path in ("META-INF/nsh_focus.kotlin_module", "com/longbridge/nsh/VideoAudioFocus.class",
                     "com/longbridge/nsh/VideoAudioFocus$State.class"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                jar = archive({k: v for k, v in self.classes.items() if k != path})
                verify_aar(archive({**self.files, "classes.jar": jar.getvalue()}))
        for extra in ("kotlin/Unit.class", "META-INF/foreign.kotlin_module"):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                jar = archive({**self.classes, extra: self.classes["com/longbridge/nsh/Native.class"]})
                verify_aar(archive({**self.files, "classes.jar": jar.getvalue()}))
        self.classes["com/longbridge/nsh/VideoBox.class"] = self.classes["com/longbridge/nsh/Native.class"]
        with self.assertRaisesRegex(ValueError, "Disconnected"):
            verify_aar(archive({**self.files, "classes.jar": archive(self.classes).getvalue()}))

    def test_packaged_lifetime(self):
        missing = {k: v for k, v in self.classes.items() if k != "com/longbridge/nsh/ViewLifetime.class"}
        with self.assertRaises(ValueError):
            verify_aar(archive({**self.files, "classes.jar": archive(missing).getvalue()}))
        self.classes["com/longbridge/nsh/NshView.class"] = self.classes["com/longbridge/nsh/Native.class"]
        with self.assertRaisesRegex(ValueError, "Disconnected"):
            verify_aar(archive({**self.files, "classes.jar": archive(self.classes).getvalue()}))

    def test_linked_reference(self):
        self.classes["com/longbridge/nsh/Native.class"] += b"PlaybackForegroundService"
        self.files["classes.jar"] = archive(self.classes).getvalue()
        with self.assertRaisesRegex(ValueError, "App-owned"):
            verify_aar(archive(self.files))
