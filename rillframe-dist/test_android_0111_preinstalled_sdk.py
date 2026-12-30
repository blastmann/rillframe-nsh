import hashlib,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import android_0111_preinstalled_sdk as S


def fixture(root):
    for package,(relative,version,revision) in S.PACKAGES.items():
        folder=root/relative;folder.mkdir(parents=True)
        xml=f'<root><localPackage path="{package}"><revision><major>{version[0]}</major><minor>{version[1]}</minor><micro>{version[2]}</micro></revision></localPackage></root>'
        (folder/'package.xml').write_text(xml,encoding='utf8')
        (folder/'source.properties').write_text('Pkg.Revision='+revision+'\n'+('AndroidVersion.ApiLevel=35\n' if package.startswith('platforms;') else ''),encoding='utf8')
    for relative in S.FILES:
        p=root/relative;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(relative.encode())


class PreinstalledTests(unittest.TestCase):
    def test_exact_inventory_observes_bytes_without_acceptance_or_install(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();fixture(root)
            files={p.relative_to(root).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file()}
            with patch.object(S.os,'access',return_value=True):rec=S.inventory(root)
            self.assertEqual(len(rec['sdkPackages']),3);self.assertEqual(len(rec['observedFiles']),len(S.FILES));self.assertFalse(rec['sdkInstall']);self.assertFalse(rec['licenseAcceptedByWorkflow']);self.assertFalse(rec['releaseAuthorized']);self.assertEqual(rec['observedFiles'][0]['sha256'],files[rec['observedFiles'][0]['name']]);self.assertEqual(files,{p.relative_to(root).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file()});self.assertFalse((root/'licenses').exists())
    def test_no_fallback_for_wrong_package_revision_or_api(self):
        changes=[('platforms/android-35/package.xml','<major>2</major>','<major>3</major>','SDK_PACKAGE_REVISION_DRIFT'),('build-tools/35.0.0/package.xml','build-tools;35.0.0','build-tools;36.0.0','SDK_PACKAGE_ID_DRIFT'),('platforms/android-35/source.properties','ApiLevel=35','ApiLevel=36','SDK_API_LEVEL_DRIFT'),('ndk/30.0.16248370/source.properties','30.0.16248370','30.0.0','SDK_PROPERTY_REVISION_DRIFT')]
        for relative,old,new,error in changes:
            with self.subTest(relative=relative),tempfile.TemporaryDirectory() as d:
                root=Path(d).resolve();fixture(root);p=root/relative;p.write_text(p.read_text().replace(old,new),encoding='utf8')
                with patch.object(S.os,'access',return_value=True),self.assertRaisesRegex(ValueError,error):S.inventory(root)
    def test_absent_sdk_file_and_nonexecutable_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();fixture(root);(root/'build-tools/35.0.0/d8').unlink()
            with self.assertRaisesRegex(ValueError,'SDK_REQUIRED_FILE_ABSENT'):S.inventory(root)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();fixture(root)
            with patch.object(S.os,'access',return_value=False),self.assertRaisesRegex(ValueError,'SDK_REQUIRED_TOOL_NOT_EXECUTABLE'):S.inventory(root)
    def test_selected_view_has_no_newer_build_tools_or_license_operations(self):
        # Source invariant independent of Windows symlink creation privileges.
        src=Path(S.__file__).read_text();body=src.split('def make_view(',1)[1].split('def main(',1)[0]
        self.assertIn("('platforms/android-35','build-tools/35.0.0')",body);self.assertIn('link.symlink_to(root/relative,target_is_directory=True)',body);self.assertIn("verify_view(root,view)",body);self.assertIn("=={link.name}",body)
        for forbidden in ('sdkmanager','--licenses','accept_license','license.write','subprocess','urlopen'):
            self.assertNotIn(forbidden,src)
    def test_view_rejects_preexisting_namespace(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();view=root/'view';view.mkdir()
            with self.assertRaisesRegex(ValueError,'SDK_VIEW_ALREADY_EXISTS'):S.make_view(root,view)

if __name__=='__main__':unittest.main()
