"""Pure and retained exact historical receipt regression, no owner launch."""
import hashlib
import os
from pathlib import Path, PureWindowsPath
import runpy
import unittest
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
M=runpy.run_path(str(HERE/"windows-0111-source-mapping-followup.py"))
BASE=Path(os.environ.get("RF_SOURCE_MAPPING_REVIEW_BASE",str(HERE)))
N=runpy.run_path(str(BASE/"windows-0111-standard-user-contract.py"))


def token():
    return dict(userSidSha256="1"*64,logonSidSha256="2"*64,sessionId=1,tokenType=1,integrityRid=0x2000,elevationType=1,elevated=False,administratorsPresent=False,administratorsEnabled=False,administratorsDenyOnly=False,builtinUsersEnabled=True,restrictingSidCount=0,privilegeRowsSha256=hashlib.sha256(N["canonical"](N["PRIVILEGE_ROWS"])).hexdigest(),privilegePolicyVerified=True)


class MappingFollowup(unittest.TestCase):
    def test_ordinary_child_pending(self):
        t=token();s=dict(pid=1,creation="1");c=dict(pid=2,creation="2")
        row=M["ordinary_child_pending"](N,t,t,"1"*64,s,c)
        self.assertFalse(row["ordinaryRootProven"])
        for bad in (dict(elevated=True),dict(administratorsPresent=True),dict(administratorsEnabled=True),dict(administratorsDenyOnly=True),dict(integrityRid=0x3000),dict(logonSidSha256="3"*64),dict(sessionId=2),dict(userSidSha256="3"*64),dict(privilegePolicyVerified=False)):
            with self.subTest(bad=bad),self.assertRaises(ValueError):M["ordinary_child_pending"](N,t,{**t,**bad},"1"*64,s,c)
        for bad in (dict(pid=1),dict(pid=True),dict(creation="0"),dict(creation="0002")):
            with self.subTest(bad=bad),self.assertRaises(ValueError):M["ordinary_child_pending"](N,t,t,"1"*64,s,{**c,**bad})

    def test_single_comctl_context_projection(self):
        name="amd64_microsoft.windows.common-controls_6595b64144ccf1df_6.0.1.2_none_0123456789abcdef"
        path=M["candidate_path"]("C:\\Windows",name)
        self.assertEqual(path,PureWindowsPath("C:\\Windows\\WinSxS")/name/"comctl32.dll")
        f=dict(identitySha256="3"*64,sha256="4"*64,bytes=100)
        p=dict(system_root="C:\\Windows",assembly_directory=name,mapped_path=str(path),manifest_sha="5"*64,context_sha="6"*64,expected_root="7"*64,observed_root="7"*64,mapped_file=f,held_file=f,iat_backing=f)
        r=M["comctl_pending"](**p);self.assertFalse(r["runtimeTrustAuthorized"]);self.assertFalse(r["signatureTrustVerified"]);self.assertFalse(r["externalCallerVerified"])
        for bad in (dict(system_root="C:\\other"),dict(assembly_directory="..\\"+name),dict(assembly_directory=name.replace("amd64_","x86_")),dict(assembly_directory=name.replace("6595b64144ccf1df","0000000000000000")),dict(mapped_path="C:\\Windows\\System32\\comctl32.dll"),dict(mapped_path=str(path).replace("comctl32.dll","other.dll")),dict(mapped_path=str(path).replace("WinSxS","WinSxS\\..\\WinSxS")),dict(mapped_path=str(path).replace("windows.common-controls","window\u017f.common-controls")),dict(observed_root="8"*64),dict(held_file={**f,"identitySha256":"a"*64}),dict(iat_backing={**f,"sha256":"b"*64}),dict(mapped_file={**f,"bytes":True})):
            with self.subTest(bad=bad),self.assertRaises(ValueError):M["comctl_pending"](**{**p,**bad})
        self.assertNotIn("mapped_path",r)

    @unittest.skipUnless(os.environ.get("RF_SOURCE_MAPPING_REVIEW_ARCHIVE"),"retained actual archive required")
    def test_exact_historical(self):
        raw=Path(os.environ["RF_SOURCE_MAPPING_REVIEW_ARCHIVE"]).read_bytes()
        m=runpy.run_path(str(BASE/"windows-0111-source-listing-mapping.py"));l=runpy.run_path(str(BASE/"windows-0111-listing-only.py"));n=runpy.run_path(str(BASE/"windows-0111-same-run-native.py"))
        env={k:"false" for k in l["OTHERS"]};env.update(RF_SOURCE_MAPPING_ONLY_0111="true",RF_SOURCE_LISTING_ONLY_0111="true",RF_STANDARD_USER_NATIVE_0111="true",RF_PRODUCT_MANAGED_LINK_PROBE_0111="off")
        with patch.dict(os.environ,env):
            r=M["historical"](raw,m,l,n)
            self.assertEqual(r["missingRequired"],["comctl32.dll"]);self.assertEqual(r["unknownCount"],12);self.assertTrue(r["primaryTokenElevated"]);self.assertFalse(r["testExecutionAuthorized"])
            with self.assertRaises(ValueError):M["historical"](raw+b"\0",m,l,n)


if __name__=="__main__":unittest.main()
