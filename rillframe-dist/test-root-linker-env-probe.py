import os,pathlib,runpy,tempfile,unittest
HERE=pathlib.Path(__file__).resolve().parent
L=runpy.run_path(str(HERE/"windows-0111-root-linker-env-probe.py"))
F=runpy.run_path(str(HERE/"windows-0111-final-link-proof.py"))
class TestProbe(unittest.TestCase):
 def test_missing_keys_but_paired_lib(self):
    base=r"C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0"
    a=base+r"\um\x64";b=base+r"\ucrt\x64";m=r"C:\VS\MSVC\14.52\lib\x64";atl=r"C:\VS\MSVC\14.52\atlmfc\lib\x64"
    e={"LIB":";".join((m,a,b,atl,a.lower(),"",r"C:\private\unknown"))}
    q=L["project_env"](e,lambda p:p,lambda p:str(p).casefold())
    self.assertEqual([x["role"] for x in q["libRows"]],["MSVC","SDK_UM","SDK_UCRT","ATL_MFC","SDK_UM","EMPTY","UNKNOWN"])
    self.assertTrue(q["libRows"][4]["casefoldDuplicate"]);self.assertTrue(q["libRows"][4]["physicalDuplicate"])
    self.assertFalse(q["pairedSdkRoles"]);self.assertEqual(q["sdkDirKeyCount"],0);self.assertNotIn("private",L["canonical"](q).decode())
    e["LIB"]=";".join((m,a,b));q=L["project_env"](e,lambda p:p,lambda p:str(p).casefold())
    self.assertTrue(q["pairedSdkRoles"]);self.assertFalse(q["sdkEnvMatchesPair"])
    e.update(WindowsSdkDir="C:\\Program Files (x86)\\Windows Kits\\10\\",WindowsSDKVersion="10.0.26100.0\\")
    self.assertTrue(L["project_env"](e,lambda p:p,lambda p:str(p).casefold())["sdkEnvMatchesPair"])
 def test_failure_projection_no_text(self):
    try:raise ValueError("secret C:\\Users\\someone\\file")
    except ValueError as exc:q=F["failure_projection"](exc)
    self.assertEqual(q,{"kind":"VALIDATION","frames":[]});self.assertTrue(F["valid_failure_projection"](q))
    self.assertFalse(F["valid_failure_projection"]({"kind":"VALIDATION","frames":[{"role":"C:\\private","line":1}]}))
 def test_scope_and_failure_marker(self):
    e={"RF_PRODUCT_MANAGED_LINK_PROBE_0111":"linker-env"}
    with self.assertRaises(ValueError):L["require"](e)
    e.update({k:"false" for k in L["FALSE_ROLES"]})
    e.update(GITHUB_ACTIONS="true",RUNNER_ENVIRONMENT="github-hosted",RUNNER_OS="Windows",GITHUB_REPOSITORY="blastmann/rillframe-nsh",GITHUB_REF="refs/heads/dot/windows-0111-notice-candidate-intake",GITHUB_EVENT_NAME="workflow_dispatch",GITHUB_RUN_ATTEMPT="1",GITHUB_RUN_ID="42",RF_EXPECTED_RECIPE_SHA="a"*40,RF_EXPECTED_RECIPE_TREE="b"*40,GITHUB_SHA="a"*40)
    with tempfile.TemporaryDirectory() as tmp:
        # TEMP can be a short-name alias on hosted Windows. Resolve our new
        # synthetic root, not any production path, before constructing the fixture.
        root=pathlib.Path(tmp).resolve(strict=True)
        e["RUNNER_TEMP"]=str(root);L["require"](e);w=root/"nsh-0111-producer-42";p=w/"final-link-proxy";p.mkdir(parents=True)
        e.update(RF_PRODUCT_FULLPATH_REPLAY_0111="true",NSH_PRELINK_RECEIPT=str(p/"receipt.json"))
        with self.assertRaises(ValueError):L["require"](e)
        # The same physical directory through a noncanonical alias must still
        # be refused by the unchanged production marker path guard.
        (root/"alias-negative").mkdir();alias=root/"alias-negative"/".."
        self.assertEqual(alias.resolve(strict=True),root);self.assertNotEqual(alias,root)
        alias_env={**e,"RUNNER_TEMP":str(alias),"NSH_PRELINK_RECEIPT":str(alias/"nsh-0111-producer-42"/"final-link-proxy"/"receipt.json")}
        with self.assertRaisesRegex(ValueError,"noncanonical-path"):F["write_product_failure"](alias_env,ValueError("private"))
        self.assertFalse((p/F["FAILURE_MARKER"]).exists());self.assertIsNone(F["read_product_failure"](alias_env))
        try:raise KeyError("private")
        except KeyError as ex:F["write_product_failure"](e,ex)
        row=F["read_product_failure"](e);self.assertEqual(row["failure"]["kind"],"MISSING_KEY");self.assertNotIn("private",str(row));self.assertFalse(row["releaseAuthorized"])
        self.assertIsNone(F["read_product_failure"]({**e,"RF_EXPECTED_RECIPE_SHA":"c"*40}))
        parent=F["parent_failure_row"](e,"CARGO_ROOT",ValueError("private"),row)
        self.assertEqual(parent["runId"],42);self.assertTrue(F["valid_parent_failure"](parent,e))
        self.assertFalse(F["valid_parent_failure"]({**parent,"runAttempt":2},e))
        self.assertFalse(F["valid_parent_failure"]({**parent,"boundary":"private"},e))
        self.assertFalse(F["valid_parent_failure"]({**parent,"proxy":{**row,"tree":"d"*40}},e))
        self.assertTrue(F["valid_parent_failure"](F["parent_failure_row"](e,"PROXY_HOLD",ValueError("private"),None),e))
        with self.assertRaises(ValueError):F["write_product_failure"](e,ValueError("second"))
        (p/F["FAILURE_MARKER"]).write_bytes(b'{"path":"private"}')
        self.assertIsNone(F["read_product_failure"](e))
 def test_report_unobserved_grammar_cwd_and_authority(self):
    e={"RF_EXPECTED_RECIPE_SHA":"a"*40,"RF_EXPECTED_RECIPE_TREE":"b"*40,"GITHUB_RUN_ID":"42","GITHUB_RUN_ATTEMPT":"1"}
    row=L["project_env"]({},lambda p:p,lambda p:p)
    row.update(responseFileCount=0,expandedArgumentCount=0,unknownOptionCount=0,responseParsed=False,cwdRole="PACKAGE_ROOT",scope="EXACT_ROOT_LINKER_ENV_ONLY",rootLinkIntentionallyRefused=True,probeRootLinkInvoked=False,bootstrapProxyLinked=True,productBuildAuthorized=False,releaseAuthorized=False,recipe="a"*40,tree="b"*40,runId=42,runAttempt=1)
    self.assertEqual(L["validate_row"](row,e),row)
    for delta in ({"expandedArgumentCount":1},{"cwdRole":"PRIVATE"},{"runAttempt":2},{"probeRootLinkInvoked":True},{"bootstrapProxyLinked":False},{"releaseAuthorized":True}):
        with self.assertRaises(ValueError):L["validate_row"]({**row,**delta},e)
if __name__=="__main__":unittest.main()
