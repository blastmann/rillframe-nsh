import os,runpy,tempfile,unittest
from pathlib import Path
from unittest.mock import Mock,patch
HERE=Path(__file__).resolve().parent
G=runpy.run_path(str(HERE/"windows-0111-baseline-owner-admission.py"))
O=runpy.run_path(str(HERE/"observe-windows-0111-producer.py"))
R=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"))
N=runpy.run_path(str(HERE/"windows-0111-native-owner-admission.py"))
def hosted():
    return {"RF_NATIVE_BASELINE_0111":"true","RF_NATIVE_0111":"false","RF_NATIVE_HOST_0111":"false","GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Windows","GITHUB_REPOSITORY":G["REPO"],"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_REF":G["REF"],"GITHUB_WORKFLOW_REF":G["WORKFLOW"],"RF_EXPECTED_RECIPE_SHA":"a"*40,"GITHUB_SHA":"a"*40,"RF_EXPECTED_RECIPE_TREE":"b"*40,"GITHUB_RUN_ID":"123"}
class Scope(unittest.TestCase):
    def setUp(self):
        self.raw=(HERE/G["POLICY_FILE"]).read_bytes()
        self.policy=G["verify_policy"](self.raw)
    def test_exact_static_baseline_only_pin_and_prior_refusal(self):
        self.assertEqual(G["sha"](self.raw),G["PROPOSED_POLICY_SHA256"])
        self.assertEqual(G["POLICY_SHA256"],G["PROPOSED_POLICY_SHA256"])
        self.assertEqual(G["require_hosted"](hosted()),self.policy)
        with patch.dict(G["load_policy"].__globals__,{"POLICY_SHA256":None}):
            with self.assertRaisesRegex(ValueError,"BASELINE_ONLY_OWNER_POLICY_NOT_ADMITTED"):G["require_hosted"](hosted())
        with patch.dict(os.environ,hosted(),clear=True):
            self.assertEqual(O["baseline_only_preflight"](),self.policy)
            owner_sha,policy,owner_file=R["require_baseline_owner"]()
            self.assertEqual(owner_sha,G["PROPOSED_POLICY_SHA256"])
            self.assertEqual(policy,self.policy)
            self.assertEqual(owner_file.name,G["POLICY_FILE"])
            self.assertEqual(R["require_baseline_admission"]()[1]["nativeLoadAuthorized"],False)
            # Full native route remains hardfalse even in baseline-only mode.
            with self.assertRaisesRegex(ValueError,"NOT_ADMITTED"):R["require_admission"]()
        self.assertIsNone(N["POLICY_SHA256"])
        self.assertIsNone(R["BASELINE_PROPOSAL_SHA256"])
    def test_explicit_independent_static_pin_only_and_cross_mode_refusals(self):
        glob=G["load_policy"].__globals__
        with patch.dict(glob,{"POLICY_SHA256":G["PROPOSED_POLICY_SHA256"]}):
            self.assertEqual(G["require_hosted"](hosted()),self.policy)
            for k,v in (("RF_NATIVE_BASELINE_0111","false"),("RF_NATIVE_0111","true"),("RF_NATIVE_HOST_0111","true"),("GITHUB_RUN_ATTEMPT","2"),("GITHUB_REF","refs/heads/main"),("GITHUB_WORKFLOW_REF","other"),("GITHUB_SHA","c"*40),("RUNNER_ENVIRONMENT","self-hosted")):
                with self.assertRaises(ValueError):G["require_hosted"](dict(hosted(),**{k:v}))
        with patch.dict(glob,{"POLICY_SHA256":"a"*64}):
            with self.assertRaises(ValueError):G["require_hosted"](hosted())
        with self.assertRaises(ValueError):N["require_hosted"](hosted())
    def test_resealed_policy_authority_and_source_mutation(self):
        for k in ("cargoAuthorized","nativeLoadAuthorized","releaseAuthorized","retentionAuthorized"):
            with self.assertRaises(ValueError):G["verify_policy"](G["canonical"](dict(self.policy,**{k:True})))
        for bad in (dict(self.policy,baselineProofOnly=1),dict(self.policy,scope="windows-0111-hosted-synthetic-native-only"),dict(self.policy,restrictedSourcePins={**self.policy["restrictedSourcePins"],"windows-0111-pe-review.py":"a"*64}),dict(self.policy,extra=True)):
            with self.assertRaises(ValueError):G["verify_policy"](G["canonical"](bad))
    def test_dispatch_modes_strict(self):
        for v,expect in (({},(False,False,False)),(hosted(),(False,False,True)),({"RF_NATIVE_HOST_0111":"true"},(True,False,False)),({"RF_NATIVE_0111":"true"},(False,True,False))):
            self.assertEqual(O["dispatch_options"](v),expect)
        for bad in (dict(hosted(),RF_NATIVE_0111="true"),dict(hosted(),RF_NATIVE_HOST_0111="true"),dict(hosted(),RF_NATIVE_BASELINE_0111="1"),{"RF_NATIVE_0111":"TRUE"}):
            with self.assertRaises(ValueError):O["dispatch_options"](bad)
    def test_baseline_only_main_routes_before_native_build(self):
        # A reviewed typed source-only recipe must refuse baseline requests
        # earlier than the historical product-owner gate, even if that owner
        # is hypothetically parked. Prove the exact variant, not generic drift.
        variant=runpy.run_path(str(HERE/"test-product-evidence-transport.py"))["exact_source_variant_for_product_tests"]()
        expected="SOURCE_TEST_MANIFEST_VARIANT_NONPASS" if variant is not None else "Exact product-only producer admission"
        main=O["main"];owner=Mock(return_value=self.policy);baseline=Mock();native=Mock(side_effect=AssertionError("cannot enter native producer"))
        def globals_for_test():
            return {"run":Mock(side_effect=["a"*40,"b"*40]),"hosted_identity":Mock(return_value={"runId":123}),"attest_source_paths":Mock(),"baseline_only_preflight":owner,"run_baseline_only":baseline,"native_preflight":native}
        first=globals_for_test()
        with patch.dict(os.environ,hosted(),clear=True),patch.dict(main.__globals__,first):
            with self.assertRaisesRegex(ValueError,expected):main()
        baseline.assert_not_called();native.assert_not_called();owner.assert_not_called()
        if variant is not None:
            for name in ("run","hosted_identity","attest_source_paths"):first[name].assert_not_called()
        actual_loader=runpy.run_path;loaded_names=[]
        def parked(path,*args,**kw):
            loaded_names.append(Path(path).name)
            loaded=actual_loader(path,*args,**kw)
            if Path(path).name=="windows-0111-product-owned-link.py":return {**loaded,"APPROVED_PRODUCT_JOB_SHA256":None}
            return loaded
        second=globals_for_test()
        with patch.dict(os.environ,hosted(),clear=True),patch.dict(main.__globals__,second),patch.object(runpy,"run_path",side_effect=parked):
            if variant is None:main()
            else:
                with self.assertRaisesRegex(ValueError,expected):main()
        if variant is None:
            baseline.assert_called_once_with({"runId":123},self.policy);native.assert_not_called()
        else:
            baseline.assert_not_called();native.assert_not_called();owner.assert_not_called()
            for name in ("run","hosted_identity","attest_source_paths"):second[name].assert_not_called()
            self.assertEqual(loaded_names,["windows-0111-source-test-manifest-variant.py"])
    def test_baseline_only_owned_scratch_never_creates_cargo_home(self):
        fn=O["run_baseline_only"];observe=Mock();attest=Mock()
        with tempfile.TemporaryDirectory() as d:
            # Hosted Windows tempfile may return an 8.3 spelling. Compare
            # the exact canonical target the production gate already uses.
            root=Path(d).resolve(strict=True);work=root/"nsh-0111-producer-123";paths={"checked_hosted_paths":Mock()}
            # Deliberate noncanonical lexical spelling, independent of
            # whether 8.3 short filenames are enabled on this test volume.
            alias_child=root/"alias-component";alias_child.mkdir()
            alias=alias_child/".."
            self.assertNotEqual(alias,root);self.assertEqual(alias.resolve(strict=True),root)
            with patch.dict(os.environ,{**hosted(),"RUNNER_TEMP":str(alias)},clear=True),patch.dict(fn.__globals__,{"baseline_only_preflight":Mock(return_value=self.policy),"runpy":Mock(run_path=Mock(return_value=paths)),"observe_owned_baseline":observe,"attest_source_paths":attest}):
                fn({"runId":123},self.policy)
                self.assertTrue(work.is_dir());self.assertFalse((work/"cargo").exists());self.assertFalse((root/"nsh-desktop-cargo").exists())
                observe.assert_called_once_with(work,{"runId":123},self.policy,paths)
                with self.assertRaises(ValueError):fn({"runId":123},self.policy)
    def test_same_existing_workflow_default_off_and_separate_upload(self):
        text=(HERE.parent/".github/workflows/rillframe-windows-desktop-release-r2.yml").read_text(encoding="utf8")
        self.assertIn("observe_0111_native_baseline:",text)
        self.assertIn("RF_NATIVE_BASELINE_0111: ${{ inputs.observe_0111_native_baseline }}",text)
        self.assertIn("GIT_CONFIG_KEY_0: core.autocrlf",text)
        self.assertIn("(inputs.observe_0111_native || inputs.observe_0111_native_baseline) && steps.observe.outputs.native_baseline_ready",text)
        self.assertEqual(text.count("/native-baseline-evidence/native-baseline-evidence.json"),1)
if __name__=="__main__":unittest.main()
