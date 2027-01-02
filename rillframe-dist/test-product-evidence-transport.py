"""Dormant product receipt workflow boundary tests; no Cargo or actual authority."""
import copy,json,pathlib,runpy,unittest
from unittest.mock import patch
HERE=pathlib.Path(__file__).resolve().parent
T=runpy.run_path(str(HERE/"windows-0111-product-evidence-transport.py"))
V=runpy.run_path(str(HERE/"windows-0111-v6-validation.py"))
OLD=runpy.run_path(str(HERE/"test-windows-0111-v6-validation.py"))
# The source-only variant intentionally refuses the historical product and
# parked Git-core loader pins. This pure test never rewrites those pins or
# accepts a generic drift: the exact reviewed source variant must be proven.
SOURCE_NAME="windows-0111-source-compile-diagnostic.py"
OLD_SOURCE_SHA="668a6a724f37b0aca97f901abd88a07516898c76c592df206b7625ca07399693"
VARIANT_SOURCE_SHA="350d3a175b8b8cc965e74f96bd325d571cac65cd3aa7697db340e816680d4266"
def exact_source_variant_for_product_tests():
    import subprocess
    build=(HERE.parent/"crates/nsh-platform-windows/build.rs").read_bytes()
    current=(HERE/SOURCE_NAME).read_bytes()
    if T["sha"](build)=="32d44c5a0cb50f68951beefdc98130e73297dc83f02787ff3b405b161e5b6858":
        if T["sha"](current)!=OLD_SOURCE_SHA:raise ValueError("legacy exact product source changed")
        return None
    helper=runpy.run_path(str(HERE/"windows-0111-source-test-manifest-variant.py"))
    def git(args):return subprocess.check_output(["git",*args],cwd=HERE.parent,timeout=30)
    head=git(["rev-parse","HEAD"]).decode("ascii").strip();tree=git(["rev-parse","HEAD^{tree}"]).decode("ascii").strip()
    proof=helper["verify_recipe_variant"](git,{"GITHUB_SHA":head,"RF_EXPECTED_RECIPE_SHA":head,"RF_EXPECTED_RECIPE_TREE":tree},build,(HERE.parent/helper["HOST_MANIFEST"]).read_bytes())
    if proof["variant"]!=helper["variant_receipt"](head,tree) or proof["qualificationAuthority"] is not False:raise ValueError("exact source-only variant projection")
    if T["sha"](current)!=VARIANT_SOURCE_SHA or git(["show",head+":rillframe-dist/"+SOURCE_NAME])!=current:raise ValueError("exact variant source bytes")
    historical=git(["show",helper["ORIGINAL_RECIPE_PARENT"]+":rillframe-dist/"+SOURCE_NAME])
    if T["sha"](historical)!=OLD_SOURCE_SHA:raise ValueError("historical product dependency changed")
    return proof

def assert_product_replay_admission(test,review,variant):
    if variant is None:return review["admit"]()
    test.assertEqual(review["PINS"][SOURCE_NAME],OLD_SOURCE_SHA)
    # Every other current dependency retains the existing exact pin. The one
    # reviewed source-only delta must be refused by the actual legacy loader.
    mismatches={name:pin for name,pin in review["PINS"].items() if T["sha"]((HERE/name).read_bytes())!=pin}
    test.assertEqual(mismatches,{SOURCE_NAME:OLD_SOURCE_SHA})
    with test.assertRaisesRegex(ValueError,"exact product consumer dependency"):review["admit"]()

class Transport(unittest.TestCase):
 def test_tracked_policy_is_dormant_and_ambient_policy_denied(self):
    self.assertIsNone(T["workflow_policy"]({},"a"*40,"b"*40))
    for env in ({T["POLICY"]:"{}"},{T["MODE"]:"invalid"},{T["MODE"]:"true"},{T["MODE"]:"true","RF_STANDARD_USER_NATIVE_0111":"true",T["POLICY"]:"{}"}):
        with self.assertRaises(ValueError):T["workflow_policy"](env,"a"*40,"b"*40)
    env={T["MODE"]:"true","RF_STANDARD_USER_NATIVE_0111":"true"}
    raw=(HERE/T["MATERIAL_FILE"]).read_bytes();self.assertEqual(T["workflow_policy"](env,"a"*40,"b"*40),T["_policy_from_tracked"](raw,"a"*40,"b"*40))
    with patch.dict(T["workflow_policy"].__globals__,{"ordinary":lambda *_:b"null\n"}),self.assertRaisesRegex(ValueError,"PRODUCT_JOB_MATERIAL_DORMANT"):T["workflow_policy"](env,"a"*40,"b"*40)
    old=(HERE/"windows-0111-product-controlled-material-proposal.json").read_bytes()
    with patch.dict(T["workflow_policy"].__globals__,{"ordinary":lambda *_:old}),self.assertRaisesRegex(ValueError,"no fallback"):T["workflow_policy"](env,"a"*40,"b"*40)
 def test_only_exact_canonical_tracked_shape_gets_current_head_tree(self):
    keys="schema scope linker gitExecutable imagePins maxSeconds maxMembers controlledAuxiliaryAllowed releaseAuthorized".split()
    template={k:None for k in keys};raw=T["body"](template)+b"\n"
    # Pure parser only; invalid synthetic material is never admitted by owner.
    actual=json.loads(T["_policy_from_tracked"](raw,"a"*40,"b"*40))
    self.assertEqual(actual,{**template,"recipe":"a"*40,"tree":"b"*40})
    for bad in (raw+b"\n",T["body"]({**template,"recipe":"c"*40})+b"\n"):
        with self.assertRaises(ValueError):T["_policy_from_tracked"](bad,"a"*40,"b"*40)
 def test_product_full_v6_not_accepted_by_legacy_and_reverse(self):
    ordinary=OLD["synthetic_v6"]();V["validate_v6"](ordinary)
    with self.assertRaises(ValueError):V["validate_product_v6"](ordinary)
    product=copy.deepcopy(ordinary)
    direct=product["directRootLink"];direct["schema"]="windows-0111-direct-root-link-product-v2";direct["productReplay"]={"bytes":8,"sha256":T["sha"](b"sidecar!")}
    V["validate_product_v6"](product)
    with self.assertRaises(ValueError):V["validate_v6"](product)
    bad=copy.deepcopy(product);bad["toolchainObservation"]["actualLinkerInvocationObserved"]=False
    with self.assertRaises(ValueError):V["validate_product_v6"](bad)
 def test_explicit_product_transport_revalidates_same_sidecar_source_graph_layout_step(self):
    product=OLD["synthetic_v6"]()
    direct=product["directRootLink"];direct["schema"]="windows-0111-direct-root-link-product-v2";direct["productReplay"]={"bytes":8,"sha256":T["sha"](b"sidecar!")}
    exact=(b"sidecar!",b"source",b"graph",b"layout",b"step")
    reviewed={"scope":"STRUCTURAL_TEST_ONLY","rightsApproved":False,"releaseAuthorized":False}
    def verify(receipt,*rows):
        self.assertEqual(receipt,product)
        if rows!=exact:raise ValueError("current proof differs")
        return reviewed
    inputs=(*exact,T["body"](reviewed)+b"\n")
    call=lambda p,x:T["_verify"](product,product=p,inputs=x,validation=V,reviewer={"verify":verify,"body":T["body"]})
    self.assertEqual(call(True,inputs),T["sha"](inputs[-1]))
    for x in (None,inputs[:5],(*inputs[:5],b"bad"),(b"wrong",*inputs[1:])):
        with self.assertRaises(ValueError):call(True,x)
    with self.assertRaises(ValueError):call(False,inputs)
    with self.assertRaises(ValueError):call(False,None)
 def test_live_pin_checkout_exact_committed_bytes(self):
    import subprocess
    # Hosted checkout explicitly sets core.autocrlf=false. Source digests
    # must never authenticate an alternative Windows worktree spelling.
    names=("windows-0111-product-debug-plan.py","windows-0111-product-owned-link.py",
           "windows-0111-product-debug-route.py","windows-0111-product-root-route.py",
           "windows-0111-product-debug-validation.py","windows-0111-product-debug-job-material.json",
           "windows-0111-product-evidence-transport.py","windows-0111-product-replay-validation.py",
           "windows-0111-source-first-git-core.py","windows-0111-host-git-core-observation.py",
           "observe-windows-0111-producer.py","test-product-evidence-transport.py")
    for name in names:
        raw=(HERE/name).read_bytes()
        committed=subprocess.check_output(["git","cat-file","blob","HEAD:rillframe-dist/"+name],cwd=HERE.parent,timeout=15)
        self.assertEqual(raw,committed,"reviewed source bytes must match hosted committed LF blob: "+name)
        self.assertNotIn(b"\r\n",committed)
 def test_current_exact_source_loaders_and_no_historical_source_pin_rewrites(self):
    observer=runpy.run_path(str(HERE/"observe-windows-0111-producer.py"))
    h=observer["host_git_core_observation"]();g=observer["source_first_git_core"]()
    self.assertIsNone(h["APPROVED_HOST_GIT_CORE_OBSERVATION_SHA256"])
    self.assertIsNone(g["APPROVED_GIT_CORE_OBSERVATION_SHA256"])
    composite=runpy.run_path(str(HERE/"windows-0111-source-first-composite.py"))
    route=runpy.run_path(str(HERE/"windows-0111-product-root-route.py"))
    owner=route["exact_source"]("windows-0111-product-owned-link.py",route["OWNER_SHA"])
    seam=route["exact_source"]("windows-0111-product-fullpath-seam.py",route["SEAM_SHA"])
    route["exact_source"]("windows-0111-final-link-proof.py",route["FINAL_SHA"])
    review=runpy.run_path(str(HERE/"windows-0111-product-replay-validation.py"))
    self.assertEqual(owner["APPROVED_PRODUCT_JOB_SHA256"],owner["sha"]((HERE/"windows-0111-product-controlled-material-proposal.json").read_bytes()[:-1]))
    variant=exact_source_variant_for_product_tests();assert_product_replay_admission(self,review,variant)
    self.assertEqual(composite["POLICY_SHA256"],composite["sha"](composite["canonical"](composite["policy"]())));self.assertIsNone(composite["PROBE_POLICY_SHA256"])
    if variant is not None:
        self.assertEqual(h["DEPS"][SOURCE_NAME],OLD_SOURCE_SHA)
        self.assertEqual(g["DEPS"][SOURCE_NAME],OLD_SOURCE_SHA)
        with self.assertRaisesRegex(ValueError,"HOST_GIT_CORE_OBSERVATION_NONPASS"):h["load"](SOURCE_NAME)
        with self.assertRaisesRegex(ValueError,"GIT_CORE_OBSERVATION_NONPASS"):g["load"](SOURCE_NAME)
    for name in h["DEPS"]:
        if variant is not None and name==SOURCE_NAME:continue # explicitly refused above
        h["load"](name)
    for name,pin in {**g["DEPS"],**composite["SHARED_PINS"],**composite["EXTRA_PINS"],**review["PINS"],**owner["DEPENDENCIES"]}.items():
        if variant is not None and name==SOURCE_NAME:
            self.assertEqual(pin,OLD_SOURCE_SHA)
            self.assertEqual(T["sha"]((HERE/name).read_bytes()),VARIANT_SOURCE_SHA)
            continue # exact historical preimage and actual refusals proven above
        self.assertEqual(T["sha"]((HERE/name).read_bytes()),pin,name)
        # Read exactly the pinned bytes, not a mocked run_path or dynamic pin.
        runpy.run_path(str(HERE/name))
    src=__import__("inspect").getsource(owner["exact_recipe"])
    self.assertIn("windows-0111-product-evidence-transport.py",src);self.assertIn("windows-0111-product-job-material.json",src)
    producer=runpy.run_path(str(HERE/"observe-windows-0111-producer.py"));producer_src=__import__("inspect").getsource(producer["producer_main"])
    self.assertLess(producer_src.index("Exact product-only producer admission"),producer_src.index("runtime-system-preflight"))
 def test_workflow_exact_product_artifact_allowlist_and_explicit_inputs(self):
    path=HERE.parent/".github/workflows/rillframe-windows-desktop-release-r2.yml"
    raw=path.read_text("utf-8")
    self.assertIn("observe_0111_product_replay:",raw)
    self.assertIn("RF_PRODUCT_FULLPATH_REPLAY_0111: "+'$'+"{{ inputs.observe_0111_product_replay }}",raw)
    self.assertNotIn("RF_PRODUCT_LINK_JOB_POLICY_JSON: ",raw)
    start=raw.index("- name: Upload separately validated product replay metadata only")
    stop=raw.index("- name: Upload separately validated pre-product nonpass metadata only",start)
    section=raw[start:stop];self.assertIn("steps.observe.outputs.product_evidence_ready == 'true'",section)
    prefix=('$'+"{{ runner.temp }}/nsh-0111-producer-"+'$'+"{{ github.run_id }}/")
    rows={x.strip()[len(prefix):] for x in section.splitlines() if x.strip().startswith(prefix)}
    self.assertEqual(rows,{"evidence/producer-evidence.json","evidence/cargo-review.json","evidence/workspace-asset-candidates.json","evidence/SHA256SUMS","final-link-proxy/product-fullpath-replay.json","product-replay-structural-review.json","standard-source-first.json","product-layout.json","product-layout-step.json"})
if __name__=="__main__":unittest.main()
