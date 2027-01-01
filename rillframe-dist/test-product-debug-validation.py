"""Synthetic schema-2 subvalidator tests, no Job or actual product authority."""
import copy,hashlib,pathlib,runpy,unittest
H=pathlib.Path(__file__).resolve().parent
V=runpy.run_path(str(H/"windows-0111-product-debug-validation.py"))
# In the repository these two sources are adjacent. The independent scratch
# runner supplies the exact reviewed D file through its globals override.
D=globals().get("PINNED_PLAN")
if D is None:
    p=H/"windows-0111-product-debug-plan.py"
    assert hashlib.sha256(p.read_bytes()).hexdigest()==V["DEBUG_PLAN_SHA256"]
    D=runpy.run_path(str(p))
def sha(s):return hashlib.sha256(s.encode()).hexdigest()
def meta(s):return {"bytes":len(s),"sha256":sha(s)}

def example():
    sides={}
    for tag in ("first","second"):
        sides[tag]={k:{"meta":meta(k if k not in ("pdb","exp") else tag+k),"identitySha256":sha(tag+k+"-id")} for k in V["FILE_ROLES"]}
    eq={k:sides["first"][k]["meta"]==sides["second"][k]["meta"] for k in V["FILE_ROLES"]}
    pair={"codeview":{"basename":"nsh_platform_windows.pdb","guid":"1"*32,"age":1},"repro":[{"kind":"LENGTH_PREFIXED_BYTES","payload":meta("length-prefixed-test-data")}],"pdbMatchesCodeview":True}
    o={"schema":2,"scope":"HELD_SIX_OUTPUT_METADATA_OBSERVATION_ONLY",**sides,"rawDigestEquality":eq,"rawByteEquality":eq.copy(),"allOutputDigestEqual":False,"fullRawByteEqualityVerified":False,
       "identityObservation":{"first":pair,"second":copy.deepcopy(pair)},"codeviewIdentityEqual":True,"reproEqual":True,**dict.fromkeys(V["FALSE_OUTPUT"],False)}
    debug=[{"role":r,"pathSha256":sha(r+"-path"),"meta":m.copy(),"identitySha256":sha(r+"-id")} for r,m in V["DEBUG_META"].items()]
    linked=[]
    for i,(n,suffix,role) in enumerate((("def",".def","owned-root-scratch"),("obj",".o","owned-root-scratch"),("lib",".rlib","target"),("atl",".lib","msvc-atlmfc-lib"),("lib",".rlib","target"))):
        linked.append({"ordinal":i,"pathSha256":sha(n+"-path"),"role":role,"suffix":suffix,**meta(n),"physicalIdentitySha256":sha(n+"-id"),"sourceEvidenceSha256":None})
    linked.append({"ordinal":len(linked),"pathSha256":sha("msvcrt-path"),"role":"msvc-lib","suffix":".lib",**D["DEFAULT_CRT_META"],"physicalIdentitySha256":sha("msvcrt-id"),"sourceEvidenceSha256":None})
    registry=[]
    for role,spec in D["registry_specs"]().items():
        q={"role":role,"rootPathSha256":sha(role+"-root-path"),"rootIdentitySha256":sha(role+"-root-id")}
        for key,pin in (("sourceArchive","archiveMeta"),("buildSource","buildMeta"),("importLibrary","libraryMeta")):
            q[key]={"pathSha256":sha(role+key+"-path"),"meta":spec[pin].copy(),"identitySha256":sha(role+key+"-id")}
        m=q["importLibrary"];linked.append({"ordinal":len(linked),"pathSha256":m["pathSha256"],"role":role,"suffix":".lib",**m["meta"],"physicalIdentitySha256":m["identitySha256"],"sourceEvidenceSha256":None});registry.append(q)
    typed=[{"kind":"debugger","role":r["role"],"pathSha256":r["pathSha256"]} for r in debug]+[{"kind":"linked","role":r["role"],"pathSha256":r["pathSha256"]} for r in linked]
    for i,r in enumerate(typed):r["ordinal"]=i
    side={"schema":2,"debugPlanSha256":V["DEBUG_PLAN_SHA256"],"debugObservation":o,"debuggerRows":debug,"typedRows":typed,
          "inputRows":linked,"uniqueInputCount":7,"unattributedInputCount":8,"registryMaterials":registry,"preheldDefaultLibrary":{"role":D["DEFAULT_CRT_ROLE"],"pathSha256":sha("msvcrt-path"),"meta":D["DEFAULT_CRT_META"].copy(),"identitySha256":sha("msvcrt-id")},
          "firstArgumentBinding":{"responseRows":[{"identitySha256":sha("first-argv-id")}]},
          "secondArgumentResponse":{"identitySha256":sha("second-argv-id")}}
    for tag in sides:
        for k,suffix in (("dll","Dll"),("map","Map"),("rsp","Rsp")):side[tag+suffix]=sides[tag][k]["meta"].copy()
        outputs={k:r["meta"].copy() for k,r in sides[tag].items()}
        side[tag+"ManagedClaim"]={"controlledAuxiliaryDrain":True,"controlledAuxiliaryProof":{"preOutput":outputs,"postOutput":copy.deepcopy(outputs)}}
    return side

class Cases(unittest.TestCase):
    def check(self,s):self.assertTrue(V["validate_debug"](s,D))
    def bad(self,s):
        with self.assertRaises(ValueError):V["validate_debug"](s,D)
    def test_exact_pair_and_archive_repeat(self):
        side=example();self.check(side)
        self.assertFalse(side["debugObservation"]["fullRawByteEqualityVerified"])
        self.assertFalse(side["debugObservation"]["productReplayQualified"])
    def test_preheld_default_projection_must_bind_actual_recovered_row(self):
        s=example();self.check(s)
        for f in (lambda s:s["preheldDefaultLibrary"].update(role="OTHER"),lambda s:s["preheldDefaultLibrary"].update(identitySha256="0"*64),lambda s:s["preheldDefaultLibrary"]["meta"].update(bytes=1),lambda s:s["preheldDefaultLibrary"].update(pathSha256=s["inputRows"][3]["pathSha256"]),lambda s:s["inputRows"][5].update(role="target")):
            s=example();f(s);self.bad(s)
    def test_exact_registry_source_import_projection_no_other_roles(self):
        self.check(example())
        for f in (lambda s:s["registryMaterials"].reverse(),lambda s:s["registryMaterials"][0]["sourceArchive"]["meta"].update(bytes=1),lambda s:s["registryMaterials"][0]["buildSource"].update(identitySha256=s["registryMaterials"][0]["importLibrary"]["identitySha256"]),lambda s:s["registryMaterials"][0]["importLibrary"].update(pathSha256=s["registryMaterials"][1]["importLibrary"]["pathSha256"]),lambda s:s["inputRows"][-1].update(role="target"),lambda s:s["registryMaterials"][0].update(rootPathSha256=s["inputRows"][0]["pathSha256"])):
            t=example();f(t);self.bad(t)
    def test_all_equal_derived_not_authority(self):
        s=example();o=s["debugObservation"]
        for k in V["FILE_ROLES"]:o["second"][k]["meta"]=o["first"][k]["meta"].copy()
        for key in ("preOutput","postOutput"):s["secondManagedClaim"]["controlledAuxiliaryProof"][key]={k:r["meta"].copy() for k,r in o["second"].items()}
        for key in ("rawDigestEquality","rawByteEquality"):o[key]=dict.fromkeys(V["FILE_ROLES"],True)
        o["allOutputDigestEqual"]=o["fullRawByteEqualityVerified"]=True
        self.check(s);self.assertFalse(o["releaseAuthorized"])
    def test_authority_and_shape_refused(self):
        for k in V["FALSE_OUTPUT"]:
            s=example();s["debugObservation"][k]=True;self.bad(s)
        for k,value in (("schema",True),("debugPlanSha256","0"*64)):
            s=example();s[k]=value;self.bad(s)
        s=example();s["debugObservation"]["unexpected"]=False;self.bad(s)
    def test_meta_pair_and_controlled_bindings(self):
        for f in (lambda s:s["firstDll"].update(bytes=7),
                  lambda s:s["debugObservation"]["second"]["pdb"]["meta"].update(bytes=2**30),
                  lambda s:s["firstManagedClaim"]["controlledAuxiliaryProof"]["postOutput"].pop("exp"),
                  lambda s:s["secondManagedClaim"]["controlledAuxiliaryProof"]["preOutput"]["pdb"].update(bytes=0),
                  lambda s:s["debugObservation"]["rawByteEquality"].update(exp=True),
                  lambda s:s["debugObservation"].update(fullRawByteEqualityVerified=True),
                  lambda s:s["debugObservation"]["identityObservation"]["second"]["codeview"].update(age=2),
                  lambda s:s["debugObservation"]["identityObservation"]["first"]["repro"].clear(),
                  lambda s:s["debugObservation"]["identityObservation"]["first"].update(pdbMatchesCodeview=False)):
            s=example();f(s);self.bad(s)
    def test_natural_binding(self):
        s=example();s["firstManagedClaim"]={"controlledAuxiliaryDrain":False};self.check(s)
        s["firstManagedClaim"]["controlledAuxiliaryProof"]={};self.bad(s)
    def test_debugger_held_pin_and_role_order(self):
        def retype(s):
            s["typedRows"]=[{"kind":"debugger","role":r["role"],"pathSha256":r["pathSha256"]} for r in s["debuggerRows"]]+[{"kind":"linked","role":r["role"],"pathSha256":r["pathSha256"]} for r in s["inputRows"]]
            for i,r in enumerate(s["typedRows"]):r["ordinal"]=i
        import itertools
        # Rust sysroot enumeration is unordered. All 24 permutations retain
        # the observed raw order in typed rows; generated roles stay fixed.
        for order in itertools.permutations(range(4)):
            s=example();old=s["debuggerRows"][:4];s["debuggerRows"][:4]=[old[i] for i in order];retype(s);self.check(s)
        for f in (lambda s:s["debuggerRows"][0]["meta"].update(bytes=1),
                  lambda s:s["debuggerRows"][4]["meta"].update(sha256="0"*64),
                  lambda s:s["debuggerRows"].reverse(),
                  lambda s:s["debuggerRows"].__setitem__(slice(4,7),list(reversed(s["debuggerRows"][4:]))),
                  lambda s:s["debuggerRows"].__setitem__(slice(4,7),[]),
                  lambda s:s["debuggerRows"][0].update(role="OTHER"),
                  lambda s:s["debuggerRows"][0].update(role="DEBUGGER_LIBSTD",meta=V["DEBUG_META"]["DEBUGGER_LIBSTD"].copy()),
                  lambda s:s["debuggerRows"][1].update(pathSha256=s["debuggerRows"][0]["pathSha256"])):
            s=example();f(s);retype(s);self.bad(s)
        s=example();s["debuggerRows"][0],s["debuggerRows"][1]=s["debuggerRows"][1],s["debuggerRows"][0];self.bad(s)
    def test_identity_cross_domain_refused(self):
        for f in (lambda s:s["debugObservation"]["second"]["exp"].update(identitySha256=s["debugObservation"]["first"]["dll"]["identitySha256"]),
                  lambda s:s["debuggerRows"][0].update(identitySha256=s["debugObservation"]["first"]["dll"]["identitySha256"]),
                  lambda s:s["inputRows"][0].update(physicalIdentitySha256=s["debuggerRows"][0]["identitySha256"]),
                  lambda s:s["inputRows"][1].update(physicalIdentitySha256=s["inputRows"][0]["physicalIdentitySha256"]),
                  lambda s:s["secondArgumentResponse"].update(identitySha256=s["inputRows"][0]["physicalIdentitySha256"])):
            s=example();f(s);self.bad(s)
    def test_linked_counts_repeat_and_typed_inverse(self):
        for f in (lambda s:s["inputRows"][0].update(suffix=".obj"),
                  lambda s:s["inputRows"][4].update(bytes=999),
                  lambda s:s.update(uniqueInputCount=4),
                  lambda s:s["typedRows"][0].update(ordinal=1),
                  lambda s:s["typedRows"][1].update(role="DEBUGGER_LIBSTD"),
                  lambda s:s["typedRows"][4].update(pathSha256="a"*64),
                  lambda s:s["typedRows"].pop()):
            s=example();f(s);self.bad(s)
        s=example()
        for i in (2,4):s["inputRows"][i]["suffix"]=".obj"
        self.bad(s)
    def test_pair_empty_repro_semantics(self):
        s=example()
        for pair in s["debugObservation"]["identityObservation"].values():pair["repro"]=[{"kind":"EMPTY","payload":{"bytes":0,"sha256":sha("")}}]
        self.check(s)
        s["debugObservation"]["identityObservation"]["first"]["repro"][0]["payload"]["sha256"]="f"*64
        self.bad(s)
if __name__=="__main__":unittest.main()
