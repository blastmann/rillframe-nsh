"""Pure dormant seam tests. No actual process, filesystem hold, link or CI."""
import pathlib,runpy,unittest
from contextlib import contextmanager
from unittest.mock import patch
HERE=pathlib.Path(__file__).resolve().parent
M=runpy.run_path(str(HERE/"windows-0111-product-fullpath-seam.py"))
S=runpy.run_path(str(HERE/"test-product-fullpath-replay-plan.py"))
P=M["P"];F=P["F"];RAW=(HERE/M["TINY_FILE"]).read_bytes();W=M["tiny_witness"](RAW);LINKER=W["linker"]
ARGS,WORK,TARGET,OUT,MAP,ROOTS,NAMES,DATA,EXPLICIT,DLL=(S[k] for k in ("ARGS","WORK","TARGET","OUT","MAP","ROOTS","NAMES","DATA","EXPLICIT","DLL"))
RSP=S["rsp"](NAMES)
DIRS={n:{"path":n,"identity":(1,0,i+1,0,0,1)} for i,n in enumerate(sorted(set(ROOTS.values())|{WORK}))}
CONTEXT=M["execution_binding"](WORK,{},ROOTS,DIRS)
def job(args,identity):
    return {"scope":"EXACT_PRODUCT_ROOT_MANAGED_LINK_ONLY","argvSha256":M["sha"](M["body"](args)),"executionContextSha256":CONTEXT,"linker":LINKER,"rootIdentitySha256":identity*64,"assignedBeforeResume":True,"rootExitCode":0,"jobTotal":2,"jobActive":0,"allLifetimeMembersObserved":True,"stdoutEof":True,"stderrEof":True,"stdout":{"bytes":3,"sha256":M["sha"](b"log")},"stderr":{"bytes":0,"sha256":M["sha"](b"")},"naturalDrain":True,"forcedTermination":False,"controlledAuxiliaryDrain":False,"authority":False}
class TestSeam(unittest.TestCase):
 def test_actual_tiny_exact_only(self):
    self.assertEqual(W["roleOrder"],list(M["ROLES"]))
    self.assertEqual(W["origin"]["artifact"],18308087699);self.assertFalse(W["productClosure"])
    for bad in (RAW[:-1],RAW+b" ",RAW.replace(b"REVIEW_REQUIRED",b"SUCCESS")):
        with self.assertRaises(ValueError):M["tiny_witness"](bad)
 def test_dormant_before_callbacks(self):
    def forbidden(*a):self.fail("callback touched while dormant")
    with patch.dict(M["admit"].__globals__,{"OWNER_ADMISSION_SHA256":None}),self.assertRaisesRegex(ValueError,"DORMANT"):M["second_candidate"](RAW,LINKER,ARGS,{},None,WORK+r"\final-link-scratch",WORK,TARGET,OUT,MAP,WORK,{},DIRS,CONTEXT,[],None,None,None,ROOTS,{},None,forbidden,forbidden,forbidden)
    self.assertEqual(M["OWNER_ADMISSION_SHA256"],M["sha"](M["body"](M["owner_policy"](W))));self.assertEqual(P["APPROVED_TINY_ACTUAL_SHA256"],M["TINY_SHA"]);P["require_admitted"](LINKER,M["TINY_SHA"])
 def test_original_response_bound_exactly(self):
    scratch=WORK+r"\final-link-scratch";name=scratch+r"\root.rsp";raw=P["response_bytes"](ARGS)
    h={"path":name,"meta":F["meta"](raw),"identity":(1,0,99,len(raw),0,1),"chunks":lambda:iter((raw,))}
    expanded,binding=M["expand_held"](["@"+name],{name:h},scratch)
    self.assertEqual(expanded,ARGS);self.assertEqual(binding["expandedSha256"],M["sha"](M["body"](ARGS)))
    for orig,held in ((["@"+name],{}),(["@"+name],{name:{**h,"chunks":lambda:iter((raw+b"x",))}}),(["@"+name,"@"+name],{name:h})):
        with self.assertRaises(ValueError):M["expand_held"](orig,held,scratch)
    other=P["response_bytes"](["normal.lib"]);other_h={**h,"meta":F["meta"](other),"identity":(1,0,99,len(other),0,1),"chunks":lambda:iter((other,))}
    self.assertNotEqual(M["expand_held"](["@"+name],{name:other_h},scratch)[1],binding)
 def test_product_job_no_tiny_or_unknown_or_forced(self):
    actual=job(ARGS,"a")
    self.assertEqual(M["validate_managed_link"](actual,ARGS,LINKER,CONTEXT),actual)
    for k,v in (("controlledAuxiliaryDrain",True),("forcedTermination",True),("naturalDrain",False),("allLifetimeMembersObserved",False),("jobActive",1),("assignedBeforeResume",False),("stderrEof",False),("rootExitCode",2),("argvSha256","0"*64)):
        with self.subTest(key=k),self.assertRaises(ValueError):M["validate_managed_link"]({**actual,k:v},ARGS,LINKER,CONTEXT)
 def run_candidate(self,mode):
    events=[];handles={};scratch=WORK+r"\final-link-scratch";name=scratch+r"\original.rsp";original_raw=P["response_bytes"](ARGS);original_argv=["@"+name];responses={name:{"path":name,"meta":F["meta"](original_raw),"identity":(1,0,98,len(original_raw),0,1),"chunks":lambda:iter((original_raw,))}};binding=M["expand_held"](original_argv,responses,scratch)[1];allhandles={n:{"path":n,"meta":F["meta"](DATA[n]),"identity":(1,0,i+1,len(DATA[n]),0,1),"chunks":lambda n=n:iter((DATA[n],))} for i,n in enumerate(dict.fromkeys(NAMES))}
    direct={n:allhandles[n] for n in EXPLICIT}
    @contextmanager
    def parents(names):
        self.assertEqual(set(names),set(NAMES));events.append("parents-open")
        try:yield
        finally:events.append("parents-close")
    @contextmanager
    def held(n,root,limit):
        h=dict(allhandles[n])
        if mode=="IDENTITY" and n==EXPLICIT[0]:h["identity"]=(1,0,99,len(DATA[n]),0,1)
        handles[n]=h;events.append(("held",n))
        try:yield h
        finally:events.append(("close",n))
    @contextmanager
    def second(plan,state):
        self.assertFalse(state["closed"]);self.assertEqual(set(state["handles"]),set(NAMES));events.append("second-prepare")
        if mode=="PLAN_MUTATION":plan["secondArgs"]=["/EXTRA"];plan["secondResponse"]=P["response_bytes"](plan["secondArgs"]);plan["secondResponsePath"]=WORK+r"\foreign.rsp"
        response=plan["secondResponse"];argument={"path":plan["secondResponsePath"],"meta":F["meta"](response),"identity":(1,0,99,len(response),0,1),"chunks":lambda:iter((response,))}
        if mode=="ARG_RESPONSE":argument["chunks"]=lambda:iter((response+b"x",))
        if mode=="BAD_ID":argument["identity"]=(1,0,-1,len(response),0,1)
        @contextmanager
        def invoke():
            events.append("second")
            if mode=="PLAN_LATE":plan["secondArgs"]=["/EXTRA"]
            rsp=RSP if mode!="ORDER" else S["rsp"](NAMES[::-1])
            j=job(["@"+plan["secondResponsePath"]],"a" if mode=="SAME_ROOT" else "b")
            if mode=="FORCED":j["forcedTermination"]=True
            if mode=="CHANGED":handles[EXPLICIT[0]]["chunks"]=lambda:iter((b"changed",))
            if mode=="ORIGINAL_CHANGED":responses[name]["chunks"]=lambda:iter((original_raw+b"x",))
            if mode=="ARG_AFTER":argument["chunks"]=lambda:iter((response+b"x",))
            self.last_second=j
            try:yield {"job":j,"rsp":rsp,"dll":DLL}
            finally:
                if mode=="MUTABLE":j["authority"]=True
                events.append("invoke-close")
        try:yield {"argumentResponse":argument,"invoke":invoke}
        finally:
            if mode=="FIRST_MUTABLE":self.last_first["authority"]=True
            if mode=="PLAN_EXIT":plan["secondResponsePath"]=WORK+r"\foreign.rsp"
            events.append("second-close")
    plan=P["plan"](ARGS,WORK,TARGET,OUT,MAP,{});first=[*original_argv,plan["firstExtraOption"]]
    if mode=="ARGV":first.insert(0,"/EXTRA")
    if mode=="BINDING":binding={**binding,"expandedSha256":"0"*64}
    self.last_first=job(first,"a")
    with patch.dict(M["second_candidate"].__globals__,{"admit":lambda *_:W}):
        receipt=M["second_candidate"](RAW,LINKER,original_argv,responses,binding,scratch,WORK,TARGET,OUT,MAP,WORK,{},DIRS,CONTEXT if mode!="CONTEXT" else "0"*64,first,self.last_first,RSP,DLL,ROOTS,direct,{},parents,held,second)
    return receipt,events
 def test_exact_second_projection_and_no_authority(self):
    r,e=self.run_candidate("PASS")
    self.assertTrue(r["strictBinaryBytesEqual"]);self.assertFalse(r["firstImplicitPreheld"])
    self.assertFalse(r["actualProcessProofVerified"]);self.assertFalse(r["nativeOwnerAdmissionVerified"]);self.assertFalse(r["releaseAuthorized"])
    self.assertIn("second",e);self.assertEqual(e[-3:],["parents-close","invoke-close","second-close"])
    self.last_first["authority"]=True;self.last_second["authority"]=True
    self.assertFalse(r["firstManagedClaim"]["authority"]);self.assertFalse(r["secondManagedClaim"]["authority"])
 def test_negative_scope_and_postcheck(self):
    for mode in ("IDENTITY","ORDER","SAME_ROOT","FORCED","CHANGED","ARGV","ARG_RESPONSE","MUTABLE","FIRST_MUTABLE","ORIGINAL_CHANGED","ARG_AFTER","BINDING","CONTEXT","PLAN_MUTATION","PLAN_LATE","PLAN_EXIT","BAD_ID"):
        with self.subTest(mode=mode),self.assertRaises(ValueError):self.run_candidate(mode)
if __name__=="__main__":unittest.main()
