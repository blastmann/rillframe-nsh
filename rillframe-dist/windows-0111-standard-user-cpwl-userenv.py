"""Read-only exact already-mapped parent System32 userenv candidate observation.
Only the separately reviewed exact CPWL harmless-user pin is admitted; no candidate DLL or privilege change.
"""
import ctypes as C,hashlib,runpy,os
from ctypes import wintypes as W
from pathlib import Path
HERE=Path(__file__).resolve().parent
G=runpy.run_path(str(HERE/"windows-0111-standard-user-contract.py"))
U=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"))
R=runpy.run_path(str(HERE/"windows-0111-standard-user-runtime.py"))
A=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"))
T=runpy.run_path(str(HERE/"windows-0111-held-signature-observation.py"))
H=runpy.run_path(str(HERE/"windows-0111-native-host-preflight.py"))
REVIEWED_USERENV_PIN={'relative': 'userenv.dll', 'sha256': '278fc09cfb324f37f9c23bfdf98bfe0e040fe8dee40ec0b2acc3689e479b1d3d', 'size': 187496, 'signatureSha256': '9c2e47758738a2fcec97ddefd04f7c7dc7c212afb463b20b66553ff9bb5d2f62'}
REVIEWED_OBSERVATION_SHA256="2805aaf8fb59fb02efef729ed899508fb060d33d6b0111ff974398ccc4ba2c19"
STAGES=("path","held","mapped","pe","signature","access","release","complete")
def need(ok):G["need"](ok,"CPWL_USERENV_REVIEW_REQUIRED")
def sha(raw):return hashlib.sha256(raw).hexdigest()
def validate_signature(s):
    need(type(s) is dict)
    if s.get("status")=="NONPASS":
        need(G["exact"](s,"status winVerifyTrustStatus") and G["uint"](s["winVerifyTrustStatus"]) and s["winVerifyTrustStatus"]>0);return s
    need(G["exact"](s,"status winVerifyTrustStatus subjectMode wholeChainRevocationRequested noUI signer timestamps catalog") and s["status"]=="OBSERVED" and type(s["winVerifyTrustStatus"]) is int and s["winVerifyTrustStatus"]==0 and s["subjectMode"] in ("embedded","catalog") and s["wholeChainRevocationRequested"] is True and s["noUI"] is True and type(s["timestamps"]) is list and len(s["timestamps"])<=4)
    for c in [s["signer"],*s["timestamps"]]:
        need(G["exact"](c,"derSha256 trustedRoot chainErrorStatus policyError providerError policyApiSuccess elementErrors") and type(c["derSha256"]) is list and 1<=len(c["derSha256"])<=8 and all(G["digest"](x) for x in c["derSha256"]) and len(set(c["derSha256"]))==len(c["derSha256"]) and type(c["elementErrors"]) is list and len(c["elementErrors"])==len(c["derSha256"]) and all(type(a) is list and len(a)==3 and all(G["uint"](v) for v in a) for a in c["elementErrors"]) and type(c["trustedRoot"]) is bool and type(c["policyApiSuccess"]) is bool and all(G["uint"](c[k]) for k in ("chainErrorStatus","policyError","providerError")))
    cat=s["catalog"]
    if s["subjectMode"]=="catalog":need(G["exact"](cat,"sha256 memberHashSha256 memberTag firstCatalogOnly") and G["digest"](cat["sha256"]) and G["digest"](cat["memberHashSha256"]) and cat["memberTag"]==cat["memberHashSha256"].upper() and cat["firstCatalogOnly"] is True)
    else:need(cat is None)
    return s
def validate(row):
    need(G["exact"](row,"schema relative status stage size sha256 identitySha256 mappedBackingVerified amd64 signature signatureSha256 signatureCoherent access authority") and type(row["schema"]) is int and row["schema"]==1 and row["relative"]=="userenv.dll" and row["status"] in ("NONPASS","CANDIDATE_REVIEW_REQUIRED") and row["stage"] in STAGES and row["authority"] is False)
    need(all(type(row[k]) is bool for k in ("mappedBackingVerified","amd64","signatureCoherent")))
    need(row["size"] is None or G["uint"](row["size"],128<<20) and row["size"]>0)
    for k in ("sha256","identitySha256","signatureSha256"):need(row[k] is None or G["digest"](row[k]))
    need((row["size"] is None)==(row["sha256"] is None)==(row["identitySha256"] is None))
    if row["signature"] is not None:
        validate_signature(row["signature"]);need(row["signatureSha256"]==sha(G["canonical"](row["signature"])) and row["signatureCoherent"] is H["coherent_signature"](row["signature"]))
    else:need(row["signatureSha256"] is None and row["signatureCoherent"] is False)
    a=row["access"]
    if a is not None:need(G["exact"](a,"accessCheckApiSuccess accessStatus maximumAllowedMappedAccess") and type(a["accessCheckApiSuccess"]) is bool and type(a["accessStatus"]) is bool and G["uint"](a["maximumAllowedMappedAccess"]) and (a["accessCheckApiSuccess"] or a["accessStatus"] is False and a["maximumAllowedMappedAccess"]==0))
    if row["status"]=="CANDIDATE_REVIEW_REQUIRED":need(row["stage"]=="complete" and row["size"] is not None and row["mappedBackingVerified"] and row["amd64"] and row["signatureCoherent"] and a is not None and R["read_only_mask"](a,False))
    else:need(row["stage"]!="complete")
    return row
def observe(api,primary):
    G["require_cpwl_compatible_admission"](os.environ)
    row={"schema":1,"relative":"userenv.dll","status":"NONPASS","stage":"path","size":None,"sha256":None,"identitySha256":None,"mappedBackingVerified":False,"amd64":False,"signature":None,"signatureSha256":None,"signatureCoherent":False,"access":None,"authority":False}
    try:
        system=U["canonical"](api.system_root());p=U["canonical"](system/"userenv.dll");need(p.parent==system and p.name.casefold()=="userenv.dll")
        row["stage"]="held"
        with api.held(p,False) as h:
            ident=api.file_identity(h[0],False);need(0<ident[3]<=128<<20 and G["digest"](h[1]) and G["digest"](h[2]));row.update(size=ident[3],sha256=h[2],identitySha256=h[1])
            row["stage"]="mapped";k=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True);bind=A["api"];P=C.c_void_p;D=W.DWORD
            get=bind(k,"GetModuleHandleW",W.HANDLE,[W.LPCWSTR]);file=bind(k,"GetModuleFileNameW",D,[W.HANDLE,W.LPWSTR,D]);mapped=bind(k,"K32GetMappedFileNameW",D,[W.HANDLE,P,W.LPWSTR,D])
            module=get("userenv.dll");need(bool(module));b=C.create_unicode_buffer(32768);nt=C.create_unicode_buffer(32768);heldnt=C.create_unicode_buffer(32768)
            need(0<file(module,b,len(b))<len(b)-1 and U["canonical"](Path(b.value))==p and 0<mapped(api.process(),P(module),nt,len(nt))<len(nt)-1 and 0<api.final(h[0],heldnt,len(heldnt),2)<len(heldnt)-1 and heldnt.value.casefold()==nt.value.casefold())
            row["mappedBackingVerified"]=True
            row["stage"]="pe";n=min(4096,ident[3]);buf=C.create_string_buffer(n);got=D();need(api.seek(h[0],0,None,0) and api.read(h[0],buf,n,C.byref(got),None) and got.value==n);b=buf.raw
            need(len(b)>=128 and b[:2]==b"MZ");off=int.from_bytes(b[60:64],"little");need(off+26<=len(b) and b[off:off+4]==b"PE\0\0" and int.from_bytes(b[off+4:off+6],"little")==0x8664 and int.from_bytes(b[off+24:off+26],"little")==0x20b);row["amd64"]=True
            row["stage"]="signature";trust=T["APIs"]();it=T["FILE_INFO"](C.sizeof(T["FILE_INFO"]),str(p),h[0],None);raw=trust.verify(1,it)
            if raw["winVerifyTrustStatus"]==T["NOSIG"]:raw=trust.catalog(p,h[0])
            sig=validate_signature(H["signature_projection"](raw));row.update(signature=sig,signatureSha256=sha(G["canonical"](sig)),signatureCoherent=H["coherent_signature"](sig))
            need(row["signatureCoherent"]);row["stage"]="access";imp=W.HANDLE();need(api.duplicate(primary,0x8|0x4,None,2,2,C.byref(imp)) and imp.value)
            try:
                a=R["access_projection"](api.effective_access(h[0],imp));row["access"]=a;need(R["read_only_mask"](a,False))
            finally:need(api.close(imp))
            row["stage"]="release"
        row["stage"]="complete";row["status"]="CANDIDATE_REVIEW_REQUIRED"
    except Exception:
        # Finite stage and actual completed fields only; no raw path/error.
        pass
    return validate(row)
def require_reviewed(row):
    validate(row)
    # Actual complete observation is not authority; exact independently
    # reviewed stable binary/signature pin and fresh same-host proof required.
    need(REVIEWED_USERENV_PIN is not None and row["status"]=="CANDIDATE_REVIEW_REQUIRED" and REVIEWED_USERENV_PIN=={k:row[k] for k in ("relative","sha256","size","signatureSha256")})
