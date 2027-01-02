"""Capture review-only evidence for the one observed 0.11.1 import delta."""
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

RUNTIME = "vcruntime140_1.dll"
HEX = re.compile(r"[0-9a-f]{64}\Z")
NAME = re.compile(r"[A-Za-z0-9_?@$.-]{1,255}\Z")
TRUSTED = {"S-1-5-18", "S-1-5-32-544",
           "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def runtime_delta(observation):
    return observation["importObservation"] == {
        "required": True, "missingR4": [], "extraR4": [RUNTIME], "delayed": []}


def shape(value, keys):
    need(type(value) is dict and set(value)==set(keys.split()), "Runtime evidence fields differ")
def hashsize(value, limit):
    need(type(value["sha256"]) is str and HEX.fullmatch(value["sha256"]) is not None
         and type(value["size"]) is int and 0<value["size"]<=limit,"Invalid runtime material identity")

def validate_system_runtime(sysr, symbols):
    shape(sysr,"observationOnly canonicalSystem32Handle sha256 size machine observedMatchingExports signature microsoftSignerObservation fileVersion productName acl nonTrustedDangerousAllow effectiveAccessVerified")
    hashsize(sysr,16<<20)
    need(sysr["observationOnly"] is True and sysr["canonicalSystem32Handle"] is True
         and sysr["machine"]=="AMD64" and sysr["effectiveAccessVerified"] is False
         and type(sysr["microsoftSignerObservation"]) is bool
         and type(sysr["observedMatchingExports"]) is list
         and sysr["observedMatchingExports"]==sorted(set(sysr["observedMatchingExports"]))
         and set(sysr["observedMatchingExports"])<=set(symbols),"System runtime observation differs")
    for label in ("fileVersion", "productName"):
        value=sysr[label]
        need(value is None or type(value) is str and 1<=len(value)<=256 and value.isprintable()
             and not any(c in value for c in ("/","\\")), "Invalid system version/product metadata")
    shape(sysr["signature"],"status signatureType subject issuer thumbprint")
    need(all(v is None or type(v) is str and len(v)<=2048 for v in sysr["signature"].values()),"Invalid signature metadata")
    need(type(sysr["acl"]) is list and len(sysr["acl"])==3 and type(sysr["nonTrustedDangerousAllow"]) is list
         and len(sysr["nonTrustedDangerousAllow"])==3 and all(type(v) is bool for v in sysr["nonTrustedDangerousAllow"]),"ACL observation differs")
    for acl in sysr["acl"]:
        shape(acl,"owner areAccessRulesCanonical rules")
        need(type(acl["owner"]) is str and type(acl["areAccessRulesCanonical"]) is bool
             and type(acl["rules"]) is list and len(acl["rules"])<=256,"ACL evidence shape differs")
        for rule in acl["rules"]:
            shape(rule,"sid rights type inherited")
            need(type(rule["sid"]) is str and type(rule["rights"]) is int and rule["type"] in ("Allow","Deny")
                 and type(rule["inherited"]) is bool,"ACL rule differs")

def validate(record, dll, *, allow_partial=False):
    need(type(record) is dict and record.get("dllSha256") == dll["sha256"]
         and record.get("module") == RUNTIME and runtime_delta(dll)
         and record.get("nativeLoadAuthorized") is False, "Runtime proof identity/authority differs")
    symbols = record.get("symbols")
    need(type(symbols) is list and 1 <= len(symbols) <= 512
         and all(type(x) is str and NAME.fullmatch(x) for x in symbols)
         and symbols == sorted(set(symbols)), "Runtime symbol observation invalid")
    need(set(record) == {"module", "dllSha256", "symbols", "nativeLoadAuthorized",
                         "systemRuntime", "linkProvenance", "processSearch"}, "Unexpected runtime evidence")
    sysr=record["systemRuntime"]
    if sysr is None:
        need(allow_partial is True, "Incomplete system runtime observation")
    else:
        validate_system_runtime(sysr, symbols)
    link=record["linkProvenance"]
    shape(link,"observationOnly mapSha256 mapSize symbols publicSourceSha256 buildOutput exactCompilerAndLinkerProvenanceVerified")
    need(link["observationOnly"] is True and link["exactCompilerAndLinkerProvenanceVerified"] is False
         and type(link["mapSha256"]) is str and HEX.fullmatch(link["mapSha256"])
         and type(link["mapSize"]) is int and 0<link["mapSize"]<=64<<20
         and type(link["symbols"]) is dict and set(link["symbols"])==set(symbols),"Link provenance differs")
    for row in link["symbols"].values():
        shape(row,"matchingRows objectTokens")
        need(type(row["matchingRows"]) is int and row["matchingRows"]>=0 and type(row["objectTokens"]) is list
             and len(row["objectTokens"])<=32 and all(type(x) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,125}\.(?:lib|obj|dll)",x,re.I)
                                                        for x in row["objectTokens"]),"Link map token evidence differs")
    need(type(link["publicSourceSha256"]) is dict and set(link["publicSourceSha256"])==
         {"crates/nsh-platform-windows/build.rs","crates/nsh-platform-windows/src/cxx_guard.cpp","crates/nsh-platform-windows/src/cxx_guard.rs"}
         and all(type(x) is str and HEX.fullmatch(x) for x in link["publicSourceSha256"].values())
         and type(link["buildOutput"]) is list and len(link["buildOutput"])<=16,"Compiler source evidence differs")
    for row in link["buildOutput"]:
        shape(row,"sha256 size mentionsGuard mentionsCompiler observedGuardCompilerCommands observedGuardArchives")
        hashsize(row,4<<20)
        need(type(row["mentionsGuard"]) is bool and type(row["mentionsCompiler"]) is bool
             and type(row["observedGuardCompilerCommands"]) is list and len(row["observedGuardCompilerCommands"])<=16
             and type(row["observedGuardArchives"]) is list and len(row["observedGuardArchives"])<=16,"Compiler evidence differs")
        for tool in row["observedGuardCompilerCommands"]:
            shape(tool,"sha256 size commandSha256 guardExceptionFlagsObserved"); hashsize(tool,64<<20)
            need(type(tool["commandSha256"]) is str and HEX.fullmatch(tool["commandSha256"])
                 and type(tool["guardExceptionFlagsObserved"]) is bool,"Command evidence differs")
        for archive in row["observedGuardArchives"]:
            shape(archive,"name sha256 size"); hashsize(archive,64<<20)
            need(type(archive["name"]) is str and re.fullmatch(r"[A-Za-z0-9_.-]+\.lib",archive["name"],re.I),"Archive evidence differs")
    search=record["processSearch"]
    shape(search,"observationOnly producerPythonAlreadyLoaded candidateDirCollision futureChildLoaderSearchVerified")
    need(search["observationOnly"] is True and search["futureChildLoaderSearchVerified"] is False
         and search["producerPythonAlreadyLoaded"] in ("not-observed","exact-system32-path","other-location")
         and type(search["candidateDirCollision"]) is bool,"Search evidence differs")
    # All review-only records remain unconditionally ineligible for native admission.


def link_provenance(link_map, target, root, symbols):
    raw = link_map.read_bytes()
    need(0 < len(raw) <= 64 << 20, "Missing bounded link map")
    lines = raw.decode("ascii", errors="replace").splitlines()
    # No absolute path nor full map escapes; retain only bounded public symbol/object tokens.
    tokens = {}
    for symbol in symbols:
        pattern = re.compile(r"(?<![A-Za-z0-9_?@$.-])(?:__imp_)?"+re.escape(symbol)+r"(?![A-Za-z0-9_?@$.-])")
        hits = [line for line in lines if pattern.search(line)]
        files = sorted(set(re.findall(r"[A-Za-z0-9_.-]{1,125}\.(?:lib|obj|dll)", "\n".join(hits), re.I)))
        tokens[symbol] = {"matchingRows": len(hits), "objectTokens": files[:32]}
    source_paths = ["crates/nsh-platform-windows/build.rs", "crates/nsh-platform-windows/src/cxx_guard.cpp",
                    "crates/nsh-platform-windows/src/cxx_guard.rs"]
    outputs = []
    # Capture only observed cc command identities, never substitute a PATH lookup.
    # Rust Debug prints a quoted path with escaped backslashes; decode that token.
    for out in sorted((target / "release/build").glob("nsh-platform-windows-*/output")):
        if out.is_file() and not out.is_symlink() and 0 < out.stat().st_size <= 4 << 20:
            body = out.read_bytes()
            compilers = {}
            for line in body.decode("utf-8",errors="replace").splitlines():
                if "running:" not in line or "cxx_guard.cpp" not in line.lower():
                    continue
                match=re.search(r'running:\s+("(?:[^"\\]|\\.)*")',line)
                if not match: continue
                try: path=Path(json.loads(match.group(1)))
                except (ValueError,TypeError): continue
                if (path.is_absolute() and path.name.casefold()=="cl.exe" and path.is_file()
                    and not any(getattr(x.lstat(),"st_file_attributes",0)&0x400 for x in (path,*path.parents))
                    and 0 < path.stat().st_size <= 64 << 20):
                    tool=path.read_bytes()
                    entry={"sha256":sha(tool),"size":len(tool),"commandSha256":sha(line.encode("utf-8")),
                           "guardExceptionFlagsObserved":all(flag in line for flag in ("/EHs","/EHc-","/Gy"))}
                    compilers[entry["commandSha256"]]=entry
            archives=[]
            for file in sorted((out.parent/"out").glob("*.lib")):
                if (file.is_file() and not getattr(file.lstat(),"st_file_attributes",0)&0x400
                    and "cxx_guard" in file.name.lower() and 0<file.stat().st_size<=64<<20):
                    archive=file.read_bytes()
                    archives.append({"name":file.name,"sha256":sha(archive),"size":len(archive)})
            outputs.append({"sha256": sha(body), "size": len(body),
                            "mentionsGuard": b"cxx_guard" in body.lower(), "mentionsCompiler": b"cl.exe" in body.lower(),
                            "observedGuardCompilerCommands":list(compilers.values()),"observedGuardArchives":archives})
    return {"observationOnly": True, "mapSha256": sha(raw), "mapSize": len(raw), "symbols": tokens,
            "publicSourceSha256": {p: sha((root / p).read_bytes()) for p in source_paths},
            "buildOutput": outputs, "exactCompilerAndLinkerProvenanceVerified": False}


def exported_runtime_symbols(raw, symbols):
    # Static PE export directory proof; refuse forwarded exports for the requested names.
    def read(fmt, offset):
        need(0 <= offset <= len(raw)-struct.calcsize(fmt), "Truncated system PE")
        return struct.unpack_from(fmt,raw,offset)
    pe,=read("<I",0x3c); opt=pe+24
    sections,=read("<H",pe+6); opt_size,=read("<H",pe+20)
    need(0<sections<=96 and opt_size>=120 and read("<I",opt+108)[0]>=1,"Invalid runtime PE directories")
    parts=[]
    for i in range(sections):
        virtual,base,physical,start=read("<IIII",opt+opt_size+40*i+8)
        need(start+physical<=len(raw),"Out-of-range system PE")
        parts.append((base, max(virtual,physical),physical,start))
    def off(rva,n):
        matches=[(rva-base+start,start+physical) for base,span,physical,start in parts
                 if base<=rva and rva+n<=base+span and rva-base+n<=physical]
        need(len(matches)==1,"Invalid or ambiguous system PE RVA")
        return matches[0]
    er,ez=read("<II",opt+112); need(ez>=40,"No system runtime exports")
    o,_=off(er,40)
    _,_,_,_,_,_,nf,nn,functions,names,orders=read("<IIHHIIIIIII",o)
    need(0<nn<=nf<=65536,"Unbounded system export inventory")
    nfptr,_=off(functions,4*nf); nptr,_=off(names,4*nn); optr,_=off(orders,2*nn)
    matched={}
    for i in range(nn):
        pos,end=off(read("<I",nptr+4*i)[0],1)
        value,sep,_=raw[pos:min(end,pos+256)].partition(b"\0")
        need(bool(sep),"Unterminated system export")
        if value not in [s.encode("ascii") for s in symbols]: continue
        name=value.decode("ascii"); ordinal,=read("<H",optr+2*i)
        need(ordinal<nf and name not in matched,"Ambiguous system runtime symbol")
        function,=read("<I",nfptr+4*ordinal)
        need(not(er<=function<er+ez),"Forwarded runtime export requires review")
        off(function,1)
        matched[name]=True
    return sorted(matched)


def powershell_observation(root):
    ps_root = root / "WindowsPowerShell/v1.0"
    ps = ps_root / "powershell.exe"
    module_root = ps_root / "Modules"
    names = ("Microsoft.PowerShell.Management", "Microsoft.PowerShell.Utility", "Microsoft.PowerShell.Security")
    paths = [ps, module_root, *(module_root/name/(name+".psd1") for name in names)]
    for path in paths:
        for parent in (path, *path.parents):
            need(not getattr(parent.lstat(), "st_file_attributes", 0) & 0x400, "Canonical PowerShell path contains reparse point")
    need(ps.is_file() and module_root.is_dir() and all(path.is_file() for path in paths[2:]),
         "Canonical Windows PowerShell built-ins unavailable")
    # Do not inherit Core's module paths, GitHub tokens, or profiles.
    env = {k: v for k, v in os.environ.items() if k.upper() in {"SYSTEMROOT","WINDIR","SYSTEMDRIVE","COMSPEC","TEMP","TMP"}}
    env["PSModulePath"] = str(module_root)
    env["PATH"] = os.pathsep.join((str(root), str(ps_root)))
    script = r"""
try {
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)
$PSModuleAutoloadingPreference='None'
# Windows PowerShell's built-in manifests only, never inherited pwsh modules.
$base=[IO.Path]::Combine($PSHOME,'Modules')
foreach($name in @('Microsoft.PowerShell.Management','Microsoft.PowerShell.Utility','Microsoft.PowerShell.Security')) {
  $manifest=[IO.Path]::Combine($base,$name,($name+'.psd1'))
  Import-Module -Name $manifest -ErrorAction Stop
}
foreach($entry in @(@('Get-Item','Microsoft.PowerShell.Management'),@('ConvertTo-Json','Microsoft.PowerShell.Utility'),@('Get-AuthenticodeSignature','Microsoft.PowerShell.Security'),@('Get-Acl','Microsoft.PowerShell.Security'))) {
  $cmd=Get-Command -Name $entry[0] -Module $entry[1] -ErrorAction Stop
  if ($cmd.ModuleName -cne $entry[1]) { throw 'Canonical built-in command unavailable' }
}

$p=Join-Path ([Environment]::SystemDirectory) 'vcruntime140_1.dll'
$s=Get-AuthenticodeSignature -LiteralPath $p
$vi=(Get-Item -LiteralPath $p).VersionInfo
$acl=@()
foreach($q in @($p,[Environment]::SystemDirectory,(Split-Path -Parent ([Environment]::SystemDirectory)))) {
  $a=Get-Acl -LiteralPath $q
  $rules=@($a.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]) | ForEach-Object {
    @{sid=$_.IdentityReference.Value;rights=[int64]$_.FileSystemRights;type=$_.AccessControlType.ToString();inherited=$_.IsInherited}
  })
  $acl+=@{owner=$a.GetOwner([System.Security.Principal.SecurityIdentifier]).Value;areAccessRulesCanonical=$a.AreAccessRulesCanonical;rules=$rules}
}
@{status=$s.Status.ToString();signatureType=$s.SignatureType.ToString();subject=$s.SignerCertificate.Subject;issuer=$s.SignerCertificate.Issuer;
thumbprint=$s.SignerCertificate.Thumbprint;fileVersion=$vi.FileVersion;productName=$vi.ProductName;acl=$acl} | ConvertTo-Json -Depth 7 -Compress

} catch { [Console]::Error.WriteLine('SYSTEM_POWERSHELL_OBSERVATION_FAILED'); exit 1 }
"""
    try:
        result = subprocess.run([str(ps), "-NoProfile", "-NonInteractive", "-Command", script],
                                env=env, capture_output=True, timeout=45, encoding="utf-8")
    except subprocess.SubprocessError:
        raise ValueError("Canonical Windows PowerShell observation timed out") from None
    need(result.returncode == 0 and 0 < len(result.stdout) <= 128 << 10 and not result.stderr.strip(),
         "Canonical Windows PowerShell signature/ACL observation failed")
    try:
        return json.loads(result.stdout)
    except ValueError:
        raise ValueError("Canonical Windows PowerShell malformed observation") from None


def system_observation(symbols, *, held_callback=None):
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.GetSystemDirectoryW.argtypes = [wintypes.LPWSTR, wintypes.UINT]
    k.GetSystemDirectoryW.restype = wintypes.UINT
    buf = ctypes.create_unicode_buffer(32768)
    need(0 < k.GetSystemDirectoryW(buf, len(buf)) < len(buf), "System directory identity unavailable")
    root = Path(buf.value)
    need(root.name.casefold() == "system32" and root.is_absolute(), "Unexpected x64 System32 directory")
    path = root / RUNTIME
    # Reject links/junctions in every ancestor. Hold no-share-write/delete file handle while observing signature.
    for p in (path, *path.parents):
        need(not getattr(p.lstat(), "st_file_attributes", 0) & 0x400, "Runtime path contains reparse point")
    k.CreateFileW.argtypes = [wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,ctypes.c_void_p,
                             wintypes.DWORD,wintypes.DWORD,wintypes.HANDLE]
    k.CreateFileW.restype = wintypes.HANDLE
    handle = k.CreateFileW(str(path), 0x80000000, 1, None, 3, 0x00200000, None)
    need(handle not in (None, ctypes.c_void_p(-1).value), "Cannot hold runtime read-identity handle")
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    try:
        k.GetFinalPathNameByHandleW.argtypes = [wintypes.HANDLE,wintypes.LPWSTR,wintypes.DWORD,wintypes.DWORD]
        k.GetFinalPathNameByHandleW.restype = wintypes.DWORD
        actual = ctypes.create_unicode_buffer(32768)
        need(0 < k.GetFinalPathNameByHandleW(handle, actual, len(actual), 0) < len(actual)
             and actual.value.casefold() == ("\\\\?\\" + str(path)).casefold(), "Noncanonical runtime handle")
        class FileIdentity(ctypes.Structure):
            _fields_=[("attributes",wintypes.DWORD),("creation",wintypes.FILETIME),
                      ("access",wintypes.FILETIME),("write",wintypes.FILETIME),
                      ("volume",wintypes.DWORD),("sizeHigh",wintypes.DWORD),("sizeLow",wintypes.DWORD),
                      ("links",wintypes.DWORD),("indexHigh",wintypes.DWORD),("indexLow",wintypes.DWORD)]
        k.GetFileInformationByHandle.argtypes=[wintypes.HANDLE,ctypes.POINTER(FileIdentity)]
        k.GetFileInformationByHandle.restype=wintypes.BOOL
        k.SetFilePointerEx.argtypes=[wintypes.HANDLE,ctypes.c_longlong,ctypes.POINTER(ctypes.c_longlong),wintypes.DWORD]
        k.SetFilePointerEx.restype=wintypes.BOOL
        k.ReadFile.argtypes=[wintypes.HANDLE,ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(wintypes.DWORD),ctypes.c_void_p]
        k.ReadFile.restype=wintypes.BOOL
        def identity():
            info=FileIdentity()
            need(k.GetFileInformationByHandle(handle,ctypes.byref(info)) and not info.attributes & (0x400|0x10),
                 "Invalid runtime handle identity")
            return (info.volume,info.indexHigh,info.indexLow,info.sizeHigh<<32|info.sizeLow,
                    info.write.dwHighDateTime,info.write.dwLowDateTime)
        def held_bytes(size):
            need(256<=size<=16<<20 and k.SetFilePointerEx(handle,0,None,0),"Invalid held runtime size/seek")
            data=ctypes.create_string_buffer(size); count=wintypes.DWORD()
            need(k.ReadFile(handle,data,size,ctypes.byref(count),None) and count.value==size,
                 "Cannot read exact held runtime bytes")
            return data.raw
        before=identity()
        raw=held_bytes(before[3])
        pe, = struct.unpack_from("<I", raw, 0x3c)
        need(raw[:2] == b"MZ" and pe+26 <= len(raw) and raw[pe:pe+4] == b"PE\0\0"
             and struct.unpack_from("<H", raw, pe+4)[0] == 0x8664
             and struct.unpack_from("<H", raw, pe+22)[0] & 0x2000
             and struct.unpack_from("<H", raw, pe+24)[0] == 0x20b, "Runtime must be AMD64 PE32+ DLL")
        # The held path is queried without a native DLL load. Canonical
        # Windows PowerShell modules are selected in the child process only.
        asset = powershell_observation(root)
        if held_callback is not None:
            need(k.SetFilePointerEx(handle,0,None,0),"Cannot rewind held runtime for observation")
            held_callback(path,handle,raw)
        need(0 < k.GetFinalPathNameByHandleW(handle,actual,len(actual),0)<len(actual)
             and actual.value.casefold()==("\\\\?\\"+str(path)).casefold()
             and identity()==before and sha(held_bytes(before[3]))==sha(raw),
             "Held system runtime changed during observation")
        # Conservative risk flag, not Windows Authz effective-access proof. Include directory create/write/delete rights.
        dangerous = 0x10000 | 0x40000 | 0x80000 | 0x2 | 0x4 | 0x10 | 0x40 | 0x100
        risky = [any(rule["type"] == "Allow" and rule["sid"] not in TRUSTED and rule["rights"] & dangerous
                     for rule in acl["rules"]) for acl in asset["acl"]]
        signature = asset.get("status") == "Valid" and bool(re.search(r"(?:^|,\s*)CN=Microsoft Corporation(?:,|$)", asset.get("subject") or ""))
        return {"observationOnly": True, "canonicalSystem32Handle": True, "sha256": sha(raw), "size": len(raw),
                "machine": "AMD64", "observedMatchingExports": exported_runtime_symbols(raw,symbols), "signature": {k:asset.get(k) for k in ("status","signatureType","subject","issuer","thumbprint")},
                "microsoftSignerObservation": signature, "fileVersion": asset.get("fileVersion"), "productName": asset.get("productName"),
                "acl": asset["acl"], "nonTrustedDangerousAllow": risky, "effectiveAccessVerified": False}
    finally:
        k.CloseHandle(handle)


def search_observation(dll):
    k=ctypes.WinDLL("kernel32",use_last_error=True)
    k.GetModuleHandleW.argtypes=[wintypes.LPCWSTR]; k.GetModuleHandleW.restype=wintypes.HMODULE
    k.GetModuleFileNameW.argtypes=[wintypes.HMODULE,wintypes.LPWSTR,wintypes.DWORD]
    h=k.GetModuleHandleW(RUNTIME)
    disposition="not-observed"
    if h:
        b=ctypes.create_unicode_buffer(32768)
        need(0 < k.GetModuleFileNameW(h,b,len(b)) < len(b),"Loaded runtime identity unavailable")
        sysdir=ctypes.create_unicode_buffer(32768)
        k.GetSystemDirectoryW.argtypes=[wintypes.LPWSTR,wintypes.UINT]; k.GetSystemDirectoryW.restype=wintypes.UINT
        need(0 < k.GetSystemDirectoryW(sysdir,len(sysdir)) < len(sysdir),"System directory unavailable")
        disposition="exact-system32-path" if str(Path(b.value)).casefold()==str(Path(sysdir.value)/RUNTIME).casefold() else "other-location"
    return {"observationOnly":True,"producerPythonAlreadyLoaded":disposition,
            "candidateDirCollision":(dll.parent/RUNTIME).exists(),"futureChildLoaderSearchVerified":False}


def partial_observation(dll, pe_observation, symbols, link_map, target, root):
    need(runtime_delta(pe_observation), "Unexpected import inventory; no runtime observation")
    record={"module":RUNTIME,"dllSha256":pe_observation["sha256"],"symbols":symbols,"nativeLoadAuthorized":False,
            "systemRuntime":None,"linkProvenance":link_provenance(link_map,target,root,symbols),
            "processSearch":search_observation(dll)}
    validate(record,pe_observation,allow_partial=True)
    return record


def complete_observation(partial, pe_observation):
    validate(partial,pe_observation,allow_partial=True)
    need(partial["systemRuntime"] is None,"Runtime observation is not partial")
    record={**partial,"systemRuntime":system_observation(partial["symbols"])}
    validate(record,pe_observation)
    return record


def observe(dll, pe_observation, symbols, link_map, target, root):
    return complete_observation(partial_observation(dll,pe_observation,symbols,link_map,target,root),pe_observation)
