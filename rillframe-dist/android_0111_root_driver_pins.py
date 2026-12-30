"""Convert exact fresh, prior-attested Android SDK identity to root driver pins.
Observation-only: no SDK installation, compiler invocation, or release authority.
"""
import hashlib,json,os,sys
from pathlib import Path,PurePosixPath
SDK="/usr/local/lib/android/sdk"
NDK="ndk/30.0.16248370/toolchains/llvm/prebuilt/linux-x86_64/bin/"
PRIOR_SDK_SHA256="dbdbf08feabd062376b377a5545024296238c508ed8a58a0782ed8b68f644ca8"
PRIOR_SDK_BYTES=4971
PINS={"aarch64-linux-android":{"bytes":201,"name":"aarch64-linux-android28-clang","pathTokenSha256":"8647a671b91bff93d1979eec760ec095ffce2f3d63bd40113a53f4f27b57caeb","resolvedPathTokenSha256":"8647a671b91bff93d1979eec760ec095ffce2f3d63bd40113a53f4f27b57caeb","sha256":"c0e2e0373d192a8f9339e3148b2c56d41f60286ea5ff6ed3920c767be8090857"},"armv7-linux-androideabi":{"bytes":204,"name":"armv7a-linux-androideabi28-clang","pathTokenSha256":"9ed5ad9c8c500ee0622a7c98be8d97a98b5d9343973aef8f39d9ecfb2d109cf5","resolvedPathTokenSha256":"9ed5ad9c8c500ee0622a7c98be8d97a98b5d9343973aef8f39d9ecfb2d109cf5","sha256":"15a4ddc9dbe494910c6e574cc805c6e89f4ea601cb081701e22117acdd0208f1"},"x86_64-linux-android":{"bytes":200,"name":"x86_64-linux-android28-clang","pathTokenSha256":"1ce073341035bddbcd1a50711dcd2a6686dc2d1dbe53d80f41114d27009f1e3e","resolvedPathTokenSha256":"1ce073341035bddbcd1a50711dcd2a6686dc2d1dbe53d80f41114d27009f1e3e","sha256":"fe5db826a077c03fd48a11d9cdc7c8c01a3f536d2bc1cd5553bff1c7b14b43c9"}}
DRIVERS={target:{"name":NDK+pin["name"],"resolved":NDK+pin["name"],"bytes":pin["bytes"],"sha256":pin["sha256"]} for target,pin in PINS.items()}
TOOLCHAIN=[
 {"name":NDK+"clang","resolved":NDK+"clang-21","bytes":153783400,"sha256":"ad535f0b6fc303edba958b51636169ff0291c6e36463236c99ff8abcaa34247c"},
 {"name":NDK+"ld.lld","resolved":NDK+"lld","bytes":75955976,"sha256":"e056852f9ab38648c7eed62e29673998e038110641b36d84d5556b5ffc2ecc0d"},
]
def need(ok,label):
    if not ok:raise ValueError(label)
def sha(data):return hashlib.sha256(data).hexdigest()
def unique(pairs):
    out={}
    for k,v in pairs:
        need(k not in out,"DUPLICATE_SDK_KEY");out[k]=v
    return out
def verify_observed_rows(rows):
    need(type(rows) is list and all(type(x) is dict and set(x)=={"name","resolved","bytes","sha256"} and type(x["name"]) is str for x in rows),"SDK_ROWS")
    by={x["name"]:x for x in rows};need(len(by)==len(rows),"DUPLICATE_SDK_FILE")
    result={}
    for expected in [*DRIVERS.values(),*TOOLCHAIN]:
        row=by.get(expected["name"]);need(row==expected and type(row["bytes"]) is int,"SDK_DRIVER_OR_TOOLCHAIN_DRIFT")
    for target,row in DRIVERS.items():
        pin={"name":PurePosixPath(row["name"]).name,"bytes":row["bytes"],"sha256":row["sha256"],"pathTokenSha256":sha((SDK+"/"+row["name"]).encode()),"resolvedPathTokenSha256":sha((SDK+"/"+row["resolved"]).encode())}
        need(pin==PINS[target],"DRIVER_PIN_DERIVATION");result[target]=pin
    return result
def derive(raw):
    need(len(raw)==PRIOR_SDK_BYTES and sha(raw)==PRIOR_SDK_SHA256,"SDK_PRIOR_ATTESTED_IDENTITY_MISMATCH")
    d=json.loads(raw,object_pairs_hook=unique);need(set(d)=={"schema","scope","sdkPackages","observedFiles","sdkInstall","licenseAcceptedByWorkflow","releaseAuthorized"} and type(d["schema"]) is int and d["schema"]==1 and d["scope"]=="OBSERVED_PREINSTALLED_HOSTED_SDK_NOT_FULL_TOOLCHAIN_BOM" and all(d[k] is False for k in ("sdkInstall","licenseAcceptedByWorkflow","releaseAuthorized")),"SDK_SCOPE")
    need(len(d["observedFiles"])==16 and {(x["package"],x["revision"]) for x in d["sdkPackages"]}=={("platforms;android-35","2"),("build-tools;35.0.0","35.0.0"),("ndk;30.0.16248370","30.0.16248370")},"SDK_PACKAGE_SCOPE")
    return verify_observed_rows(d["observedFiles"])
def main():
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and os.environ.get("GITHUB_REPOSITORY")=="blastmann/rillframe-nsh" and os.environ.get("ROOT_CODEGEN_WITNESS")=="true","ROOT_WITNESS_GATE")
    path=Path("evidence/preinstalled-sdk.json")
    need(len(sys.argv)==1 and path.is_file() and not path.is_symlink() and path.resolve(strict=True)==Path.cwd()/path and path.stat().st_size==PRIOR_SDK_BYTES,"SDK_RECEIPT_PATH")
    print(json.dumps(derive(path.read_bytes()),sort_keys=True,separators=(",",":")),flush=True)
if __name__=="__main__":
    try:main()
    except (ValueError,OSError,KeyError,TypeError) as e:
        print("ROOT_DRIVER_PINS_BLOCKED",str(e) if isinstance(e,ValueError) and str(e).replace("_","").isupper() else type(e).__name__,file=sys.stderr);raise SystemExit(2)
