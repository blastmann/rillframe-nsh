"""Verify a compact local-source availability checkpoint; never approve release."""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import re
M="android-linux-0111-shared-source-delivery-checkpoint.json"
M_SHA="b8a06f4b6a6a129965aa159a99190a0f7790fd5c20d3a5f94e6ffa14f6ff9087"
def sha(b):return hashlib.sha256(b).hexdigest()
def pack(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()+b"\n"
def need(ok,label):
    if not ok:raise ValueError(label)
def validate(raw,full=None):
    need(len(raw)==7660 and sha(raw)==M_SHA,"exact compact checkpoint")
    d=json.loads(raw);need(pack(d)==raw,"canonical checkpoint")
    need(d["actualAssetsLocalOnly"] is True and all(d[k] is False for k in ("newLinuxProducerReviewed","newAndroidProducerReviewed","fullRustSourceVendorClosureProven","linkedClosureApproved","correspondingSourceApproved","rightsApproved","relinkApproved","nativeAcceptanceApproved","releaseAuthorized","publishAuthorized","consumerDefaultAuthorized")),"no release authority")
    c=d["coverage"];need(c["linuxRegistryRows"]+c["androidRegistryUnion"]-c["overlap"]==c["sharedRegistryArchives"]==636,"exact union")
    need(c["distinctObjects"]==1207 and c["uniqueRawObjectBytes"]==221276299 and c["duplicateOriginRows"]==359 and c["duplicateRawBytesAvoidable"]==2623363,"exact dedup coverage")
    need(d["rustSourceClosurePlan"]["officialRustSrc"]["acquired"] is False and d["rustSourceClosurePlan"]["completePayloadsRetained"] is False and d["rustSourceClosurePlan"]["exactLinuxReportProven"] is False,"Rust source still incomplete")
    if full is None:return d
    p=d["fullDeliveryManifest"];need(len(full)==p["bytes"] and sha(full)==p["sha256"],"exact full retained manifest")
    f=json.loads(full);need(pack(f)==full,"canonical full retained manifest")
    need(f["providers"]==d["providers"] and f["distinctObjectCount"]==c["distinctObjects"] and f["uniqueRawObjectBytes"]==c["uniqueRawObjectBytes"] and f["alternateProviderRows"]==c["duplicateOriginRows"] and f["duplicateRawBytesAvoidable"]==c["duplicateRawBytesAvoidable"],"full/compact source coverage")
    need(f["producerInputs"]["linuxRun"]==d["actualKnownProducerOrigins"]["linux"]["run"] and f["producerInputs"]["androidRun"]==d["actualKnownProducerOrigins"]["android"]["run"] and f["producerInputs"]["frozenLockSha256"]==d["source"]["frozenLockSha256"] and all(f["producerInputs"][k] is False for k in ("newLinuxProducerReviewed","newAndroidProducerReviewed")),"actual prior origins only")
    need(all(f[k] is False for k in ("fullRustSourceVendorClosureProven","nativeGeneratedClosureProven","correspondingSourceApproved","rightsApproved","relinkApproved","releaseAuthorized","publicationAuthorized")),"full authority")
    names={q["provider"]:q for q in f["providers"]};need(len(names)==9,"exact providers")
    seen=set();counts=collections.Counter();sizes=collections.Counter();objects=set();total=duplicates=aliasbytes=0
    for row in f["objects"]:
        h,n=row["sha256"],row["bytes"]
        need(re.fullmatch("[0-9a-f]{64}",h) and type(n) is int and n>0 and h not in objects,"exact distinct content")
        objects.add(h);total+=n
        for q in [row["canonicalProvider"],*row["alternateProviders"]]:
            provider,member=q["provider"],q["member"]
            need(provider in names and (provider,member) not in seen and (member is None or member.rsplit("/",1)[-1]==h),"exact provider/member reference")
            seen.add((provider,member));counts[provider]+=1;sizes[provider]+=n
        duplicates+=len(row["alternateProviders"]);aliasbytes+=n*len(row["alternateProviders"])
    need(len(objects)==c["distinctObjects"] and total==c["uniqueRawObjectBytes"] and duplicates==c["duplicateOriginRows"] and aliasbytes==c["duplicateRawBytesAvoidable"],"exact dedup object arithmetic")
    need(all(counts[k]==v["selectedMembers"] and sizes[k]==v["selectedRawBytes"] for k,v in names.items()),"provider rows and raw bytes close")
    return d
if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("--delivery-manifest",type=Path);a=ap.parse_args()
    validate(Path(__file__).with_name(M).read_bytes(),a.delivery_manifest.read_bytes() if a.delivery_manifest else None)
    print("SHARED_SOURCE_DELIVERY_CHECKPOINT_MATCH_RELEASE_BLOCKED")
