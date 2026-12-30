"""Read-only exact source/notice candidate supplement; never a rights or release gate."""
import argparse
import json
from pathlib import Path
import zipfile
from android_0111_frozen_android_material_manifest import canonical_zip,need,parse,sha

CHECKPOINT_SHA="a0b78a165a1131b2d561e31208c66f0223e92498d9c5375eb52057583bb66a75"
MANIFEST_SHA="68f8232f31c208b44a75c83fd152b016e4251be09fc718012449f0d41a12f865"
OBJECT_ZIP_SHA="c1fa3a145f8d5849b2ee268aef97f96ff99f9d8a217006690ba16d1ba939a5ba"
MAC_CORRESPONDENCE_SHA="d963a5596bb81dc804cc68fb5bb4839f3cdd188ce0351a9698ca1056bd597d2b"
APACHE_SHA="cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"

def read_exact(path,size,digest):
    need(path.is_file() and not path.is_symlink() and path.stat().st_size==size,"EXACT_FILE_SIZE")
    data=path.read_bytes();need(sha(data)==digest,"EXACT_FILE_SHA256")
    return data

def verify(checkpoint,manifest,objects):
    c=parse(read_exact(checkpoint,27737,CHECKPOINT_SHA));m=parse(read_exact(manifest,85214,MANIFEST_SHA))
    need(m["checkpointSha256"]==CHECKPOINT_SHA and m["materialReportSha256"]=="2ac64c86e9ce459ce3e4f5425e74ec75bf03cd9af38d33da0b650b30c2db43ab","FROZEN_MATERIAL_BINDING")
    need(m["producerRecipe"]=="480b82165cde7a72d417e2f90f26649954c49c60" and m["upstreamSource"]=="9b9260cd8ce04e797729e424c6188f79715bce85","EXACT_SOURCE_REVISION")
    need(all(m[k] is False for k in ("rightsApproved","linkedClosureApproved","releaseAuthorized","consumerDefaultAuthorized")) and m["relinkStatus"]==m["newPairedNativeStatus"]=="NOT_RUN","NO_AUTHORITY")
    ws=m["workspaceSourceObservation"];reg=m["registrySourceObservation"]
    rows={(x["package"],x["version"]):(x["archiveSha256"],x["declaredLicense"]) for x in c["packagesWithoutRootNoticeCandidate"]}
    wr=ws["workspaceInheritedLicenseCandidates"];rr=reg["rows"]
    need(len(rows)==35 and len(wr)==10 and len(rr)==25,"GAP_INVENTORY")
    need({(x["package"],x["version"]) for x in wr}|{tuple(x["id"].split("@")) for x in rr}==set(rows),"GAP_SCOPE")
    need(all(rows[x["package"],x["version"]]==(None,"Apache-2.0") and x["licenseDeclaration"]=="license.workspace=true" for x in wr),"WORKSPACE_GRANT_CANDIDATES")
    need(all(rows[tuple(x["id"].split("@"))]==(x["archiveSha256"],x["declaredLicense"]) for x in rr),"REGISTRY_ARCHIVE_BINDING")
    need(sum(bool(x["historicalRootNoticeCandidates"]) for x in rr)==24 and [x["id"] for x in rr if not x["historicalRootNoticeCandidates"]]==["mac@0.1.1"],"ROOT_TEXT_CANDIDATES")
    mac=m["macFullSourceCorrespondence"];raw=(json.dumps(mac,indent=2,sort_keys=True)+"\n").encode()
    need(sha(raw)==m["macFullSourceCorrespondenceSha256"]==MAC_CORRESPONDENCE_SHA and len(mac["sourceFiles"])==12 and all(x["result"]=="BYTE_EQUAL" for x in mac["sourceFiles"]),"MAC_SOURCE_CORRESPONDENCE")
    need(mac["licenseTextStatus"]=="NO_BUNDLED_ROOT_LICENSE_TEXT" and mac["releaseAuthorized"] is False and m["macApacheOption"]["canonicalLicenseSha256"]==APACHE_SHA,"MAC_OPTION_NOT_RIGHTS")
    need(m["objectsZip"]["sha256"]==OBJECT_ZIP_SHA and m["objectsZip"]["bytes"]==51540,"NOTICE_ZIP_BINDING")
    read_exact(objects,51540,OBJECT_ZIP_SHA);expected=m["objectsZip"]["objects"]
    with zipfile.ZipFile(objects) as z:
        names,total=canonical_zip(z,40,256<<10,32<<10)
        need(len(expected)==31 and names=={"objects/"+h for h in expected} and total==109543,"NOTICE_OBJECT_INVENTORY")
        for h,size in expected.items():
            raw=z.read("objects/"+h);need(len(raw)==size and sha(raw)==h,"NOTICE_OBJECT_SHA256")
    return {"status":"EXACT_SOURCE_NOTICE_CANDIDATES_MATCH_RELEASE_BLOCKED","workspaceInheritedGrantCandidates":10,"registryHistoricalRootTextCandidates":24,"registryWithoutBundledRootText":1,"macSourceMembersByteEqual":12,"objects":31,"rightsApproved":False,"linkedClosureApproved":False,"relinkStatus":"NOT_RUN","releaseAuthorized":False,"consumerDefaultAuthorized":False}

def main():
    p=argparse.ArgumentParser();p.add_argument("--checkpoint",type=Path,required=True);p.add_argument("--manifest",type=Path,required=True);p.add_argument("--objects",type=Path,required=True);a=p.parse_args()
    print(json.dumps(verify(a.checkpoint,a.manifest,a.objects),sort_keys=True));return 0

if __name__=="__main__":raise SystemExit(main())
