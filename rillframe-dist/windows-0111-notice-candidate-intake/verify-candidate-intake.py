"""Offline external notice candidate intake. Never promotes a crate notice or authorizes a release."""
import argparse, hashlib, json, re, tarfile
from pathlib import Path, PurePosixPath
HASH=re.compile(r"[0-9a-f]{64}\Z")
COMMIT=re.compile(r"[0-9a-f]{40}\Z")
KEY=re.compile(r"[A-Za-z0-9_.+\-]+\Z")
REPO=re.compile(r"https://github\.com/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+\Z")
MAX_ARCHIVE=32<<20
MAX_MATERIAL=2<<20
CANDIDATE="PUBLISHER_NOTICE_CANDIDATE_REVIEW_REQUIRED"
BLOCKED="BLOCKED_PUBLISHER_NOTICE_TEXT_ABSENT"
def sha(data):return hashlib.sha256(data).hexdigest()
def require(ok, message):
    if not ok:raise ValueError(message)
def pairs(items):
    d={}
    for k,v in items:
        require(k not in d,"duplicate JSON key: "+k);d[k]=v
    return d
def parse(b):return json.loads(b,object_pairs_hook=pairs)
def pinned(b,h):require(bool(HASH.fullmatch(h)) and sha(b)==h,"pinned input hash mismatch");return parse(b)
def safe_path(s):
    p=PurePosixPath(s)
    require(bool(s) and not p.is_absolute() and '\\' not in s and ':' not in s and all(x not in ('.','..','') for x in s.split('/')),"unsafe path")
    return p
def scan_archive(path,prefix,expected):
    require(path.is_file() and path.stat().st_size<=MAX_ARCHIVE,"missing/oversized archive")
    b=path.read_bytes(); require(sha(b)==expected,"crate archive hash mismatch")
    result={}
    with tarfile.open(path,"r:gz") as t:
        for a in t:
            require(a.name.startswith(prefix+"/"),"unexpected crate prefix")
            rel=a.name[len(prefix)+1:];safe_path(rel)
            require(a.isfile() or a.isdir(),"nonordinary tar member")
            if a.isdir(): continue
            require(rel not in result and 0<=a.size<=MAX_ARCHIVE,"duplicate/oversized crate member")
            data=t.extractfile(a).read(MAX_ARCHIVE+1)
            require(len(data)==a.size,"invalid member length")
            result[rel]=sha(data)
    return result
def verify(manifest,review,material_root,crate_dirs):
    require(manifest.get('format')==1,"manifest format")
    # The observer remains authoritative for actual graph + archive notice miss.
    observed={}
    for row in review['packages']:
        k=(row['name'],row['version']);require(k not in observed,"duplicate graph package");observed[k]=row
    unmatched={k for k,v in observed.items() if v.get('sourceArchiveVerified') and not v.get('notices') and v.get('source','').startswith('registry+')}
    result=[];seen=set();material_paths=set()
    for r in manifest['packages']:
        k=(r['name'],r['version']);name,version=k;prefix=name+'-'+version
        require(all(KEY.fullmatch(x) for x in k) and k not in seen,"duplicate/unsafe curated identity");seen.add(k)
        require(k in unmatched,"curated row not an observed registry notice miss")
        v=observed[k]
        require(r['crateSha256']==v.get('sourceArchiveSha256') and r['manifestLicense']==v.get('declaredLicense') and r['scope']==v.get('scope'),"graph identity changed")
        require(COMMIT.fullmatch(r['publisherRevision']) and REPO.fullmatch(r['publisherRepo'].removesuffix('.git')),"unpinned publisher")
        require(r['status'] in (CANDIDATE,BLOCKED),"unknown disposition")
        require(bool(r['publisherNotices'])==(r['status']==CANDIDATE),"blocked candidate promoted")
        corr=r['correspondenceSource']
        require(HASH.fullmatch(corr['sourceReceiptSha256']) and corr['exactCount']==r['exactPublisherComparedFiles']>0,"missing source correspondence receipt")
        path_list=[p/(prefix+'.crate') for p in crate_dirs if (p/(prefix+'.crate')).is_file()]
        require(bool(path_list),"missing exact crate archive")
        # If an identical archive appears twice, deterministic first choice; verify every copy.
        for path in path_list:
            require(path.stat().st_size==r['crateArchiveBytes'],"crate length changed")
            members=scan_archive(path,prefix,r['crateSha256'])
            require(members==r['archiveMembers'] and len(members)==r['archiveMemberCount'],"crate member receipt mismatch")
        for c in r['sourceRows']:
            require(members.get(c['crate'])==c['crateSha256'],"correspondence source changed")
            if c.get('publisherSha256'):require(c['publisherSha256']==c['crateSha256'],"publisher source mismatch")
            else: require(COMMIT.fullmatch(c.get('publisherGitBlob','')),"missing publisher git blob")
        for s in r.get('submoduleSourceRows',[]):
            require(COMMIT.fullmatch(s['publisherRevision']) and s['crateGitBlob']==s['publisherGitBlob'] and members.get(s['crate'])==s['crateSha'],"submodule receipt changed")
        for m in r['publisherNotices']+r['ancillaryMaterials']:
            q=safe_path(m['path'])
            require(m['path'] not in material_paths and q.parts[0]=='materials',"duplicate/invalid material path");material_paths.add(m['path'])
            p=material_root.joinpath(*q.parts);require(p.is_file() and p.resolve().is_relative_to(material_root.resolve()) and not p.is_symlink(),"unsafe material")
            require(0<m['bytes']<=MAX_MATERIAL and p.stat().st_size==m['bytes'] and sha(p.read_bytes())==m['sha256'],"material hash or length mismatch")
            if 'sourceByteRange' in m:
                require(m['sourceByteRange']==[0,m['bytes']] and m['sourceOriginalBytes']>=m['bytes'] and HASH.fullmatch(m['sourceOriginalSha256']),"invalid source notice range")
                o=m['origin']
                if o.get('crateSha256')==r['crateSha256']:
                    require(members.get(o['path'])==m['sourceOriginalSha256'],"source notice origin changed")
                    with tarfile.open(path_list[0],"r:gz") as src:
                        exact=src.extractfile(prefix+"/"+o['path']).read(MAX_ARCHIVE+1)
                    require(len(exact)==m['sourceOriginalBytes'] and exact[:m['bytes']]==p.read_bytes(),"source notice byte range changed")
            if m in r['publisherNotices']:
                o=m['origin'];require(o['repo']==r['publisherRepo'] and o['revision']==r['publisherRevision'] and m['kind']=='publisher-license-candidate',"publisher notice provenance changed")
                safe_path(o['path'])
        result.append({'name':name,'version':version,'archiveSha256':r['crateSha256'],'observerNoticeStatus':v['status'],'externalNoticeStatus':r['status'],'publisherNoticeCount':len(r['publisherNotices']),'ancillaryMaterialCount':len(r['ancillaryMaterials'])})
    require(seen==unmatched,"unknown/missing observed archive notice rows")
    return {'claim':'source-only verified candidate intake; observer status unchanged; not release approval','packages':result,'blocked':[x for x in result if x['externalNoticeStatus']==BLOCKED]}
def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest',type=Path,required=True);p.add_argument('--manifest-sha',required=True)
    p.add_argument('--review',type=Path,required=True);p.add_argument('--crate-dir',type=Path,action='append',required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args(argv)
    m=pinned(a.manifest.read_bytes(),a.manifest_sha);r=parse(a.review.read_bytes())
    v=verify(m,r,a.manifest.parent,a.crate_dir);a.output.write_text(json.dumps(v,indent=2)+'\n',encoding='utf8')
    return 2 if v['blocked'] else 0
if __name__=='__main__':raise SystemExit(main())
