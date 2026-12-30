#!/usr/bin/env python3
"""Observe already-installed, exact hosted SDK tools; never install or accept licenses."""
import argparse,hashlib,json,os,stat,sys,xml.etree.ElementTree as ET
from pathlib import Path

SDK=Path('/usr/local/lib/android/sdk')
PACKAGES={
    'platforms;android-35':('platforms/android-35',(2,0,0),'2'),
    'build-tools;35.0.0':('build-tools/35.0.0',(35,0,0),'35.0.0'),
    'ndk;30.0.16248370':('ndk/30.0.16248370',(30,0,16248370),'30.0.16248370'),
}
NDK='ndk/30.0.16248370'
TOOLCHAIN=NDK+'/toolchains/llvm/prebuilt/linux-x86_64'
BIN=TOOLCHAIN+'/bin'
FILES={
    'platforms/android-35/android.jar':False,
    'build-tools/35.0.0/d8':True,
    'build-tools/35.0.0/lib/d8.jar':False,
    **{BIN+'/'+n:True for n in ('clang','clang++','ld.lld','llvm-strip','llvm-objdump','llvm-nm','llvm-readelf','aarch64-linux-android28-clang','aarch64-linux-android28-clang++','armv7a-linux-androideabi28-clang','armv7a-linux-androideabi28-clang++','x86_64-linux-android28-clang','x86_64-linux-android28-clang++')},
}


def need(ok,label):
    if not ok:raise ValueError(label)


def tag(element):return element.tag.rsplit('}',1)[-1]


def one(element,name):
    rows=[x for x in element if tag(x)==name];need(len(rows)==1,'SDK_METADATA_FIELD_MISSING_OR_DUPLICATE');return rows[0]


def ordinary_dir(path):
    need(path.is_dir() and not path.is_symlink() and path.resolve(strict=True)==path,'SDK_DIRECTORY_MISSING_OR_REDIRECTED')
    return path


def bounded_read(path,cap):
    need(path.is_file() and not path.is_symlink() and path.resolve(strict=True)==path,'SDK_METADATA_MISSING_OR_REDIRECTED')
    need(0<path.stat().st_size<=cap,'SDK_METADATA_SIZE');return path.read_bytes()


def package_identity(root,package,entry):
    relative,version,revision=entry;folder=ordinary_dir(root/relative)
    raw=bounded_read(folder/'package.xml',2<<20);need(b'<!DOCTYPE' not in raw.upper(),'SDK_METADATA_DOCTYPE')
    tree=ET.fromstring(raw);rows=[e for e in tree.iter() if tag(e)=='localPackage']
    need(len(rows)==1 and rows[0].get('path')==package,'SDK_PACKAGE_ID_DRIFT')
    rel=one(rows[0],'revision');names=[tag(x) for x in rel];need(set(names)<={'major','minor','micro'} and len(names)==len(set(names)) and 'major' in names,'SDK_REVISION_FIELDS')
    parts={tag(x):(x.text or '').strip() for x in rel};need(all(x.isascii() and x.isdecimal() for x in parts.values()),'SDK_REVISION_INVALID')
    need(tuple(int(parts.get(k,'0')) for k in ('major','minor','micro'))==version,'SDK_PACKAGE_REVISION_DRIFT')
    props=bounded_read(folder/'source.properties',64<<10);kv={}
    for line in props.decode('utf8',errors='strict').splitlines():
        if '=' in line and not line.lstrip().startswith('#'):
            k,v=map(str.strip,line.split('=',1));need(k not in kv,'SDK_PROPERTY_DUPLICATE');kv[k]=v
    need(kv.get('Pkg.Revision')==revision,'SDK_PROPERTY_REVISION_DRIFT')
    if package=='platforms;android-35':need(kv.get('AndroidVersion.ApiLevel')=='35','SDK_API_LEVEL_DRIFT')
    return {'package':package,'revision':revision,'packageXmlSha256':hashlib.sha256(raw).hexdigest(),'sourcePropertiesSha256':hashlib.sha256(props).hexdigest()}


def file_identity(root,relative,executable):
    p=root/relative;need(p.is_file(),'SDK_REQUIRED_FILE_ABSENT');resolved=p.resolve(strict=True)
    # Only NDK's official internal tool links are permitted. No redirects of
    # SDK root, selected package directories, platform JAR or build-tools files.
    scope=root/NDK if relative.startswith(NDK+'/') else p.parent
    need(resolved.is_relative_to(scope) and (relative.startswith(NDK+'/') or resolved==p),'SDK_REQUIRED_FILE_REDIRECTED')
    size=resolved.stat().st_size;need(0<size<=512<<20 and stat.S_ISREG(resolved.stat().st_mode),'SDK_REQUIRED_FILE_SIZE_OR_TYPE')
    if executable:need(os.access(resolved,os.X_OK),'SDK_REQUIRED_TOOL_NOT_EXECUTABLE')
    with resolved.open('rb') as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return {'name':relative,'resolved':resolved.relative_to(root).as_posix(),'bytes':size,'sha256':sha}


def inventory(root):
    ordinary_dir(root)
    rows=[]
    for package,entry in PACKAGES.items():
        try:rows.append(package_identity(root,package,entry))
        except (OSError,ValueError,ET.ParseError) as e:raise ValueError('PREINSTALLED_'+package+'_'+type(e).__name__+': '+(str(e) if isinstance(e,ValueError) and str(e).startswith('SDK_') else 'ABSENT_OR_INVALID')) from None
    files=[]
    for relative,exe in FILES.items():
        try:files.append(file_identity(root,relative,exe))
        except (OSError,ValueError) as e:raise ValueError('PREINSTALLED_'+relative+': '+(str(e) if isinstance(e,ValueError) and str(e).startswith('SDK_') else 'ABSENT_OR_INVALID')) from None
    return {'schema':1,'scope':'OBSERVED_PREINSTALLED_HOSTED_SDK_NOT_FULL_TOOLCHAIN_BOM','sdkPackages':rows,'observedFiles':files,'sdkInstall':False,'licenseAcceptedByWorkflow':False,'releaseAuthorized':False}


def make_view(root,view):
    # Upstream Sdk::find chooses NEWEST build-tools subdirectory. Expose only
    # the two exact already-installed selected SDK dirs via a disposable view;
    # the NDK remains its exact canonical direct path. No writes to SDK itself.
    need(not view.exists() and not view.is_symlink(),'SDK_VIEW_ALREADY_EXISTS')
    view.mkdir(mode=0o700)
    for relative in ('platforms/android-35','build-tools/35.0.0'):
        link=view/relative;link.parent.mkdir(exist_ok=False);link.symlink_to(root/relative,target_is_directory=True)
    verify_view(root,view)


def verify_view(root,view):
    ordinary_dir(view)
    need(set(p.name for p in view.iterdir())=={'platforms','build-tools'},'SDK_VIEW_SELECTION_DRIFT')
    for relative in ('platforms/android-35','build-tools/35.0.0'):
        link=view/relative;ordinary_dir(link.parent)
        need(set(p.name for p in link.parent.iterdir())=={link.name} and link.is_symlink() and link.resolve(strict=True)==root/relative,'SDK_VIEW_IDENTITY_DRIFT')


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--view',type=Path,required=True);p.add_argument('--receipt',type=Path,required=True);p.add_argument('--recheck',action='store_true');a=p.parse_args()
    need(sys.platform=='linux' and os.environ.get('GITHUB_ACTIONS')=='true' and os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted' and os.environ.get('GITHUB_REPOSITORY')=='blastmann/rillframe-nsh','SDK_HOSTED_SCOPE')
    runner=Path(os.environ['RUNNER_TEMP']).resolve(strict=True);need(a.view==runner/'android-sdk-view' and a.view.parent==runner,'SDK_VIEW_SCOPE')
    workspace=Path(os.environ['GITHUB_WORKSPACE']).resolve(strict=True);need(Path.cwd()==workspace and a.receipt==Path('evidence/preinstalled-sdk.json'),'SDK_RECEIPT_SCOPE')
    receipt=workspace/a.receipt
    # The exact official runner image's root is fixed; do not search an
    # ambient SDK path or install anything if a package is missing.
    before=inventory(SDK)
    if a.recheck:
        verify_view(SDK,a.view);ordinary_dir(receipt.parent);need(json.loads(bounded_read(receipt,1<<20))==before,'SDK_OBSERVED_INPUT_DRIFT')
        print('PREINSTALLED_SDK_OBSERVED_BYTES_RECHECKED_NO_INSTALL');return
    need(not receipt.exists() and not receipt.is_symlink(),'SDK_RECEIPT_ALREADY_EXISTS')
    receipt.parent.mkdir(parents=True,exist_ok=True);ordinary_dir(receipt.parent)
    make_view(SDK,a.view);need(inventory(SDK)==before,'SDK_OBSERVED_INPUT_DRIFT')
    with receipt.open('x',encoding='utf8') as out:json.dump(before,out,sort_keys=True,separators=(',',':'));out.write('\n')
    print('PREINSTALLED_SDK_EXACT_PACKAGES_OBSERVED_NO_INSTALL_NO_LICENSE_WRITE')

if __name__=='__main__':main()
