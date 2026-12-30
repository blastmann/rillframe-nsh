import copy
import unittest
import android_0111_cross_run_promotion as P

class VendorMaterialTests(unittest.TestCase):
    def fixture(self,mid):
        pin=copy.deepcopy(P.CURRENT_NDK_VENDOR_PINS[mid]);arch=P.ARCHES['android'][pin['target']]
        row={'id':mid,'sourceSha256':None,'vendorPrebuilt':pin}
        bom={'id':mid,'sourceSha256':None,'licenseId':'Apache-2.0 WITH LLVM-exception' if pin['category']=='VENDOR_PREBUILT_ANDROID_NDK_LIBUNWIND' else 'LicenseRef-NDK-r30-Sysroot-NOTICE-permissive-CRT'}
        pair={'producers':{'android':{'reportSha256':P.CURRENT_NDK_VENDOR_REPORT,'productSha256':P.CURRENT_NDK_VENDOR_PRODUCT,'run':52781874909,'artifactId':18256656147,'recipe':'cc4188154fd85b197c5d6bc0685c2fd7953710c6'}}}
        red=P.CURRENT_NDK_VENDOR_REDACTIONS[pin['target']]
        artifacts={'android':{'reportJson':{'targets':{pin['target']:{'linkedMaterialObservations':{'files':[{'identity':pin['linkedIdentity'],'sha256':pin['linkedSha256'],'bytes':pin['memberBytes']}]},'retainedPublicMap':{'redactedLineSha256':red}}}}}}
        graph={a:[] for a in P.G.TARGETS};graph[arch]=[mid]
        link={a:{'linkedFiles':{},'redactedLines':{},'unresolvedTokens':{},'declaredPackages':{},'additionalMaterials':{}} for a in P.G.TARGETS}
        link[arch]['linkedFiles'][pin['linkedIdentity']]={'materialId':mid,'observedSha256':pin['linkedSha256']}
        if pin['category']=='VENDOR_PREBUILT_ANDROID_NDK_BIONIC_CRT':
            link[arch]['redactedLines']={k:{'materialId':mid,'disposition':'ATTRIBUTED_MATERIAL','count':1,'proofSha256':'a'*64} for k in red}
        return [mid,row,bom,True,pair,artifacts,graph,link]

    def check(self,args):return P.reviewed_vendor_prebuilt_source(*args)
    def reject(self,args):
        with self.assertRaises(ValueError):self.check(args)

    def test_all_six_exact_vendor_prebuilt_and_required_notice_proofs(self):
        self.assertEqual(len(P.CURRENT_NDK_VENDOR_PINS),6)
        for mid,pin in P.CURRENT_NDK_VENDOR_PINS.items():
            with self.subTest(mid=mid):
                self.assertEqual(self.check(self.fixture(mid)),{pin['vendorProvenanceSha256'],*pin['noticeSha256']})

    def test_legacy_registry_workspace_unknown_vendor_denied(self):
        mid=next(iter(P.CURRENT_NDK_VENDOR_PINS))
        a=self.fixture(mid);a[3]=False;self.reject(a)
        for unknown in ('registry:forged','nsh-platform-android@0.11.1:workspace','vendor:unknown'):
            a=self.fixture(mid);a[0]=unknown;self.reject(a)

    def test_forged_source_and_causal_correspondence_denied(self):
        mid=next(iter(P.CURRENT_NDK_VENDOR_PINS));a=self.fixture(mid);a[1]['sourceSha256']='0'*64;self.reject(a)
        for k,value in [('exactVendorSourceCorrespondenceProven',True),('sourceCandidateSha256','1'*64),('archiveSha256','1'*64),('memberSha256','1'*64),('memberBytes',1),('noticeSha256',[]),('vendorProvenanceSha256','2'*64),('linkedIdentity','foreign'),('actualNdkBuildNumber','16248506')]:
            a=self.fixture(mid);a[1]['vendorPrebuilt'][k]=value;self.reject(a)

    def test_unknown_or_copyleft_vendor_license_denied(self):
        mid=next(iter(P.CURRENT_NDK_VENDOR_PINS))
        for license_id in ('GPL-3.0-only','LGPL-2.1-only','UNKNOWN','MIT','Apache-2.0 OR GPL-2.0-only'):
            a=self.fixture(mid);a[2]['licenseId']=license_id;self.reject(a)

    def test_exact_current_pair_only(self):
        mid=next(iter(P.CURRENT_NDK_VENDOR_PINS))
        for k,value in [('run',1),('artifactId',2),('recipe','0'*40),('reportSha256','1'*64),('productSha256','2'*64)]:
            a=self.fixture(mid);a[4]['producers']['android'][k]=value;self.reject(a)

    def test_actual_row_absent_or_changed_rejected(self):
        mid=next(iter(P.CURRENT_NDK_VENDOR_PINS));target=P.CURRENT_NDK_VENDOR_PINS[mid]['target']
        for value in ([],[{'identity':'foreign','sha256':'0'*64,'bytes':1}],None):
            a=self.fixture(mid);rows=a[5]['android']['reportJson']['targets'][target]['linkedMaterialObservations']
            if value is None:rows['files'][0]['bytes']+=1
            else:rows['files']=value
            self.reject(a)
        a=self.fixture(mid);rows=a[5]['android']['reportJson']['targets'][target]['linkedMaterialObservations'];rows['files']*=2;self.reject(a)

    def test_graph_target_and_link_mapping_denied(self):
        mid=next(iter(P.CURRENT_NDK_VENDOR_PINS));pin=P.CURRENT_NDK_VENDOR_PINS[mid];arch=P.ARCHES['android'][pin['target']]
        a=self.fixture(mid);a[6][arch]=[];self.reject(a)
        a=self.fixture(mid);a[6]['linux-cli:x86_64']=[mid];self.reject(a)
        a=self.fixture(mid);a[7][arch]['linkedFiles']={};self.reject(a)
        a=self.fixture(mid);a[7][arch]['linkedFiles'][pin['linkedIdentity']]['materialId']='other';self.reject(a)

    def test_vendor_reverse_alias_and_unrelated_dispositions_rejected(self):
        crt=next(k for k,v in P.CURRENT_NDK_VENDOR_PINS.items() if v['category']=='VENDOR_PREBUILT_ANDROID_NDK_BIONIC_CRT')
        pin=P.CURRENT_NDK_VENDOR_PINS[crt];arch=P.ARCHES['android'][pin['target']]
        for category in ('linkedFiles','redactedLines','declaredPackages','unresolvedTokens','additionalMaterials'):
            a=self.fixture(crt)
            if category=='additionalMaterials':a[7][arch][category][crt]='a'*64
            else:a[7][arch][category]['unrelated']={'materialId':crt}
            self.reject(a)
        a=self.fixture(crt);a[7]['linux-cli:x86_64']['linkedFiles']['unrelated']={'materialId':crt};self.reject(a)
        a=self.fixture(crt);a[7][arch]['redactedLines'].pop(next(iter(a[7][arch]['redactedLines'])));self.reject(a)
        a=self.fixture(crt);first=next(iter(a[7][arch]['redactedLines']));a[7][arch]['redactedLines'][first]['count']=2;self.reject(a)
        a=self.fixture(crt);a[5]['android']['reportJson']['targets'][pin['target']]['retainedPublicMap']['redactedLineSha256']=[];self.reject(a)
        unwind=next(k for k,v in P.CURRENT_NDK_VENDOR_PINS.items() if v['category']=='VENDOR_PREBUILT_ANDROID_NDK_LIBUNWIND')
        pin=P.CURRENT_NDK_VENDOR_PINS[unwind];arch=P.ARCHES['android'][pin['target']]
        a=self.fixture(unwind);a[7][arch]['redactedLines']['unrelated']={'materialId':unwind};self.reject(a)

    def test_declared_not_observed_only_exact_source_and_conservative(self):
        s={'k':{'sourceSha256':'a'*64},'vendor':{'sourceSha256':None}}
        f=P.declared_not_observed_allowed
        self.assertTrue(f(True,'DECLARED_NOT_OBSERVED','k','k',{},s))
        self.assertFalse(f(False,'BUILD_ONLY_MATERIAL','k','k',{},s))
        for args in [(False,'DECLARED_NOT_OBSERVED','k','k',{},s),(True,'DECLARED_NOT_OBSERVED','k','vendor',{},s),(True,'DECLARED_NOT_OBSERVED','vendor','vendor',{},s),(True,'DECLARED_NOT_OBSERVED','k','k',{'file':{'materialId':'k'}},s),(True,'DECLARED_NOT_OBSERVED','missing','missing',{},s)]:
            with self.subTest(args=args),self.assertRaises(ValueError):f(*args)

if __name__=='__main__':unittest.main()
