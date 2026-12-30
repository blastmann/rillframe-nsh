"""Synthetic exact-runtime trust proof policy tests. No DLL loading, trust APIs or token changes."""
import copy,pathlib,runpy,unittest
M=runpy.run_path(str(pathlib.Path(__file__).with_name('windows-0111-runtime-trust-candidate-policy.py')))
RECIPE='a'*40;RUN='123';CANDIDATE='b'*64;ID='c'*64

def cert():
    return {'recipe':RECIPE,'runId':RUN,'nativeLoadAuthorized':False,'completeTrustVerified':False,
            'runtime':{'sha256':M['RUNTIME_SHA'],'size':M['RUNTIME_SIZE'],'version':M['RUNTIME_VERSION'],'machine':'AMD64','canonicalHeldSystem32Handle':True,'noShareWriteDelete':True,'sameHeldIdentityBeforeAfter':True,'sameHeldBytesBeforeAfter':True},
            'trust':{'actionGuid':M['ACTION'],'winVerifyTrustLongStatus':0,'mode':'embedded','noUI':True,'wholeChainRevocation':True,'revocationChecked':True,'authentiCodePolicyPassed':True,'timestampPolicyPassed':True,'heldRuntimeSha256':M['RUNTIME_SHA'],'catalog':None},
            'chain':{'fromVerifiedWinTrustState':True,'actualOrderedDerSha256':['d'*64,M['INTERMEDIATE_SHA256'],M['ROOT_SHA256']],'leafSubject':M['LEAF_SUBJECT'],'leafIssuer':M['LEAF_ISSUER'],'leafObservedSha1':M['LEAF_OBSERVED_SHA1'],'leafEnhancedKeyUsage':[M['CODE_SIGNING']],'intermediateSubject':M['LEAF_ISSUER'],'intermediateIssuer':M['ROOT_SUBJECT'],'rootSubject':M['ROOT_SUBJECT'],'chainPolicyPassed':True}}

def child():
    return {'recipe':RECIPE,'runId':RUN,'nativeLoadAuthorized':False,'completeTrustVerified':False,'runtimeSha256':M['RUNTIME_SHA'],'candidateSha256':CANDIDATE,
            'token':{'actualRestrictedChildTokenIdentitySha256':ID,'restrictedPrimaryToken':True,'adminGroupNotEnabled':True,'impersonationDerivedFromSameChildToken':True,'removedPrivileges':sorted(M['PRIVILEGES']),'privilegesRemovedNotMerelyDisabled':True},
            'access':[{'role':r,'tokenIdentitySha256':ID,'exactHeldFileOrParentIdentity':True,'securityDescriptorSha256':'d'*64,'accessCheckApiSuccess':True,'accessStatus':True,'maximumAllowedMappedAccess':M['REQUIRED_READ']|M['REQUIRED_EXECUTE']} for r in sorted(M['ROLES'])],
            'search':{'sameChildTokenIdentitySha256':ID,'canonicalCandidatePath':True,'defaultSearchSystem32Only':True,'noUserSearchDirs':True,'noAmbientSearchForCandidate':True,'candidateDirCollision':False,'preexistingRuntimeDisposition':'absent','preexistingRuntimeSha256':None},'postLoadModule':'NOT_RUN'}

class Policy(unittest.TestCase):
    def test_exact_embedded_candidate_never_authorizes(self):
        result=M['verify_certificate_candidate'](cert(),RECIPE,RUN);self.assertEqual(result['status'],'CERTIFICATE_CANDIDATE_REVIEW_REQUIRED');self.assertFalse(result['nativeLoadAuthorized']);self.assertFalse(result['completeTrustVerified'])
    def test_exact_catalog_bound_candidate(self):
        x=cert();x['trust'].update(mode='catalog',catalog={'sha256':'e'*64,'memberHashSha256':'f'*64,'memberTag':'F'*64,'calcedFromHeldRuntimeHandle':True,'exactCatalogMember':True,'matchedHeldCatalogIdentity':True,'catalogWinVerifyTrustLongStatus':0});self.assertFalse(M['verify_certificate_candidate'](x,RECIPE,RUN)['nativeLoadAuthorized'])
        for k,v in [('memberTag','wrong'),('calcedFromHeldRuntimeHandle',False),('exactCatalogMember',False),('catalogWinVerifyTrustLongStatus',1)]:
            q=copy.deepcopy(x);q['trust']['catalog'][k]=v
            with self.assertRaises(ValueError):M['verify_certificate_candidate'](q,RECIPE,RUN)
    def test_no_broad_certificate_allow(self):
        for section,key,val in [('runtime','sha256','e'*64),('runtime','sameHeldBytesBeforeAfter',False),('trust','winVerifyTrustLongStatus',1),('trust','revocationChecked',False),('chain','leafSubject','CN=Arbitrary, O=Microsoft Corporation'),('chain','leafObservedSha1','A'*40),('chain','actualOrderedDerSha256',['d'*64,'e'*64,M['ROOT_SHA256']]),('chain','leafEnhancedKeyUsage',[]),('chain','fromVerifiedWinTrustState',False)]:
            x=cert();x[section][key]=val
            with self.subTest(section=section,key=key),self.assertRaises(ValueError):M['verify_certificate_candidate'](x,RECIPE,RUN)
        x=cert();x['nativeLoadAuthorized']=True
        with self.assertRaises(ValueError):M['verify_certificate_candidate'](x,RECIPE,RUN)
    def test_child_preload_candidate_only(self):
        x=child();result=M['verify_child_preload_candidate'](x,RECIPE,RUN,CANDIDATE);self.assertEqual(result['status'],'PRELOAD_CANDIDATE_REVIEW_REQUIRED');self.assertEqual(result['postLoadModule'],'NOT_RUN');self.assertFalse(result['nativeLoadAuthorized'])
    def test_child_effective_access_scope(self):
        for key,val in [('maximumAllowedMappedAccess',M['REQUIRED_READ']|M['REQUIRED_EXECUTE']|0x10000),('tokenIdentitySha256','e'*64),('accessCheckApiSuccess',False),('accessStatus',False),('exactHeldFileOrParentIdentity',False)]:
            x=child();x['access'][0][key]=val
            with self.subTest(key=key),self.assertRaises(ValueError):M['verify_child_preload_candidate'](x,RECIPE,RUN,CANDIDATE)
        x=child();x['access'].pop()
        with self.assertRaises(ValueError):M['verify_child_preload_candidate'](x,RECIPE,RUN,CANDIDATE)
        x=child();x['token']['removedPrivileges'].pop()
        with self.assertRaises(ValueError):M['verify_child_preload_candidate'](x,RECIPE,RUN,CANDIDATE)
    def test_no_postload_or_ambient_search_in_preload(self):
        for k,v in [('preexistingRuntimeDisposition','other'),('candidateDirCollision',True),('defaultSearchSystem32Only',False),('noAmbientSearchForCandidate',False)]:
            x=child();x['search'][k]=v
            with self.subTest(k=k),self.assertRaises(ValueError):M['verify_child_preload_candidate'](x,RECIPE,RUN,CANDIDATE)
        x=child();x['postLoadModule']='PASS'
        with self.assertRaises(ValueError):M['verify_child_preload_candidate'](x,RECIPE,RUN,CANDIDATE)
if __name__=='__main__':unittest.main()
