import copy, importlib.util, io, json, tempfile, tarfile, unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('intake',Path(__file__).with_name('verify-candidate-intake.py'))
v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
class Intake(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.pkg=self.root/'sample-1.2.3.crate'; self.license=self.root/'materials/LICENSE'
        self.license.parent.mkdir();self.license.write_bytes(b'test notice only')
        source=b'test source';s=v.sha(source);repo='https://github.com/example/sample';rev='a'*40
        with tarfile.open(self.pkg,'w:gz') as t:
            a=tarfile.TarInfo('sample-1.2.3/src.rs');a.size=len(source);t.addfile(a,io.BytesIO(source))
        h=v.sha(self.pkg.read_bytes()); row={'name':'sample','version':'1.2.3','crateSha256':h,'manifestLicense':'MIT','scope':'normal','publisherRevision':rev,'publisherRepo':repo,'status':v.CANDIDATE,'publisherNotices':[{'path':'materials/LICENSE','bytes':self.license.stat().st_size,'sha256':v.sha(self.license.read_bytes()),'kind':'publisher-license-candidate','origin':{'repo':repo,'revision':rev,'path':'LICENSE'}}],'ancillaryMaterials':[],'correspondenceSource':{'sourceReceiptSha256':'c'*64,'exactCount':1},'exactPublisherComparedFiles':1,'crateArchiveBytes':self.pkg.stat().st_size,'archiveMembers':{'src.rs':s},'archiveMemberCount':1,'sourceRows':[{'crate':'src.rs','crateSha256':s,'publisherSha256':s}]}
        self.m={'format':1,'packages':[row]}
        self.r={'packages':[{'name':'sample','version':'1.2.3','source':'registry+https://github.com/rust-lang/crates.io-index','sourceArchiveVerified':True,'sourceArchiveSha256':h,'scope':'normal','declaredLicense':'MIT','notices':{},'status':'source-verified-notice-missing'}]}
    def tearDown(self): self.tmp.cleanup()
    def verify(self):return v.verify(self.m,self.r,self.root,[self.root])
    def fails(self):
        with self.assertRaises(ValueError):self.verify()
    def test_good_candidate_stays_observed_missing(self):
        x=self.verify();self.assertEqual(x['packages'][0]['observerNoticeStatus'],'source-verified-notice-missing');self.assertEqual(x['blocked'],[])
    def test_blocked_remains_blocked(self):
        x=self.m['packages'][0];x['status']=v.BLOCKED;x['publisherNotices']=[];self.assertEqual(len(self.verify()['blocked']),1)
    def test_blocked_with_notice_rejected(self):
        self.m['packages'][0]['status']=v.BLOCKED;self.fails()
    def test_latest_rejected(self):
        self.m['packages'][0]['publisherRevision']='main';self.fails()
    def test_duplicate_package_rejected(self):
        self.m['packages'].append(copy.deepcopy(self.m['packages'][0]));self.fails()
    def test_duplicate_json_rejected(self):
        with self.assertRaises(ValueError):v.parse(b'{"x":1,"x":2}')
    def test_changed_notice_rejected(self):
        self.license.write_bytes(b'evil notice only');self.fails()
    def test_changed_archive_receipt_rejected(self):
        self.m['packages'][0]['archiveMembers']['src.rs']='a'*64;self.fails()
    def test_changed_graph_rejected(self):
        self.r['packages'][0]['sourceArchiveSha256']='f'*64;self.fails()
    def test_unreviewed_package_rejected(self):
        a=copy.deepcopy(self.r['packages'][0]);a['name']='other';self.r['packages'].append(a);self.fails()
    def test_outside_path_rejected(self):
        self.m['packages'][0]['publisherNotices'][0]['path']='../LICENSE';self.fails()
    def test_manifest_hash_rejected(self):
        with self.assertRaises(ValueError):v.pinned(b'{}','0'*64)
if __name__=='__main__':unittest.main()
