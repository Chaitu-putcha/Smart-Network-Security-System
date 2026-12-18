import sys, tempfile, unittest, json, csv, time, sqlite3, io
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from core import FEATURES, parse_row, Audit, load_bundle, predict, ROOT, canonical, digest
from app import parse_csv, Replay
class FeatureTests(unittest.TestCase):
    def valid(self):return {k:1 for k in FEATURES}
    def test_valid(self):self.assertEqual(parse_row(self.valid()),[1.0]*len(FEATURES))
    def test_trim_headers(self):self.assertEqual(parse_row({' '+k+' ':v for k,v in self.valid().items()}),[1.0]*len(FEATURES))
    def test_missing(self):
        d=self.valid();d.pop(FEATURES[0])
        with self.assertRaises(ValueError):parse_row(d)
    def test_non_numeric(self):
        d=self.valid();d[FEATURES[1]]='text'
        with self.assertRaises(ValueError):parse_row(d)
    def test_negative(self):
        d=self.valid();d[FEATURES[1]]=-1
        with self.assertRaises(ValueError):parse_row(d)
    def test_nan(self):
        d=self.valid();d[FEATURES[1]]='NaN'
        with self.assertRaises(ValueError):parse_row(d)
    def test_inf(self):
        d=self.valid();d[FEATURES[1]]='inf'
        with self.assertRaises(ValueError):parse_row(d)
    def test_zero(self):self.assertEqual(parse_row({k:0 for k in FEATURES}),[0.0]*len(FEATURES))
    def test_label_ignored(self):self.assertEqual(parse_row(dict(self.valid(),Label='DDoS')),[1.0]*len(FEATURES))
    def test_csv_header(self):
        with self.assertRaises(ValueError):parse_csv('bad,columns\n1,2')
    def test_csv_header_only(self):self.assertEqual(parse_csv(','.join(FEATURES)+'\n'),[])
    def test_csv_valid(self):self.assertEqual(len(parse_csv(','.join(FEATURES)+'\n'+','.join(['1']*len(FEATURES)))),1)
    def test_predict_supported(self):
        b=load_bundle();pred,score,exp=predict(b,[1.0]*len(FEATURES));self.assertIn(pred,b['model'].classes_);self.assertTrue(0<=score<=1);self.assertEqual(len(exp),3)
    def test_model_determinism(self):
        b=load_bundle();self.assertEqual(predict(b,[1.0]*len(FEATURES)),predict(b,[1.0]*len(FEATURES)))
class AuditTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();p=Path(self.t.name);self.a=Audit(p/'log.db',p/'checkpoint/cp.json')
    def tearDown(self):self.t.cleanup()
    def seed(self):
        for i in range(3):self.a.append({'event_id':str(i),'predicted_class':'DDoS'})
    def test_empty(self):self.assertTrue(self.a.verify()['ok'])
    def test_append(self):self.seed();self.assertEqual(self.a.verify()['verified'],3)
    def test_modification(self):
        self.seed()
        with self.a.connect() as c:c.execute("UPDATE events SET payload='{}' WHERE seq=2")
        self.assertFalse(self.a.verify()['ok'])
    def test_delete_middle(self):
        self.seed()
        with self.a.connect() as c:c.execute('DELETE FROM events WHERE seq=2')
        self.assertFalse(self.a.verify()['ok'])
    def test_delete_tail(self):
        self.seed()
        with self.a.connect() as c:c.execute('DELETE FROM events WHERE seq=3')
        self.assertFalse(self.a.verify()['ok'])
    def test_missing_checkpoint(self):
        self.seed();self.a.checkpoint.unlink();self.assertFalse(self.a.verify()['ok'])
    def test_checkpoint_mismatch(self):
        self.seed();self.a.checkpoint.write_text('{"seq":3,"head":"000"}');self.assertFalse(self.a.verify()['ok'])
    def test_append_after_tamper_refused(self):
        self.seed()
        with self.a.connect() as c:c.execute("UPDATE events SET hash='0' WHERE seq=1")
        with self.assertRaises(ValueError):self.a.append({'event_id':'new'})
    def test_recent_order(self):
        self.seed();self.assertEqual([x['sequence'] for x in self.a.recent()],[3,2,1])
    def test_reopen(self):
        self.seed();b=Audit(self.a.db,self.a.checkpoint);self.assertTrue(b.verify()['ok'])
    def test_replay(self):
        bundle=load_bundle();r=Replay(bundle,self.a)
        rows=parse_csv((ROOT/'data/replay.csv').read_text())[:8]
        r.start(rows,0,'Test fixture');r.worker.join(30);s=r.snapshot()
        self.assertEqual(s['status'],'Completed');self.assertEqual(s['processed'],8);self.assertEqual(s['benign']+s['threats'],8);self.assertEqual(s['unfinished'],0);self.assertTrue(self.a.verify()['ok'])
    def test_rejected_row(self):
        r=Replay(load_bundle(),self.a);r.start([{}],0,'bad fixture');r.worker.join(5)
        s=r.snapshot();self.assertEqual(s['rejected'],1);self.assertEqual(s['processed'],0)
    def test_empty_replay(self):
        r=Replay(load_bundle(),self.a)
        with self.assertRaises(ValueError):r.start([],0,'empty')
if __name__=='__main__':unittest.main(verbosity=2)
