import unittest
from threats import Rules,failures,metrics,demo
from packet_monitor import PacketMonitor
class ReviewTests(unittest.TestCase):
    def test_demo(self):
        self.assertEqual({e['kind'] for e in demo()},{'Possible port scan','Possible DoS','Possible DDoS','Possible brute force'})
    def test_window(self):
        r=Rules()
        for i in range(100):r.syn(i,'192.0.2.1',i)
        self.assertFalse(r.events)
    def test_dedupe(self):
        r=Rules()
        for i in range(150):r.syn(0,'192.0.2.1',22)
        self.assertEqual(len(r.events),1)
        self.assertEqual(r.events[0]['kind'],'Possible DoS')
    def test_inbound(self):
        m=PacketMonitor(None);m.addresses={'192.0.2.1'}
        for i in range(12):
            a,b=('192.0.2.1',50000),('192.0.2.2',100+i)
            m.ingest((a,b,'TCP',1,0,'S'),1)
        self.assertFalse(m.rules.events)
        for i in range(12):m.ingest((('192.0.2.2',51000),('192.0.2.1',i),'TCP',1,0,'S'),1)
        self.assertEqual(m.snapshot()['indicators'][0]['kind'],'Possible port scan')
    def test_login(self):
        header='timestamp,source_ip,outcome\n'
        line='2026-01-02T01:01:01Z,192.0.2.5,failure\n'
        self.assertFalse(failures(header+line*4+line.replace('failure','success')))
        self.assertEqual(len(failures(header+line*5)),1)
        with self.assertRaises(ValueError):failures(header+'bad,data,line')
    def test_metrics(self):
        d=metrics([('BENIGN','DDoS'),('DDoS','DDoS')])
        self.assertEqual(d['precision'],.5)
        self.assertEqual(d['recall'],1)
        self.assertEqual(d['fpr'],1)
        self.assertAlmostEqual(d['f1'],2/3)
        self.assertIsNone(metrics([('BENIGN','BENIGN')])['recall'])
        with self.assertRaises(ValueError):metrics([])
