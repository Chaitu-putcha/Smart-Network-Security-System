import unittest,time
from unittest.mock import patch
from packet_monitor import Flow,PacketMonitor,Stats
from core import load_bundle

A=("192.0.2.1",50001);B=("192.0.2.2",443)
def completed_flow():
    f=Flow(A,B,"TCP",100,1,1,0,True)
    f.add(A,100,0,"S",1)
    f.add(B,120,0,"SA",2)
    f.add(A,140,8,"PA",3)
    f.add(B,150,0,"R",4)
    return f

class PacketFlowTests(unittest.TestCase):
    def test_stats(self):
        s=Stats()
        for v in (1,2,3):s.add(v)
        self.assertEqual(s.mean,2);self.assertEqual(s.std,1)
    def test_features_expected(self):
        f=completed_flow()
        a=f.features()
        self.assertEqual(a[:7],[50,2,2,8,0,4,0])
        self.assertAlmostEqual(a[7],50/3)
        self.assertAlmostEqual(a[8],5.77350269)
        self.assertEqual(a[9:],[40,30,2])
    def test_rf_score_opt_in(self):
        f=completed_flow();bundle=load_bundle()
        r=f.result("TCP close",bundle,True)
        self.assertIn(r["prediction"],("BENIGN","DDoS"));self.assertTrue(0<=r["score"]<=1)
        self.assertEqual(f.result("Manual stop",bundle,True)["prediction"],None)
        self.assertEqual(f.result("TCP close",bundle,False)["prediction"],None)
    def test_udp_and_midstream_skip(self):
        f=completed_flow();f.syn_start=False
        self.assertIsNone(f.result("TCP close",None,True)["prediction"])
        f.syn_start=True;f.proto="UDP"
        self.assertIsNone(f.result("TCP close",None,True)["prediction"])
    def test_aggregate_reverse_direction(self):
        m=PacketMonitor(None)
        t=time.monotonic()
        for record in [(A,B,"TCP",100,0,"S"),(B,A,"TCP",110,0,"SA"),(A,B,"TCP",120,10,"PA"),(B,A,"TCP",130,0,"R")]:
            m.ingest(record,t)
        self.assertEqual(m.snapshot()["packets"],4)
        self.assertEqual(m.snapshot()["active"],0)
        m.drain()
        self.assertEqual(m.snapshot()["recent"][0]["packets"],4)
        self.assertEqual(m.snapshot()["flows"],1)
    def test_idle_timeout(self):
        m=PacketMonitor(None)
        m.ingest((A,B,"UDP",0,3,""),time.monotonic()-20)
        m.drain()
        self.assertEqual(m.snapshot()["recent"][0]["end_reason"],"Idle timeout")
    def test_invalid_selection(self):
        with patch("packet_monitor.available_interfaces",return_value={}):
            with self.assertRaises(ValueError):PacketMonitor(None).start("missing")
