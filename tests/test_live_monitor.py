import unittest
from types import SimpleNamespace
from unittest.mock import patch
from live_monitor import rates,LiveMonitor

class TestLiveMonitor(unittest.TestCase):
    def counters(self,n):
        return SimpleNamespace(bytes_recv=n*1000,bytes_sent=n*2000,packets_recv=n*10,packets_sent=n*20)
    def test_rates(self):
        r=rates(self.counters(1),self.counters(3),2)
        self.assertAlmostEqual(r['download_mbps'],0.008)
        self.assertAlmostEqual(r['upload_mbps'],0.016)
        self.assertEqual(r['rx_pps'],10)
        self.assertEqual(r['tx_pps'],20)
    def test_counter_reset(self):
        with self.assertRaises(ValueError):rates(self.counters(3),self.counters(1),1)
    def test_zero_interval(self):
        with self.assertRaises(ValueError):rates(self.counters(1),self.counters(3),0)
    def test_start_invalid_interface(self):
        with patch('live_monitor.interface_list',return_value=[]):
            with self.assertRaises(ValueError):LiveMonitor().start('missing',5000)
    def test_invalid_threshold(self):
        for value in [0,-1,float('nan'),float('inf'),10000001]:
            with self.assertRaises(ValueError):LiveMonitor().start('test',value)
    def test_warning_after_three_samples(self):
        m=LiveMonitor()
        with patch('live_monitor.psutil.net_io_counters',side_effect=[{'eth':self.counters(n)} for n in [0,1,2,3,4]]), patch('live_monitor.time.monotonic',side_effect=[0,1,2,3,4]), patch.object(m.stop_event,'wait',side_effect=[False,False,False,False,True]):
            m.state['status']='Running'
            m.run('eth',5)
        self.assertEqual(len(m.snapshot()['alerts']),2)
        self.assertEqual(m.snapshot()['samples'],4)
    def test_no_warning_below_threshold(self):
        m=LiveMonitor()
        with patch('live_monitor.psutil.net_io_counters',side_effect=[{'eth':self.counters(n)} for n in [0,1,2,3]]), patch('live_monitor.time.monotonic',side_effect=[0,1,2,3]),patch.object(m.stop_event,'wait',side_effect=[False,False,False,True]):
            m.state['status']='Running'
            m.run('eth',5000)
        self.assertEqual(len(m.snapshot()['alerts']),0)
