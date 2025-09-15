import unittest
import sys
import os
from unittest.mock import Mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from flow.Flow import Flow
from flow.FlowFeature import FlowFeatures

class MockPacketInfo:
    def __init__(self, timestamp, payload_bytes, packet_size, win_bytes,
                 src='1.1.1.1', dest='2.2.2.2', src_port=100, dest_port=200,
                 protocol='TCP', fin_flag=False, syn_flag=False, psh_flag=False,
                 ack_flag=False, urg_flag=False, rst_flag=False, pid=123, pname='test'):
        self._timestamp = timestamp
        self._payload_bytes = payload_bytes
        self._packet_size = packet_size
        self._win_bytes = win_bytes
        self._src = src
        self._dest = dest
        self._src_port = src_port
        self._dest_port = dest_port
        self._protocol = protocol
        self._fin_flag = fin_flag
        self._syn_flag = syn_flag
        self._psh_flag = psh_flag
        self._ack_flag = ack_flag
        self._urg_flag = urg_flag
        self._rst_flag = rst_flag
        self._pid = pid
        self._pname = pname

    def getTimestamp(self): return self._timestamp
    def getPayloadBytes(self): return self._payload_bytes
    def getPacketSize(self): return self._packet_size
    def getWinBytes(self): return self._win_bytes
    def getSrc(self): return self._src
    def getDest(self): return self._dest
    def getSrcPort(self): return self._src_port
    def getDestPort(self): return self._dest_port
    def getProtocol(self): return self._protocol
    def getFINFlag(self): return self._fin_flag
    def getSYNFlag(self): return self._syn_flag
    def getPSHFlag(self): return self._psh_flag
    def getACKFlag(self): return self._ack_flag
    def getURGFlag(self): return self._urg_flag
    def getRSTFlag(self): return self._rst_flag
    def getPID(self): return self._pid
    def getPName(self): return self._pname


class TestFlow(unittest.TestCase):

    def setUp(self):
        self.packet1 = MockPacketInfo(timestamp=100.0, payload_bytes=10, packet_size=30, win_bytes=1024, syn_flag=True)
        self.flow = Flow(self.packet1)

    def test_flow_initialization(self):
        self.assertEqual(len(self.flow.packetInfos), 1)
        self.assertEqual(self.flow.flowStartTime, 100.0)
        self.assertEqual(self.flow.flowFeatures.getInitWinBytesFwd(), 1024)
        self.assertEqual(self.flow.flowFeatures.getSYNFlagCount(), 1)

    def test_add_forward_packet(self):
        packet2 = MockPacketInfo(timestamp=100.1, payload_bytes=20, packet_size=40, win_bytes=0)
        self.flow.new(packet2, 'fwd')
        self.assertEqual(len(self.flow.packetInfos), 2)
        self.assertEqual(len(self.flow.fwdPacketInfos), 2)
        self.assertEqual(self.flow.flowLastSeen, 100.1)
        self.assertAlmostEqual(self.flow.fwdIAT[0], 0.1 * 1000 * 1000)

    def test_add_backward_packet(self):
        packet2 = MockPacketInfo(timestamp=100.2, payload_bytes=15, packet_size=35, win_bytes=2048)
        self.flow.new(packet2, 'bwd')
        self.assertEqual(len(self.flow.packetInfos), 2)
        self.assertEqual(len(self.flow.bwdPacketInfos), 1)
        self.assertEqual(self.flow.flowFeatures.getInitWinBytesBwd(), 2048)
        self.assertEqual(self.flow.flowFeatures.getBwdPacketLenMax(), 15)
        self.assertEqual(self.flow.flowFeatures.getBwdPacketLenMin(), 15)

    def test_flow_termination(self):
        packet2 = MockPacketInfo(timestamp=100.1, payload_bytes=20, packet_size=40, win_bytes=0)
        packet3 = MockPacketInfo(timestamp=100.2, payload_bytes=15, packet_size=35, win_bytes=2048, dest_port=100, src_port=200) #bwd
        self.flow.new(packet2, 'fwd')
        self.flow.new(packet3, 'bwd')

        features = self.flow.terminated()

        self.assertAlmostEqual(features[0], (100.2 - 100.0) * 1000 * 1000) # duration
        self.assertEqual(features[1], 15) # bwd_packet_len_max
        self.assertEqual(features[2], 15) # bwd_packet_len_min
        self.assertEqual(features[3], 15) # bwd_packet_len_mean

class TestFlowFeature(unittest.TestCase):
    def test_getters_setters(self):
        ff = FlowFeatures()
        ff.setFlowDuration(12345)
        self.assertEqual(ff.getFlowDuration(), 12345)

        ff.setBwdPacketLenMax(100)
        self.assertEqual(ff.getBwdPacketLenMax(), 100)

        ff.setSrc('1.2.3.4')
        self.assertEqual(ff.getSrc(), '1.2.3.4')


if __name__ == '__main__':
    unittest.main()
