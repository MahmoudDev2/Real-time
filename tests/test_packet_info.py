import unittest
from unittest.mock import Mock, patch
import sys
import os

# Add the parent directory to the path so we can import the flow module
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from flow.PacketInfo import PacketInfo
from scapy.layers.inet import IP, TCP, UDP

class MockScapyPacket:
    def __init__(self, proto='TCP', src_ip='127.0.0.1', dst_ip='127.0.0.1', sport=12345, dport=80, flags='S', payload=b'', time=0.0, window=8192):
        self.time = time
        self.layers = {}

        ip_layer = IP(src=src_ip, dst=dst_ip)

        if proto == 'TCP':
            l4 = TCP(sport=sport, dport=dport, flags=flags, window=window)
        elif proto == 'UDP':
            l4 = UDP(sport=sport, dport=dport)
        else:
            raise ValueError("Unsupported protocol")

        self.packet = ip_layer / l4 / payload

    def haslayer(self, layer_cls):
        return self.packet.haslayer(layer_cls)

    def getlayer(self, layer_cls):
        return self.packet.getlayer(layer_cls)

    def __getitem__(self, item):
        return self.packet[item]

class TestPacketInfo(unittest.TestCase):

    def setUp(self):
        self.packet_info = PacketInfo()

    def test_set_src_and_dest(self):
        mock_packet = MockScapyPacket(src_ip='192.168.0.1', dst_ip='10.0.0.1')
        self.packet_info.setSrc(mock_packet)
        self.packet_info.setDest(mock_packet)
        self.assertEqual(self.packet_info.getSrc(), '192.168.0.1')
        self.assertEqual(self.packet_info.getDest(), '10.0.0.1')

    @patch('psutil.net_connections')
    @patch('psutil.Process')
    def test_set_ports_and_pid(self, mock_process, mock_net_connections):
        mock_conn = Mock()
        mock_conn.laddr.port = 12345
        mock_conn.pid = 123
        mock_net_connections.return_value = [mock_conn]
        mock_proc_instance = Mock()
        mock_proc_instance.name.return_value = "test_process"
        mock_process.return_value = mock_proc_instance

        mock_packet = MockScapyPacket(sport=12345, dport=80)
        self.packet_info.setSrcPort(mock_packet)
        self.packet_info.setDestPort(mock_packet)

        self.assertEqual(self.packet_info.getSrcPort(), 12345)
        self.assertEqual(self.packet_info.getDestPort(), 80)
        self.assertEqual(self.packet_info.getPID(), 123)
        self.assertEqual(self.packet_info.getPName(), 'test_process')

    def test_set_protocol(self):
        mock_tcp_packet = MockScapyPacket(proto='TCP')
        self.packet_info.setProtocol(mock_tcp_packet)
        self.assertEqual(self.packet_info.getProtocol(), 'TCP')

        mock_udp_packet = MockScapyPacket(proto='UDP')
        self.packet_info.setProtocol(mock_udp_packet)
        self.assertEqual(self.packet_info.getProtocol(), 'UDP')

    def test_set_timestamp(self):
        mock_packet = MockScapyPacket(time=123.456)
        self.packet_info.setTimestamp(mock_packet)
        self.assertEqual(self.packet_info.getTimestamp(), 123.456)

    def test_set_flags(self):
        # Test individual flags
        flags_to_test = ['F', 'S', 'R', 'P', 'A', 'U']
        for flag in flags_to_test:
            packet_info = PacketInfo()
            mock_packet = MockScapyPacket(flags=flag)

            packet_info.setFINFlag(mock_packet)
            packet_info.setSYNFlag(mock_packet)
            packet_info.setRSTFlag(mock_packet)
            packet_info.setPSHFlag(mock_packet)
            packet_info.setACKFlag(mock_packet)
            packet_info.setURGFlag(mock_packet)

            self.assertEqual(packet_info.getFINFlag(), flag == 'F')
            self.assertEqual(packet_info.getSYNFlag(), flag == 'S')
            self.assertEqual(packet_info.getRSTFlag(), flag == 'R')
            self.assertEqual(packet_info.getPSHFlag(), flag == 'P')
            self.assertEqual(packet_info.getACKFlag(), flag == 'A')
            self.assertEqual(packet_info.getURGFlag(), flag == 'U')

    def test_set_payload_bytes(self):
        mock_packet = MockScapyPacket(payload=b'hello world')
        self.packet_info.setPayloadBytes(mock_packet)
        self.assertEqual(self.packet_info.getPayloadBytes(), 11)

    def test_set_header_bytes(self):
        mock_packet = MockScapyPacket()
        self.packet_info.setHeaderBytes(mock_packet)
        self.assertEqual(self.packet_info.getHeaderBytes(), 20) # Default TCP header size

    def test_set_packet_size(self):
        mock_packet = MockScapyPacket(payload=b'data')
        self.packet_info.setPacketSize(mock_packet)
        self.assertEqual(self.packet_info.getPacketSize(), 24) # 20 (header) + 4 (payload)

    def test_set_win_bytes(self):
        mock_packet = MockScapyPacket(window=1024)
        self.packet_info.setWinBytes(mock_packet)
        self.assertEqual(self.packet_info.getWinBytes(), 1024)

    def test_set_flow_ids(self):
        mock_packet = MockScapyPacket(src_ip='1.1.1.1', dst_ip='2.2.2.2', sport=111, dport=222, proto='TCP')
        self.packet_info.setSrc(mock_packet)
        self.packet_info.setDest(mock_packet)
        self.packet_info.setSrcPort(mock_packet)
        self.packet_info.setDestPort(mock_packet)
        self.packet_info.setProtocol(mock_packet)

        self.packet_info.setFwdID()
        self.assertEqual(self.packet_info.getFwdID(), '1.1.1.1-2.2.2.2-111-222-TCP')

        self.packet_info.setBwdID()
        self.assertEqual(self.packet_info.getBwdID(), '2.2.2.2-1.1.1.1-222-111-TCP')

if __name__ == '__main__':
    unittest.main()
