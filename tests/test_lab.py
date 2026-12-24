import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import detector
import parse_dig
import pcap_to_jsonl

BASE = {"bank.lab.": {"expected_ip": "10.10.0.5", "expected_ips": ["10.10.0.5"],
                      "expected_server_ip": "10.10.0.1", "ttl_mean": 300, "ttl_values": [300] * 5}}


def ev(ip, ts=1):
    return {"ts": ts, "domain": "bank.lab.", "query_txid": 1, "txid": 1, "query_src_ip": "a",
            "query_src_port": 5, "resp_dst_port": 5, "resp_src_ip": "10.10.0.1",
            "answers": [{"ip": ip, "ttl": 300}]}


def make_pcap():
    path = os.path.join(tempfile.mkdtemp(), "t.pcap")
    subprocess.run([sys.executable, os.path.join(ROOT, "make_synthetic_pcap.py"), path],
                   check=True, capture_output=True)
    return path


class LabTest(unittest.TestCase):
    def test_lan_attacker_is_unexpected(self):
        self.assertTrue(detector.extract_features([ev("192.168.1.66")], BASE).suspicious_ip[0])

    def test_unexpected_address_with_matching_server_and_txid(self):
        event = ev("6.6.6.6")
        event["answers"][0]["ttl"] = 86400
        row = detector.extract_features([event], BASE).iloc[0]
        self.assertFalse(row.wrong_server)
        self.assertFalse(row.txid_mismatch)
        self.assertTrue(row.suspicious_ip)
        self.assertTrue(row.ttl_anomaly)
        self.assertTrue(row.unexpected)

    def test_unexpected_second_address_in_dns_answer(self):
        event = ev("10.10.0.5")
        event["answers"].append({"ip": "6.6.6.6", "ttl": 300})
        row = detector.extract_features([event], BASE).iloc[0]
        self.assertEqual(row.obs_ip, "6.6.6.6")
        self.assertTrue(row.suspicious_ip)
        self.assertTrue(row.unexpected)

    def test_return_to_expected_is_not_flip(self):
        df = detector.extract_features([ev("6.6.6.6", 1), ev("10.10.0.5", 2)], BASE)
        self.assertFalse(df.unexpected[1])

    def test_dig_several_blocks(self):
        block = ("; <<>> DiG <<>> {0}\n{0} 300 IN A {1}\n;; SERVER: 127.0.0.1#5353\n")
        got = parse_dig.parse_dig_text(block.format("a.lab.", "1.1.1.1")
                                       + block.format("b.lab.", "2.2.2.2"))
        self.assertEqual(sorted(got), ["a.lab.", "b.lab."])

    def test_stdlib_pcap_has_answers(self):
        events = list(pcap_to_jsonl.to_events(pcap_to_jsonl.read_stdlib(make_pcap())))
        self.assertTrue(events and all(e["answers"] for e in events))

    def test_scapy_matches_stdlib(self):
        try:
            import scapy.all  # noqa: F401
        except ImportError:
            self.skipTest("scapy не установлен")
        path = make_pcap()
        a = list(pcap_to_jsonl.to_events(pcap_to_jsonl.read_scapy(path)))
        b = list(pcap_to_jsonl.to_events(pcap_to_jsonl.read_stdlib(path)))
        self.assertEqual([e["answers"] for e in a], [e["answers"] for e in b])


if __name__ == "__main__":
    unittest.main()
