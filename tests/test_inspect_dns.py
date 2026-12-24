import csv
import tempfile
import unittest
from pathlib import Path

from inspect_dns import find_responses


class InspectDnsTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "events_scored.csv"
        with self.path.open("w", encoding="utf-8-sig", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(["ts", "domain", "query_txid", "txid", "expected_ip", "obs_ip", "obs_ttl"])
            writer.writerows([
                [10.2, "bank.lab.", 42, 42, "10.10.0.5", "10.10.0.5", 300],
                [10.1, "bank.lab.", 42, 42, "10.10.0.5", "6.6.6.6", 86400],
                [10.3, "mail.lab.", 42, 42, "10.10.0.6", "10.10.0.6", 300],
                [10.4, "bank.lab.", 0, 43, "10.10.0.5", "10.10.0.5", 300],
            ])

    def test_both_responses_in_time_order(self):
        rows = find_responses(self.path, " BANK.LAB ", 42)
        self.assertEqual([row["obs_ip"] for row in rows], ["6.6.6.6", "10.10.0.5"])

    def test_domain_only(self):
        rows = find_responses(self.path, "bank.lab.")
        self.assertEqual(len(rows), 3)

    def test_filter_uses_query_id_even_when_zero(self):
        rows = find_responses(self.path, "bank.lab", 0)
        self.assertEqual([row["txid"] for row in rows], ["43"])

    def test_no_matches(self):
        self.assertEqual(find_responses(self.path, "missing.lab"), [])
        self.assertEqual(find_responses(self.path, "bank.lab", 99), [])

    def test_empty_name_and_missing_columns(self):
        with self.assertRaisesRegex(ValueError, "доменное имя"):
            find_responses(self.path, ".")
        self.path.write_text("domain,ts\nbank.lab.,1\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "query_txid"):
            find_responses(self.path, "bank.lab")


if __name__ == "__main__":
    unittest.main()
