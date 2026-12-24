import tempfile
import unittest
from pathlib import Path

from analyze_thresholds import evaluate, load_events, probability


class ThresholdTests(unittest.TestCase):
    def test_all_outcomes_and_inclusive_threshold(self):
        events = [
            (0, 0.1, "normal"),
            (0, 0.5, "migration"),
            (1, 0.4, "missed"),
            (1, 0.5, "detected"),
        ]
        counts, errors = evaluate(events, 0.5)
        self.assertEqual(counts, {(0, 0): 1, (0, 1): 1, (1, 0): 1, (1, 1): 1})
        self.assertEqual(errors, {(0, "migration"): 1, (1, "missed"): 1})

    def test_invalid_thresholds(self):
        for value in ("-0.1", "1.1", "nan"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                probability(value)

    def test_invalid_csv(self):
        header = "label,posterior,variant\n"
        cases = {
            "": "Пустой CSV",
            header: "нет событий",
            "label,posterior\n": "variant",
            header + ",0.9,\n": "нужны метки",
            header + "2,0.9,example\n": "метка",
            header + "1,nan,example\n": "posterior",
        }
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "events.csv"
            for content, message in cases.items():
                with self.subTest(content=content):
                    path.write_text(content, encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, message):
                        load_events(path)

    def test_read_labeled_events(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "events.csv"
            path.write_text("label,posterior,variant\n1.0,0.9,example\n", encoding="utf-8")
            self.assertEqual(load_events(path), [(1, 0.9, "example")])


if __name__ == "__main__":
    unittest.main()
