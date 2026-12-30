"""Checks the finished paper against the CSV files, without using make_paper's own numbers."""
import csv
import re
import statistics
import unittest
from pathlib import Path

try:
    import docx
except ImportError:  # python-docx is optional
    docx = None

HERE = Path(__file__).parent.parent
PAPER = HERE / "paper" / "DNSGuard_Paper.docx"


def average(file, digits=1, **wanted):
    with open(HERE / "results" / file, encoding="utf-8", newline="") as source:
        values = [float(row["value"]) for row in csv.DictReader(source)
                  if all(row[name] == value for name, value in wanted.items())]
    return f"{statistics.fmean(values):.{digits}f}"


def main(timing, scheme, metric, attack="all", file="main.csv", **more):
    return average(file, timing=timing, scheme=scheme, attack=attack, metric=metric, **more)


@unittest.skipUnless(docx, "needs python-docx")
class Paper(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.document = docx.Document(PAPER)
        cls.lines = [p.text for p in cls.document.paragraphs]
        cls.text = "\n".join(cls.lines)
        cls.abstract = next(line for line in cls.lines if line.startswith("Abstract"))

    def has(self, *sentences):
        for sentence in sentences:
            self.assertIn(sentence, self.text)

    def test_simulation_numbers_match_the_files(self):
        guard = lambda *a, **k: main("careful", "dnsguard", *a, **k)
        self.has(
            f"blocked or removed {main('early', 'dnsguard', 'stopped')}% of forged records",
            f"Counting stopped {main('careful', 'count_rule', 'stopped')}%",
            f"rule stopped {main('careful', 'any_change', 'stopped')}% but made "
            f"{main('careful', 'any_change', 'rechecked', 'normal')}% of normal lookups wait, "
            f"against {guard('rechecked', 'normal')}% for DNSGuard",
            f"audited {guard('audited', 'normal')}% of normal",
            f"from {main('careful', 'no_protection', 'mean_ms', 'normal')} to "
            f"{guard('mean_ms', 'normal')} ms, while always using TCP took "
            f"{main('careful', 'always_tcp', 'mean_ms', 'normal')} ms",
            f"Between {main('early', 'dnsguard', 'exposed')}% and {guard('exposed')}% of attacks",
            f"stopped {guard('stopped', 'silent_neighbour')}% of silent neighbour",
            f"to {main('early', 'without_hold', 'exposed', file='ablation.csv')}% without it",
            f"fall from {guard('stopped', file='loss.csv', loss='0.0')}% to "
            f"{guard('stopped', file='loss.csv', loss='0.2')}%",
            f"rises from {guard('mean_ms', 'normal', file='loss.csv', loss='0.0')} to "
            f"{guard('mean_ms', 'normal', file='loss.csv', loss='0.2')} ms")

    def test_removed_parts_match_the_files(self):
        lost = []
        for name in ("without_new_network", "without_late_conflict", "without_audit"):
            whole, part = (float(main("careful", scheme, "stopped", file="ablation.csv", digits=9))
                           for scheme in ("dnsguard", name))
            lost.append(f"{whole - part:.1f}")
        self.has(f"removing them costs {lost[0]} and {lost[1]} points",
                 f"audit costs {lost[2]} points")

    def test_live_and_real_site_numbers_match_the_files(self):
        def live(mode):
            return average("latency.csv", mode=mode, metric="median_ms")

        def real(metric, digits=0):
            return average("real_check_report.csv", digits, metric=metric)
        self.has(f"was {live('off')} ms without protection, {live('guard')} ms with DNSGuard and "
                 f"{live('always_tcp')} ms with TCP",
                 f"over {real('hours', 1)} hours, {real('rechecked')} of {real('judged')} lookups")

    def test_real_mode_numbers_match_the_rows(self):
        with open(HERE / "results" / "live_check.csv", encoding="utf-8", newline="") as file:
            rows = [row for row in csv.DictReader(file) if row["level"] and int(row["history"]) >= 3]

        def share(test):
            return f"{100 * sum(map(test, rows)) / len(rows):.1f}%"
        self.has(f"Of {len(rows)} lookups with enough history, {share(lambda r: r['level'] == 'high')} waited "
                 f"for TCP, {share(lambda r: r['level'] == 'too_early')} were held briefly and "
                 f"{share(lambda r: r['level'] == 'low_confidence')} were audited",
                 f"TTL signal fired in {share(lambda r: float(r['ttl_jump']) > 0)}")

    def test_table_two_matches_the_files(self):
        schemes = ("no_protection", "count_rule", "any_change", "hold_on", "always_tcp", "dnsguard")
        columns = (("early", "all", "stopped"), ("careful", "all", "stopped"),
                   ("early", "all", "exposed"), ("careful", "all", "exposed"),
                   ("careful", "normal", "rechecked"), ("careful", "normal", "mean_ms"))
        rows = self.document.tables[1].rows[1:]
        self.assertEqual(len(rows), len(schemes))
        for row, scheme in zip(rows, schemes):
            for cell, (timing, attack, metric) in zip(row.cells[1:], columns):
                if cell.text == "all":
                    self.assertEqual((scheme, metric), ("always_tcp", "rechecked"))
                    continue
                expected = float(main(timing, scheme, metric, attack))
                self.assertEqual(float(cell.text.split()[0]), expected, (scheme, metric))

    def test_every_reference_is_cited_in_order(self):
        body, listed = self.text.split("\nReferences\n")
        cited = list(dict.fromkeys(int(n) for n in re.findall(r"\[(\d+)\]", body)))
        self.assertEqual(cited, list(range(1, len(cited) + 1)))
        self.assertEqual([int(n) for n in re.findall(r"^\[(\d+)\]\t", listed, re.M)], cited)

    def test_abstract_rules(self):
        self.assertLess(len(self.abstract.split()), 200)
        self.assertIn("simulation", self.abstract)
        self.assertIn("loopback testbed", self.abstract)

    def test_wording_rules(self):
        for word in ("novel approach", "revolutionary", "state-of-the-art", "authenticat"):
            self.assertNotIn(word, self.text.lower())
        self.assertNotRegex(self.text, r"\{\w+\}|@\w|\[\[")
        self.has("already won the race", "The point values are our own design choices")

    def test_gaps_are_yellow(self):
        for paragraph in self.document.paragraphs:
            for run in paragraph.runs:
                if re.match(r"\[[^\d\]]", run.text):
                    self.assertIsNotNone(run.font.highlight_color, run.text)

    def test_page_is_sirs_a4_with_two_columns(self):
        first, second = self.document.sections[:2]
        self.assertAlmostEqual(first.page_width.mm, 210, delta=0.5)
        self.assertAlmostEqual(first.left_margin.mm, 15.9, delta=0.1)
        self.assertIn('w:num="2"', second._sectPr.xml)


if __name__ == "__main__":
    unittest.main()
