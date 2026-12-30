"""Build the paper from sir's IEEE sample file.

    python make_paper.py

writes paper/DNSGuard_Paper.docx, and a PDF if Word is installed. That copy is
public, so it has no roll numbers. If team_private.json exists, a second copy
with the roll numbers goes to submission/. Neither of those is on GitHub.

The words are in paper_text.py. Every result is read from results/, so running
the experiments again and then this file keeps the paper correct.
"""
import copy
import csv
import inspect
import json
import platform
import re
import statistics
import subprocess
import textwrap
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import docx
import matplotlib.pyplot as plt
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_COLOR_INDEX, WD_LINE_SPACING
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, Twips

import paper_text as words
from dnsguard import detector
from benchmark import DELAY_MS, TCP_DELAY_MS
from make_figures import NAMES
from real_check import SITES
from simulate import CONFIG, FINAL_SEEDS, LOSS_SEEDS, MAIN_SCHEMES, TUNING_SEEDS, interval, load

HERE = Path(__file__).parent
RESULTS, FIGURES, PAPER = HERE / "results", HERE / "figures", HERE / "paper"
HAND_IN, TEAM = HERE / "submission", HERE / "team_private.json"  # {name: roll number}
SAMPLE = HERE / "reference" / "IEEE_Sample_Research_Paper.docx"
FULL_COLUMN = 4860  # twentieths of a point


# ---------- every number in the paper ----------

def simulation_numbers(main, parts, loss):
    def mean(timing, scheme, metric, attack="all", data=main):
        return interval(data[timing, scheme, attack, metric])[0]

    def dropped(name):
        return (mean("careful", "dnsguard", "stopped", data=parts)
                - mean("careful", name, "stopped", data=parts))

    def lossy(rate, attack, metric):
        return interval(loss["careful", rate, "dnsguard", attack, metric])[0]

    five = ("flood", "low_rate", "single", "silent", "neighbour")
    normal = "normal"
    return {
        "stop_early": mean("early", "dnsguard", "stopped"),
        "stop_careful": mean("careful", "dnsguard", "stopped"),
        "exp_early": mean("early", "dnsguard", "exposed"),
        "exp_careful": mean("careful", "dnsguard", "exposed"),
        "exp_nohold": mean("early", "without_hold", "exposed", data=parts),
        "count_stop": mean("careful", "count_rule", "stopped"),
        "any_stop": mean("careful", "any_change", "stopped"),
        "any_exp": mean("careful", "any_change", "exposed"),
        "any_rechecked": mean("careful", "any_change", "rechecked", normal),
        "rechecked": mean("careful", "dnsguard", "rechecked", normal),
        "audited": mean("careful", "dnsguard", "audited", normal),
        "ms_off": mean("careful", "no_protection", "mean_ms", normal),
        "ms_guard": mean("careful", "dnsguard", "mean_ms", normal),
        "ms_tcp": mean("careful", "always_tcp", "mean_ms", normal),
        "tcp_ratio": mean("careful", "always_tcp", "mean_ms", normal)
        / mean("careful", "no_protection", "mean_ms", normal),
        "sn_stop": mean("careful", "dnsguard", "stopped", "silent_neighbour"),
        "nb_stop": mean("careful", "dnsguard", "stopped", "neighbour"),
        "nb_exp": mean("careful", "dnsguard", "exposed", "neighbour"),
        "five_avg": statistics.fmean(mean("careful", "dnsguard", "stopped", a) for a in five),
        "drop_network": dropped("without_new_network"),
        "drop_conflict": dropped("without_late_conflict"),
        "drop_audit": dropped("without_audit"),
        "loss_stop_low": lossy("0.0", "all", "stopped"),
        "loss_stop_high": lossy("0.2", "all", "stopped"),
        "loss_ms_low": lossy("0.0", normal, "mean_ms"),
        "loss_ms_high": lossy("0.2", normal, "mean_ms"),
    }


def live_numbers():
    speed = {key: values[0] for key, values in load(RESULTS / "latency.csv").items()}
    off, guard = speed["off", "median_ms"], speed["guard", "median_ms"]
    with open(RESULTS / "protocol_checks.csv", encoding="utf-8", newline="") as file:
        checks = [row["passed"] == "yes" for row in csv.DictReader(file)]
    with open(RESULTS / "real_check_report.csv", encoding="utf-8", newline="") as file:
        real = {row["metric"]: float(row["value"]) for row in csv.DictReader(file)}
    return {
        "live_off": off, "live_guard": guard, "live_extra": guard - off,
        "live_tcp": speed["always_tcp", "median_ms"],
        "live_n": round(speed["guard", "lookups"]),
        "score_us": round(speed["guard", "microseconds_per_score"]),
        "checks": len(checks), "checks_ok": "all" if all(checks) else sum(checks),
        "real_hours": real["hours"], "real_judged": round(real["judged"]),
        "real_rechecked": round(real["rechecked"]),
    } | web_numbers()


def web_numbers():
    """DNSGuard on real sites, from live_check.py."""
    with open(RESULTS / "live_check_report.csv", encoding="utf-8", newline="") as file:
        web = {row["metric"]: float(row["value"]) for row in csv.DictReader(file)}
    with open(RESULTS / "live_check.csv", encoding="utf-8", newline="") as file:
        rows = list(csv.DictReader(file))
    share = lambda metric: 100 * web[metric] / web["judged"]
    return {
        "web_server": rows[0]["server"], "web_rounds": max(int(row["round"]) for row in rows),
        "web_lookups": round(web["lookups"]), "web_failed": round(web["failed"]),
        "web_failed_site": " and ".join(sorted({row["site"] for row in rows if row["source"] == "error"})),
        "web_judged": round(web["judged"]), "web_rechecked": share("rechecked"),
        "web_held": share("held"), "web_audited": share("audited"),
        "web_ttl": share("signal ttl_jump"), "web_fast": share("signal too_fast"),
        "web_guard": web["guard median_ms"], "web_plain": web["plain median_ms"],
    }


def settings():
    """The assumptions, read from the programs that use them."""
    c, share = CONFIG, lambda name: f"{100 * CONFIG[name]:g}"
    return {
        "threshold": json.loads((RESULTS / "threshold.json").read_text())["threshold"],
        "low": detector.LOW_CONFIDENCE, "hold": detector.HOLD,
        "time_window": detector.ServerMemory().times.maxlen, "window": c["window_ms"] // 1000,
        "python": ".".join(platform.python_version_tuple()[:2]),
        "sites": c["sites"], "zipf": f"{c['zipf_exponent']:g}", "servers": c["servers"],
        "base_low": c["base_ms"][0], "base_high": c["base_ms"][1],
        "cdn": share("cdn_share"), "cdn_low": c["cdn_networks"][0], "cdn_high": c["cdn_networks"][1],
        "move": share("move_chance"), "ttl_rise": share("ttl_rise_chance"),
        "speed_change": share("speed_change_chance"), "jitter": share("jitter"),
        "slow": share("slow_chance"), "slow_low": c["slow"][0], "slow_high": c["slow"][1],
        "loss": share("loss"), "retry": c["retry_ms"], "tries": c["tries"],
        "tcp_loss": c["tcp_loss_ms"], "no_tcp": share("no_tcp_share"),
        "lookups": f"{c['lookups']:,}", "warm": f"{c['warm_up']:,}", "attack": share("attack_chance"),
        "tune_low": min(TUNING_SEEDS), "tune_high": max(TUNING_SEEDS),
        "seed_low": min(FINAL_SEEDS), "seed_high": max(FINAL_SEEDS),
        "loss_seed_low": min(LOSS_SEEDS), "loss_seed_high": max(LOSS_SEEDS),
        "loss_low": 0, "loss_high": 20, "udp_wait": DELAY_MS, "tcp_wait": TCP_DELAY_MS,
        "real_sites": len(SITES),
    }


def numbers():
    results = simulation_numbers(load(RESULTS / "main.csv"), load(RESULTS / "ablation.csv"),
                                 load(RESULTS / "loss.csv")) | live_numbers()
    shown = {name: f"{value:.1f}" if isinstance(value, float) else value
             for name, value in results.items()}
    return shown | settings()


def comparison_rows(main):
    """Table II: one row per scheme, mean and 95% interval."""
    columns = (("early", "all", "stopped"), ("careful", "all", "stopped"), ("early", "all", "exposed"),
               ("careful", "all", "exposed"), ("careful", "normal", "rechecked"),
               ("careful", "normal", "mean_ms"))
    rows = []
    for scheme in MAIN_SCHEMES:
        cells = [NAMES[scheme]]
        for timing, attack, metric in columns:
            mean, half = interval(main[timing, scheme, attack, metric])
            if scheme == "always_tcp" and metric == "rechecked":
                cells.append("all")
            elif half == 0:  # every seed gave exactly this value
                cells.append(f"{mean:g}")
            else:
                cells.append(f"{mean:.1f} ±{half:.1f}")
        rows.append(cells)
    return rows


# ---------- the diagram ----------

def draw_diagram(path):
    figure, axes = plt.subplots(figsize=(8.5 / 2.54, 8.2 / 2.54), dpi=300)
    axes.set(xlim=(0, 100), ylim=(0, 97))
    axes.axis("off")

    def box(x, y, w, h, text, fill="white", bold=False):
        axes.add_patch(plt.Rectangle((x - w / 2, y - h / 2), w, h, fc=fill, ec="#191919", lw=0.8))
        axes.text(x, y, text, ha="center", va="center", fontsize=6.6,
                  fontweight="bold" if bold else "normal", linespacing=1.15)

    def arrow(*points, text=None, at=None):
        for start, end in zip(points, points[1:]):
            last = end is points[-1]
            axes.annotate("", end, start, arrowprops={
                "arrowstyle": "-|>" if last else "-", "lw": 0.8, "color": "#191919",
                "shrinkA": 0, "shrinkB": 0, "mutation_scale": 7})
        if text:
            axes.text(*at, text, fontsize=6, ha="left", va="center")

    box(50, 91, 58, 8, "User asks; name is not in the cache")
    box(50, 78, 74, 9, "UDP query with random ID, port and letter case")
    box(50, 64, 48, 9, "Does the reply match?")
    box(91, 64, 15, 9, "Drop")
    box(50, 50, 48, 9, "Score four signals", "#f6dca6", True)
    for x, text in ((12, "Normal:\nanswer now"), (37, "Low\nconfidence:\nanswer now,\naudit by TCP"),
                    (63, "Too early:\nshort hold for\na second reply"), (88, "High:\nask by TCP,\nthen answer")):
        box(x, 28, 23, 17, text)
        arrow((50, 45.5), (50, 41), (x, 41), (x, 36.5))
        arrow((x, 19.5), (x, 15), (50, 15), (50, 11.5))
    box(50, 6, 88, 11, "Cache, then listen 1 s more (UDP answers). A different reply:\n"
                       "remove the record, ask by TCP, store the TCP answer")
    arrow((50, 87), (50, 82.5))
    arrow((50, 73.5), (50, 68.5))
    arrow((50, 59.5), (50, 54.5), text="yes", at=(52, 57))
    arrow((74, 64), (83.5, 64), text="no", at=(76, 66.5))
    figure.subplots_adjust(0, 0, 1, 1)
    figure.savefig(path, dpi=300)
    plt.close(figure)


# ---------- writing into the sample ----------

class Page:
    """Adds paragraphs with the same sizes, spacing and indents as the sample."""

    def __init__(self, values):
        self.document = docx.Document(SAMPLE)
        self.values, self.cited = values, []
        body = self.document.element.body
        self.breaks = [copy.deepcopy(p) for p in body.iterchildren(qn("w:p"))
                       if p.find(f"{qn('w:pPr')}/{qn('w:sectPr')}") is not None]
        self.last = body.find(qn("w:sectPr"))
        for child in list(body):
            if child is not self.last:
                body.remove(child)

    def section_break(self):
        self.last.addprevious(self.breaks.pop(0))

    def fill(self, text):
        text = text.format(**self.values)

        def number(match):
            name = match.group(1)
            if name not in self.cited:
                self.cited.append(name)
            return f"[{self.cited.index(name) + 1}]"
        text = re.sub(r"@([a-z0-9]+)", number, text)
        return re.sub(r"\] \[(?=\d)", "], [", text).replace("'", "’")

    def paragraph(self, text="", align="both", size=None, after=60, first=0, left=0, bold=False,
                  italic=False, small_caps=False, font=None, keep=False):
        paragraph = self.document.add_paragraph()
        paragraph.alignment = {"both": WD_ALIGN_PARAGRAPH.JUSTIFY, "center": WD_ALIGN_PARAGRAPH.CENTER,
                               "left": WD_ALIGN_PARAGRAPH.LEFT}[align]
        layout = paragraph.paragraph_format
        layout.space_after, layout.keep_with_next = Twips(after), keep or None
        layout.left_indent, layout.first_line_indent = Twips(left), Twips(first)
        look = {"size": size, "bold": bold, "italic": italic, "small_caps": small_caps, "font": font}
        for part in re.split(r"(\[\[.*?\]\])", text):
            if part:
                gap = part.startswith("[[")
                self.run(paragraph, part[1:-1] if gap else part, gap=gap, **look)
        return paragraph

    def run(self, paragraph, text, size=None, bold=False, italic=False, small_caps=False, font=None,
            gap=False):
        run = paragraph.add_run(text)
        run.bold, run.italic, run.font.small_caps = bold or None, italic or None, small_caps or None
        if size:
            run.font.size = Pt(size)
        if font:
            run.font.name = font
        if gap:
            run.font.highlight_color = WD_COLOR_INDEX.YELLOW

    def heading(self, text):
        self.paragraph(text, "center", small_caps=True, keep=True)

    def text(self, paragraphs):
        for text in paragraphs:
            filled = self.fill(text)
            paragraph = self.paragraph(first=280)
            lead = re.match(r"(?:[A-D]\. )?[A-Z][\w ]{3,24}[.:] ", filled)
            named = lead and text.split(". ")[0].split(":")[0] in LEADS
            if lead and not named:
                named = re.match(r"[A-D]\. ", filled) is not None
            split = lead.end() if named else 0
            if split:
                self.run(paragraph, filled[:split], italic=True)
            self.run(paragraph, filled[split:])

    def labelled(self, label, text):
        paragraph = self.paragraph(first=200, after=80)
        self.run(paragraph, label, size=9, bold=True, italic=True)
        self.run(paragraph, self.fill(text), size=9, bold=True)

    def figure(self, path, caption):
        paragraph = self.paragraph(align="center", after=40, keep=True)
        paragraph.add_run().add_picture(str(path), width=Cm(8.5))
        self.paragraph(caption, "both", size=8, after=120)
        picture = paragraph._p.find(f".//{qn('wp:docPr')}")
        picture.set("descr", caption)

    def table(self, number, title, rows, widths, size=8):
        self.paragraph(f"TABLE {number}", "center", size=8, after=0, keep=True)
        self.paragraph(title, "center", size=8, small_caps=True, after=60, keep=True)
        table = self.document.add_table(len(rows), len(widths))
        table.autofit, table.alignment = False, 1
        add_borders(table)
        for y, row in enumerate(rows):
            line = table.rows[y]._tr.get_or_add_trPr()
            line.append(OxmlElement("w:cantSplit"))
            if y == 0:
                line.append(OxmlElement("w:tblHeader"))
            for x, value in enumerate(row):
                cell = table.cell(y, x)
                cell.width = Twips(widths[x])
                paragraph = cell.paragraphs[0]
                paragraph.alignment = WD_ALIGN_PARAGRAPH.LEFT if x == 0 else WD_ALIGN_PARAGRAPH.CENTER
                paragraph.paragraph_format.keep_with_next = y < len(rows) - 1 or None
                self.run(paragraph, value, size=size, bold=y == 0 or row[0] == "DNSGuard")
        gap = self.paragraph(after=0).paragraph_format
        gap.line_spacing_rule, gap.line_spacing = WD_LINE_SPACING.EXACTLY, Pt(8)

    def code(self, lines):
        for line in lines:
            self.paragraph(line, "left", size=7, after=0, font="Courier New")


LEADS = {"Hardening the query", "Detecting an attack", "Checking the cache", "Problem statement",
         "Threat model", "Simulation"}


def add_borders(table):
    borders = OxmlElement("w:tblBorders")
    for side in ("top", "left", "bottom", "right", "insideH", "insideV"):
        line = OxmlElement(f"w:{side}")
        for name, value in (("val", "single"), ("sz", "4"), ("space", "0"), ("color", "auto")):
            line.set(qn(f"w:{name}"), value)
        borders.append(line)
    properties = table._tbl.tblPr
    place = properties.find(qn("w:tblLayout"))
    place.addprevious(borders) if place is not None else properties.append(borders)
    margins = OxmlElement("w:tblCellMar")
    for side in ("left", "right"):
        edge = OxmlElement(f"w:{side}")
        edge.set(qn("w:w"), "50")
        edge.set(qn("w:type"), "dxa")
        margins.append(edge)
    look = properties.find(qn("w:tblLook"))
    look.addprevious(margins) if look is not None else properties.append(margins)


SIGNAL_ROWS = [
    ("Signal", "Points", "Fires when"),
    ("Wrong guesses", "0.25 each, at most 1.5", "replies with a wrong ID or letter case arrived"),
    ("New network", "1 − novel / n", "n ≥ 3 and this /16 was never seen for the site"),
    ("Too fast", "0.5", "≥ 5 times known; reply is below 0.8 × the fastest recent one"),
    ("TTL jump", "0.5", "TTL is above 2 × the highest seen for the site"),
]


def scoring_code():
    names = ("score", "_too_early", "_new_network", "_level")
    return "\n".join(textwrap.dedent(inspect.getsource(getattr(detector.Detector, name)))
                     for name in names).splitlines()


def author_line(rolls):
    return ", ".join(f"{name} ({rolls[name]})" if rolls else name for name in words.AUTHORS)


def write_paper(path, rolls=None):
    page = Page(numbers())
    page.paragraph(words.TITLE, "center", size=24)
    page.paragraph(author_line(rolls), "center", size=11)
    page.paragraph(words.DEPARTMENT, "center", italic=True)
    page.section_break()
    page.labelled("Abstract—", words.ABSTRACT)
    page.labelled("Index Terms—", words.INDEX_TERMS)
    page.heading("I. Introduction and Problem Statement")
    page.text(words.INTRODUCTION)
    page.heading("II. Literature Review")
    page.text(words.LITERATURE)
    page.heading("III. Proposed Methodology and Architecture")
    page.text(words.METHOD_1)
    page.text(words.METHOD_2[:1])
    page.figure(PAPER / "architecture.png", "Fig. 1. The path of one lookup in DNSGuard.")
    page.table("I", "The Four Signals", SIGNAL_ROWS, (1000, 1360, 2500))
    page.text(words.METHOD_2[1:])
    page.heading("IV. Implementation and Tools Used")
    page.text(words.IMPLEMENTATION)
    page.heading("V. Results and Analysis")
    page.text(words.RESULTS_1)
    head = ("Scheme", "Early: stopped (%)", "Careful: stopped (%)", "Early: exposed (%)",
            "Careful: exposed (%)", "Normal waiting for TCP (%)", "Mean lookup (ms)")
    page.table("II", "Simulation Results, Mean and 95% Confidence Interval",
               [head] + comparison_rows(load(RESULTS / "main.csv")),
               (880, 640, 640, 640, 640, 640, 780), size=7)
    page.text(words.RESULTS_2)
    page.figure(FIGURES / "1_attacks_by_type.png",
                "Fig. 2. Attacks stopped, by type and scheme (simulation).")
    page.text(words.RESULTS_3[:1])
    page.figure(FIGURES / "3_what_each_part_adds.png",
                "Fig. 3. What is lost when one part of DNSGuard is removed (simulation).")
    page.text(words.RESULTS_3[1:3])
    page.figure(FIGURES / "5_live_speed.png",
                "Fig. 4. Lookup time with real packets on the loopback testbed.")
    page.text(words.RESULTS_3[3:])
    page.heading("VI. Conclusion and Future Scope")
    page.text(words.CONCLUSION)
    page.heading("Acknowledgment")
    page.paragraph(words.ACKNOWLEDGMENT, first=280)
    page.heading("References")
    for number, name in enumerate(page.cited, 1):
        page.paragraph(f"[{number}]\t{words.REFERENCES[name]}", "left", size=8, left=360, first=-360)
    page.section_break()
    page.heading("Appendix: Core Scoring Code and How to Repeat the Work")
    page.paragraph(words.APPENDIX[0], "left", first=280)
    page.code(words.COMMANDS + [""] + scoring_code())
    properties = page.document.core_properties
    properties.title, properties.author, properties.last_modified_by = words.TITLE, "Team 10", ""
    page.document.save(path)
    return page


WORD_TO_PDF = """
$word = New-Object -ComObject Word.Application
$word.Visible = $false
try {{
  $paper = $word.Documents.Open('{source}', $false, $true)
  $paper.ExportAsFixedFormat('{target}', 17)
  "pages: " + $paper.ComputeStatistics(2)
  $paper.Close($false)
}} finally {{ $word.Quit() }}
"""


def make_pdf(source):
    script = WORD_TO_PDF.format(source=source, target=source.with_suffix(".pdf"))
    done = subprocess.run(["powershell", "-NoProfile", "-Command", script],
                          capture_output=True, text=True, timeout=120)
    return done.stdout.strip() or done.stderr.strip()


def main():
    if not SAMPLE.exists():
        raise SystemExit(f"Put sir's sample file here first: {SAMPLE}")
    PAPER.mkdir(exist_ok=True)
    draw_diagram(PAPER / "architecture.png")
    copies = [(PAPER, None)]
    if TEAM.exists():
        HAND_IN.mkdir(exist_ok=True)
        copies.append((HAND_IN, json.loads(TEAM.read_text(encoding="utf-8"))))
    for folder, rolls in copies:
        target = folder / "DNSGuard_Paper.docx"
        write_paper(target, rolls)
        print("wrote", target.relative_to(HERE), "with" if rolls else "without", "roll numbers")
        print("PDF", make_pdf(target))


if __name__ == "__main__":
    main()
