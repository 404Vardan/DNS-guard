"""Draw the five graphs for the paper from the files in results/.

    python make_figures.py        writes figures/*.png

Each graph is 8.5 cm wide, one column of the paper. Every mark also differs in
shape, pattern or darkness, so the graphs still work in black and white. No
result is typed in here.
"""
import csv
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # draw to files, no window
import matplotlib.pyplot as plt
from matplotlib.colors import LinearSegmentedColormap

from simulate import ABLATIONS, ATTACKS, LOSSES, MAIN_SCHEMES, interval

HERE = Path(__file__).parent
RESULTS = HERE / "results"
WIDTH, DPI = 8.5 / 2.54, 300
INK, MUTED, GRID = "#191919", "#555555", "#dddddd"
DARK, LIGHT = "#174f91", "#f2a35e"  # far apart in darkness as well as in colour

NAMES = {"no_protection": "No protection", "count_rule": "Count rule",
         "any_change": "Any-change rule", "hold_on": "Hold-On style",
         "always_tcp": "Always TCP", "dnsguard": "DNSGuard"}
ATTACK_NAMES = {"flood": "Flood", "low_rate": "Low-rate", "single": "Single", "silent": "Silent",
                "neighbour": "Neigh-\nbour", "silent_neighbour": "Silent\nneigh."}
PART_NAMES = {"without_wrong_guesses": "Wrong guesses", "without_new_network": "New network",
              "without_too_fast": "Too fast", "without_ttl_jump": "TTL jump",
              "without_late_conflict": "Late conflict", "without_hold": "Short hold",
              "without_audit": "Audit"}

plt.rcParams.update({
    "font.family": "sans-serif", "font.sans-serif": ["Arial", "DejaVu Sans"], "font.size": 7.5,
    "axes.edgecolor": MUTED, "axes.linewidth": 0.6, "axes.labelcolor": INK,
    "axes.spines.top": False, "axes.spines.right": False, "axes.axisbelow": True,
    "xtick.color": MUTED, "ytick.color": MUTED, "xtick.labelcolor": INK, "ytick.labelcolor": INK,
    "text.color": INK, "grid.color": GRID, "grid.linewidth": 0.5, "hatch.linewidth": 0.7,
    "legend.frameon": False, "legend.fontsize": 7,
})


def load(path):
    """{(timing, scheme, ...): [one value per seed]}, using every column but seed and value."""
    values = defaultdict(list)
    with open(path, encoding="utf-8", newline="") as file:
        for row in csv.DictReader(file):
            key = tuple(text for name, text in row.items() if name not in ("seed", "value"))
            values[key].append(float(row["value"]))
    return dict(values)


def new_figure(height_cm, columns=1):
    return plt.subplots(1, columns, figsize=(WIDTH, height_cm / 2.54), dpi=DPI,
                        layout="constrained", squeeze=False)


def attacks_by_type(data):
    """A table with shading. 36 bars would not fit in one column."""
    rows = [(NAMES[scheme], scheme, "careful") for scheme in MAIN_SCHEMES if scheme != "hold_on"]
    rows[3:3] = [("Hold-On style*", "hold_on", "early"),
                 ("Hold-On style", "hold_on", "careful")]
    table = [[interval(data[timing, scheme, attack, "stopped"])[0] for attack in ATTACKS]
             for _, scheme, timing in rows]
    figure, ((axes,),) = new_figure(6.4)
    shades = LinearSegmentedColormap.from_list("blue", ["#ffffff", "#9dc3ee", DARK])
    axes.imshow(table, cmap=shades, vmin=0, vmax=100, aspect="auto")
    for y, line in enumerate(table):
        for x, value in enumerate(line):
            text = f"{value:.0f}" if value in (0, 100) else f"{value:.1f}"
            axes.text(x, y, text, ha="center", va="center", color="white" if value > 60 else INK)
    axes.set_xticks(range(len(ATTACKS)), [ATTACK_NAMES[a] for a in ATTACKS])
    axes.set_yticks(range(len(rows)), [name for name, _, _ in rows])
    axes.get_yticklabels()[-1].set_fontweight("bold")
    axes.set_xticks([x + 0.5 for x in range(5)], minor=True)
    axes.set_yticks([y + 0.5 for y in range(len(rows) - 1)], minor=True)
    axes.grid(which="minor", color="white", linewidth=1.5)
    axes.tick_params(which="both", length=0)
    axes.spines[:].set_visible(False)
    figure.supxlabel("Attacks stopped (%), careful attacker (* early attacker)", fontsize=7.5)
    return figure


def stopped_against_cost(data):
    figure, ((axes,),) = new_figure(6.2)
    places = {"no_protection": (7, 7), "count_rule": (7, 0), "any_change": (7, 0),
              "always_tcp": (-6, -10), "dnsguard": (-6, 5)}
    marks = dict(zip(MAIN_SCHEMES, "oDsvP*"))
    for scheme in MAIN_SCHEMES:
        stopped = interval(data["careful", scheme, "all", "stopped"])[0]
        # "Always TCP" has nothing to re-check, because it never used UDP at all.
        cost = 100 if scheme == "always_tcp" else interval(
            data["careful", scheme, "normal", "rechecked"])[0]
        ours = scheme == "dnsguard"
        axes.plot(cost, stopped, marks[scheme], ms=10 if ours else 6, clip_on=False, zorder=3,
                  color=DARK if ours else "white", mec=DARK if ours else INK, mew=0.9)
        if scheme in places:
            name = NAMES[scheme] + (" and Hold-On style" if scheme == "no_protection" else "")
            axes.annotate(name, (cost, stopped), places[scheme], textcoords="offset points",
                          ha="left" if places[scheme][0] > 0 else "right", va="center",
                          fontweight="bold" if ours else "normal")
    axes.set_xscale("symlog", linthresh=1)
    axes.set_xlim(0, 100)
    axes.set_xticks([0, 1, 10, 100], ["0", "1", "10", "100"])
    axes.set_ylim(0, 100)
    axes.grid()
    axes.set_xlabel("Normal lookups that wait for TCP (%, log scale)")
    axes.set_ylabel("Attacks stopped (%)")
    return figure


def what_each_part_adds(data):
    """Same seeds with and without the part, so we compare seed by seed."""
    figure, (panels,) = new_figure(6.8, columns=2)
    for axes, metric, sign, title in ((panels[0], "stopped", -1, "Fewer attacks stopped"),
                                      (panels[1], "exposed", 1, "More users exposed")):
        for timing, colour, hatch, shift in (("early", LIGHT, "////", -0.19),
                                             ("careful", DARK, "", 0.19)):
            whole = data[timing, "dnsguard", "all", metric]
            changes = [interval([sign * (part - full) for part, full in
                                 zip(data[timing, name, "all", metric], whole)])
                       for name in ABLATIONS]
            axes.barh([y + shift for y in range(len(ABLATIONS))], [mean for mean, _ in changes],
                      xerr=[error for _, error in changes], height=0.34, color=colour,
                      hatch=hatch, edgecolor="white" if hatch else colour, linewidth=0,
                      error_kw={"elinewidth": 0.7, "ecolor": INK}, label=f"{timing} attacker")
        axes.axvline(0, color=MUTED, linewidth=0.6)
        axes.set_title(title, fontsize=7.5)
        axes.set_yticks(range(len(ABLATIONS)), [PART_NAMES[name] for name in ABLATIONS])
        axes.invert_yaxis()
        axes.tick_params(axis="y", length=0)
        axes.grid(axis="x")
    panels[1].set_yticklabels([])
    figure.supxlabel("Change when the part is removed (percentage points)", fontsize=7.5)
    figure.legend(*panels[0].get_legend_handles_labels(), loc="outside upper center", ncols=2)
    return figure


def packet_loss(data):
    figure, (panels,) = new_figure(5.8, columns=2)
    for axes, metric, title in ((panels[0], "stopped", "Attacks stopped (%)"),
                                (panels[1], "exposed", "Users exposed (%)")):
        for scheme, colour, mark, line in (("dnsguard", DARK, "o", "-"),
                                           ("count_rule", LIGHT, "s", "--")):
            points = [interval(data["careful", str(loss), scheme, "all", metric])
                      for loss in LOSSES]
            axes.errorbar([100 * loss for loss in LOSSES], [mean for mean, _ in points],
                          [error for _, error in points], color=colour, marker=mark, ms=4.5,
                          linestyle=line, linewidth=1.5, mec=INK, mew=0.5, label=NAMES[scheme])
        axes.set_ylim(0, 100)
        axes.set_xticks([0, 5, 10, 20])
        axes.set_title(title, fontsize=7.5)
        axes.grid(axis="y")
    figure.supxlabel("Packets lost (%), careful attacker", fontsize=7.5)
    figure.legend(*panels[0].get_legend_handles_labels(), loc="outside upper center", ncols=2)
    return figure


def live_speed(data):
    figure, ((axes,),) = new_figure(4.4)
    modes = {"off": "No protection", "guard": "DNSGuard", "always_tcp": "Always TCP"}
    for y, mode in enumerate(modes):
        median, slow = data[mode, "median_ms"][0], data[mode, "p95_ms"][0]
        axes.barh(y, median, height=0.5, color=DARK, label="Median" if y == 0 else None)
        axes.plot([median, slow], [y, y], color=INK, linewidth=0.9)
        axes.plot(slow, y, "D", ms=4.5, color="white", mec=INK, mew=0.9,
                  label="95th percentile" if y == 0 else None)
        axes.text(median - 1, y, f"{median:.1f}", ha="right", va="center", color="white")
        axes.text(slow + 1.8, y, f"{slow:.1f}", ha="left", va="center")
    axes.set_yticks(range(3), modes.values())
    axes.invert_yaxis()
    axes.tick_params(axis="y", length=0)
    axes.set_xlim(0, 1.15 * max(data[mode, "p95_ms"][0] for mode in modes))
    axes.grid(axis="x")
    axes.set_xlabel("Time for one lookup on real packets (ms)")
    figure.legend(*axes.get_legend_handles_labels(), loc="outside upper center", ncols=2)
    return figure


def main(folder=HERE / "figures"):
    folder.mkdir(exist_ok=True)
    figures = {
        "1_attacks_by_type": attacks_by_type(load(RESULTS / "main.csv")),
        "2_stopped_against_cost": stopped_against_cost(load(RESULTS / "main.csv")),
        "3_what_each_part_adds": what_each_part_adds(load(RESULTS / "ablation.csv")),
        "4_packet_loss": packet_loss(load(RESULTS / "loss.csv")),
        "5_live_speed": live_speed(load(RESULTS / "latency.csv")),
    }
    for name, figure in figures.items():
        figure.savefig(folder / f"{name}.png", dpi=DPI)
        plt.close(figure)
    return list(figures)


if __name__ == "__main__":
    print("figures/ now has:", ", ".join(main()))
