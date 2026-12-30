<div align="center">

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/banner-still.svg">
  <img src="docs/assets/banner.svg" width="100%" alt="Animated 3D scene. A user asks DNSGuard for shop.test. Wrong guesses from a forger bounce off its shield. A perfect forged reply is stopped, DNSGuard asks the real server again over TCP, and the real answer reaches the user.">
</picture>

<br>

![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-7a3b0c?style=flat-square&logo=python&logoColor=white)
![Core: standard library only](https://img.shields.io/badge/core-standard%20library%20only-3ddc97?style=flat-square)
![Lab: 127.0.0.1 only](https://img.shields.io/badge/lab-127.0.0.1%20only-ffc857?style=flat-square)
![Windows, macOS, Linux](https://img.shields.io/badge/runs%20on-Windows%20%7C%20macOS%20%7C%20Linux-ff9d1f?style=flat-square)

**A small DNS resolver that spots forged answers and asks again before trusting them.**

[Try it](#try-it) · [How it works](#how-it-works) · [What gets through](#what-gets-through) · [Status](#status)

</div>

---

## The problem

When you type a site name, a DNS resolver looks up its address and remembers it. If an attacker slips in a forged answer first, the resolver remembers the wrong address, and everyone who uses that resolver is sent to the wrong place until the entry expires.

Asking every question over TCP would stop most blind forgeries, but it makes every lookup slower. DNSGuard stays on fast UDP and pays for TCP only when a reply looks wrong.

## Try it

You need Python 3.11 or newer. The resolver, demo, simulation and dashboard need nothing else.

1. Install Python from [python.org](https://www.python.org/downloads/). On Windows, tick **Add python.exe to PATH**.
2. Get the project: run the two lines below, or unzip the hand-in file and open a terminal in the `DNSGuard` folder.

   ```powershell
   git clone https://github.com/404Vardan/DNS-guard.git
   cd DNS-guard
   ```

3. Run the demo:

   ```powershell
   python demo.py
   ```

4. Open the 3D project page. On Windows you can double-click `start_dnsguard.bat` instead. Press Ctrl+C in the terminal to stop it.

   ```powershell
   python dashboard.py --open
   ```

If Windows says `python` was not found, use `py` instead. If port 8080 is taken, add `--port 8090`.

Only the graphs and the paper need extra libraries. Without them, `run_tests.py` skips those two test groups.

```powershell
python -m pip install matplotlib python-docx
```

The demo runs ten events on two resolvers at once, one unprotected and one with DNSGuard, using real packets on your own computer. It takes about 10 seconds and prints the score and the reason for each decision.

| Command | What it does |
|---|---|
| `python demo.py` | Every event on both resolvers, side by side |
| `python dashboard.py` | The 3D project page at http://127.0.0.1:8080, and the full demo at http://127.0.0.1:8080/demo |
| `python guard.py wikipedia.org` | Uses the internet. DNSGuard looks up any real site and explains its decision |
| `python guard.py --random 10` | The same for ten random well-known sites |
| `python guard.py --serve` | A real DNS server for programs on this computer, on port 53. Try `nslookup wikipedia.org 127.0.0.1` in a second terminal |
| `vercel.json`, `api/index.py` | The same pages online, at https://dns-guard-zeta.vercel.app |
| `python live_check.py` | Uses the internet. Measures DNSGuard on 50 real sites, about 12 minutes |
| `python run_tests.py` | All the tests |
| `python simulate.py --final` | The full simulation, about a minute |
| `python benchmark.py` | The speed test, under a minute |
| `python protocol_checks.py` | Ten pass-or-fail checks on odd replies |
| `python make_figures.py` | Draws the graphs (needs `matplotlib`) |
| `python make_paper.py` | Builds the [paper](paper/DNSGuard_Paper.pdf) from `results/` (needs `python-docx`, the IEEE sample file, and Word for the PDF) |
| `python real_check.py` | Uses the internet. Logs which addresses 50 well-known sites use, until you press Ctrl+C |
| `python real_check.py --report` | From that log: how often DNSGuard would re-check those sites |
| `python make_submission.py` | Packs the last commit into `submission/` |

![The project page: hundreds of threads run through a cube of four layers into the cache, and the red ones stop at the cube](docs/assets/landing.jpg)

On the project page you can attack the resolver yourself. Each button sends real packets on your computer, and the 3D scene replays them 12 times slower. It works without internet.

At http://127.0.0.1:8080/real you can type any real website. DNSGuard asks a real DNS server, scores the reply and shows its decision. You can then attack a copy of that address inside the lab.

![The demo page during a neighbour attack: the unprotected user gets the forged address, the DNSGuard user gets the real one](docs/assets/dashboard-live.jpg)

## How it works

```mermaid
flowchart LR
    U([User]) --> C{In cache?}
    C -- yes --> A([Answer])
    C -- no --> Q[UDP query<br/>random ID, port, letter case]
    Q --> B{Basic checks}
    B -- fail --> X[Throw away]
    B -- pass --> S{{Score the reply}}
    S -- normal --> N[Answer now]
    S -- low confidence --> L[Answer now<br/>audit over TCP]
    S -- too early --> H[Hold briefly<br/>for a second reply]
    S -- high --> T[Ask again over TCP<br/>before answering]
    N & L & H & T --> G[(Cache)]
    G -. "a different answer arrives<br/>within 1 second" .-> R[Remove, ask over TCP, repair]
```

A reply has to match the question first. If it does, four signals are added up:

| Signal | Points | Fires when |
|---|---|---|
| Wrong guesses | 0.25 each, up to 1.5 | replies with the wrong ID or letter case arrived for this query |
| New network | up to 1 | the site has never used this /16 network. Sites that often move get fewer points |
| Too fast | 0.5 | the reply beat the server's fastest recent time by a wide margin |
| TTL jump | 0.5 | the reply wants to stay cached far longer than usual |

Every decision comes with its reasons in plain English:

```text
=== Single (shop.test) ===
  DNSGUARD
    user got    : REAL 10.1.0.5 from tcp in 52 ms
    score       : 1.46 (threshold 0.6) -> high
    reasons     : network never seen for this site (0.96); reply came much faster
                  than this server usually answers (0.50)
    then        : recheck: asked over TCP before answering -> stored
```

The point values are our own design choices. The 0.6 threshold was tuned in the simulation on seeds 101 to 105, and the results use other seeds.

## What gets through

This is what one live run of the demo showed. It is a demonstration, not our evaluation.

| Attack | Unprotected cache | DNSGuard: user got | DNSGuard: cache ends |
|---|---|---|---|
| Flood of wrong guesses | forged | real | real |
| Low-rate, 3 wrong guesses | forged | real | real |
| Single perfect forgery | forged | real | real |
| Silent, real reply blocked | forged | real | real |
| Neighbour, same network | forged | real | real |
| Silent, on a new site | forged | **forged** | real, repaired by the audit |
| Silent neighbour | forged | **forged** | **forged** |

The last row beats us. The real reply is blocked and the forged address sits in a network the site already uses, so nothing looks wrong. We keep it in the demo on purpose.

Some other limits matter too:

- A forged "no such name" for a known site reaches the user. The audit then repairs the cache.
- If a server has no TCP, DNSGuard cannot check its answers, so a site that really moves there gives errors.
- TCP makes blind forgery much harder, but it does not prove who answered. Only DNSSEC does that.
- An attacker on the network path can interfere with TCP as well.
- The lab assumes the attacker has already learned the query's ID and port. We test what happens after that, not how often attackers manage it.

## Simulation results

These are simulation results, not measurements of real traffic. Every attack counted here has already won the race against the real reply. Numbers are means over 20 seeds. The full tables, with confidence intervals and every assumption, are in [`results/summary.txt`](results/summary.txt).

| Scheme | Attacks stopped | Users exposed: early / careful attacker | Normal lookups re-checked | Mean lookup |
|---|---|---|---|---|
| No protection | 0.0% | 100.0% / 100.0% | 0.0% | 74 ms |
| Count rule (inspired by DNS-CPM) | 16.8% | 83.3% / 83.3% | 0.0% | 74 ms |
| Any-change rule | 68.0% | 32.0% / 32.0% | 6.7% | 84 ms |
| Hold-On style | 0.0% | 75.6% / 100.0% | 0.0% | 74 ms |
| Always TCP | 100.0% | 0.0% / 0.0% | all | 159 ms |
| **DNSGuard** | 83.9% | 24.1% / 37.1% | 1.9% | 77 ms |

"Stopped" means the forged record is not in the cache at the end. "Exposed" means the user was sent the forged address, even if the cache was repaired afterwards. The stopped column is for the careful attacker, who times the forged reply to look normal.

- **Always TCP protects best.** It also makes a lookup take about twice as long.
- **The silent neighbour drags our total down.** DNSGuard stops only 9% of those. Over the other five attacks it stops 99%.
- **The any-change rule exposes fewer users** to a careful attacker than DNSGuard does, but it re-checks over three times as many normal lookups and leaves more forged records in the cache.

![Attacks stopped by type and scheme](figures/1_attacks_by_type.png)

The other graphs are in [`figures/`](figures).

## Speed on real packets

Real UDP and TCP packets on one laptop, 300 normal lookups per mode, none from the cache. The test server waits 20 ms before a UDP answer and 40 ms before a TCP one, to imitate two round trips.

| Mode | Median lookup | 95th percentile |
|---|---|---|
| No protection | 23.3 ms | 26.5 ms |
| **DNSGuard** | 24.0 ms | 27.3 ms |
| Always TCP | 45.4 ms | 65.6 ms |

DNSGuard added 0.7 ms to the median. Scoring one reply takes about 5 microseconds, and the cache gives about 90,000 answers per second. These are the speeds of a Python prototype, not of a real DNS server. Every site here was already known to DNSGuard and nothing was attacked, so this is its cheapest case.

## Status

| Part | State |
|---|---|
| Resolver, detector, cache and lab forger | built and tested |
| Terminal demo | built |
| Simulation and tuning | done |
| Speed test | done |
| Graphs | done |
| Real-site check | first report done, still collecting |
| Dashboard and 3D project page | done |
| [Paper](paper/DNSGuard_Paper.pdf) | written |

Every number on this page comes from a file in `results/` or from the demo output.

## Project layout

```text
dnsguard/
  wire.py         build and read DNS packets
  detector.py     the scoring, with no sockets and no clock
  cache.py        the cache, with one function allowed to write
  resolver.py     the resolver and its reaction to each risk level
  authserver.py   a toy DNS server holding the real answers
  lab_forger.py   forged replies, for this lab only
  scenarios.py    the demo events
web/              the 3D project page, with its own copy of Three.js
tests/            one file per part
results/          output of our own runs
figures/          the graphs
paper/            the paper, as Word and PDF
docs/explain.md   what each file does, in simple words
```

## Safety

Every socket in the lab uses `127.0.0.1`, and the resolver refuses to start with any other address. The forger works only when our own resolver tells it the port and ID, so it cannot be aimed at a real one. Three programs use the internet: `guard.py` (also behind the page `/real`), `live_check.py` and `real_check.py`. They make ordinary lookups and contain no attack code. In the real mode the resolver refuses the forger hooks, so a fake reply can never be sent to a real site or server.

## Built on

The project page uses [Three.js](https://threejs.org) (MIT licence) and the [Saira](https://github.com/Omnibus-Type/Saira) typeface (Open Font License). Both are included in `web/` with their licences. The resolver itself uses neither.

None of the single parts is new. The closest work is **POPS** (Afek et al., USENIX Security 2025), which already detects suspicious replies and moves to TCP. We also build on **RFC 5452**, 0x20 letter case (Dagon et al., 2008), **Hold-On** (Duan et al., 2012), **CGuard** (Chau et al., 2018) and **DNS-Sensor** (Yu et al., 2025). Our work is putting these ideas into one small resolver, with a history for each site and a reason for each decision, and measuring what each part adds. The full references are in the [paper](paper/DNSGuard_Paper.pdf).

---

<div align="center">
<sub>Team 10, B.Tech CSE (AIML) Rhinos · Computer Networks PBL · Woxsen University</sub>
</div>
