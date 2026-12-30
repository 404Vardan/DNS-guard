<div align="center">

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/banner-still.svg">
  <img src="docs/assets/banner.svg" width="100%" alt="Animated 3D scene. A user asks DNSGuard for shop.test. Wrong guesses from a forger bounce off its shield. A perfect forged reply is stopped, DNSGuard asks the real server again over TCP, and the real answer reaches the user.">
</picture>

<br>

![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab?style=flat-square&logo=python&logoColor=white)
![Core: standard library only](https://img.shields.io/badge/core-standard%20library%20only-3ddc97?style=flat-square)
![Lab: 127.0.0.1 only](https://img.shields.io/badge/lab-127.0.0.1%20only-ffc857?style=flat-square)
![Windows, macOS, Linux](https://img.shields.io/badge/runs%20on-Windows%20%7C%20macOS%20%7C%20Linux-6ea8ff?style=flat-square)

**A small DNS resolver that spots forged answers and asks again before trusting them.**

[Try it](#try-it) · [How it works](#how-it-works) · [What gets through](#what-gets-through) · [Status](#status)

</div>

---

## The problem

When you type a site name, a DNS resolver looks up its address and remembers it. If an attacker slips in a forged answer first, the resolver remembers the wrong address, and everyone who uses that resolver is sent to the wrong place until the entry expires.

Asking every question over TCP would stop most blind forgeries, but it makes every lookup slower. DNSGuard stays on fast UDP and pays for TCP only when a reply looks wrong.

## Try it

You need Python 3.11 or newer. There is nothing to install.

```powershell
git clone https://github.com/404Vardan/DNS-guard.git
cd DNS-guard
python demo.py
```

The demo runs ten events on two resolvers at once, one unprotected and one with DNSGuard, using real packets on your own computer. It takes a few seconds and prints the score and the reason for each decision.

| Command | What it does |
|---|---|
| `python demo.py` | Every event on both resolvers, side by side |
| `python run_tests.py` | All the tests |
| `python protocol_checks.py` | Ten pass-or-fail checks on odd replies |
| `python real_check.py` | Logs which addresses 50 well-known sites use, until you press Ctrl+C |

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

The point values are our own design choices. The 0.6 threshold is a placeholder until we tune it in the simulation.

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

- A forged "no such name" for a known site gives no signal either, and blocks that site for up to 30 seconds.
- If a server has no TCP, DNSGuard cannot check its answers, so a site that really moves there gives errors.
- TCP makes blind forgery much harder, but it does not prove who answered. Only DNSSEC does that.
- An attacker on the network path can interfere with TCP as well.
- The lab assumes the attacker has already learned the query's ID and port. We test what happens after that, not how often attackers manage it.

## Status

| Part | State |
|---|---|
| Resolver, detector, cache and lab forger | built and tested |
| Terminal demo | built |
| Simulation and tuning | next |
| Speed test and graphs | planned |
| Dashboard | planned |
| Paper | planned, due 11 January 2027 |

No accuracy or speed figures appear here yet, because we have not run those experiments. When we have, the numbers will come from files in `results/`.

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
tests/            one file per part
results/          output of our own runs
docs/plan.md      the full plan and design decisions
```

## Safety

Every socket in the lab uses `127.0.0.1`, and the resolver refuses to start with any other address. The forger works only when our own resolver tells it the port and ID, so it cannot be aimed at a real one. `real_check.py` is the only program that uses the internet. It makes ordinary lookups, like a browser does, and contains no attack code.

## Built on

None of the single parts is new. The closest work is **POPS** (Afek et al., USENIX Security 2025), which already detects suspicious replies and moves to TCP. We also build on **RFC 5452**, 0x20 letter case (Dagon et al., 2008), **Hold-On** (Duan et al., 2012), **CGuard** (Chau et al., 2018) and **DNS-Sensor** (Yu et al., 2025). Our work is putting these ideas into one small resolver, with a history for each site and a reason for each decision, and measuring what each part adds. Full references will be in the paper.

---

<div align="center">
<sub>Team 10 · Computer Networks PBL · Woxsen University</sub>
</div>
