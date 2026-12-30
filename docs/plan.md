# DNSGuard Implementation Plan

> **For agentic workers:** use superpowers:executing-plans, inline, one task at a time. Steps use checkbox (`- [ ]`) syntax. Follow superpowers:test-driven-development inside every task.

**Goal:** A small caching DNS resolver that scores each reply for signs of forgery and asks again over TCP only when the score is high, plus the experiments and paper that measure how well this works.

**Architecture:** `detector.py` does scoring only and is shared by the live resolver and the simulation. The live side uses real UDP and TCP on 127.0.0.1. The simulation uses virtual time and gives every scheme the same packet list.

**Tech stack:** Python 3.11+ standard library, `unittest`, `matplotlib` for graphs, `python-docx` for the paper, Word for the PDF.

**Spec:** `MASTER_PROMPT.md` (sections are cited as S5, S7 and so on). Read both files.

## Decisions waiting for the team

| # | What we found | Proposed answer |
|---|---|---|
| D1 | **Contradiction.** S2 rule 4 allows only 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 and 198.18.0.0/15. Together these touch only **5** different /16 networks. S7 needs CDNs with up to 20, plus unrelated ones for the attacker. | Keep rule 4 for all live packets. In the simulation only, where no packet is sent, use made-up addresses from the private block 10.0.0.0/8 (256 networks). |
| D2 | `real_check.py` is in Phase 4, but it gets more useful the longer it runs. | Build its logger straight after Phase 1. The analysis stays in Phase 4. |
| D3 | `matplotlib` and `python-docx` are not installed. | Install both with pip after a yes. Nothing before Phase 4 needs them. |

## Gaps in the design, and how we fill them

- `on_query_sent(name, port, txid)`: `name` is passed exactly as sent, with its random letter case. Without it the forger could not make a correct reply.
- An answer with several addresses counts as a new network if **any** of its /16s is unseen. Otherwise a forger could hide one bad address among good ones.
- Removing "late conflict" (scheme 11) removes only the different-second-answer check. Late wrong guesses belong to "wrong guesses" (scheme 7).
- If two thresholds tie in tuning, take the lower one, which is the safer choice.
- Until Phase 3 tunes it, the threshold is a placeholder of 0.6. The demo output is made again after tuning.
- `real_check.py` is the one program that looks beyond 127.0.0.1. It only calls `socket.getaddrinfo` and never imports the resolver or forger.

## Global constraints

- Python 3.11+, standard library only, except `matplotlib` and the Word builder.
- Windows, macOS and Linux, no admin rights, threads and blocking sockets.
- Every prototype socket binds and sends to 127.0.0.1 only.
- Names use `.test`. Live addresses follow S2 rule 4.
- Never invent, hard-code or edit a result. All numbers are read from `results/`.
- The rough numbers in S7 never appear in code, README or paper. `MASTER_PROMPT.md` stays out of `submission/`.
- Short functions, plain names, comments that say why.
- Commit after each task.

## Review focus

1. Windows raises `ConnectionResetError` on a UDP socket after a send to a closed port. The resolver must retry, not crash (Task 4).
2. A 2,000-packet flood can overflow the UDP receive buffer and drop the real reply. Set a larger `SO_RCVBUF` (Task 4).
3. A TCP server that connects but sends nothing, or half a message, must time out as a failed re-check (Task 4).
4. A lookup during another lookup's 1-second window for the same site must not bring a removed entry back (Task 4).
5. The laptop sleeps, or loses Wi-Fi, during `real_check.py`. It must log the failure and carry on (Task 6).

---

## Phase 1: core

### Task 1: packets
**Files:** create `dnsguard/__init__.py`, `dnsguard/wire.py`, `tests/__init__.py`, `tests/test_wire.py`
**Produces:**
- `Record(name: str, ip: str, ttl: int)`, `Message(txid, is_reply, rcode, qname, records)`, `class WireError(ValueError)`
- `build_query(txid, name) -> bytes`, `build_reply(txid, qname, ips, ttl, rcode=0) -> bytes`, `parse(data) -> Message`
- `random_case(name) -> str`, `send_tcp(sock, data)`, `recv_tcp(sock) -> bytes`

- [ ] Tests: `parse(build_query(7, "Ab.test"))` keeps ID and exact case; a reply with two addresses survives; every cut-short prefix of a valid reply raises only `WireError`; 5,000 seeded random byte strings raise only `WireError` or parse; a compression pointer to itself raises `WireError`.
- [ ] Run `python -m unittest tests.test_wire -v`: fails, then implement, then passes. Commit.

### Task 2: detector
**Files:** create `dnsguard/detector.py`, `tests/test_detector.py`
**Produces:**
- `SIGNALS = ("wrong_guesses", "new_network", "too_fast", "ttl_jump")`
- `Detector(threshold=0.6, signals=SIGNALS)`
- `.score(site, server, ips, ttl, rtt_ms, wrong) -> Decision(score, points: dict, reasons: list[str], suspicious: bool)`
- `.learn(site, server, ips, ttl, rtt_ms=None)`; `rtt_ms` is None for TCP answers

First reply-time sample: `srtt = rtt`, `rttvar = rtt / 2`, as RFC 6298 does. No sockets and no clock calls in this file.

- [ ] Tests, with the S5 values: 1 wrong guess gives 0.25, and 6 or 100 give 1.5; a new /16 after 20 lookups on one network gives 0.95; n = 2 gives 0; a CDN with a higher novel/n gets fewer points than one with a lower; "too fast" needs 5 samples; TTL of exactly 2 x highest is quiet and one more fires; score equal to the threshold is suspicious; a switched-off signal gives 0; the reason reads "network never seen for this site (0.95)".
- [ ] Fail, implement, pass, commit.

### Task 3: toy upstream server
**Files:** create `dnsguard/authserver.py`, `tests/test_authserver.py`
**Produces:** `AuthServer(zone, delay_ms=20, tcp_delay_ms=40, tcp=True)` with `.start()`, `.stop()`, `.address`, `.set_record(name, ips, ttl)`, `.set_mute_udp(bool)` (used by the silent attack). `zone` is `{name: (ips, ttl)}`. UDP and TCP share one port number.

- [ ] Tests: UDP and TCP both answer; an unknown name gives rcode 3; `tcp=False` refuses the connection; the reply copies the letter case; the delay is respected.
- [ ] Fail, implement, pass, commit.

### Task 4: resolver
**Files:** create `dnsguard/resolver.py`, `tests/test_resolver.py`
**Consumes:** Tasks 1-3.
**Produces:**
- `Resolver(upstream, mode="guard", detector=None, lab=False, host="127.0.0.1", on_query_sent=None, forger_address=None)`, mode is `off | guard | always_tcp`
- `.resolve(name) -> Result(ips, rcode, source, decision, elapsed_ms)`, source is `cache | udp | tcp | error`
- `.wait_idle()` (all 1-second windows finished), `.cache_view() -> dict`, `.events -> list[dict]`, `.close()`

UDP wait 800 ms, 3 tries, new ID, port and letter case each time. The late window runs in its own thread. Each site has a version number, so an old window cannot overwrite a newer entry.

- [ ] Tests from S10: damaged packets do not crash it; an identical duplicate does nothing; a conflict removes the entry and stores the TCP answer; a late reply never reaches the cache directly; `lab=True` with any host except 127.0.0.1 raises `ValueError`; a hook without `lab=True` raises `ValueError`; records for other names are ignored.
- [ ] Tests from Review focus 1-4, and: a failed TCP re-check returns an error and caches nothing; nothing is learned until the window ends clean.
- [ ] Fail, implement, pass, commit.

### Task 5: lab forger
**Files:** create `dnsguard/lab_forger.py`, `tests/test_attacks.py`
**Produces:** `LabForger(attack, forged_ip, lab=False)` with `.on_query_sent(name, port, txid)`, `.address`, `.close()`; `ATTACKS = ("flood", "low_rate", "single", "silent", "neighbour")`. It refuses to start without `lab=True`.

- [ ] Tests: the `off` resolver is poisoned by all five; `guard` ends the flood with the real address cached; a silent attack on a never-seen site gets through `guard` (a known limit, so we pin it down).
- [ ] Fail, implement, pass, commit.

### Task 6: real-site logger (early only if D2 is agreed)
**Files:** create `real_check.py`, `tests/test_real_check.py`
**Produces:** `python real_check.py` logs `time,site,addresses,error` to `results/real_check.csv`. 50 sites, one round every 10 minutes, at most one lookup per second.

- [ ] Tests with a fake lookup function: a failed lookup is logged and the run continues; restarting adds to the file and keeps old rows; a half-written last line is repaired; a file briefly locked by OneDrive is retried.
- [ ] Fail, implement, pass, commit. Give the team the command.

## Phase 2: terminal demo

### Task 7: `demo.py`
Runs normal lookup, CDN change, site moved and all five attacks on both resolvers. Prints score, reasons and final cache with the words REAL and FORGED. `run_event(name) -> dict` lives in `dnsguard/scenarios.py` so the dashboard can reuse it.

- [ ] Test that every event returns a result for both resolvers. Run the demo.
- [ ] Code review (superpowers:requesting-code-review), fix findings, re-run all tests. **CHECKPOINT.**

## Phase 3: simulation

### Task 8: workload and schemes
**Files:** create `simulate.py`, `tests/test_simulate.py`
**Produces:** `CONFIG`, `build_lookups(seed, config) -> list`, `run_scheme(scheme, lookups, threshold) -> dict`. All values come from S7. A flood is stored as a burst (start, end, count), not thousands of objects, to keep it fast.

- [ ] Tests: same seed gives the same CSV bytes; every scheme gets the same unchanged list (compare a hash before and after); hold-on never learns from a lookup that waited; every counted attack has the forged reply first; no protection stops 0%.
- [ ] Fail, implement, pass, commit.

### Task 9: run it
Seeds run in parallel processes, leaving one core free. Commands: `--quick`, `--tune`, `--final`.

- [ ] Quick run on seeds 101-102, never on final seeds. Look for bugs and for results that are too perfect.
- [ ] Tune on seeds 101-105, thresholds 0.3 to 1.5. Save `tuning.csv`, freeze the threshold, commit.
- [ ] Final run on seeds 1-20, loss sweep on 10 seeds. Save `main.csv`, `ablation.csv`, `loss.csv`, `summary.txt`. Commit. **CHECKPOINT.**

## Phase 4: real packets and graphs

### Task 10: `benchmark.py`
- [ ] 300 cache-miss lookups per mode, interleaved, after warm-up. Median and 95th percentile, and microseconds per score. Save `latency.csv`. Test the percentile function. Commit.

### Task 11: real-site analysis and `make_figures.py`
- [ ] `python real_check.py --report` replays the log with only the new-network signal and lists the sites affected.
- [ ] Five graphs from S11, 8.5 cm wide, readable in black and white (use the dataviz skill). Commit.

## Phase 5: dashboard

### Task 12: `dashboard.py`, `dashboard.html`
- [ ] Build to S9 with the frontend-design skill, on 127.0.0.1:8080, no outside files. Add a "New site, silent attack" button for the "try to beat it" case.
- [ ] Click every button with Playwright, take screenshots, restart and check again.
- [ ] Simplify, review, re-run all tests. Commit. **CHECKPOINT.**

## Phase 6: paper

### Task 13: `make_paper.py`
- [ ] Open and check every reference in S12. Remove any we cannot confirm.
- [ ] Get names, roll numbers, emails, department and the AI acknowledgment wording from the team.
- [ ] Build from the sample: A4, title block across the page, then two columns. Every number is read from `results/`.
- [ ] Test: each number placed in the paper matches its CSV cell. Make the PDF with Word and look at every page. **CHECKPOINT.**

## Phase 7: understanding and hand-in

### Task 14: documents and `submission/`
- [ ] `README.md`, `docs/explain.md`, `docs/viva.md` (25 questions), `docs/demo_script.md` (3 minutes).
- [ ] Build `submission/`, unzip it in a clean folder and run it. A teammate repeats this on a second laptop.
- [ ] Go through S13 line by line, then the quiz.
