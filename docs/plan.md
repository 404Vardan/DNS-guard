# DNSGuard Implementation Plan (for design version 2)

> **For agentic workers:** use superpowers:executing-plans, inline, one task at a time. Steps use checkbox (`- [ ]`) syntax. Follow superpowers:test-driven-development inside every task.

**Goal:** A small caching DNS resolver that scores each reply for signs of forgery, matches its response to the risk, protects its cache, and is measured honestly.

**Architecture:** `detector.py` does scoring only and is shared by the live resolver and the simulation. The live side uses real UDP and TCP on 127.0.0.1. The simulation uses virtual time and gives every scheme the same packet list.

**Tech stack:** Python 3.11+ standard library, `unittest`, `matplotlib` for graphs, `python-docx` for the paper, Word for the PDF.

**Spec:** `MASTER_PROMPT.md`, version 2 (cited as S5, S7 and so on). Where the longer research note disagrees with version 2, version 2 wins.

---

## 1. Contradictions and decisions

| # | What we found | Settled by version 2? | Fix |
|---|---|---|---|
| D1 | Version 1's address ranges touched only 5 networks, but CDNs need up to 20. | **Yes** | Live answers use 10.0.0.0/8. In the simulation a network is a number. So `detector.py` receives network labels, not addresses. |
| D2 | `real_check.py` broke the "127.0.0.1 only" rule, and starts late. | **Half.** The rule now allows it. The late start remains. | Build the logger straight after Phase 1. Analysis stays in Phase 4. |
| D3 | `matplotlib` and `python-docx` are missing. | **No.** Version 2 allows them but says to ask first. | Install both after a yes. |
| D4 | **The tuning goal hides harm to users.** It rewards "stopped minus re-checked". But the background audit repairs the cache even when the threshold is too high, so "stopped" stays full while users receive forged answers. In a throwaway check of the scoring rule, going from 0.9 to 1.0 left "stopped" at 98 of 98 and raised "exposed" from 7 to 98 of 98. | **No** | Pick the threshold with the largest (attacks where the user never got the forged answer % - normal lookups re-checked %). Decide this now, before any results exist. |
| D5 | **The "try to beat it" case no longer beats it.** A silent attack on a new site has n < 3, so the audit repairs the cache. The attack that does get through is a **silent neighbour**: the real reply is blocked and the forged address is in a network the site already uses. It gives no signal, no conflict and no audit. | **No** | Use the silent neighbour as the demo's "try to beat it" case, and add it to the simulation as a sixth attack. Results will look worse, and will be more honest. |
| D6 | **Timing memory can go stale.** If a server becomes permanently faster, its replies look "too early" and are held, and held replies are never learned. In a throwaway check, 20 to 74 of the next 1,000 honest lookups were held, instead of 1. | **No** | If the held or re-checked reply is confirmed by TCP, learn its arrival time (never the time we waited). |

### Smaller gaps, and how we fill them
- The hook's `name` keeps its random letter case, or the forger could not make a correct reply.
- An answer with several addresses is "new" if **any** of its networks is unseen.
- "Too early" needs 5+ samples, the same as the "too fast" signal.
- "Too fast" alone is worth 0.5. If tuning picks a threshold of 0.5 or less, the hold never runs. We report that if it happens.
- Scheme 11 removes only the different-answer check. Late wrong guesses belong to scheme 7.
- Tuning averages the early and careful attackers. The loss sweep reports both.
- If two thresholds tie, take the lower one.
- A forged NXDOMAIN counts as a different answer. NXDOMAIN is cached for 30 s.
- S4 says "A records", but the checks need CNAME and NXDOMAIN too. `wire.py` handles all three.
- Tests write events to a temporary folder. `results/events.jsonl` holds only real runs, each with a session number.
- The threshold was a placeholder of 0.6 until Phase 3. Tuning then chose 0.6 as well.

### Decided during Phase 1, after the code review
- An answer is learned only if its entry became `clean` or TCP confirmed it. If an audit fails, nothing is learned.
- Late wrong guesses, or 5 or more junk packets, in the listening second cause an audit before the entry is marked clean.
- A conflicting entry is removed at once, before a slow audit ends.
- The simulation must copy all three rules.
- "No such name" for a site with history is low confidence, so it is audited. (Not simulated: no such attack is in the list.)

### Known limits found so far (for the paper)
- A silent neighbour gives no signal.
- A site that moves, on a server without TCP, gets errors, because the re-check cannot succeed.
- An attacker who knows the IDs can send the *correct* address very early. TCP confirms it, so the timing signal learns a very fast time and stops helping for that server.

### From the research note, not built
DNSSEC checking, fragment detection (its experiment E6), IP TTL checks and a stored answer list as a defence. S10b gives the reasons. All go in the paper as limits or future scope.

---

## 2. Architecture

```
 user --> resolver --> cache hit? --> answer
             | miss
             v
       UDP query (random ID, port, letter case)
             |
       basic checks --fail--> reject, count wrong guess
             | pass
       DETECTOR score --> risk level
             |
   +---------+-----------+----------------+
   | normal  | low conf. | too early      | high
   v         v           v                v
 answer    answer now   short hold      ask over TCP
 now       + audit      then answer     before answering
   |       over TCP     + audit           |
   |         |           |                |
   +---------+-----+-----+----------------+
                   v
        ONE cache write function --> cache (verified / clean / unverified)
                   |
        listen 1 s: different answer? --> remove, ask over TCP, store
                   |
        events.jsonl --> dashboard
```

### Where each idea comes from
| Type | Parts | Source |
|---|---|---|
| Standard | reply matching, switching to TCP; trust in records; smoothed reply time | RFC 5452; RFC 2181; RFC 6298 |
| Published | random letter case | Dagon et al., 2008 |
| Published | counting replies, out-of-domain check, moving to TCP | POPS, 2025 |
| Published | fast until suspicious | CGuard, 2018 |
| Published | reply timing, holding, conflicting replies | Hold-On, 2012 |
| Published | address change as evidence; comparing the cache with the source | Anax, 2010; DNS-Sensor, 2025 |
| Published | tests built from strange query-reply sequences | ResolverFuzz, 2024 |
| Our engineering | per-site history that adapts to CDNs, response matched to risk, one explained score, auditing only low-confidence entries, measuring each part | this project, "in the work we reviewed" |

**Checked against POPS (arXiv v1 text):** it flags a domain after 5 packets in 1 second, then forces TCP. The authors say one correct forged reply per query evades it. The text shows no per-site address history, reply-time measurement or repair of cached entries. It counts all replies for a domain, while our count rule counts wrong guesses, so the paper must say "inspired by". Read the published USENIX version (pp. 3537-3556) before Phase 6.

### Attack and check matrix
| Research note | Where it is tested |
|---|---|
| E1 normal traffic | simulation: re-checked, held, audited, failed |
| E2 wrong ID, E3 wrong port, E5 out-of-domain, E9 CNAME and NXDOMAIN | `protocol_checks.csv`, pass or fail |
| E4 flood | simulation and live lab, plus low-rate |
| E7 conflicting replies | single and neighbour attacks |
| E8 silent forged reply | silent, and silent neighbour (D5) |

The note's "standards only", "detector" and "complete" setups are schemes 1, 6 and 7-13. A resolver with no checks at all appears only as the pass or fail tests.

### Output files
| File | Columns |
|---|---|
| `tuning.csv` | seed, timing, threshold, metric, value |
| `main.csv`, `ablation.csv` | seed, timing, scheme, attack, metric, value |
| `loss.csv` | seed, timing, loss, scheme, metric, value |
| `protocol_checks.csv` | check, expected, actual, passed |
| `summary.txt` | config, seeds, frozen threshold, Python version, date |
| `latency.csv` | mode, metric, value |
| `real_check.csv` | time, site, addresses, error |
| `events.jsonl` | session, time, site, type, points, score, level, action, cache_result, reason |

---

## 3. Global constraints
- Python 3.11+, standard library only, except `matplotlib` and the Word builder. No admin rights.
- Every lab socket uses 127.0.0.1 only. `guard.py`, `live_check.py` and `real_check.py` make normal lookups on the internet and never import `lab_forger.py`.
- Names use `.test`. Live addresses come from 10.0.0.0/8, and nothing connects to them.
- Never invent, hard-code or edit a result. The rough numbers in S7 and the throwaway checks above never appear in code, README or paper.
- The detector never sees whether a packet is forged.
- Never write that TCP authenticates an answer.
- Short functions, plain names, comments that say why. Commit after each task.

## 4. Review focus
1. Windows raises `ConnectionResetError` on UDP after a send to a closed port. The resolver must retry, not crash (Task 4).
2. A 2,000-packet flood can overflow the receive buffer and drop the real reply. Set a larger `SO_RCVBUF` (Task 4).
3. A TCP server that connects but sends nothing, or half a message, must time out as a failed re-check (Task 4).
4. An old window or audit must not overwrite a newer entry for the same site (Task 4).
5. The laptop sleeps or loses Wi-Fi during `real_check.py`. Log the failure and carry on (Task 6).

---

## 5. Phases

| Phase | Target dates | Stops for review |
|---|---|---|
| 1-2 core and demo | 30 Dec - 2 Jan | yes |
| 3 simulation | 3 - 4 Jan | yes |
| 4 real packets, graphs | 5 Jan | no |
| 5 dashboard | 6 - 7 Jan | yes |
| 6 paper | 7 - 9 Jan | yes |
| 7 viva and hand-in | 9 - 10 Jan | due 11 Jan |

If time runs short, cut in this order: throughput, loss sweep, dashboard polish.

### Task 1: packets
**Files:** `dnsguard/__init__.py`, `dnsguard/wire.py`, `tests/__init__.py`, `tests/test_wire.py`
**Produces:**
- `Record(name, rtype, value, ttl)`, `Message(txid, is_reply, rcode, qname, qtype, qclass, records)`, `class WireError(ValueError)`
- `build_query(txid, name) -> bytes`, `build_reply(txid, qname, records, rcode=0) -> bytes`, `parse(data) -> Message`
- `random_case(name) -> str`, `send_tcp(sock, data)`, `recv_tcp(sock) -> bytes`
- `answer_for(message, name) -> (ips, ttl)`: follows A and CNAME in the answer section only

- [ ] Tests: ID and exact case survive a round trip; A, CNAME and NXDOMAIN survive; authority and additional records are ignored; an unrelated record in the answer section is ignored; a CNAME loop ends; every cut-short prefix and 5,000 seeded random strings raise only `WireError` or parse; a pointer to itself raises `WireError`.
- [ ] `python -m unittest tests.test_wire -v`: fail, implement, pass, commit.

### Task 2: detector
**Files:** `dnsguard/detector.py`, `tests/test_detector.py`
**Produces:**
- `network_of(ip) -> int`, `SIGNALS = ("wrong_guesses", "new_network", "too_fast", "ttl_jump")`
- `Detector(threshold=0.6, signals=SIGNALS)`
- `.score(site, server, networks, ttl, reply_ms, wrong) -> Decision(score, points, reasons, level)`, level is `normal | low_confidence | too_early | high`
- `.hold_until_ms(server) -> float` (1.3 x srtt)
- `.learn_answer(site, networks, ttl)`, `.learn_time(server, reply_ms)`

- [ ] Tests with S5 values: 1 wrong guess gives 0.25, 6 or 100 give 1.5; a new network after 20 lookups on one gives 0.95; n = 2 gives 0 points but `low_confidence`; a higher novel/n gives fewer points; "too fast" needs 5 samples and fires below 0.8 x the fastest of 20; TTL of exactly 2 x is quiet and one more fires; a score equal to the threshold is `high`; `high` beats `too_early`; a switched-off signal gives 0; the reason reads "network never seen for this site (0.95)".
- [ ] Fail, implement, pass, commit.

### Task 3: toy upstream server
**Files:** `dnsguard/authserver.py`, `tests/test_authserver.py`
**Produces:** `AuthServer(zone, delay_ms=20, tcp_delay_ms=40, tcp=True)` with `.start()`, `.stop()`, `.address`, `.set_record(name, ips, ttl)`, `.set_mute_udp(bool)`. UDP and TCP share one port number.

- [ ] Tests: both transports answer; unknown name gives NXDOMAIN; CNAME works; `tcp=False` refuses; letter case is copied; the delay is respected.
- [ ] Fail, implement, pass, commit.

### Task 4: resolver and cache
**Files:** `dnsguard/cache.py`, `dnsguard/resolver.py`, `tests/test_cache.py`, `tests/test_resolver.py`, `tests/test_sequences.py`
(`cache.py` is one file more than S4 lists, so that the single write function is easy to find and test.)
**Produces:**
- `Cache.write(site, ips, ttl, state, version) -> bool`, `.remove(site, version)`, `.get(site)`, `.view()`, one lock around all of them
- `check_reply(query, data, sender) -> (verdict, message)`, verdict is `ok | wrong_guess | reject`; no sockets, so thousands of sequences run fast
- `Resolver(upstream, mode="guard", detector=None, lab=False, host="127.0.0.1", on_query_sent=None, forger_address=None, events_path=None)`, mode is `off | guard | always_tcp`
- `.resolve(name) -> Result(ips, rcode, source, decision, elapsed_ms)`, `.wait_idle()`, `.close()`

UDP wait 800 ms, 3 tries, new ID, port and letter case each time.

- [ ] Tests from S5 and S10: one per risk level; a changed audit answer is logged "replaced", not "attack"; a failed audit leaves `unverified`; a failed re-check caches nothing; an identical duplicate does nothing; a conflict removes and repairs; a late reply never reaches the cache directly; nothing is learned before the window ends clean; only `Cache.write` changes the cache; `lab=True`, a hook or a forger address on any other host raises `ValueError`.
- [ ] 2,000 damaged or reordered sequences with a fixed seed: no crash, nothing invalid cached.
- [ ] Tests for Review focus 1-4 and D6.
- [ ] Fail, implement, pass, commit.

### Task 5: lab forger and pass or fail checks
**Files:** `dnsguard/lab_forger.py`, `protocol_checks.py`, `tests/test_attacks.py`
**Produces:** `LabForger(attack, forged_ip, lab=False)` with `.on_query_sent(name, port, txid)`, `.address`, `.close()`; `ATTACKS = ("flood", "low_rate", "single", "silent", "neighbour", "silent_neighbour")`. Refuses to start without `lab=True`.

- [ ] Tests: `off` is poisoned by all of them; `guard` ends the flood with the real address; a silent attack on a new site exposes the user and is then repaired; a silent neighbour on a known site stays cached, a known limit we pin down.
- [ ] `python protocol_checks.py` writes the ten S7 checks to CSV. Commit.

### Task 6: real-site logger (early, if D2 is agreed)
**Files:** `real_check.py`, `tests/test_real_check.py`
- [ ] Tests with a fake lookup: a failure is logged and the run continues; a restart keeps old rows; a half-written last line is repaired; a file briefly locked by OneDrive is retried; the file never imports `lab_forger`.
- [ ] Fail, implement, pass, commit. Give the team the command.

### Task 7: `demo.py`
`run_event(name) -> dict` lives in `dnsguard/scenarios.py` so the dashboard can reuse it.
- [ ] Every event returns a result for both resolvers, marked REAL or FORGED.
- [ ] Code review and security review, fix findings, re-run all tests. **CHECKPOINT.**

### Task 8: simulation workload and schemes
**Files:** `simulate.py`, `tests/test_simulate.py`
**Produces:** `CONFIG`, `build_lookups(seed, timing, config) -> list`, `run_scheme(scheme, lookups, threshold) -> dict`. A flood is stored as a burst (start, end, count), to keep it fast.
- [ ] Tests: same seed gives the same CSV bytes; every scheme gets the same unchanged list; hold-on never learns from a lookup that waited; every counted attack has the forged reply first; careful replies land in the last 10% before the base delay; no protection stops 0%; the detector call contains no forged marker.
- [ ] Fail, implement, pass, commit.

### Task 9: run it
Seeds run in parallel processes, leaving one core free. Commands: `--quick`, `--tune`, `--final`.
- [ ] Quick run on seeds 101-102, never on final seeds. Look for bugs and for results that are too perfect.
- [ ] Tune on seeds 101-105 with the goal from D4. Freeze, commit.
- [ ] Final run on seeds 1-20, loss sweep on 10. Include precision, recall and F1 with the attack share beside them. Commit. **CHECKPOINT.**

### Task 10: `benchmark.py`
- [x] 300 cache-miss lookups per mode, interleaved, after warm-up. Median, 95th percentile, microseconds per score, cached lookups per second. Commit.

### Task 11: real-site report and `make_figures.py`
- [x] `python real_check.py --report` replays the log with only the new-network signal.
- [x] Five graphs from S11, 8.5 cm wide, readable in black and white (dataviz skill). Commit.

### Task 12: `dashboard.py`, `dashboard.html`
- [x] Build to S9 with the frontend-design skill. Live counters come from `events.jsonl`; saved results sit in a separate tab.
- [x] Click every button in the browser, take screenshots, restart and check again.
- [x] Simplify, review, re-run all tests. Commit. **CHECKPOINT.**

### Task 12b: `web/`, the 3D project page (asked for on 30 Dec)
- [x] `/` is now the project page and `/demo` is the demo. This changes S9 for this page only: it uses Three.js, kept in `web/` so it works offline.
- [x] The attack buttons replay the packets the lab really sent. Every number is read from `results/`.
- [x] Checked on a wide and a narrow screen, with reduced motion, without 3D and without internet.

### Task 13: `make_paper.py`
- [x] Open and check every S12 reference. Already confirmed: POPS, DNS-Sensor, Encoder-FFN. Remove any we cannot confirm.
- [x] Get names, roll numbers, department and the AI acknowledgment wording from the team. Emails are left out.
- [x] Build from the sample: A4, title block across the page, then two columns. Every number is read from `results/`, and a test compares each with its CSV cell.
- [x] Make the PDF with Word and look at every page. **CHECKPOINT.**

### Task 14: documents and `submission/`
- [x] `README.md`, `docs/explain.md`, `docs/viva.md` (25 questions), `docs/demo_script.md` (3 minutes).
- [x] Build `submission/` without `MASTER_PROMPT.md`, unzip it in a clean folder and run it (30 Dec, bare Python, all passed).
- [ ] After the names are in: build it again. A teammate unzips and runs it on a second laptop.
- [x] Go through S13 line by line. Still open: roll numbers, second laptop.
