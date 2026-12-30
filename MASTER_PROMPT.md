# MASTER PROMPT: DNSGuard (version 2)

Version 2 adds a short hold, a background audit, a threat model and stricter validation tests, and fixes two contradictions in version 1 (address ranges and the real-site check). If `docs/plan.md` was written from version 1, update it. Do not start again from zero.

You are the lead engineer for a second-year B.Tech Computer Networks project (Team 10, Woxsen University). Read this whole file before doing anything. It is the approved design. Build it phase by phase and stop at every CHECKPOINT so we can look before you continue.

---

## 0. What our professor asked for (this decides everything)

**Project title:** DNS Cache Poisoning Detection for Local Resolvers

**Problem statement:** Forged DNS answers redirect users. How can suspicious responses be identified without greatly slowing lookups?

**Due:** Monday, 11 January 2027.

| Required by the notice | Where we produce it |
|---|---|
| Working implementation with source code or simulation files | Phases 1-4 |
| Demonstration of the results | Phase 5 dashboard + `demo.py` |
| Report in research paper format: title, team members and roll numbers; abstract and keywords; introduction and problem statement; literature review; proposed methodology and architecture; implementation and tools used; results and analysis; conclusion and future scope; references (IEEE format) | Phase 6 |
| Original work, all sources cited | Section 3 and the reference list in section 12 |
| Results from our own experiments | Phases 3-4, run on our own laptop |
| All team members can explain the project | Phase 7 |

The professor's sample paper is `reference/IEEE_Sample_Research_Paper.docx` and the project list is `reference/Computer_Networks_PBL_AIML_RHINOS.docx`. Read both. What the sample teaches us:
- A small, honest, reproducible experiment is what he wants. His sample is one short Python simulation with one table.
- It states its assumptions and says what the results do NOT prove. Copy that attitude.
- It suggests real traffic as the next step. We go further than the sample by also testing real packets.
- It has no roll numbers and no architecture section. The notice requires both, so **the notice decides the sections and the sample decides the look**.

---

## 1. How to work: skills

First, list the skills and plugins you actually have and show me. Use these when present. If one is missing, say so in one line and carry on without it. Do not install anything yourself without asking me.

| Stage | Skill |
|---|---|
| Design | `superpowers:brainstorming` is already done. This file is the approved design. Do not reopen it unless you find a real contradiction. |
| Plan | `superpowers:writing-plans`: write the plan to `docs/plan.md` |
| Build | `superpowers:executing-plans`, working inline to save usage. No worktree needed; use a normal git repo and commit after each task. |
| Every feature | `superpowers:test-driven-development` |
| Any bug or odd number | `superpowers:systematic-debugging`: find the cause before changing code |
| End of phases 2 and 5 | `superpowers:requesting-code-review` |
| Before saying "done" | `superpowers:verification-before-completion`: run it and show the output |
| Dashboard | `frontend-design`, then Playwright to click every button |
| After phase 5 | `code-simplifier`, then re-run all tests |
| Paper | `docx` (document-skills). Fallback: `python-docx` |
| Paper wording | any technical-writing or human-writing skill I have |

---

## 2. Hard rules

1. Python 3.11+, standard library only. Exceptions: `matplotlib` for graphs, and whatever builds the Word file.
2. Runs on Windows, macOS and Linux with no admin rights. Threads and blocking sockets. No raw sockets, no Scapy, no Docker, no VM.
3. **Lab only.** Every socket our own code opens binds and sends to 127.0.0.1 only. No IP spoofing, no port scanning, no setting that can aim it at another machine. The forged-reply generator works only on our own toy resolver. Exception, agreed on 30 December 2026: DNSGuard also works on real sites. `guard.py`, `live_check.py` and `real_check.py` make normal lookups on the internet. They contain no attack code and import nothing from `lab_forger.py`, and the resolver refuses the forger hooks in its public mode. Attacks stay on 127.0.0.1.
4. Names use `.test`. In the live lab, addresses inside DNS answers come from 10.0.0.0/8, which has 256 different /16 networks. They are only data: nothing ever connects to them. In the simulation a network is just a number, so 1000 sites and their CDNs never run out.
5. **Never invent, hard-code or edit a result.** Every number comes from running code and is saved in `results/`. A weak result gets reported, not hidden.
6. The simulation and the live resolver import the SAME `detector.py`.
7. We are students with college-level Python. Short functions, plain names, comments that say why.
8. If the design here is wrong or impossible, stop and tell me. Do not quietly change it.

---

## 3. What already exists, and what we take from it

| Work | What it does | What we take, or what gap it leaves |
|---|---|---|
| RFC 5452 (2009) | Rules for matching a reply to its query; lets a resolver switch to TCP when it notices spoofing | Our basic checks and the TCP re-check |
| 0x20 encoding (Dagon et al., 2008); used by Google Public DNS | Random upper/lower case in the query name, which the reply must copy | We add it to our resolver as a basic check |
| Unbound `unwanted-reply-threshold`, PowerDNS `spoof-nearmiss-max` | Count unwanted replies and react past a limit | Baseline: counting |
| POPS, whose detector is called DNS-CPM (Afek et al., USENIX Security 2025) | Flags 5 wrong guesses within 1 second, IP fragments and out-of-domain records, then forces TCP. It sits in front of a resolver as an intrusion-prevention module. | **Closest work. Suspicion detection plus TCP is NOT our idea.** Baseline. The authors say an attacker who stays below the threshold evades it. **This is the gap we study.** |
| CGuard (Chau et al., SecureComm 2018) | UDP normally, stronger channels only when an attack is noticed | The "stay fast until suspicious" idea. It also triggers on mismatched replies. |
| Hold-On (Duan et al., 2012) | Uses reply timing and IP TTL, and keeps waiting for the real reply | **Source of our timing signal, short hold and late-conflict idea.** We hold only replies that arrive too early, and otherwise answer first and keep listening. |
| Anax (Antonakakis et al., 2010) | Learns from changes in cached records to spot poisoning | The idea that a change of address is evidence |
| DNS-Sensor (Yu et al., 2025) | Keeps comparing cached records with the authoritative answer | **Source of our background audit.** We audit only low-confidence entries, not the whole cache. |
| ResolverFuzz (Zhang et al., USENIX Security 2024) | Finds resolver bugs with short, strange query-reply sequences | How we design our tests |
| Encoder-FFN with honeypots (Kengne Tchendji et al., 2026) | Machine learning and honeypots in an SDN network | Related work only. Too large for us. |
| Student projects on GitHub (`z3oc/DNSpoison`, `pponakala/dnspoisoning`) | Sniff traffic and report two different answers to one query | They only report afterwards. Ours also repairs the cache. |
| `inuwashi/dns-taster` | Compares answers from several resolvers | CDNs give different answers normally, which is why we learn each site's own habits |
| SEED Labs DNS labs | Teach the attack using virtual machines | We build a lab that needs no VM |

**Our contribution, stated honestly:** none of the single parts is new.
- *Established standards:* reply matching, TCP retry, TTL handling, trust in records.
- *Published by others:* counting guesses, timing checks, holding, moving to TCP when suspicious, comparing the cache with the source.
- *Ours:* putting them inside one small local resolver with a per-site network history that adapts to CDNs, matching the response to the risk level, explaining every decision, and measuring what each part adds, including on attacks that counting alone misses. Say "in the work we reviewed", never "the first".

---

## 4. The system

```
 user --> local resolver --> cache hit? --> answer
              | miss
              v
        UDP query (random ID, random port, random letter case)
              |
        replies arrive --> basic checks --> DETECTOR score
                                              |
                      low score               |            high score
              answer now + cache  <-----------+-----------> ask again over TCP
                      |                                      answer + cache TCP result
              keep listening 1 s
                      |
        different second answer? --> remove entry, re-check over TCP, log it
```

A false alarm costs a little time, not a blocked website.

### What happens at each risk level

| Level | When | Action |
|---|---|---|
| Invalid | fails a basic check | Reject at once. No score can rescue it. |
| Normal | low score, known site | Answer and cache. Keep listening 1 s. |
| Low confidence | n < 3, or score >= 0.25 but under the threshold | Answer now. **Background audit:** ask again over TCP without making the user wait, and store that answer. |
| Too early | reply time < 0.8 x the fastest of the server's last 20 | **Short hold:** wait until 1.3 x srtt after the query. If a different answer comes, re-check over TCP. If nothing comes, answer and audit in the background. |
| High | score >= threshold | Re-check over TCP before answering |

If a re-check and a hold both apply, re-check over TCP at once.

### Threat model

| Attacker | Covered? |
|---|---|
| Off-path, guessing IDs | Yes |
| Off-path, has learned the IDs through a side channel, sends one perfect reply | Yes, this is the main case |
| As above, and also silences the real server | Partly |
| On the network path, can read and change traffic | No. Can interfere with TCP too. DNSSEC is the right defence. |
| Controls the real DNS server or the domain | No |

Never write that TCP "authenticates" an answer. It makes blind forgery much harder. Only DNSSEC proves who signed a record.

### Files

```
dnsguard/wire.py         build and parse DNS packets (A records, UDP and TCP)
dnsguard/detector.py     scoring only: no sockets, no clock calls
dnsguard/authserver.py   toy upstream server, UDP + TCP, adjustable delay
dnsguard/resolver.py     caching resolver: mode = off | guard | always_tcp
dnsguard/lab_forger.py   forged replies, lab only
simulate.py  benchmark.py  real_check.py  make_figures.py
demo.py  dashboard.py  dashboard.html
make_paper.py  tests/  results/  docs/  README.md
```

---

## 5. The detector

**Basic checks, in every mode, before any scoring:** source, ID, port, question name, type, class and letter case must match. A reply that fails is never cached, whatever its score. Use only A and CNAME records that answer the question we asked; ignore everything in the authority and additional sections. That is stricter than a full resolver, and it closes the out-of-domain trick. A reply that fails only the ID or letter-case check counts as one wrong guess.

**Memory per site:** `n` trusted lookups; the set of /16 networks seen; `novel`, the number of lookups that brought a network not seen before (the first lookup counts); highest TTL seen.
**Memory per upstream server:** the last 20 reply times, and a smoothed reply time `srtt` updated the way TCP does it (gain 1/8).

**Score = sum of:**

| Signal | Points | Condition |
|---|---|---|
| Wrong guesses | 0.25 each, at most 1.5 | wrong guesses seen for this query |
| New network | 1 - novel/n | n >= 3 and this /16 was never seen for this site |
| Too fast | 0.5 | server has 5+ samples and reply time < 0.8 x the fastest of its last 20 |
| TTL jump | 0.5 | n >= 1 and TTL > 2 x highest TTL seen |

`novel/n` is the adaptive part. A CDN that keeps changing networks gets few points for one more. A site that never changes gets nearly the full point.

**Decision:** score >= threshold means re-check over TCP before answering.

**Late-conflict check:** after accepting a reply, keep listening for 1 second.
- A second reply that passes the basic checks but gives a **different answer** is a conflict. Remove the entry, re-check over TCP, store that result. An identical duplicate is normal and is ignored.
- Wrong guesses in this second also add to the score, which can trigger the re-check.
- A late reply must NEVER be written to the cache directly.
- This adds no waiting, but the user may already have received the forged answer. Measure that as **exposed**.

**If a TCP re-check before answering fails, or one after a conflict fails:** cache nothing. If a background audit fails, keep the entry marked `unverified`.
**A changed audit answer is not proof of attack.** CDNs often give a different address. Store the TCP answer and log "replaced", not "attack".
**Cache safety:** one lock around every update, one function that is allowed to write, entries expire by TTL, and each entry records its state (`verified`, `clean`, `unverified`). Every write, refusal, removal and repair goes to `results/events.jsonl` with the signals, level, action and cache result.
**Learning:** only from replies that stayed clean for the full second, or from TCP answers. Never learn a reply time from a lookup that was held.
**Explaining:** every decision returns the score, each signal's points, and plain English, for example "network never seen for this site (0.95)".

The weights are our design choices, and the paper must say so. Only the threshold is tuned.

---

## 6. The lab forger

The resolver has a hook, `on_query_sent(name, port, txid)`, off by default. In the lab it stands in for an attacker who has learned or guessed the IDs. The resolver also accepts the forger's local port as if it were the server, which stands in for IP spoofing. Both need an explicit `lab=True`, and the resolver refuses to start with `lab=True` on any address except 127.0.0.1.

---

## 7. The simulation

Virtual time, so it is fast. **Build the packet list first, then give every scheme the identical list.** That makes the comparison fair.

**Workload.** These are assumptions, not measurements. Keep them in one CONFIG block.
- 1000 sites, Zipf popularity (exponent 1), 60 upstream servers, base delay 5-200 ms (log-uniform)
- 75% of sites use one network, 25% are CDNs using 3-20 networks
- per lookup: 0.2% chance the site moves permanently, 1% chance its TTL rises 10x (at most 86400)
- reply time = base x (1 + exponential jitter, mean 8%); 1% of replies are 3-10x slower
- per lookup, a 0.05% chance that the server's base delay changes permanently by x0.6 to x1.6, so timing history can go stale
- 1% packet loss; retry after 800 ms with a new ID, at most 3 tries; a late reply to an old ID counts as a wrong guess
- TCP re-check = 2 round trips; each lost packet adds 1 s; 2% of servers have no TCP
- 30,000 cache-miss lookups per run; the first 5,000 are warm-up with no attacks and no scoring; after that each attack type hits 2% of lookups

**Attacks**

| Type | What happens | Forged address |
|---|---|---|
| Flood | 100-2000 wrong guesses with one correct reply among them, TTL 86400 | unrelated network |
| Low-rate | 1-4 wrong guesses, then a correct one, TTL 86400 | unrelated network |
| Single | one correct reply, TTL copied, real reply still arrives | unrelated network |
| Silent | one correct reply, TTL copied, normal timing, real reply blocked | unrelated network |
| Neighbour | one correct reply, TTL copied, real reply still arrives | a network the site already uses |

**Attacker timing, two settings, reported separately:** *early* (forged reply arrives at a random moment before the real one) and *careful* (arrives in the last 10% before the server's base delay). Timing signals look good in the first and should fail in the second. Report both.

Count only attacks where the forged reply arrives before the real one, so an unprotected resolver would be poisoned. Say so everywhere: we measure detection **after the attacker has won the race**, not how often attackers win.

**Schemes**
1. No protection
2. Count rule: TCP at 5 wrong guesses, including late ones (inspired by DNS-CPM)
3. Any-change rule: TCP whenever the network is new for a known site
4. Hold-On style: if a reply arrives before half the expected time, keep waiting up to 800 ms for another
5. Always TCP
6. DNSGuard
7-13. DNSGuard with one part removed: wrong guesses, new network, too fast, TTL jump, late conflict, short hold, background audit

Call 2 and 4 "inspired by". They are simplified, not the authors' systems.

**Known trap in scheme 4:** use the minimum of the last 20 reply times as the expected time, and never learn a reply time from a lookup that waited. Otherwise the waiting time feeds back into the estimate and nearly every lookup waits.

**Metrics:** mean and 95% confidence interval across seeds
- attacks stopped (%), per type and overall: the forged record is not in the cache at the end
- exposed (%): the user received the forged answer, even if it was removed later
- normal lookups re-checked before answering (%), held (%), audited in the background (%), and failed (%)
- precision, recall and F1 for alarms (score over the threshold, or a conflict). Print the attack share beside them: precision depends on how many attacks we chose to inject, so it is not a real-world figure.
- lookup time for normal cache misses: mean and 95th percentile

**Tuning:** seeds 101-105 only. Thresholds 0.3 to 1.5 in steps of 0.1. Pick the largest (attacks stopped % - normal lookups re-checked %). Freeze it. **Final results use seeds 1-20 only. Never re-tune after seeing them.**

**Extra sweep:** packet loss 0, 1, 5, 10 and 20% for DNSGuard and the count rule, 10 seeds each.

**Output:** `tuning.csv`, `main.csv`, `ablation.csv`, `loss.csv`, and `summary.txt` with the config, seeds, Python version and date.

### Numbers for spotting bugs only
A separate rough model of this design gave about: 99% stopped overall for DNSGuard and 17% for counting alone. Silent attacks stopped: about 89% without the background audit, 98% with it. Users exposed: about 24% without the hold, 8% with it against an early attacker, and still about 24% against a careful one. Cost for normal lookups: about 2% re-checked before answering, 0.2% held, 8% audited in the background, 3 ms added on average. Removing "wrong guesses", "too fast" or "TTL jump" changed little.

**These must never appear in the paper, README or code comments as results, and must never be a target.** If ours differ a lot, find out why. If ours differ and the code is right, ours are the results.

---

### Pass or fail checks (not percentages)
These always give the same result, so test them once each in `results/protocol_checks.csv` and do not turn them into accuracy figures: wrong ID; wrong source port; wrong question name, type or class; wrong letter case; out-of-domain records; identical duplicate; damaged or cut-off packet; reply with no matching query; normal CNAME; normal "no such name" (NXDOMAIN, cached briefly).

---

## 8. Real packets and real sites

**`benchmark.py`:** real UDP and TCP on 127.0.0.1. Server delay 20 ms, TCP waits 40 ms to imitate two round trips. 300 cache-miss lookups per mode, modes interleaved, after a warm-up. Report median and 95th percentile for off, guard and always_tcp, and the microseconds needed to score one reply, and lookups per second from cache. Say that the last figure describes a Python prototype. Save `latency.csv`.

**`real_check.py`:** how often would the new-network signal bother real users? Ask the operating system's own resolver, with `socket.getaddrinfo`, for 50 well-known sites once every 10 minutes, at most one lookup per second, for as long as we leave it running. These are ordinary lookups like a browser makes. Log time, site and IPv4 addresses. Replay the log through `detector.py` with only the new-network signal on, and report how many lookups would be re-checked and for which sites. No attacks and no other traffic. It must resume after a laptop restart. Save `real_check.csv`. State that this does not test TTL or timing, because the operating system hides them.

---

## 9. Demo

**`demo.py`:** every attack against both resolvers in the terminal, printing score, reasons and final cache.

**`dashboard.py`:** local page at 127.0.0.1:8080. No internet or outside libraries. Readable on a projector.
- Left: unprotected resolver. Right: DNSGuard. Each button runs the same event on both, live, with real packets.
- Buttons: Normal lookup, CDN change, Site moved, Flood, Low-rate, Single, Silent, Neighbour, Reset.
- Show the packets in order, the score as stacked signals against the threshold line, the reason in plain English, and each cache with real entries in green and forged in red. Also mark them with the words REAL and FORGED, not colour alone.
- Counters for this session, taken from `events.jsonl`: lookups, rejected, re-checked, held, audited, conflicts, repairs, average time. A separate tab shows the saved experiment results. Never mix the two, and never show a made-up number.
- Include a "try to beat it" case: a silent attack on a site never seen before. It should get through, and the page should explain why.

---

## 10. Tests that must exist

- packets survive build then parse; damaged packets never crash the resolver
- every signal fires when it should and stays quiet when it should not
- CDN new-network points fall as novel/n rises
- the unprotected resolver is poisoned by all five attacks; DNSGuard stops the flood
- a conflict removes the forged entry; an identical duplicate does nothing
- a late reply never reaches the cache directly
- lab mode refuses any address except 127.0.0.1
- 2,000 randomly damaged or reordered reply sequences (fixed seed): no crash, and nothing invalid in the cache
- one test proves there is only one path that writes to the cache
- the detector never sees whether a packet is forged. Only the scorer that marks the results may know.
- the same seed gives the same CSV
- every scheme receives the same packet list

---

## 10b. Decided: do not build

| Idea | Why not |
|---|---|
| DNSSEC validation | Python's standard library cannot check the signatures, and our lab server would need signing too. Future scope. |
| IP fragment detection | Normal sockets hide fragments, and raw sockets need admin rights. A pretend "fragmented" label set by our own forger would prove nothing. |
| IP TTL checks | Same reason |
| Comparing the cache with a stored list of correct answers as a DEFENCE | That is giving the detector the answer key. The correct list may be used only to mark results. |
| Machine learning, SDN, blockchain, public-resolver voting | Too large, or wrong for CDNs |

If time runs short, cut in this order: throughput, packet-loss sweep, dashboard polish. Never cut tests, the main experiment or the paper.

---

## 11. Phases and checkpoints

**Phase 0, setup.** Check the Python version, list the skills, read `reference/`, run `git init`, write `docs/plan.md`. If a plan already exists, update it for version 2, list every contradiction you found (including D1, D2 and D3) with your proposed fix, and say whether version 2 already settles it. **CHECKPOINT:** show me the changes in under 40 lines and wait.

**Phase 1, core.** wire, detector, authserver, resolver, lab_forger, with tests.

**Phase 2, terminal demo.** `demo.py`, then a code review. **CHECKPOINT:** show test output and the demo output.

**Phase 3, simulation.** Quick run with 2 seeds first. Check it for bugs and for results that look too perfect. Then tune, freeze, and do the final run. **CHECKPOINT:** show the tables, what surprised you, and what DNSGuard is bad at.

**Phase 4, real packets.** benchmark and real_check. Tell me the command to leave `real_check.py` running. Then graphs: attacks stopped by type and scheme; stopped against re-checked; what each part adds; packet loss; live latency. Readable in a 8.5 cm wide column and in black and white.

**Phase 5, dashboard.** Build, click every button, take screenshots for the paper. Simplify the code, review it, re-run all tests. **CHECKPOINT:** show screenshots.

**Phase 6, paper.** Section 12. **CHECKPOINT:** show the PDF pages.

**Phase 7, understanding.** README with run steps for Windows. `docs/explain.md`: each file in simple words. `docs/viva.md`: 25 likely questions with short answers, split between team members. `docs/demo_script.md`: a 3-minute demo with who says what.

---

## 12. The paper

Copy `reference/IEEE_Sample_Research_Paper.docx` and replace its content, so the page size, margins, two columns, fonts and heading style match exactly. Aim for 4-6 pages. Save `paper/DNSGuard_Paper.docx` and a PDF.

1. Title, names, **roll numbers**, department, emails. Ask me for them. Vardan Desai is one author. Never guess the others.
2. Abstract (under 200 words, with our real numbers and the words "simulation" and "loopback testbed") and Index Terms
3. I. Introduction and Problem Statement
4. II. Literature Review
5. III. Proposed Methodology and Architecture, with a diagram and the score table
6. IV. Implementation and Tools Used, with every simulation assumption
7. V. Results and Analysis: comparison table with confidence intervals, what each part adds, latency, real-site check, and where it fails
8. VI. Conclusion and Future Scope
9. Acknowledgment: say which AI tools helped with code and drafting. Show me the sentence first so we can match our professor's rules.
10. References, then an Appendix with the core scoring code and how to re-run everything

**Writing rules:** plain English, no hype, no "novel" or "revolutionary". `make_paper.py` reads every number from `results/`, so none is typed by hand. Report any baseline that beats us on something. Separate simulation results, loopback results and real-site results clearly.

**Limits to state:** synthetic traffic; the attacker is assumed to have won the race already; a silent attack on a new site gives no signal; some users are exposed before the repair; an attacker on the network path can also interfere with TCP, where DNSSEC is the stronger fix; the 1-second listening window keeps a port open longer.

**Future scope:** DNSSEC validation, fragment checks, machine learning, Mininet or a real Unbound plug-in, IPv6, provider (ASN) lookup in place of /16, learned weights, a UDP double-check for servers without TCP.

**Starting references.** Open each source and check it before citing. Remove any you cannot confirm. Every reference must be cited in the text.
- P. Mockapetris, "Domain names - implementation and specification," RFC 1035, Nov. 1987.
- A. Hubert and R. van Mook, "Measures for making DNS more resilient against forged answers," RFC 5452, Jan. 2009.
- D. Dagon, M. Antonakakis, P. Vixie, T. Jinmei, and W. Lee, "Increased DNS forgery resistance through 0x20-bit encoding," in Proc. ACM CCS, 2008, pp. 211-222.
- R. Perdisci, M. Antonakakis, X. Luo, and W. Lee, "WSEC DNS: Protecting recursive DNS resolvers from poisoning attacks," in Proc. IEEE/IFIP DSN, 2009, pp. 3-12.
- M. Antonakakis, D. Dagon, X. Luo, R. Perdisci, W. Lee, and J. Bellmor, "A centralized monitoring infrastructure for improving DNS security," in Proc. RAID, 2010, pp. 18-37.
- H. Duan et al., "Hold-On: Protecting against on-path DNS poisoning," in Proc. SATIN, 2012.
- S. Y. Chau et al., "Adaptive deterrence of DNS cache poisoning," in Proc. SecureComm, 2018, pp. 171-191.
- K. Man et al., "DNS cache poisoning attack reloaded: Revolutions with side channels," in Proc. ACM CCS, 2020, pp. 1337-1350.
- K. Man, X. Zhou, and Z. Qian, "DNS cache poisoning attack: Resurrections with side channels," in Proc. ACM CCS, 2021, pp. 3400-3414.
- Y. Afek, H. Berger, and A. Bremler-Barr, "POPS: From history to mitigation of DNS cache poisoning attacks," in Proc. 34th USENIX Security Symp., 2025. Add pages from the USENIX site.
- H. Yu, X. Yuchi, X. Yang, H. Li, X. Yang, and W. Wang, "DNS-Sensor: A sensor-driven architecture for real-time DNS cache poisoning detection and mitigation," Sensors, vol. 25, no. 22, art. 6884, 2025.
- Q. Zhang, X. Bai, X. Li, H. Duan, Q. Li, and Z. Li, "ResolverFuzz: Automated discovery of DNS resolver vulnerabilities with query-response fuzzing," in Proc. 33rd USENIX Security Symp., 2024, pp. 4729-4746.
- V. Kengne Tchendji, V. S. Mfogo, M. Velempini, Y. R. Fotso Tatchum, and J. Nguimdo Kenfack, "Encoder-FFN model with honeypot deception for DNS cache poisoning detection and mitigation in software-defined network," Appl. Sci., vol. 16, no. 22, art. 11215, 2026.
- R. Elz and R. Bush, "Clarifications to the DNS specification," RFC 2181, Jul. 1997.
- J. Dickinson et al., "DNS transport over TCP - implementation requirements," RFC 7766, Mar. 2016.
- R. Arends et al., "DNS security introduction and requirements," RFC 4033, Mar. 2005.
- V. Paxson et al., "Computing TCP's retransmission timer," RFC 6298, Jun. 2011.
- Internet Systems Consortium, "CVE-2025-40778: Cache poisoning attacks with unsolicited RRs," Oct. 2025. Good for showing the problem is current.

---

## 13. Done means

- [ ] all tests pass, output shown
- [ ] one command each re-creates the results, graphs and paper
- [ ] every number in the paper matches a file in `results/`
- [ ] every section in the notice is present, with roll numbers
- [ ] dashboard works offline and after a restart
- [ ] the paper says plainly what DNSGuard cannot do
- [ ] `submission/` has the code, results, paper (Word and PDF), screenshots and README, and unzips and runs on a second laptop

Start with Phase 0 now. If Phase 0 was already done for version 1, do only the update.
