"""The words of the paper. No result is typed here.

{name}   is filled in from results/ or from the program's own settings.
@name    becomes a reference number, in the order of first use.
[[...]]  is a gap the team still has to fill. It is printed in yellow.
"""

TITLE = "DNSGuard: DNS Cache Poisoning Detection and Repair for Local Resolvers"
# Roll numbers are not here, because this file is public. See make_paper.py.
AUTHORS = ("G. J. Chandrasekhar Reddy", "G. Abhinav", "Vardan Desai", "Sufiyan Naveed")
DEPARTMENT = "Team 10, B.Tech CSE (AIML) Rhinos, Woxsen University, Hyderabad, India"

ABSTRACT = (
    "A DNS resolver that accepts a forged reply stores the wrong address and gives it to every later "
    "user. Counting wrong guesses catches noisy attacks but misses an attacker who already knows the "
    "query identifiers. We built DNSGuard, a small local resolver that scores each reply on four "
    "signals, asks again over TCP when the score is high, and keeps listening so that it can repair its "
    "cache. In a simulation of attacks that had already won the race, DNSGuard blocked or removed "
    "{stop_early}% of forged records, against {count_stop}% for counting alone and 100% for always "
    "using TCP. It made {rechecked}% of normal lookups wait for TCP and raised the mean lookup time "
    "from {ms_off} to {ms_guard} ms, while always using TCP took {ms_tcp} ms. Between {exp_early}% and "
    "{exp_careful}% of attacks still reached a user, and DNSGuard stopped only "
    "{sn_stop}% of silent attacks that stay inside a site's own network. On a loopback testbed the "
    "median lookup time rose by {live_extra} ms. The parts are known ideas; the contribution is their "
    "combination and a measurement of what each part adds.")
INDEX_TERMS = "DNS, cache poisoning, anomaly detection, resolver security, TCP fallback."

INTRODUCTION = [
    "The Domain Name System (DNS) turns names into addresses @rfc1035. A resolver asks a question, usually "
    "in one UDP packet, and stores the reply in a cache. UDP has no handshake, so the resolver accepts "
    "any packet whose address, port, identifier and question match. If a forged packet matches first, "
    "the wrong address stays in the cache until it expires, and every user of that resolver is sent to it.",
    "Random identifiers and ports make a blind guess unlikely @rfc5452. They do not end the problem. Side "
    "channels have been used to find the port and then the identifier separately @saddns @saddns2, and a "
    "flaw in BIND 9 disclosed in October 2025 let attackers inject records nobody had asked for @cve.",
    "Problem statement: a local resolver should notice a reply that matches but is probably forged, "
    "avoid storing it, and repair the cache if it was stored, without slowing normal lookups much. "
    "Rules that count wrong guesses cannot see an attacker who sends one correct reply. Using TCP for "
    "every query stops blind forgery but adds at least one more round trip to every lookup.",
    "We make three contributions. First, we put a scoring detector, a TCP re-check and a cache repair "
    "inside one small resolver that explains each decision. Second, we compare it with five simpler "
    "schemes on identical packets. Third, we remove its parts one at a time and report which ones "
    "matter, including those that do not.",
]

LITERATURE = [
    "Hardening the query. RFC 5452 lists what a reply must match and permits a resolver that notices "
    "spoofing to repeat the query over TCP @rfc5452. Dagon et al. mix upper and lower case in the name, "
    "which a forger must also guess @case. WSEC DNS uses wildcard names to add randomness @wsec. "
    "DNSSEC signs the records themselves @dnssec, and is the stronger answer where it is deployed. RFC "
    "2181 ranks how far data from different parts of a reply can be trusted @rfc2181.",
    "Detecting an attack. POPS is the closest work @pops. It sits in front of a resolver, applies three "
    "rules, one of which reacts after five suspicious packets, and then forces the exchange onto TCP. Its "
    "authors note that an attacker below the detection threshold evades it, and they leave "
    "that case outside their threat model. It is the case we study. "
    "CGuard also detects poisoning attempts and then updates the attacked entries only through "
    "high-confidence channels @cguard. Hold-On waits for a second reply and checks timing and IP TTL, "
    "and its authors found that two different replies to one question are very rare in normal traffic "
    "@holdon. Our timing signal, short hold and late-conflict check come from that idea.",
    "Checking the cache. Anax observes changes in cached records and classifies them with machine "
    "learning @anax. DNS-Sensor keeps comparing the cache with authoritative data @sensor, which is the "
    "source of our background audit. Kengne Tchendji et al. combine a learned model with honeypots in a "
    "software-defined network @ffn. ResolverFuzz finds resolver flaws with short query and reply "
    "sequences @fuzz, a style we follow in our tests.",
    "None of our single parts is new. In the work we reviewed, we did not find these parts measured "
    "separately inside one local resolver against attacks that send only one correct reply.",
]

METHOD_1 = [
    "Fig. 1 shows the path of one lookup. A reply must first match the server address, port, identifier, "
    "question and letter case. A reply that fails is dropped and no score can rescue it. Only A and CNAME "
    "records that answer our question are used.",
    "A matching reply is then scored with the four signals in Table I. For each site the detector "
    "remembers the number of trusted lookups n, the /16 networks seen, the number of lookups that "
    "brought a new network (novel), and the highest time to live (TTL). A site that often changes "
    "network, as content delivery networks do, therefore gets few points for one more change. For each server it "
    "keeps the last {time_window} reply times and a smoothed time, updated with a gain of 1/8 as TCP does "
    "@rfc6298. The point values are our own design choices. Only the threshold was tuned.",
]
METHOD_2 = [
    "The score decides the action. At or above the threshold of {threshold}, the resolver asks again over "
    "TCP before it answers. If the reply came too early but scores below the threshold, the resolver waits until {hold} "
    "times the smoothed reply time for a second reply. For a new site, or a score of at least "
    "{low}, the user is answered at once and the record is audited over TCP in the background. "
    "Otherwise the answer is used directly.",
    "After every accepted UDP reply the resolver listens for {window} more second. If a different matching reply arrives, "
    "the record is removed and TCP decides what is stored. A late UDP reply is never "
    "written to the cache. If the TCP re-check fails, nothing is stored.",
    "Threat model. The attacker is off the network path but may have learned the identifiers, and may "
    "also silence the real server. An attacker on the path can interfere with TCP as well, and one who "
    "controls the real server is out of scope. TCP does not prove who wrote an answer; it only makes a "
    "blind forgery much harder.",
]

IMPLEMENTATION = [
    "The resolver, detector, toy DNS server and forger are written in Python {python} with the standard "
    "library only. Matplotlib draws the graphs. The detector has no sockets and no clock, so the live "
    "resolver and the simulation run the same scoring code. TCP follows the usual two-byte length format @rfc7766. "
    "All lab sockets use 127.0.0.1, and the forger works only because our own resolver tells it the "
    "port and identifier. The same resolver also has a real mode. It asks a public DNS server about any site and can "
    "serve other programs on the same computer. In that mode it refuses the forger.",
    "Simulation. Every number in this paragraph is an assumption, not a measurement. There are {sites} "
    "sites with Zipf popularity (exponent {zipf}) and {servers} servers with a base delay of {base_low} to "
    "{base_high} ms. A share of {cdn}% of sites use {cdn_low} to {cdn_high} networks and the rest use one. "
    "In each lookup, a site moves for good with a chance of {move}%, its TTL rises tenfold with a chance of "
    "{ttl_rise}%, and the server's delay changes for good with a chance of {speed_change}%. Reply times "
    "have {jitter}% mean jitter, and {slow}% of replies are {slow_low} to {slow_high} times slower. "
    "Packet loss is {loss}%, with a retry after {retry} ms and at most {tries} tries. A TCP lookup costs two round "
    "trips plus {tcp_loss} ms for each lost packet, and {no_tcp}% of servers do not offer TCP.",
    "Each run has {lookups} cache-miss lookups. The first {warm} are a warm-up. After that, each of the six attack "
    "types hits {attack}% of lookups. A flood sends 100 to 2000 wrong guesses around one correct reply, and a "
    "low-rate attack sends 1 to 4 before it. A single attack sends one correct reply. A neighbour attack does the "
    "same but uses an address in a network the site already uses. The two silent attacks also block the "
    "real reply. An early attacker's reply arrives at a random moment before the real one. A careful "
    "attacker's arrives in the last tenth of the server's normal delay.",
    "Every counted attack has already won the race, so an unprotected resolver would always be poisoned. "
    "Our figures say nothing about how often attackers win. The packet list is built first and every "
    "scheme gets the same list. The count rule and the Hold-On style scheme are our simplified "
    "versions, inspired by @pops and @holdon, not the authors' systems. The threshold was chosen on seeds "
    "{tune_low} to {tune_high} to give the best balance of unexposed users against re-checked normal lookups, "
    "and then frozen. Results use seeds {seed_low} to {seed_high} (packet-loss runs: {loss_seed_low} to "
    "{loss_seed_high}), with 95% confidence intervals across seeds.",
]

RESULTS_1 = [
    "A. Simulation. Table II compares the schemes. An attack is stopped if the forged record is not in "
    "the cache at the end. A user is exposed if the forged answer was handed out, even if it was removed "
    "later. DNSGuard stopped {stop_careful}% of careful attacks. Counting stopped {count_stop}%, because it sees "
    "only floods. The any-change rule stopped {any_stop}% but made {any_rechecked}% of normal lookups wait, "
    "against {rechecked}% for DNSGuard. DNSGuard also audited {audited}% of normal lookups in the background.",
    "Two baselines beat DNSGuard on something. Always using TCP stopped every attack and exposed nobody, "
    "at about {tcp_ratio} times the mean lookup time of an unprotected resolver. "
    "Against a careful attacker the any-change rule exposed fewer users than DNSGuard, {any_exp}% against "
    "{exp_careful}%. DNSGuard answers first and repairs later when an address looks familiar, and those users pay for it.",
]
RESULTS_2 = [
    "Fig. 2 splits the result by attack type. Across the five types other than silent neighbour, DNSGuard "
    "stopped {five_avg}% on average. It stopped {sn_stop}% of silent neighbour attacks. There, the forged "
    "address lies in a known network, the TTL and timing look normal, and no second reply arrives. "
    "Careful neighbour attacks were stopped in {nb_stop}% of cases, but {nb_exp}% of them reached the "
    "user first.",
]
RESULTS_3 = [
    "Fig. 3 shows what is lost when one part is removed. New network and late conflict do most of the "
    "work: against a careful attacker, removing them costs {drop_network} and {drop_conflict} points of "
    "attacks stopped. Removing the audit costs {drop_audit} points. The short hold does not change what "
    "is stopped, but against an early attacker exposure rises from {exp_early}% to {exp_nohold}% without it. "
    "Against a careful attacker it does not help. Wrong guesses and TTL jump add little, and the "
    "too-fast signal adds almost nothing to the score at this threshold; the same timing test still "
    "starts the hold.",
    "Loss matters more for speed than for protection. When packet loss rises from {loss_low}% to "
    "{loss_high}%, attacks stopped by DNSGuard fall from {loss_stop_low}% to {loss_stop_high}% for a careful "
    "attacker, and the mean lookup time rises from {loss_ms_low} to {loss_ms_high} ms.",
    "B. Loopback testbed. Fig. 4 gives the times for {live_n} cache-miss lookups per mode with real packets on one "
    "laptop. The server waits {udp_wait} ms for UDP and {tcp_wait} ms for TCP to imitate one and two round trips. The "
    "median was {live_off} ms without protection, {live_guard} ms with DNSGuard and {live_tcp} ms with TCP "
    "only. These lookups were for known sites and none looked suspicious, so this is DNSGuard's cheapest "
    "case. Scoring one reply took about {score_us} microseconds. These are the speeds of a Python prototype. "
    "In {checks} further pass-or-fail checks with malformed, mismatched and ordinary replies, {checks_ok} passed.",
    "C. Real sites. DNSGuard then asked the public server {web_server} for {real_sites} well-known sites, in "
    "{web_rounds} rounds with empty caches. Nobody was attacking, so every alarm is a cost. {web_failed} of {web_lookups} lookups failed, all for {web_failed_site}. Of {web_judged} "
    "lookups with enough history, {web_rechecked}% waited for TCP, {web_held}% were held briefly and {web_audited}% "
    "were audited in the background. The median time was {web_guard} ms, against {web_plain} ms for the same "
    "resolver without protection. The TTL signal fired in {web_ttl}% and the too-fast signal in {web_fast}% of these "
    "lookups. This was one network and one short run. In a separate log of the operating system's "
    "own lookups over {real_hours} hours, {real_rechecked} of {real_judged} lookups would have been re-checked.",
    "D. Where it fails. The attacks are synthetic and the weights are ours. A new site gives the detector no "
    "history: a silent forgery there raises no signal, reaches the user, and is removed only if the audit "
    "succeeds. A silent neighbour attack on a known site usually stays until the record expires. Some users are always exposed "
    "before a repair. Listening for one more second also keeps a port open longer, which gives "
    "an attacker more time to guess. In the real mode only the path to the public server is checked, not that server's own cache.",
]

CONCLUSION = [
    "DNSGuard blocks or removes most forged records in a local cache at a small cost to normal lookups, and it "
    "handles single correct forgeries that counting cannot see. A site's own network history and a "
    "second look at late replies gave most of the benefit. It does not stop a silent forger inside the "
    "site's own network, and it accepts that some users see a forged answer before the repair. Where every "
    "answer must be protected and the delay is acceptable, always using TCP is the better choice.",
    "Future work should test longer real traffic, and add DNSSEC validation, checks on IP fragments and "
    "IPv6. Looking up the network owner would be more exact than a /16. The weights could be "
    "learned instead of chosen, and the detector could be tried as a plug-in for a full resolver such as Unbound "
    "or in a Mininet network.",
]

ACKNOWLEDGMENT = (
    "We thank our Computer Networks course instructor for guidance on this project, and Woxsen University "
    "for the opportunity to carry it out. We used Claude, an AI assistant, for help with the code, "
    "experiments and writing.")

APPENDIX = [
    "The functions below are copied from dnsguard/detector.py when this paper is built. The full code is at "
    "https://github.com/404Vardan/DNS-guard. To repeat the work, run these commands in the project folder: ",
]
COMMANDS = ["python run_tests.py             # all tests",
            "python simulate.py --tune       # choose the threshold on the tuning seeds",
            "python simulate.py --final      # Table II, Fig. 2 and Fig. 3",
            "python benchmark.py             # Fig. 4",
            "python protocol_checks.py       # the pass-or-fail checks",
            "python live_check.py            # real sites, needs internet",
            "python make_figures.py          # the graphs",
            "python make_paper.py            # this paper (needs the IEEE sample file in reference/)"]

REFERENCES = {
    "rfc1035": "P. Mockapetris, “Domain names - implementation and specification,” RFC 1035, Nov. 1987.",
    "rfc5452": "A. Hubert and R. van Mook, “Measures for making DNS more resilient against forged answers,” RFC 5452, Jan. 2009.",
    "saddns": "K. Man, Z. Qian, Z. Wang, X. Zheng, Y. Huang, and H. Duan, “DNS cache poisoning attack reloaded: Revolutions with side channels,” in Proc. ACM CCS, 2020, pp. 1337–1350.",
    "saddns2": "K. Man, X. Zhou, and Z. Qian, “DNS cache poisoning attack: Resurrections with side channels,” in Proc. ACM CCS, 2021, pp. 3400–3414.",
    "cve": "Internet Systems Consortium, “CVE-2025-40778: Cache poisoning attacks with unsolicited RRs,” Oct. 2025. [Online]. Available: https://kb.isc.org/docs/cve-2025-40778",
    "case": "D. Dagon, M. Antonakakis, P. Vixie, T. Jinmei, and W. Lee, “Increased DNS forgery resistance through 0x20-bit encoding,” in Proc. ACM CCS, 2008, pp. 211–222.",
    "wsec": "R. Perdisci, M. Antonakakis, X. Luo, and W. Lee, “WSEC DNS: Protecting recursive DNS resolvers from poisoning attacks,” in Proc. IEEE/IFIP DSN, 2009, pp. 3–12.",
    "dnssec": "R. Arends, R. Austein, M. Larson, D. Massey, and S. Rose, “DNS security introduction and requirements,” RFC 4033, Mar. 2005.",
    "rfc2181": "R. Elz and R. Bush, “Clarifications to the DNS specification,” RFC 2181, Jul. 1997.",
    "pops": "Y. Afek, H. Berger, and A. Bremler-Barr, “POPS: From history to mitigation of DNS cache poisoning attacks,” in Proc. 34th USENIX Security Symp., 2025, pp. 3537–3556.",
    "cguard": "S. Y. Chau et al., “Adaptive deterrence of DNS cache poisoning,” in Proc. SecureComm, 2018, pp. 171–191.",
    "holdon": "H. Duan et al., “Hold-On: Protecting against on-path DNS poisoning,” in Proc. SATIN, 2012.",
    "anax": "M. Antonakakis, D. Dagon, X. Luo, R. Perdisci, W. Lee, and J. Bellmor, “A centralized monitoring infrastructure for improving DNS security,” in Proc. RAID, 2010, pp. 18–37.",
    "sensor": "H. Yu, X. Yuchi, X. Yang, H. Li, X. Yang, and W. Wang, “DNS-Sensor: A sensor-driven architecture for real-time DNS cache poisoning detection and mitigation,” Sensors, vol. 25, no. 22, art. 6884, 2025.",
    "ffn": "V. Kengne Tchendji, V. S. Mfogo, M. Velempini, Y. R. Fotso Tatchum, and J. Nguimdo Kenfack, “Encoder-FFN model with honeypot deception for DNS cache poisoning detection and mitigation in software-defined network,” Appl. Sci., vol. 16, no. 22, art. 11215, 2026.",
    "fuzz": "Q. Zhang, X. Bai, X. Li, H. Duan, Q. Li, and Z. Li, “ResolverFuzz: Automated discovery of DNS resolver vulnerabilities with query-response fuzzing,” in Proc. 33rd USENIX Security Symp., 2024, pp. 4729–4746.",
    "rfc6298": "V. Paxson, M. Allman, J. Chu, and M. Sargent, “Computing TCP’s retransmission timer,” RFC 6298, Jun. 2011.",
    "rfc7766": "J. Dickinson, S. Dickinson, R. Bellis, A. Mankin, and D. Wessels, “DNS transport over TCP - implementation requirements,” RFC 7766, Mar. 2016.",
}
