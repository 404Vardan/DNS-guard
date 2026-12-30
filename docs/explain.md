# DNSGuard, file by file

Read this once with the code open. It says what each file does and why it exists.

## The idea in five lines

1. A user asks for `shop.test`. The resolver does not know it, so it sends a UDP question to a server.
2. A forger may send a fake reply first. If the reply matches the question, a normal resolver believes it.
3. DNSGuard also asks: *does this reply look like the ones this site usually gets?* It gives the reply a score.
4. A high score means: ask again over TCP before answering. A low score means: answer now.
5. It then listens for one more second. If a different answer arrives, it removes the record and asks over TCP.

## Follow one lookup through the code

Open `dnsguard/resolver.py` and read the functions in this order.

| Step | Function | What happens |
|---|---|---|
| 1 | `resolve` | Looks in the cache. Two equal questions at the same time wait for each other. |
| 2 | `_send_query` | Sends the UDP question with a random port, a random ID and random letter case. |
| 3 | `check_reply` | The basic checks. A reply that fails is thrown away, whatever its score would be. |
| 4 | `_react` | Gets the score from the detector and picks one of four reactions. |
| 5 | `_hold` | Only for a reply that came too early: waits a moment for a second one. |
| 6 | `_answer_by_tcp` | Only for a high score: asks again over TCP, then answers. |
| 7 | `_watch` | The user already has the answer. Listens for one more second and starts the audit if we are unsure. |
| 8 | `_repair` | Two different answers came: removes the record and stores the TCP answer. |

## The core: `dnsguard/`

**`wire.py`** turns a question into the bytes of a DNS packet, and bytes back into a message. It refuses damaged packets with one error, `WireError`, so a broken packet can never crash the resolver. It reads only the answer section. Extra records are never trusted.

**`detector.py`** is the brain, and it is only about 120 lines. It has no sockets and no clock: you give it facts about a reply and it returns a score, the reasons and a level.

- For each site it remembers how many lookups it trusted, which /16 networks it saw, how many lookups brought a new network, and the highest TTL.
- For each server it remembers the last 20 reply times.
- `score` adds up the four signals. `_level` turns the total into normal, low confidence, too early or high.
- `learn_answer` runs only after an answer is trusted. Otherwise a forger could teach it lies.

**`cache.py`** stores answers until their TTL ends. Only one function, `write`, may put a record in. Every lookup takes a version number, so slow work from an old lookup cannot overwrite a newer answer. An unverified answer can never replace a TCP answer from the same lookup.

**`resolver.py`** joins the others: it sends packets, checks replies, asks the detector and reacts. It has three modes: `off` (believe the first match), `guard` (DNSGuard) and `always_tcp`. It refuses any address except 127.0.0.1.

**`authserver.py`** is a toy DNS server that holds the real answers. It can wait before answering, so our laptop behaves like a network with distance. It can also go silent, which is how we act out a blocked server.

**`lab_forger.py`** sends the forged replies. It is not a hacking tool: our own resolver has to tell it the port and ID, and it only sends to 127.0.0.1. That handover stands in for an attacker who has already learned them.

**`scenarios.py`** holds the ten demo events. Each event runs on two resolvers at once, one unprotected and one with DNSGuard. Only this file knows which addresses are forged, and it uses that only to print REAL or FORGED.

## Programs you run

**`demo.py`** prints all ten events in the terminal.

**`dashboard.py`** starts a small web server on this computer. `/` is the 3D project page and `/demo` is the full demo. The pages are `web/index.html` and `dashboard.html`.

**`simulate.py`** runs the big experiment without real packets.

- `World` makes up sites, servers and delays. `lookup` makes the list of packets for one lookup.
- Every scheme receives the same list, so the comparison is fair.
- `Guard` uses the same `detector.py` as the live resolver.
- `--tune` chose the threshold on seeds 101 to 105. `--final` uses seeds 1 to 20, which tuning never saw.

**`benchmark.py`** measures speed with real packets on this computer.

**`protocol_checks.py`** sends ten odd or normal replies and checks what ends up in the cache.

**`guard.py`** is DNSGuard for real websites. It uses the same resolver and detector as the lab.

- It asks a public DNS server: 1.1.1.1, or 8.8.8.8 or 9.9.9.9 if that one does not answer.
- It remembers each site's networks in `results/guard_memory.json`, so it knows them after a restart.
- A reply that is cut short or has no address is asked again over TCP.
- `--serve` makes it a DNS server for other programs on the same computer. IPv4 questions are scored. Other types, such as IPv6, are passed on over TCP without a score.
- It contains no attacks, and the resolver refuses the forger in this mode.

**`live_check.py`** asks for 50 real sites in 12 rounds, with and without DNSGuard, and saves how often DNSGuard raised an alarm and how long each lookup took.

**`real_check.py`** only logs. It asks Windows for the addresses of 50 well-known sites every 10 minutes. `--report` then works out how often DNSGuard would have re-checked them. It contains no attacks.

**`make_figures.py`** draws the five graphs, and **`make_paper.py`** builds the paper. Both read `results/`. The words of the paper are in `paper_text.py`; the numbers are filled in.

**`make_submission.py`** packs everything into `submission/`.

**`run_tests.py`** runs every test in `tests/`. There is one test file for each part.

## Words to know

| Word | Meaning |
|---|---|
| Resolver | The program that finds the address for a name and remembers it |
| TTL | How many seconds an answer may be remembered |
| Transaction ID | A 16-bit number in the question that the reply must repeat |
| /16 network | The first two parts of an address: `10.1.0.5` is in `10.1` |
| CDN | A company that serves one site from many places, so its address often changes |
| Audit | Asking over TCP in the background, after the user has the answer |
| Stopped | The forged record is not in the cache at the end |
| Exposed | The user was given the forged address, even if we repaired the cache later |
| Early / careful attacker | Sends the fake at a random moment before the real reply / close to the normal time |
| Seed | The starting number for random choices. The same seed gives the same result |
