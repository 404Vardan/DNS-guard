# 26 viva questions

The names are a suggestion, so swap parts if you like. Everyone should still be able to answer questions 1, 5, 11, 17, 25 and 26.

Say the short answer first. Add the rest only if sir asks for more.

## Member 1 (Vardan): the problem and the idea

**1. What is DNS cache poisoning?**
An attacker gets a resolver to store a wrong address for a name. Until the record expires, every user of that resolver is sent to the wrong place.

**2. Why is it possible at all?**
DNS usually uses UDP, which has no handshake. The resolver believes the first reply whose address, port, ID and question match.

**3. Random IDs and ports already exist. Why is that not enough?**
They make a blind guess unlikely. But researchers have found side channels that reveal the port (SAD DNS, 2020 and 2021), and in October 2025 BIND 9 had a flaw that let unrequested records in. We ask what a resolver can still do when the forged reply matches.

**4. Why not always use TCP?**
It stopped every attack in our simulation, but the mean lookup took 158.7 ms instead of 74.5 ms. DNSGuard took 77.4 ms.

**5. What is DNSGuard in one sentence?**
A small resolver that scores each reply, asks again over TCP when the score is high, and repairs its cache if a different answer arrives later.

**6. What are the four signals?**
Wrong guesses, a network this site never used, a reply that came too fast, and a TTL far above the usual.

## Member 2 (Chandrasekhar): how DNSGuard decides

**7. What happens at each level?**
Normal: answer now. Low confidence: answer now and audit over TCP in the background. Too early: wait a moment for a second reply. High, 0.6 or more: ask over TCP before answering.

**8. Where do the point values come from?**
We chose them. They are design choices, not measured facts. Only the threshold was tuned, and we say so in the paper.

**9. What is new in your work?**
None of the single parts. POPS (2025) already detects suspicion and moves to TCP. We put the ideas into one small resolver, gave each site its own network history, and measured what each part adds.

**10. How does the detector avoid false alarms on CDNs?**
The new-network signal gives `1 - novel / n` points. If half of a site's lookups brought a new network, one more change gives only 0.5, which is below the threshold.

**11. Work out the score for one perfect fake.**
In the demo, `shop.test` always used network 10.1. A fake from 10.66 gives about 0.95 for the new network and 0.5 for arriving too fast. The total is about 1.45, above 0.6, so we ask over TCP.

**12. Why listen for one more second after answering?**
The real reply often still arrives. Two different answers to one question is strong evidence, so we remove the record and ask over TCP. The late reply itself is never stored.

## Member 3 (Abhinav): TCP, the lab and the experiment

**13. Does TCP prove that the answer is real?**
No. It makes a blind forgery much harder, because the attacker must also guess sequence numbers. An attacker on the network path could still interfere. Only DNSSEC proves who wrote the answer.

**14. What if the server does not offer TCP?**
For a high score the user gets an error and nothing is stored. We prefer no answer to a suspicious one. The cost is that a site that really moves on such a server fails.

**15. What is 0x20 encoding?**
We send `ShOp.TeSt` with random letter case. A real server copies it exactly, so a forger has to guess that too.

**16. How do you know the detector is not cheating?**
It never receives the word "forged". It sees networks, TTL, time and wrong guesses. Only the code that marks the results knows the truth, and a test checks this.

**17. Is your forger a real attack tool?**
No. Our own resolver tells it the port and ID, and it only sends to 127.0.0.1. It stands in for an attacker who already knows them. It cannot attack another machine.

**18. What did the simulation test?**
30,000 lookups per run, 20 runs, six attack types and two attacker timings. Every counted attack had already won the race. All six schemes got exactly the same packets.

## Member 4 (Sufiyan): results and limits

**19. What is the main result?**
DNSGuard stopped 83.9% of the attacks and made 1.9% of normal lookups wait. The rule that only counts guesses stopped 16.8%.

**20. Why only 83.9%?**
Because of the silent neighbour attack, where we stop 9.2%. Over the other five types the average is 98.9%.

**21. Why does the silent neighbour beat you?**
The real reply is blocked and the fake uses a network the site already uses. The network, time and TTL all look normal, and no second answer comes. There is nothing left to notice.

**22. Which part helps most, and which helps least?**
New network and late conflict help most: without them we stop about 16 points fewer against a careful attacker. The too-fast signal adds almost nothing to the score, but the same timing test starts the short hold, which lowers exposure to an early attacker from 36.2% to 24.1%.

**23. Did any simpler method beat you?**
Yes. Always TCP protects better. The any-change rule also exposes fewer users to a careful attacker, 32.0% against 37.1%, but it makes 6.7% of normal lookups wait.

**24. How did you keep the experiment honest?**
We tuned the threshold on seeds 101 to 105 and froze it. The results use seeds 1 to 20. The paper reads its numbers from the result files, and a test compares them.

**25. What are the limits, and what would you do next?**
The traffic is made up, some users get the fake before the repair, and the real-site log has no attacks in it. Next we would add DNSSEC checks and try the detector inside a real resolver such as Unbound.

**26. Can it be used in real life?**
Yes, as a prototype. It answers for real websites and can be the DNS server for programs on one laptop. It checks only the path from the laptop to the public DNS server, it scores only IPv4 answers, and it needs much longer testing. For daily use, encrypted DNS or DNSSEC is the stronger choice.

## If you do not know the answer

Say "We did not test that" and name what we did test. A guess is worse, because the next question will be about the guess.
