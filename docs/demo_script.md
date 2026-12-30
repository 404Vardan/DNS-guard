# Demo script, 3 minutes

The names are a suggestion, so swap parts if you like. They match the parts in `viva.md`.

## Before sir comes in

1. Plug in the laptop and close other programs. Only the real-site part needs the internet.
2. Start the page, and leave the window open:

   ```powershell
   python dashboard.py --open
   ```

3. Open two tabs: http://127.0.0.1:8080 and http://127.0.0.1:8080/demo. Click **Reset demo** in the second one.
4. Open a second terminal in the project folder and type `python demo.py`, but do not press Enter. This is the backup.

## The script

| Time | Who | Do | Say |
|---|---|---|---|
| 0:00 | Vardan | Show the first tab, top of the page | "DNS turns a name into an address. The resolver remembers the answer. If a forged answer gets in first, everyone who uses that resolver is sent to the wrong place." |
| 0:20 | Vardan | Go to the second tab | "On the left is a normal resolver. On the right is ours. Every click sends real packets to both, only on this laptop. We assume the attacker already knows the ID and port." |
| 0:35 | Chandrasekhar | Click **Normal lookup** | "Nothing is wrong, so the score is zero and the user gets the answer straight away." |
| 0:50 | Chandrasekhar | Click **Single** | "Now one perfect fake. The left side believed it and stored it. Ours saw a network this site never used, and a reply that came too fast. That is above 0.6, so it asked again over TCP and got the real address." |
| 1:20 | Abhinav | Click **CDN change** | "Real sites change address too. This one often does, so it gets few points. The user is not kept waiting, and we check in the background." |
| 1:40 | Abhinav | Click **Silent neighbour** | "This attack beats us. The real reply is blocked and the fake comes from the site's own network. Nothing looks wrong, so our cache is poisoned too. We keep it here because it is the truth." |
| 2:05 | Sufiyan | Click the **Saved results** tab | "This is the simulation, not the live demo. We stopped 83.9% of attacks. Counting guesses stopped 16.8%. Only 1.9% of normal lookups had to wait." |
| 2:35 | Sufiyan | Point at Always TCP in the table | "Always using TCP protects better than we do, but the mean lookup took about twice as long." |
| 2:50 | Vardan | Stop | "So a resolver can catch most forged replies and stay fast, but not all of them. For full proof you need DNSSEC. We are ready for questions." |

Wait for each result to appear before you talk about it. The page listens for one second after each lookup, so a click takes a little over a second.

## If sir wants to try his own website

Open http://127.0.0.1:8080/real and let him type any site.

1. "This is a real lookup. DNSGuard asked a public DNS server on the internet and scored its reply."
2. Click **Ask the server again**. "Now it has seen this site before, so it can start to compare."
3. Let him pick an attack. "The fake goes only to a copy of this address in our lab, never to the real site."

In a terminal, `python guard.py --random 10` does the same for ten sites. If the college network blocks outside DNS servers, use a phone hotspot or stay with the lab events.

## If something breaks

| Problem | Do this |
|---|---|
| The page does not open | Press Enter on `python demo.py`. It shows the same events in the terminal in about 10 seconds. |
| Port 8080 is taken | `python dashboard.py --port 8090`, and use 8090 in the address |
| The 3D scene is slow or blank | Go straight to `/demo`. It has no 3D. |
| Nothing works | Show the graphs in `figures/` and the table in the README |

Do not promise a number for the live demo. The timings change a little each run; the REAL and FORGED results are what matter.
