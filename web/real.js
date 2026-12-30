/* One real lookup, and attacks on a copy of its answer in the lab. */
const $ = (id) => document.getElementById(id);
const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
const SIGNALS = { wrong_guesses: "Wrong guesses before it", new_network: "Network never seen for this site", too_fast: "Much faster than this server usually is", ttl_jump: "Wants to stay in the cache far longer" };
let notes = null, scene = null, current = null;

async function startScene() {
  if (!document.createElement("canvas").getContext("webgl2")) throw new Error("no WebGL");
  const { createScene, showNotes } = await import("./scene.js");
  notes = showNotes;
  scene = createScene($("scene"), { calm });
  scene.setStory(6, true);
  addEventListener("resize", () => scene.resize());
  addEventListener("pointermove", (event) => scene.setPointer(event.clientX / innerWidth * 2 - 1, 1 - event.clientY / innerHeight * 2));
  let last = performance.now();
  requestAnimationFrame(function loop(now) {
    if (!document.hidden) { scene.frame((now - last) / 1000); placeNames(); }
    last = now;
    requestAnimationFrame(loop);
  });
}

function placeNames() {
  const floor = $("result").hidden ? innerHeight : $("result").getBoundingClientRect().top;
  const roof = $("status").getBoundingClientRect().bottom, top = $("scene").getBoundingClientRect().top;
  for (const label of document.querySelectorAll("#names span")) {
    const spot = scene.screenOf(label.dataset.name), { x, seen } = spot, y = spot.y + top;
    label.style.opacity = seen && scrollY < 20 && x > 20 && x < innerWidth - 60 && y > roof - 4 && y < floor ? 1 : 0;
    label.style.transform = `translate(${x}px, ${y}px) translate(-50%, -100%)`;
  }
  notes(scene, $("names"), top, (x, y) => scrollY < 20 && y > roof && y < floor && x > 60 && x < innerWidth - 60);
}

function lock(on) { for (const button of document.querySelectorAll("main button")) button.disabled = on; }

function say(place, words, bad = false) { $(place).textContent = words; $(place).classList.toggle("bad", bad); }

async function post(path, body) {
  let reply;
  try { reply = await fetch(path, { method: "POST", body: JSON.stringify(body) }); }
  catch { throw new Error("The server did not answer. On your own computer, start python dashboard.py, then reload this page."); }
  const found = await reply.json();
  if (!reply.ok) throw new Error(found.error);
  return found;
}

const play = (side) => scene && !calm && side.packets.length ? new Promise((done) => scene.replay(side, null, done)) : Promise.resolve();

// ---------- a real lookup ----------

async function ask(site, fresh = false) {
  lock(true);
  scene?.clear();
  $("result").hidden = true;
  scrollTo({ top: 0 });
  say("status", "Asking a real DNS server…");
  try {
    const found = await post("/api/ask", { site, fresh });
    say("status", `${found.server} replied. Replaying the packets slowly…`);
    await play(found);
    showLookup(found);
    $("result").scrollIntoView({ behavior: calm ? "auto" : "smooth" });
  } catch (problem) { say("status", problem.message, true); }
  lock(false);
}

function showLookup(found) {
  current = found.site;
  const cached = found.source === "cache", some = found.ips.length > 0;
  $("heading").textContent = found.site;
  $("address").textContent = some ? found.ips.join(", ") : found.exists ? "No IPv4 address" : "There is no such site";
  $("story").textContent = `${cached ? "From DNSGuard’s own cache" : `From ${found.server}`} in ${found.elapsed_ms.toFixed(cached ? 1 : 0)} ms. ${tell(found)}`;
  $("total").textContent = found.score === null ? "–" : found.score.toFixed(2);
  $("limit").textContent = found.score === null ? (cached ? "Already checked, so there was no new reply to score." : "No UDP reply could be scored.")
    : `suspicion score. At ${found.threshold} or more the user has to wait for TCP.`;
  $("signals").replaceChildren(...Object.entries(SIGNALS).map(([name, words]) => {
    const row = document.createElement("li"), points = found.points[name] ?? 0;
    row.className = points ? "on" : "";
    row.append(Object.assign(document.createElement("span"), { textContent: words }), Object.assign(document.createElement("span"), { textContent: found.score === null ? "–" : points.toFixed(2) }));
    return row;
  }));
  document.querySelector(".attack").hidden = !some;
  $("sides").hidden = true;
  $("verdict").textContent = "";
  for (const button of document.querySelectorAll(".attacks button")) button.setAttribute("aria-pressed", "false");
  $("result").hidden = false;
  say("status", "");
}

function tell({ level, history, log, source, exists }) {
  if (source === "cache") return "";
  if (source === "error") return "The server gave no usable address, not even over TCP.";
  if (level === null) return "The UDP reply was cut short or missing, so it asked over TCP.";
  const known = exists ? history ? `DNSGuard had seen this site ${history} time${history > 1 ? "s" : ""} before.` : "DNSGuard had never seen this site." : "";
  const did = { normal: "Nothing looked odd, so the user got the answer at once.", high: "It looked suspicious, so the user waited while DNSGuard asked again over TCP.",
    too_early: "The reply came early, so DNSGuard waited a moment for a second one.", low_confidence: "The user got the answer at once, and DNSGuard checked it over TCP in the background." }[level];
  const audit = log.find((event) => event.type === "audit"), conflict = log.some((event) => event.type === "conflict");
  const ending = conflict ? " Two different replies arrived, so TCP decided."
    : !audit ? "" : audit.cache_result === "replaced" ? " TCP gave another address, so that one is kept. Big sites often do this, so it does not prove an attack."
    : audit.cache_result === "stored" ? " TCP gave the same answer." : " The TCP check failed, so the answer stays unproven.";
  return `${known} ${did}${ending}`;
}

// ---------- attacks on the copy, in the lab ----------

async function attack(button) {
  lock(true);
  scene?.clear();
  for (const other of document.querySelectorAll(".attacks button")) other.setAttribute("aria-pressed", String(other === button));
  $("sides").hidden = true;
  say("verdict", "Sending real packets inside the lab…");
  try {
    const found = await post("/api/attack", { site: current, event: button.value });
    say("verdict", "Replaying what DNSGuard saw…");
    scrollTo({ top: 0, behavior: calm ? "auto" : "smooth" });
    await play(found.sides.guard);
    showAttack(found);
    document.querySelector(".attack").scrollIntoView({ block: "end", behavior: calm ? "auto" : "smooth" });
  } catch (problem) { say("verdict", problem.message); }
  lock(false);
  button.focus({ preventScroll: true });
}

function showAttack({ sides, site, real_ips }) {
  for (const name of ["off", "guard"]) {
    const side = sides[name];
    $(name).textContent = $(name).className = side.label;
    $(name + "-ip").textContent = side.label === "FORGED" ? `The user is sent to the attacker, ${side.ips[0]}` : `The user reaches ${real_ips[0]}`;
  }
  $("sides").hidden = false;
  const { guard, off } = sides, kept = guard.cache.find((row) => row.site === site);
  const ending = off.label === "REAL" ? " Nobody attacked, and both users got the real address."
    : guard.label === "REAL" ? " DNSGuard threw the fake away."
    : kept?.label === "REAL" ? " The fake reached this user first. The check afterwards repaired the cache, so the next user gets the real address."
    : " Nothing looked wrong, so the fake stays until it expires. This is DNSGuard’s known blind spot.";
  say("verdict", `Score ${guard.score.toFixed(2)} against a limit of ${guard.threshold}.${ending} The lab gave DNSGuard ${guard.reasons[0]?.startsWith("too little") ? "no history" : "a made-up history of 20 lookups"} for this site.`);
}

$("ask").addEventListener("submit", (event) => { event.preventDefault(); ask($("site").value); });
$("again").addEventListener("click", () => ask(current, true));
$("random").addEventListener("click", async () => {
  try {
    const sites = await (await fetch("/api/sites")).json(), others = sites.filter((site) => site !== current);
    $("site").value = others[Math.floor(Math.random() * others.length)];
    ask($("site").value);
  } catch { say("status", "The server did not answer. On your own computer, start python dashboard.py, then reload this page.", true); }
});
for (const button of document.querySelectorAll(".attacks button")) { button.setAttribute("aria-pressed", "false"); button.addEventListener("click", () => attack(button)); }
startScene().catch((error) => { console.warn("3D is off:", error.message); document.body.classList.add("flat"); });
