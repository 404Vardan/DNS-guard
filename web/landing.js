/* The words, buttons and numbers around the 3D scene. */
const $ = (id) => document.getElementById(id);
const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
const beats = [...document.querySelectorAll(".beat")];
const names = [...document.querySelectorAll("#names span")];
const NAMED = [["cache", "gate"], ["cache", "server"], ["forger", "server"], ["gate"], ["server", "gate"], ["cache"], ["cache", "gate", "server", "forger"]];
const SCHEMES = { no_protection: "No protection", count_rule: "Count rule", any_change: "Any-change rule", hold_on: "Hold-On style", always_tcp: "Always TCP", dnsguard: "DNSGuard" };
let notes = null, scene = null, saved = null, threshold = 0.6;

// ---------- the scene follows the scroll ----------

async function startScene() {
  if (!document.createElement("canvas").getContext("webgl2")) throw new Error("no WebGL");
  const { createScene, showNotes } = await import("./scene.js");
  notes = showNotes;
  scene = createScene($("scene"), { calm });
  window.dnsguardScene = scene;
  addEventListener("resize", () => { scene.resize(); follow(); });
  addEventListener("pointermove", (event) => scene.setPointer(event.clientX / innerWidth * 2 - 1, 1 - event.clientY / innerHeight * 2));
  // Click the opening scene to throw a fake at the rings yourself.
  $("top").addEventListener("pointerdown", (event) => { if (!event.target.closest("a")) scene.fire(); });
  scene.setStory(chapter(), true);
  let last = performance.now();
  requestAnimationFrame(function loop(now) {
    if (visible()) { scene.frame((now - last) / 1000); placeNames(); }
    last = now;
    requestAnimationFrame(loop);
  });
}

/* Which chapter is in the middle of the screen, as a number from 0 to 6. */
function chapter() {
  const middle = innerHeight / 2;
  if ($("finale").getBoundingClientRect().top < innerHeight) return 0;  // the storm again
  const centres = beats.map((beat, i) => {
    const box = beat.getBoundingClientRect();
    return i === beats.length - 1 ? box.top + innerHeight : box.top + box.height / 2;
  });
  if (centres[0] >= middle) return 0;
  for (let i = 0; i < centres.length - 1; i++)
    if (centres[i + 1] >= middle) return i + (middle - centres[i]) / (centres[i + 1] - centres[i]);
  return centres.length - 1;
}

function visible() {
  const paper = document.querySelector(".paper").getBoundingClientRect();
  return !document.hidden && (paper.top > 0 || paper.bottom < innerHeight);
}

function follow() {
  const t = chapter(), paper = document.querySelector(".paper").getBoundingClientRect();
  document.body.classList.toggle("on-paper", paper.top < 40 && paper.bottom > 40);
  scene?.setStory(t);
  if (!calm) document.querySelector(".paper").style.setProperty("--open", Math.min(1, Math.max(0, 1.15 - paper.top / innerHeight)).toFixed(3));
  beats.slice(0, -1).forEach((beat, i) => {
    const away = Math.abs(t - i);  // words are gone before the next ones arrive
    beat.style.setProperty("--seen", calm ? 1 : Math.min(1, Math.max(0, (0.36 - away) / 0.14)).toFixed(3));
  });
}

function placeNames() {
  const t = scene.chapter, now = Math.round(t), still = Math.abs(t - now) < 0.24;
  const story = $("finale").getBoundingClientRect().top > innerHeight;
  for (const label of names) {
    const { x, y, seen } = scene.screenOf(label.dataset.name);
    const wanted = story && still && seen && now > 0 && NAMED[now].includes(label.dataset.name) && x > 20 && x < innerWidth - 60 && y > 100;
    label.style.opacity = wanted ? 1 : 0;
    label.style.transform = `translate(${x}px, ${y}px) translate(-50%, -100%)`;
  }
  const roomy = innerWidth > innerHeight * 1.1 && t < 5.5;
  notes(scene, $("names"), 0, (x, y) => story && y > 90 && x > (roomy ? innerWidth * 0.45 : 60) && x < innerWidth - 60);
}

// ---------- the visitor attacks, for real ----------

async function attack(button) {
  const buttons = document.querySelectorAll("[data-event]");
  for (const other of buttons) { other.disabled = true; other.setAttribute("aria-pressed", String(other === button)); }
  $("verdict").textContent = "Sending real packets…";
  scene?.clear();
  try {
    const reply = await fetch("/api/run/" + button.dataset.event, { method: "POST" });
    const state = await reply.json();
    if (!reply.ok) throw new Error(state.error);
    const { off, guard } = state.last.sides;
    if (scene && !calm) await new Promise((done) => { $("verdict").textContent = "Replaying what DNSGuard saw…"; scene.replay(guard, null, done); });
    showVerdict(off, guard, state.last);
  } catch (error) {
    $("verdict").textContent = error instanceof TypeError ? "The server did not answer. On your own computer, start python dashboard.py, then reload this page." : error.message;
  }
  for (const other of buttons) other.disabled = false;
  button.focus({ preventScroll: true });
}

function showVerdict(off, guard, last) {
  const word = (side) => Object.assign(document.createElement("b"), { className: side.label, textContent: side.label });
  const kept = guard.cache.find((row) => row.site === last.site);
  const ending = kept && kept.label !== guard.label ? ` The check afterwards repaired the cache: it now holds the ${kept.label.toLowerCase()} address.`
    : guard.label === "FORGED" ? " No signal fired, so the fake stays until it expires. This is DNSGuard’s known blind spot."
    : off.label === "FORGED" && guard.score < guard.threshold && guard.points.too_fast ? " The fake came too early, so DNSGuard held it. The real reply disagreed, so it asked again over TCP." : "";
  $("verdict").replaceChildren("Without protection the user got ", word(off), `. With DNSGuard the user got `, word(guard),
    ` in ${guard.elapsed_ms.toFixed(0)} ms, with a score of ${guard.score.toFixed(2)} against a limit of ${guard.threshold}.${ending}`);
}

// ---------- the scoring rules, as in dnsguard/detector.py ----------

function weigh() {
  const wrong = Number($("guesses").value), fast = $("fast").checked;
  const total = Math.min(0.25 * wrong, 1.5) + ($("network").checked ? 1 : 0) + (fast ? 0.5 : 0) + ($("ttl").checked ? 0.5 : 0);
  const over = total >= threshold - 1e-9, top = 3.5;
  $("guess-count").textContent = wrong;
  $("total").textContent = total.toFixed(2);
  $("fill").style.width = `${100 * total / top}%`;
  $("fill").classList.toggle("over", over);
  $("line").style.left = `${100 * threshold / top}%`;
  $("line").firstElementChild.textContent = `limit ${threshold}`;
  $("decision").textContent = over ? "High risk. The user waits while DNSGuard asks again over TCP."
    : fast ? "Too early. It holds the reply for a moment, in case the real one is still coming."
    : total >= 0.25 ? "Not sure. The user gets the answer, and DNSGuard checks it over TCP in the background."
    : "Normal. The user gets the answer at once.";
}

// ---------- numbers from the results files ----------

const choice = { metric: "stopped", timing: "careful" };
function drawBars() {
  const rows = saved.schemes.map(({ scheme, [choice.timing]: values }) => ({ scheme, mean: values[choice.metric][0], half: values[choice.metric][1] }));
  for (const { scheme, mean, half } of rows) {
    const row = document.querySelector(`[data-scheme=${scheme}]`);
    row.querySelector("i").style.width = `${mean * 0.8}%`;
    row.querySelector("span").textContent = `${mean.toFixed(1)}%${half >= 0.05 ? ` ± ${half.toFixed(1)}` : ""}`;
  }
  const tcp = saved.schemes.find((row) => row.scheme === "always_tcp").careful.mean_ms[0], ours = saved.schemes.find((row) => row.scheme === "dnsguard").careful;
  $("bars-note").textContent = `Always using TCP protects best, but a mean lookup then takes ${tcp.toFixed(0)} ms instead of ${ours.mean_ms[0].toFixed(0)} ms. ` +
    `DNSGuard makes ${ours.rechecked[0].toFixed(1)}% of normal lookups wait for TCP. The other defences are our own simplified versions. ± is the 95% confidence interval.`;
}

function buildBars() {
  $("bars").replaceChildren(...saved.schemes.map(({ scheme }) => {
    const row = document.createElement("div"), name = document.createElement("div"), track = document.createElement("div");
    row.className = "scheme" + (scheme === "dnsguard" ? " ours" : "");
    row.dataset.scheme = scheme;
    name.textContent = SCHEMES[scheme];
    track.className = "track";
    track.append(document.createElement("i"), document.createElement("span"));
    row.append(name, track);
    return row;
  }));
  for (const button of document.querySelectorAll("[data-metric], [data-timing]")) button.addEventListener("click", () => {
    Object.assign(choice, button.dataset);
    for (const other of button.parentElement.children) other.setAttribute("aria-pressed", String(other === button));
    drawBars();
  });
  new IntersectionObserver((seen, watcher) => { if (seen[0].isIntersecting) { drawBars(); watcher.disconnect(); } }, { threshold: 0.3 }).observe($("bars"));
}

/* The number runs up to its real value when it first comes into view. */
function countUp(place, value) {
  const show = (x) => { place.textContent = `${x.toFixed(1)} ms`; };
  show(value);
  if (calm) return;
  new IntersectionObserver((seen, watcher) => {
    if (!seen[0].isIntersecting) return;
    watcher.disconnect();
    const start = performance.now();
    requestAnimationFrame(function tick(now) {
      const k = Math.min(1, Math.max(0, (now - start) / 900));
      show(value * k);
      if (k < 1) requestAnimationFrame(tick);
    });
  }, { threshold: 0.6 }).observe(place);
}

async function loadNumbers() {
  saved = await (await fetch("/api/saved")).json();
  threshold = saved.threshold;
  weigh();
  buildBars();
  const mean = (name) => saved.schemes.find((row) => row.scheme === name).careful.mean_ms[0].toFixed(1);
  const { speed } = saved, off = speed["off median_ms"], guard = speed["guard median_ms"], tcp = speed["always_tcp median_ms"];
  countUp($("cost-ms"), guard - off);
  $("cost-text").textContent = `Measured with real packets on one laptop, for sites it already knew. The median went from ${off.toFixed(1)} ms to ${guard.toFixed(1)} ms. Asking over TCP every time took ${tcp.toFixed(1)} ms. In the simulation, where sites also change address, the mean went from ${mean("no_protection")} to ${mean("dnsguard")} ms.`;
  const ours = saved.schemes.find((row) => row.scheme === "dnsguard").careful;
  $("limit-stopped").textContent = `${saved.silent_neighbour_stopped.toFixed(0)}%`;
  $("limit-exposed").textContent = `${ours.exposed[0].toFixed(0)}%`;
}

for (const button of document.querySelectorAll("[data-event]")) { button.setAttribute("aria-pressed", "false"); button.addEventListener("click", () => attack(button)); }
$("signals").addEventListener("input", weigh);
$("signals").addEventListener("submit", (event) => event.preventDefault());
addEventListener("scroll", follow, { passive: true });
weigh();
follow();
loadNumbers().catch(() => { for (const id of ["results", "cost", "limits"]) $(id).hidden = true; });
startScene().then(follow).catch((error) => { console.warn("3D is off:", error.message); document.body.classList.add("flat"); });
