/* The words, buttons and numbers around the 3D scene. */
const $ = (id) => document.getElementById(id);
const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
const beats = [...document.querySelectorAll(".beat")];
const paper = document.querySelector(".paper");
const names = [...document.querySelectorAll("#names span")];
const NAMED = [["cache", "gate"], ["cache", "server"], ["forger", "server"], ["gate"], ["server", "gate"], ["cache"], ["cache", "gate", "server", "forger"]];
const SCHEMES = { no_protection: "No protection", count_rule: "Count rule", any_change: "Any-change rule", hold_on: "Hold-On style", always_tcp: "Always TCP", dnsguard: "DNSGuard" };
let notes = null, scene = null, saved = null, told = 0, cut = 0;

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
  told = chapter();
  scene.setStory(told, true);
  let last = performance.now();
  requestAnimationFrame(function loop(now) {
    if (!document.hidden) { scene.frame((now - last) / 1000); placeNames(); }
    last = now;
    requestAnimationFrame(loop);
  });
}

/* Which chapter is in the middle of the screen, as a number from 0 to 6. */
function chapter() {
  const middle = innerHeight / 2;
  if (paper.getBoundingClientRect().top < innerHeight * 0.45) return 0;  // the storm again
  const centres = beats.map((beat, i) => {
    const box = beat.getBoundingClientRect();
    return i === beats.length - 1 ? box.top + innerHeight : box.top + box.height / 2;
  });
  if (centres[0] >= middle) return 0;
  for (let i = 0; i < centres.length - 1; i++)
    if (centres[i + 1] >= middle) return i + (middle - centres[i]) / (centres[i + 1] - centres[i]);
  return centres.length - 1;
}

/* Between the lab and the sections below, the camera cuts through black. */
function tell(t) {
  const far = Math.abs(t - told) > 3;
  told = t;
  if (far && !calm) {
    $("scene").style.opacity = 0;
    clearTimeout(cut);
    cut = setTimeout(() => { cut = 0; scene.setStory(told, true); scene.setTurn(turn(), true); $("scene").style.opacity = 1; }, 260);
  } else if (!cut) scene.setStory(t);
}

/* How far the visitor is through the lower sections, from 0 to 1. */
function turn() {
  const box = paper.getBoundingClientRect();
  return told > 3 ? 0 : Math.min(1, Math.max(0, (innerHeight * 0.45 - box.top) / (box.height - innerHeight * 0.55)));
}

function follow() {
  const t = chapter(), box = paper.getBoundingClientRect();
  document.body.classList.toggle("on-paper", box.top < 40 && box.bottom > 40);
  if (scene) { tell(t); if (!cut && box.bottom > 0 && box.top < innerHeight) scene.setTurn(turn()); }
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

/* Three lookups run side by side at their measured speeds, 60 times slower. */
function buildRace(lanes) {
  const SLOWER = 60, runs = [];
  $("race").replaceChildren(...lanes.map(([name, ms]) => {
    const lane = document.createElement("div"), light = document.createElement("i"), time = document.createElement("b"), road = document.createElement("div");
    lane.className = "lane" + (name === "DNSGuard" ? " ours" : "");
    road.className = "road";
    road.append(light);
    time.textContent = `${ms.toFixed(1)} ms`;
    lane.append(name, road, time);
    runs.push({ light, time, length: ms * SLOWER });
    return lane;
  }), Object.assign(document.createElement("p"), { className: "small", textContent: `The same three lookups, slowed down ${SLOWER} times.` }));
  if (calm) return;
  let timer = 0;
  const start = () => {
    for (const { light, time, length } of runs) {
      light.animate([{ transform: "translateX(-100%)" }, { transform: "translateX(0)" }], { duration: length, fill: "both" });
      time.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 200, delay: length, fill: "both" });
    }
    timer = setTimeout(start, Math.max(...runs.map((run) => run.length)) + 2600);
  };
  new IntersectionObserver(([seen]) => { clearTimeout(timer); if (seen.isIntersecting) start(); }, { threshold: 0.4 }).observe($("race"));
}

async function loadNumbers() {
  saved = await (await fetch("/api/saved")).json();
  buildBars();
  const mean = (name) => saved.schemes.find((row) => row.scheme === name).careful.mean_ms[0].toFixed(1);
  const { speed } = saved, off = speed["off median_ms"], guard = speed["guard median_ms"], tcp = speed["always_tcp median_ms"];
  countUp($("cost-ms"), guard - off);
  buildRace([["No protection", off], ["DNSGuard", guard], ["Always TCP", tcp]]);
  $("cost-text").textContent = `Measured with real packets on one laptop, for sites it already knew. The median went from ${off.toFixed(1)} ms to ${guard.toFixed(1)} ms. Asking over TCP every time took ${tcp.toFixed(1)} ms. In the simulation, where sites also change address, the mean went from ${mean("no_protection")} to ${mean("dnsguard")} ms.`;
  const ours = saved.schemes.find((row) => row.scheme === "dnsguard").careful;
  $("limit-stopped").textContent = `${saved.silent_neighbour_stopped.toFixed(0)}%`;
  $("limit-exposed").textContent = `${ours.exposed[0].toFixed(0)}%`;
}

for (const button of document.querySelectorAll("[data-event]")) { button.setAttribute("aria-pressed", "false"); button.addEventListener("click", () => attack(button)); }
for (const line of $("commands").children) line.style.setProperty("--long", line.textContent.length);
$("copy").addEventListener("click", async () => {
  const done = await navigator.clipboard.writeText([...$("commands").children].map((line) => line.textContent).join("\n")).then(() => "Copied", () => "Select the text");
  $("copy").textContent = done;
  setTimeout(() => { $("copy").textContent = "Copy"; }, 1800);
});
// Sections wake up when they come into view, and their drawings rest when they leave.
if (!calm) {
  document.body.classList.add("lively");
  const watcher = new IntersectionObserver((all) => { for (const { target, isIntersecting } of all) { target.classList.toggle("near", isIntersecting); if (isIntersecting) target.classList.add("met"); } }, { threshold: 0.2 });
  for (const section of document.querySelectorAll(".wrap")) watcher.observe(section);
}
addEventListener("scroll", follow, { passive: true });
follow();
loadNumbers().catch(() => { for (const id of ["results", "cost", "limits"]) $(id).hidden = true; });
startScene().then(follow).catch((error) => { console.warn("3D is off:", error.message); document.body.classList.add("flat"); });
