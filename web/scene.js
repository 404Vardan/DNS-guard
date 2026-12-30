/* A model of one DNS lookup. DNSGuard is the gate of four brass rings, one ring for
   each signal, between the cache on the left and the server and attacker on the right.

   Every reply is a card with the address printed on it. makeShow() turns a list
   of packets into a timetable, and draw() shows any moment of it. The scroll
   story and the live events use the same two functions. Events are played in the
   order they happened, slowed down, but not to scale. */
import * as T from "./three.min.js";

const INK = "#1d120b", GREEN = "#1c8149", RED = "#c3302a", AMBER = "#e0a02a", PAPER = "#f6efe1", GROUND = 0x15100c;
const FONT = "Saira, 'Segoe UI', sans-serif";
const LAPTOP = [-6.3, 0, 1.3], BOX = [-3.3, 0, 1.55], SERVER = [6.3, 0, -1.5], ATTACKER = [6, 0, 2.2], BIN = [2.7, 0, 2.7];
// Where cards stop on their way.
const STOP = { laptop: [-6.3, 1.7, 1.7], desk: [-0.4, 2.05, 0], gate: [2.5, 2.05, 0.25], gate2: [2.9, 2.05, 1.5], server: [5.1, 2, -0.7],
  attacker: [5.3, 1.7, 2.2], box: [-3.3, 1.15, 1.55], bin: [2.7, 0.35, 2.7] };
const SIGNALS = [["wrong_guesses", "Wrong guesses"], ["new_network", "New network"], ["too_fast", "Too fast"], ["ttl_jump", "Stays too long"]];
// Direction to the camera, its distance, the point it looks at, and how far the model
// moves aside for the words.
const SHOTS = [
  { way: [-0.12, 0.44, 0.9], far: 28.5, to: [0, 1.1, 0.3], slide: 0.2 },
  { way: [-0.05, 0.36, 0.93], far: 27.5, to: [0, 1.2, 0.3], slide: 0.2 },
  { way: [0.16, 0.3, 0.94], far: 16.5, to: [3.0, 1.5, 0.6], slide: 0.2 },
  { way: [0.1, 0.27, 0.95], far: 12.4, to: [0.6, 1.75, 0.9], slide: 0.18 },
  { way: [0.12, 0.34, 0.93], far: 16.5, to: [2.8, 1.5, 0.3], slide: 0.2 },
  { way: [-0.14, 0.32, 0.93], far: 17, to: [-2.8, 1.3, 0.8], slide: 0.23 },
  { way: [0, 0.36, 0.93], far: 20.5, to: [0, 1.3, 0.3], slide: 0 },
];
// The scroll story is the lab's event "single", with the numbers it really gives.
const STORY = { site: "shop.test", source: "tcp", label: "REAL", ips: ["10.1.0.5"], score: 1.45, threshold: 0.6, level: "high",
  points: { wrong_guesses: 0, new_network: 0.95, too_fast: 0.5, ttl_jump: 0 },
  packets: [{ what: "udp query", verdict: "" }, { what: "udp reply", verdict: "ok", label: "FORGED", ips: ["10.66.0.9"] },
    { what: "tcp query", verdict: "" }, { what: "tcp reply", verdict: "ok", label: "REAL", ips: ["10.1.0.5"] }] };

const clamp = (x, low = 0, high = 1) => Math.min(high, Math.max(low, x));
const ease = (x) => { const k = clamp(x); return k * k * (3 - 2 * k); };
const mix = (a, b, k) => a + (b - a) * k;

/* The timetable. Times are milliseconds of the replay. */
function makeShow(side, site) {
  const cards = [], bursts = [], saves = [], fetched = [];
  const show = { side, site, cards, bursts, saves, fetched, weighAt: null, tcpAt: null, tcpEnd: null, twoReplies: null, marks: {} };
  const card = (kind, ips, moves) => { const one = { kind, ips, moves }; cards.push(one); return one; };
  const waiting = [];
  let now = 1000, saved = null, asked = false;
  card("question", null, [{ start: 150, end: 1000, path: ["laptop", "desk"] }]);
  const deliver = (kind, ips, start) => { card(kind, ips, [{ start, end: start + 800, path: ["desk", "laptop"] }]); fetched.push({ at: start + 800, kind, ips }); };
  if (side.source === "cache") { deliver("saved", side.ips, now + 150); now += 950; }
  for (const packet of side.packets) {
    const good = packet.verdict === "ok", kind = packet.label || "ANSWER";
    if (packet.what === "udp query") {
      card("question", null, [{ start: now, end: now + 900, path: ["desk", "server"] }]);
      show.marks.asked ??= now + 420;
      now += 750;
    } else if (packet.verdict === "wrong_guess") {
      if (bursts.length < 2) { bursts.push({ start: now, end: now + 1500, count: Math.min(60, Math.max(3, packet.count)) }); now += 1100; }
    } else if (packet.what === "udp reply" && good) {
      const from = kind === "FORGED" ? "attacker" : "server", second = asked;
      const one = card(kind, packet.ips, [{ start: now, end: now + 1000, path: [from, second ? "gate2" : "gate"] }]);
      if (!second) { show.marks.arrives = now + 820; show.weighAt = now + 1050; show.marks.weighed = show.weighAt + 1300; now = show.marks.weighed; }
      else { show.twoReplies = now + 1000; now += 1500; }
      if (!second && side.source === "udp") {
        one.moves.push({ start: now, end: now + 1100, path: ["gate", "desk", "box"] });
        saved = one;
        saves.push({ at: now + 1100, kind, ips: packet.ips });
        deliver(kind, packet.ips, now + 550);
        now += 1500;
      } else waiting.push(one);
      asked = true;
    } else if (packet.what === "tcp query") {
      show.tcpAt = now;
      show.marks.tcp = now + 1450;
      now += 750;
    } else if (packet.what === "tcp reply" && good) {
      const end = now + 1300, same = (one) => String(one.ips) === String(packet.ips);
      card(kind, packet.ips, [{ start: now, end, path: ["server", "gate", "desk", "box"] }]);
      for (const one of waiting) one.moves.push({ start: now, end: now + 650, path: [one.moves[0].path[1], ...(same(one) ? ["desk", "box"] : ["bin"])], drop: !same(one) });
      waiting.length = 0;
      if (saved && !same(saved)) saved.moves.push({ start: end - 500, end: end + 300, path: ["box", "bin"], drop: true });
      saves.push({ at: end, kind, ips: packet.ips });
      if (side.source === "tcp") deliver(kind, packet.ips, now + 850);
      show.marks.saved = end + 500;
      now = end + 700;
    }
  }
  show.tcpEnd = now;
  show.end = now + 700;
  return show;
}

export function createScene(canvas, { calm = false, lift = 0.19 } = {}) {
  const small = Math.min(innerWidth, innerHeight) < 600;
  const renderer = new T.WebGLRenderer({ canvas, antialias: true, powerPreference: "high-performance" });
  renderer.toneMapping = T.NeutralToneMapping;
  renderer.shadowMap.enabled = true;
  renderer.shadowMap.type = T.PCFShadowMap;
  const scene = new T.Scene();
  scene.background = new T.Color(GROUND);
  const studio = new T.PMREMGenerator(renderer);
  scene.environment = studio.fromScene(new T.RoomEnvironment(), 0.04).texture;
  scene.environmentIntensity = 0.32;
  const camera = new T.PerspectiveCamera(32, 1, 0.1, 140);
  const sun = new T.DirectionalLight(0xffe2b8, 2.7);
  sun.position.set(-4, 11, 7);
  sun.castShadow = true;
  sun.shadow.mapSize.set(small ? 1024 : 2048, small ? 1024 : 2048);
  Object.assign(sun.shadow.camera, { left: -11, right: 11, top: 9, bottom: -9, near: 1, far: 30 });
  sun.shadow.radius = 5;
  sun.shadow.normalBias = 0.03;
  scene.add(sun, new T.HemisphereLight(0xffe9cc, 0x2a1c12, 0.35));

  const rim = new T.DirectionalLight(0xffb668, 1.6);
  rim.position.set(6, 5, -9);
  scene.fog = new T.Fog(GROUND, 24, 46);
  scene.add(rim);

  const board = makeBoard(), laptop = makeLaptop(0xc9cdc8), attacker = makeLaptop(0x3a3d3b), server = makeServer();
  const desk = makeGate(), box = makeCardBox(), bin = makeBin(), pipe = makePipe(), burst = makeBurst();
  place(laptop.group, LAPTOP, 0.42); place(attacker.group, ATTACKER, -0.5); place(server, SERVER, -0.32);
  place(box.group, BOX, 0.12); place(bin, BIN, 0);
  const cards = Array.from({ length: 8 }, () => makeCard());
  scene.add(board, laptop.group, attacker.group, server, desk.group, box.group, bin, pipe, burst.mesh, ...cards.map((card) => card.mesh));

  let story = 0, shown = 0, width = 1, height = 1, ratio = 1, clock = 0, playing = null;
  const pointer = { x: 0, y: 0 }, eased = { x: 0, y: 0 }, slow = { count: 0, total: 0 };
  const from = new T.Vector3(), look = new T.Vector3(), point = new T.Vector3();
  const tale = makeShow(STORY, STORY.site), idle = { ...makeShow({ ...STORY, packets: [], source: "none" }, ""), idle: true };
  const beats = [0, tale.marks.asked, tale.marks.arrives, tale.marks.weighed, tale.marks.tcp, tale.marks.saved, tale.marks.saved];

  function resize() {
    width = canvas.clientWidth || innerWidth;
    height = canvas.clientHeight || innerHeight;
    ratio = Math.min(devicePixelRatio, ratio === 1 ? (small ? 1.5 : 2) : ratio);
    renderer.setPixelRatio(ratio);
    renderer.setSize(width, height, false);
  }

  function placeCamera(t) {
    const i = Math.min(Math.floor(t), SHOTS.length - 2), k = ease((t - i - 0.15) / 0.7), a = SHOTS[i], b = SHOTS[i + 1];
    look.set(...a.to.map((v, axis) => mix(v, b.to[axis], k)));
    const wide = width / height > 1.1, slide = mix(a.slide, b.slide, k), last = i === SHOTS.length - 2 ? k : 0;
    // A narrow window needs the camera further away to fit the same things.
    const far = mix(a.far, b.far, k) * clamp(1.72 / (width / height), 1, 2.2);
    point.set(...a.way.map((v, axis) => mix(v, b.way[axis], k))).setLength(far * (1 + last * lift * 0.9));
    camera.position.copy(look).add(point);
    scene.fog.near = point.length() - 3;
    scene.fog.far = point.length() + 19;
    camera.position.x += eased.x * 0.5;
    camera.position.y += eased.y * 0.3;
    camera.lookAt(look);
    camera.aspect = width / height;
    camera.setViewOffset(width, height, wide ? -slide * width : 0, height * (last * lift + (wide ? 0 : slide * 0.9)), width, height);
  }

  function draw(show, now) {
    const { side, site } = show;
    cards.forEach((card) => { card.mesh.visible = false; });
    let used = 0;
    for (const one of show.cards) {
      const move = one.moves.findLast((m) => now >= m.start);
      if (!move || used === cards.length) continue;
      const last = move === one.moves.at(-1), over = now >= move.end;
      if (last && over && move.path.at(-1) !== "bin" && !move.path.at(-1).startsWith("gate")) continue;  // it has arrived
      const card = cards[used++], k = clamp((now - move.start) / (move.end - move.start));
      card.write(one.kind, site, one.ips);
      along(move.path, move.drop ? k * k : ease(k), move.drop ? 0.25 : 0.55, card.mesh.position);
      card.mesh.quaternion.copy(camera.quaternion);
      const inBin = move.path.at(-1) === "bin" ? ease((k - 0.45) / 0.55) : 0;
      if (inBin) card.mesh.rotateX(-0.5 * inBin), card.mesh.rotateZ(0.35 * inBin);
      card.mesh.scale.setScalar(mix(0.45, 1, ease(k * 5 + (move === one.moves[0] ? 0 : 1))) * (1 - 0.25 * inBin));
      card.mesh.visible = true;
    }
    burst.draw(show.bursts, now);
    const weighed = show.weighAt === null ? 0 : (now - show.weighAt) / 260;
    desk.show(show, weighed, now);
    desk.turn(clock, calm ? 1 : show.weighAt === null ? 0 : ease((now - show.weighAt + 500) / 600) * (1 - ease((now - show.tcpEnd - 200) / 800)));
    pipe.grow(show.tcpAt === null ? 0 : ease((now - show.tcpAt) / 650) * (1 - ease((now - show.tcpEnd) / 700)));
    const save = show.saves.findLast((item) => now >= item.at), got = show.fetched.findLast((item) => now >= item.at);
    box.show(save, site);
    laptop.show(got ? got.kind : now > 100 && !show.idle ? "asking" : "", site, got?.ips);
    attacker.show("attacker", site, show.cards.find((one) => one.kind === "FORGED")?.ips);
  }

  function frame(dt) {
    const step = Math.min(dt, 0.05), follow = calm ? 1 : 1 - Math.exp(-step * 6);
    clock += step;
    shown += (story - shown) * follow;
    if (Math.abs(story - shown) < 0.0004) shown = story;
    eased.x += ((calm ? 0 : pointer.x) - eased.x) * follow * 0.4;
    eased.y += ((calm ? 0 : pointer.y) - eased.y) * follow * 0.4;
    placeCamera(shown);
    if (shown > 5.55) {
      if (playing) {
        playing.now += step * 1000;
        draw(playing.show, playing.now);
        if (!playing.told && playing.now > playing.show.end) { playing.told = true; playing.done?.(); }
      } else draw(idle, 0);
    } else {
      const i = Math.min(Math.floor(shown), 5);
      draw(tale, mix(beats[i], beats[i + 1], ease((shown - i - 0.12) / 0.76)));
    }
    renderer.render(scene, camera);
    easeOff(dt);
  }

  /* If a computer cannot keep up, draw fewer pixels instead of stuttering. */
  function easeOff(dt) {
    if (dt > 0.15 || document.hidden) return;
    slow.count += 1;
    slow.total += dt;
    if (slow.count < 50) return;
    if (slow.total / slow.count > 1 / 40 && ratio > 0.75) { ratio = Math.max(0.75, ratio * 0.8); renderer.setPixelRatio(ratio); renderer.setSize(width, height, false); }
    slow.count = slow.total = 0;
  }

  const TAGS = { user: [LAPTOP[0], 2.35, LAPTOP[2] - 0.7], cache: [BOX[0], 1.95, BOX[2]], gate: [0, 4.3, 0],
    server: [SERVER[0], 3.55, SERVER[2]], forger: [ATTACKER[0] + 0.2, 2.3, ATTACKER[2] - 0.7], bin: [BIN[0], -0.25, BIN[2] + 1] };
  function screenOf(name) {
    point.fromArray(TAGS[name]).project(camera);
    return { x: (point.x + 1) / 2 * width, y: (1 - point.y) / 2 * height, seen: point.z < 1 };
  }

  resize();
  return {
    frame, resize, screenOf,
    replay(side, site, done) { playing = { show: makeShow(side, site), now: 0, told: false, done }; },
    clear() { playing = null; },
    setStory(t, now = false) { story = clamp(t, 0, 6); if (now) shown = story; },
    setPointer(x, y) { pointer.x = x; pointer.y = y; },
    get chapter() { return shown; },
    get quality() { return ratio; },
  };
}

// ---------- small helpers ----------

function place(thing, [x, y, z], turn) { thing.position.set(x, y, z); thing.rotation.y = turn; }

function matte(color, roughness = 0.62, metalness = 0) { return new T.MeshStandardMaterial({ color, roughness, metalness }); }

function solid(w, h, d, material, [x, y, z], radius = 0.05) {
  const mesh = new T.Mesh(new T.RoundedBoxGeometry(w, h, d, 3, Math.min(radius, w / 2.1, h / 2.1, d / 2.1)), material);
  mesh.position.set(x, y, z);
  mesh.castShadow = mesh.receiveShadow = true;
  return mesh;
}

/* A flat picture drawn with ordinary 2D canvas calls. It is only redrawn when its key changes. */
function picture(w, h) {
  const canvas = Object.assign(document.createElement("canvas"), { width: w, height: h }), pen = canvas.getContext("2d");
  const map = new T.CanvasTexture(canvas);
  map.colorSpace = T.SRGBColorSpace;
  map.anisotropy = 8;
  let last = null, painter = null;
  const paint = () => { pen.clearRect(0, 0, w, h); painter(pen, w, h); map.needsUpdate = true; };
  document.fonts?.load(`600 40px Saira`).then(() => painter && paint());
  return { map, draw(key, work) { if (key === last) return; last = key; painter = work; paint(); } };
}

function write(pen, words, x, y, size, color = INK, weight = 600, widest = Infinity, align = "left") {
  pen.fillStyle = color;
  pen.textAlign = align;
  do pen.font = `${weight} ${size}px ${FONT}`; while (pen.measureText(words).width > widest && (size -= 2) > 12);
  pen.fillText(words, x, y);
}

/* A point on the way through some stops, lifted a little between them. */
const paths = new Map();
function along(stops, k, lift, out) {
  const key = stops.join();
  if (!paths.has(key)) {
    const points = stops.map((name) => new T.Vector3(...STOP[name]));
    if (points.length === 2) points.splice(1, 0, points[0].clone().lerp(points[1], 0.5).setY(Math.max(points[0].y, points[1].y) + lift));
    paths.set(key, new T.CatmullRomCurve3(points, false, "centripetal"));
  }
  return paths.get(key).getPoint(k, out);
}

// ---------- the things in the model ----------

function makeBoard() {
  const group = new T.Group(), floor = new T.Mesh(new T.PlaneGeometry(200, 200), matte(0x1b140f, 0.95));
  floor.rotation.x = -Math.PI / 2;
  floor.position.y = -0.4;
  floor.receiveShadow = true;
  const top = picture(2048, 1024);
  top.draw("board", (pen, w, h) => {
    const X = (x) => (x + 8.6) / 17.2 * w, Y = (z) => (z + 4.3) / 8.6 * h;
    pen.fillStyle = "#4a3222"; pen.fillRect(0, 0, w, h);
    for (let i = 0; i < 900; i++) {  // wood grain
      const y = Math.random() * h, x = Math.random() * w, long = 200 + Math.random() * 700;
      pen.fillStyle = Math.random() < 0.5 ? "rgba(20,10,4,.10)" : "rgba(255,200,140,.045)";
      pen.fillRect(x - long / 2, y, long, 1 + Math.random() * 3);
    }
    pen.lineWidth = 9; pen.lineCap = "round"; pen.strokeStyle = "#b98a4e"; pen.setLineDash([2, 24]);
    const lane = (points) => { pen.beginPath(); points.forEach(([x, z], i) => (i ? pen.lineTo(X(x), Y(z)) : pen.moveTo(X(x), Y(z)))); pen.stroke(); };
    lane([[-5, 0.9], [-1.2, 0.1]]); lane([[1.2, 0], [5.2, -1]]); lane([[1.2, 0.3], [4.6, 1.8]]);
  });
  const slab = solid(17.2, 0.4, 8.6, matte(0x3a261a, 0.6), [0, -0.2, 0], 0.16);
  const print = new T.Mesh(new T.PlaneGeometry(16.9, 8.3), new T.MeshStandardMaterial({ map: top.map, roughness: 0.55 }));
  print.rotation.x = -Math.PI / 2;
  print.position.y = 0.004;
  print.receiveShadow = true;
  group.add(floor, slab, print);
  return group;
}

function makeLaptop(color) {
  const group = new T.Group(), shell = matte(color, 0.4, 0.45), screen = picture(1024, 640);
  const base = solid(2.5, 0.13, 1.65, shell, [0, 0.07, 0.15], 0.06);
  const keys = new T.InstancedMesh(new T.BoxGeometry(0.155, 0.03, 0.13), matte(0x232826, 0.7), 48), spot = new T.Object3D();
  for (let i = 0; i < 48; i++) { spot.position.set((i % 12 - 5.5) * 0.185, 0.145, -0.38 + Math.floor(i / 12) * 0.165); spot.updateMatrix(); keys.setMatrixAt(i, spot.matrix); }
  const pad = solid(0.8, 0.012, 0.42, matte(color, 0.3, 0.5), [0, 0.138, 0.65], 0.005);
  const lid = new T.Group(), glass = new T.Mesh(new T.PlaneGeometry(2.32, 1.45), new T.MeshBasicMaterial({ map: screen.map, toneMapped: false }));
  glass.position.set(0, 0.83, 0.042);
  lid.add(solid(2.5, 1.62, 0.07, shell, [0, 0.82, 0], 0.05), glass);
  lid.position.set(0, 0.12, -0.68);
  lid.rotation.x = -0.24;
  group.add(base, keys, pad, lid);
  return { group, show(state, site, ips) {
    screen.draw([state, site, ips].join(), (pen, w, h) => {
      if (state === "attacker") {
        pen.fillStyle = "#1c1210"; pen.fillRect(0, 0, w, h);
        write(pen, "Fake reply", 60, 130, 64, "#f3f5ef", 600);
        write(pen, site || "waiting for a question", 60, 270, 74, "#cfd5cc", 500, w - 120);
        if (site && ips) { write(pen, "is at", 60, 365, 54, "#9ba59a", 500); write(pen, ips[0], 60, 480, 100, "#ff857c", 700, w - 120); }
        return;
      }
      const bad = state === "FORGED", done = state && state !== "asking";
      pen.fillStyle = PAPER; pen.fillRect(0, 0, w, h);
      pen.fillStyle = "#dccfb8"; pen.fillRect(0, 0, w, 120);
      pen.fillStyle = "#ffffff"; pen.beginPath(); pen.roundRect(40, 26, w - 80, 68, 34); pen.fill();
      write(pen, site || "", 80, 76, 46, INK, 500, w - 170);
      if (!state) return;
      if (!done) return write(pen, "Where is this site?", w / 2, 380, 78, "#6b5743", 500, w - 100, "center");
      write(pen, bad ? "Sent to the attacker" : ips?.length ? "Address received" : "No address", w / 2, 300, 82, bad ? RED : GREEN, 700, w - 100, "center");
      write(pen, ips?.[0] ?? "", w / 2, 430, 88, INK, 600, w - 100, "center");
    });
  } };
}

function makeServer() {
  const group = new T.Group(), dark = matte(0x4a4440, 0.45, 0.5), face = matte(0x6a625b, 0.5, 0.45);
  group.add(solid(1.7, 3.2, 1.5, dark, [0, 1.6, 0], 0.07));
  const lights = new T.InstancedMesh(new T.CylinderGeometry(0.032, 0.032, 0.02, 12), new T.MeshBasicMaterial({ color: 0x46c47c }), 14), spot = new T.Object3D();
  const slots = new T.InstancedMesh(new T.BoxGeometry(0.05, 0.2, 0.02), matte(0x1c201e, 0.9), 70);
  spot.rotation.x = Math.PI / 2;
  for (let row = 0; row < 7; row++) {
    const y = 0.42 + row * 0.4;
    group.add(solid(1.46, 0.33, 0.06, face, [0, y, 0.76], 0.02));
    for (let i = 0; i < 2; i++) { spot.position.set(0.48 + i * 0.13, y, 0.795); spot.updateMatrix(); lights.setMatrixAt(row * 2 + i, spot.matrix); }
  }
  spot.rotation.x = 0;
  for (let i = 0; i < 70; i++) { spot.position.set(-0.62 + (i % 10) * 0.095, 0.42 + Math.floor(i / 10) * 0.4, 0.785); spot.updateMatrix(); slots.setMatrixAt(i, spot.matrix); }
  group.add(lights, slots);
  return group;
}

/* DNSGuard: four brass rings, one for each signal. They swing freely, line up to
   check a reply, and show red or green. The panel in front shows the score. */
function makeGate() {
  const group = new T.Group(), rings = new T.Group(), dark = matte(0x241b15, 0.55, 0.3), screen = picture(1024, 600);
  const brass = new T.MeshStandardMaterial({ color: 0xc9973f, roughness: 0.27, metalness: 1, envMapIntensity: 2.4 });
  const all = [1.86, 1.62, 1.38, 1.14].map((radius, i) => {
    const ring = new T.Group(), body = new T.Mesh(new T.TorusGeometry(radius, 0.085, 20, 120), brass);
    const lamp = new T.MeshStandardMaterial({ color: 0x3a2a18, roughness: 0.5 });
    for (const side of [-1, 1]) { const line = new T.Mesh(new T.TorusGeometry(radius, 0.03, 10, 120), lamp); line.position.z = side * 0.07; ring.add(line); }
    for (let n = 0; n < 4; n++) { const clip = solid(0.2, 0.24, 0.27, brass, [0, 0, 0], 0.03); clip.position.set(Math.cos(n * Math.PI / 2) * radius, Math.sin(n * Math.PI / 2) * radius, 0); clip.rotation.z = n * Math.PI / 2; ring.add(clip); }
    body.castShadow = body.receiveShadow = true;
    ring.add(body);
    rings.add(ring);
    return { ring, lamp, i };
  });
  rings.position.y = 2.12;
  rings.rotation.y = 0.95;  // turned a little, so that you can see through it
  const foot = new T.Mesh(new T.CylinderGeometry(0.75, 0.95, 0.2, 48), dark);
  foot.position.y = 0.1;
  foot.castShadow = foot.receiveShadow = true;
  const stand = new T.Group(), glass = new T.Mesh(new T.PlaneGeometry(2.72, 1.59), new T.MeshBasicMaterial({ map: screen.map, toneMapped: false }));
  glass.position.z = 0.066;
  stand.add(solid(2.9, 1.77, 0.12, dark, [0, 0, 0], 0.06), glass);
  stand.position.set(-0.35, 0.86, 2.75);
  stand.rotation.x = -0.62;
  group.add(rings, foot, stand, solid(0.5, 0.5, 0.4, dark, [-0.35, 0.25, 2.45], 0.05));
  const lit = { off: [0x3a2a18, 0], good: [0x2fb36e, 0.75], bad: [0xff3b30, 1.5] };
  return { group,
    turn(clock, lock) {
      for (const { ring, i } of all) {
        const free = 1 - lock;
        ring.rotation.x = free * Math.sin(clock * (0.45 - i * 0.05) + i * 1.3) * 0.75;
        ring.rotation.y = free * Math.cos(clock * (0.38 + i * 0.06) + i * 2.1) * 0.75;
      }
    },
    show({ side, saves, twoReplies, tcpAt, idle }, weighed, now) {
      const rows = clamp(Math.floor(weighed), 0, 5), scored = side.score !== null && side.score !== undefined;
      const late = twoReplies !== null && now >= twoReplies, asking = tcpAt !== null && now >= tcpAt;
      const checked = asking && saves.some((save) => save.at > tcpAt && now >= save.at);
      all.forEach(({ lamp, i }) => {
        const [color, power] = rows > i && !idle && scored ? (side.points?.[SIGNALS[i][0]] > 0 ? lit.bad : lit.good) : lit.off;
        lamp.color.set(color); lamp.emissive.set(color); lamp.emissiveIntensity = power;
      });
      screen.draw([rows, late, asking, checked, idle, JSON.stringify(side.points), side.score, side.source].join(), (pen, w, h) => {
        pen.fillStyle = PAPER; pen.fillRect(0, 0, w, h);
        SIGNALS.forEach(([name, words], i) => {
          const y = 86 + i * 84, value = side.points?.[name] ?? 0, seen = rows > i && !idle, on = seen && value > 0;
          pen.fillStyle = on ? RED : seen ? GREEN : "#cbbda4"; pen.beginPath(); pen.arc(58, y - 18, 19, 0, 7); pen.fill();
          write(pen, words, 98, y, 52, on ? RED : INK, on ? 700 : 500, 390);
          if (seen && scored) write(pen, value.toFixed(2), 630, y, 52, on ? RED : INK, on ? 700 : 500, 200, "right");
        });
        pen.fillStyle = "#dccfb8"; pen.fillRect(664, 40, 4, 330);
        const total = rows > 4 && !idle && scored, high = total && side.score >= side.threshold - 1e-9;
        write(pen, "Score", 845, 110, 50, "#6b5743", 500, 300, "center");
        write(pen, total ? side.score.toFixed(2) : "–", 845, 250, 146, high ? RED : INK, 700, 320, "center");
        write(pen, `limit ${side.threshold ?? 0.6}`, 845, 330, 48, "#6b5743", 500, 300, "center");
        const verdict = idle ? "Ready" : side.source === "cache" ? "Already saved" : checked ? "Checked and saved" : late ? "Two different replies" : asking ? (scored && !high ? "Checking over TCP" : "Asking again over TCP")
          : total ? (high ? "Suspicious" : side.level === "normal" ? "Looks normal" : "Not sure yet") : rows ? "Checking the reply" : "Waiting for a reply";
        pen.fillStyle = checked ? GREEN : high || late ? RED : total ? GREEN : INK; pen.fillRect(0, 430, w, h - 430);
        write(pen, verdict, w / 2, 540, 82, "#ffffff", 700, w - 80, "center");
      });
    } };
}

/* The cache, as a box of address cards. */
function makeCardBox() {
  const group = new T.Group(), wood = matte(0x9a6a3a, 0.6), older = matte(0xe9dec8, 0.85), front = picture(512, 160), face = picture(512, 320);
  front.draw("front", (pen, w, h) => { pen.fillStyle = PAPER; pen.fillRect(0, 0, w, h); write(pen, "Saved addresses", w / 2, 102, 58, INK, 600, w - 30, "center"); });
  group.add(solid(1.7, 0.08, 1.2, wood, [0, 0.05, 0], 0.03), solid(1.7, 0.62, 0.08, wood, [0, 0.33, 0.58], 0.03), solid(1.7, 0.62, 0.08, wood, [0, 0.33, -0.58], 0.03),
    solid(0.08, 0.62, 1.2, wood, [-0.82, 0.33, 0], 0.03), solid(0.08, 0.62, 1.2, wood, [0.82, 0.33, 0], 0.03));
  for (let i = 0; i < 9; i++) { const card = solid(1.42, 0.78, 0.018, older, [0, 0.47 + (i % 3) * 0.015, -0.5 + i * 0.065], 0.008); card.rotation.x = -0.12; group.add(card); }
  const sign = new T.Mesh(new T.PlaneGeometry(1.28, 0.4), new T.MeshStandardMaterial({ map: front.map, roughness: 0.9 }));
  sign.position.set(0, 0.33, 0.623);
  const top = new T.Mesh(new T.BoxGeometry(1.45, 0.92, 0.03), [older, older, older, older, new T.MeshBasicMaterial({ map: face.map, toneMapped: false }), older]);
  top.position.set(0, 0.98, 0.26);
  top.rotation.x = -0.16;
  top.castShadow = true;
  group.add(sign, top);
  return { group, show(save, site) {
    top.visible = Boolean(save?.ips?.length);
    if (top.visible) face.draw([save.kind, site, save.ips].join(), (pen, w, h) => paintCard(pen, w, h, save.kind, site, save.ips));
  } };
}

function makeBin() {
  const group = new T.Group(), side = matte(0x8d2a25, 0.6);
  group.add(solid(1.7, 0.06, 1.2, side, [0, 0.03, 0], 0.02), solid(1.7, 0.36, 0.06, side, [0, 0.18, 0.58], 0.02), solid(1.7, 0.36, 0.06, side, [0, 0.18, -0.58], 0.02),
    solid(0.06, 0.36, 1.2, side, [-0.82, 0.18, 0], 0.02), solid(0.06, 0.36, 1.2, side, [0.82, 0.18, 0], 0.02));
  return group;
}

function paintCard(pen, w, h, kind, site, ips) {
  const [title, tone] = { question: ["Question", AMBER], FORGED: ["Fake reply", RED], REAL: ["Real reply", GREEN], ANSWER: ["Reply", AMBER], TCP: ["Reply over TCP", GREEN], saved: ["Saved address", GREEN] }[kind];
  pen.fillStyle = PAPER; pen.fillRect(0, 0, w, h);
  pen.fillStyle = tone; pen.fillRect(0, 0, w, 78);
  write(pen, title, 26, 56, 48, kind === "question" || kind === "ANSWER" ? INK : "#ffffff", 700, w - 50);
  write(pen, site, 26, 150, 48, "#5e4a37", 500, w - 50);
  write(pen, ips?.length ? ips[0] : kind === "question" ? "is where?" : "does not exist", 26, 245, 68, INK, 700, w - 50);
}

function makeCard() {
  const face = picture(512, 300), edge = matte(0xe9dec8, 0.85), front = new T.MeshBasicMaterial({ map: face.map, toneMapped: false });
  const mesh = new T.Mesh(new T.BoxGeometry(1.5, 0.88, 0.035), [edge, edge, edge, edge, front, edge]);
  mesh.castShadow = true;
  return { mesh, write(kind, site, ips) { face.draw([kind, site, ips].join(), (pen, w, h) => paintCard(pen, w, h, kind, site, ips)); } };
}

/* TCP as a covered way between DNSGuard and the server. */
function makePipe() {
  const curve = new T.CatmullRomCurve3([[1.0, 2.05, 0], [3.2, 2.1, -0.45], [5.5, 2.0, -1.05]].map((p) => new T.Vector3(...p)));
  const geometry = new T.TubeGeometry(curve, 60, 0.2, 18, false), material = new T.MeshStandardMaterial({ color: 0x2a9159, roughness: 0.35, transparent: true, opacity: 0.72 });
  const mesh = new T.Mesh(geometry, material);
  mesh.castShadow = true;
  mesh.grow = (k) => { mesh.visible = k > 0.01; geometry.setDrawRange(0, Math.floor(60 * k) * 18 * 6); };
  return mesh;
}

/* Wrong guesses: small blank cards that reach the desk and drop into the tray. */
function makeBurst() {
  const mesh = new T.InstancedMesh(new T.BoxGeometry(0.42, 0.26, 0.02), matte(0xe9b7b1, 0.8), 60), spot = new T.Object3D(), at = new T.Vector3();
  mesh.castShadow = true;
  mesh.frustumCulled = false;
  return { mesh, draw(bursts, now) {
    const burst = bursts.findLast((one) => now >= one.start && now < one.end + 500);
    mesh.visible = Boolean(burst);
    if (!burst) return;
    for (let i = 0; i < 60; i++) {
      const wait = (i / burst.count) * (burst.end - burst.start - 500), k = (now - burst.start - wait) / 1000, a = Math.sin(i * 12.9) , b = Math.sin(i * 78.2);
      spot.scale.setScalar(i < burst.count && k > 0 && k < 1 ? 1 : 0.0001);
      along(k < 0.6 ? ["attacker", "gate"] : ["gate", "bin"], clamp(k < 0.6 ? k / 0.6 : (k - 0.6) / 0.4), 0.5, at);
      spot.position.set(at.x + a * 0.35, at.y + b * 0.3, at.z + a * b * 0.4);
      spot.rotation.set(k * 3 * a, k * 2 * b, a);
      spot.updateMatrix();
      mesh.setMatrixAt(i, spot.matrix);
    }
    mesh.instanceMatrix.needsUpdate = true;
  } };
}
