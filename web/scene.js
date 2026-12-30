/* The 3D scene: threads that run through a cube of four layers into the cache.

   setStory(t) draws the scroll story. t runs from 0 to 6, one step per chapter,
   and the same t always gives the same picture, forwards or backwards.
   replay(side) plays one event with real packets, slowed down. */
import * as T from "./three.min.js";

export const COLOURS = { thread: 0xdfe5dd, hot: 0xffffff, real: 0x2fe08d, forged: 0xff2f3c, sky: 0x0b0d0c };
const SLOW = 12;                       // the lab's milliseconds are stretched this much
const GATE = 2.4;                      // the gate stands here, facing the server
const CACHE = new T.Vector3(-3.4, 0, 0);
const HELD = new T.Vector3(5.3, 0, 0); // a reply waits here while it is weighed
const SERVER = new T.Vector3(11.2, 1.7, -3.4);
const FORGER = new T.Vector3(9.2, -0.7, 3.2);

// One camera place per chapter: position, what it looks at, and how far the
// picture slides sideways so the words never sit on top of the subject.
const SHOTS = [
  { at: [8.2, 3.6, 9.6], to: [1.5, 0.1, 0], slide: 0.27 },
  { at: [2.2, 4.2, 17.5], to: [3.2, 0.3, 0], slide: 0.27, far: 1.5 },
  { at: [9.6, 4.6, 14.6], to: [4.7, 0.2, 0.6], slide: 0.27, far: 1.5 },
  { at: [8.2, 3.6, 10.4], to: [2.9, 0, 0.1], slide: 0.275 },
  { at: [4.6, 5.2, 17.0], to: [3.8, 0.4, 0], slide: 0.275, far: 1.5 },
  { at: [2.6, 3.0, 11.0], to: [-0.8, 0, 0], slide: 0.24 },
  { at: [5.6, 5.0, 19.0], to: [4.3, -2.0, 0], slide: 0, far: 2.6 },
];

const clamp = (x, low = 0, high = 1) => Math.min(high, Math.max(low, x));
const ramp = (x, from, to) => { const k = clamp((x - from) / (to - from)); return k * k * (3 - 2 * k); };
const colour = (hex, strength = 1) => new T.Color(hex).multiplyScalar(strength);

export function createScene(canvas, { calm = false } = {}) {
  const small = Math.min(innerWidth, innerHeight) < 600;
  const renderer = new T.WebGLRenderer({ canvas, antialias: false, powerPreference: "high-performance" });
  renderer.toneMapping = T.NeutralToneMapping;  // keeps red red, where ACES turns it pink
  const scene = new T.Scene();
  scene.background = colour(COLOURS.sky);
  scene.fog = new T.FogExp2(COLOURS.sky, 0.032);
  scene.environment = studioLight(renderer);
  scene.environmentIntensity = 1.15;
  const camera = new T.PerspectiveCamera(38, 1, 0.1, 90);

  const key = new T.DirectionalLight(0xffffff, 2.4);
  key.position.set(4, 9, 6);
  const cacheLight = new T.PointLight(COLOURS.thread, 9, 14);
  cacheLight.position.copy(CACHE);
  const dangerLight = new T.PointLight(COLOURS.forged, 0, 10);
  const rim = new T.DirectionalLight(0xffffff, 3);  // from behind, to draw the edges
  rim.position.set(-3, 5, -8);
  scene.add(key, rim, cacheLight, dangerLight);

  const storm = makeThreads(small ? 170 : 380);
  const floor = makeFloor();
  const gate = makeCube();
  const cache = makeCache();
  const server = makeServer();
  const forger = makeForger();
  const bridge = makeBridge();
  const shards = makeShards(small ? 90 : 220);
  const guesses = makeGuesses(100);
  const packets = Array.from({ length: 6 }, makePacket);
  // Opening scene only: forged replies that smash against the cube.
  const volley = [[13, 3.6, 1], [12, -1.6, 2.6], [13.4, 4, -4.4], [12.6, 0.2, 4]].map((from, i) => ({
    packet: makePacket(), shards: makeShards(70), start: -9, hit: true,
    from: new T.Vector3(...from), to: new T.Vector3(GATE + 1.45, [0.9, -0.8, 1, -0.2][i], [-0.7, 0.6, 0.9, -1][i]) }));
  let nextShot = 2.4, turn = 0;
  scene.add(storm, floor, gate.group, cache.group, server, forger, bridge, shards.mesh, guesses.mesh,
            ...packets.map((packet) => packet.group), ...volley.flatMap(({ packet, shards: bits }) => [packet.group, bits.mesh]));

  // ---------- after the picture is drawn: glow, then lens ----------
  const target = new T.WebGLRenderTarget(1, 1, { type: T.HalfFloatType, samples: small ? 0 : 2 });
  const composer = new T.EffectComposer(renderer, target);
  const bloom = new T.UnrealBloomPass(new T.Vector2(1, 1), 0.26, 0.5, 1.0);
  const fullSize = bloom.setSize.bind(bloom);
  bloom.setSize = (w, h) => fullSize(w / 2, h / 2);  // glow is soft, so half the pixels are enough
  const lens = new T.ShaderPass({
    uniforms: { tDiffuse: { value: null }, time: { value: 0 }, hit: { value: 0 } },
    vertexShader: "varying vec2 v; void main(){ v = uv; gl_Position = vec4(position.xy, 0., 1.); }",
    fragmentShader: `uniform sampler2D tDiffuse; uniform float time, hit; varying vec2 v;
      void main(){ vec2 d = v - .5; float r = dot(d, d); vec2 s = d * r * (.012 + hit * .05);
        vec3 c = vec3(texture2D(tDiffuse, v + s).r, texture2D(tDiffuse, v).g, texture2D(tDiffuse, v - s).b);
        c *= 1. - r * .75;
        c += (fract(sin(dot(v * 917. + time, vec2(12.9898, 78.233))) * 43758.5453) - .5) * .022;
        gl_FragColor = vec4(c, 1.); }`,
  });
  composer.addPass(new T.RenderPass(scene, camera));
  composer.addPass(bloom);
  composer.addPass(new T.OutputPass());
  composer.addPass(lens);

  // ---------- state ----------
  let score = "";  // the words under the cube
  let story = 0, shown = 0, pointer = { x: 0, y: 0 }, eased = { x: 0, y: 0 };
  let width = 1, height = 1, ratio = 1, show = null, clock = 0, shake = 0, rush = 0, stream = 0;
  const slowFrames = { count: 0, total: 0 };
  const from = new T.Vector3(), to = new T.Vector3(), look = new T.Vector3(), point = new T.Vector3();
  const cacheColour = colour(COLOURS.thread), wanted = new T.Color();

  function resize() {
    width = canvas.clientWidth || innerWidth;
    height = canvas.clientHeight || innerHeight;
    ratio = ratio === 1 ? Math.min(devicePixelRatio, small ? 1.5 : 1.75) : Math.min(ratio, devicePixelRatio);
    renderer.setPixelRatio(ratio);
    renderer.setSize(width, height, false);
    composer.setPixelRatio(ratio);
    composer.setSize(width, height);
    storm.material.uniforms.screen.value.set(width * ratio, height * ratio);
  }

  function placeCamera(t) {
    const i = Math.min(Math.floor(t), SHOTS.length - 2);
    const k = ramp(t - i, 0.22, 0.86);  // rest at each chapter, then travel
    const a = SHOTS[i], b = SHOTS[i + 1];
    camera.position.lerpVectors(from.fromArray(a.at), to.fromArray(b.at), k);
    look.lerpVectors(from.fromArray(a.to), to.fromArray(b.to), k);
    const portrait = clamp(1.25 - width / height, 0, 0.8);
    point.copy(camera.position).sub(look).multiplyScalar(1 + portrait * ((a.far || 1.25) * (1 - k) + (b.far || 1.25) * k));
    if (!calm) point.multiplyScalar(1 + (1 - ramp(clock, 0, 2.4)) * 0.55);  // glide in on arrival
    camera.position.copy(look).add(point);
    camera.position.x += eased.x * 1.1;
    camera.position.y += eased.y * 0.8;
    camera.lookAt(look);
    if (shake > 0.001) camera.position.y += Math.sin(clock * 70) * shake * 0.09;
    const slide = a.slide + (b.slide - a.slide) * k;
    const wide = width / height > 1.1;
    storm.material.uniforms.words.value = wide ? clamp(slide * 6) : 0;
    camera.aspect = width / height;
    camera.setViewOffset(width, height, wide ? -slide * width : 0, wide ? 0 : height * (slide ? 0.17 : 0.1), width, height);
  }

  /* Everything in chapters 0 to 5 comes from t alone. */
  function drawStory(t) {
    hidePackets();
    const weighed = ramp(t, 2.72, 3.35), burst = clamp((t - 4.72) / 0.75);
    storm.material.uniforms.strength.value = 0.18 + 0.82 * (1 - ramp(t, 0.35, 0.9)) + 0.5 * ramp(t, 5.1, 5.6);

    if (t > 0.72 && t < 1.9) fly(packets[0], CACHE, SERVER, ramp(t, 0.78, 1.85), COLOURS.thread, 1.4), packets[0].words = "shop.test?";
    if (t > 1.62 && burst === 0) {
      const k = ramp(t, 1.66, 2.45);
      fly(packets[1], FORGER, HELD, k, COLOURS.forged, 1.6);
      packets[1].words = "10.66.0.9";
    }
    [0, 1, 2, 3].forEach((i) => gate.light(i, ramp(t, 2.72 + i * 0.16, 2.86 + i * 0.16) * (1 - ramp(t, 4.9, 5.3)), i === 1 || i === 2 ? COLOURS.forged : COLOURS.real));
    gate.lock = weighed * (1 - ramp(t, 5.0, 5.4));
    const joined = ramp(t, 3.6, 4.1) * (1 - ramp(t, 5.1, 5.5));
    bridge.material.uniforms.grow.value = joined;
    if (t > 4.1 && t < 5.05) fly(packets[2], SERVER, CACHE, ramp(t, 4.12, 5.0), COLOURS.real, 1.6, bridge.curve);
    if (t > 4.1 && t < 5.05) packets[2].words = "10.1.0.5";
    if (t > 2.72 && t < 4.72) score = t > 2.95 ? "Score 1.45, limit 0.6" : "Checking the reply";
    shards.draw(HELD, burst);
    dangerLight.position.copy(HELD);
    dangerLight.intensity = 9 * ramp(t, 2.2, 2.5) * (1 - burst);
    guesses.mesh.visible = false;
    wanted.set(t > 4.95 ? COLOURS.real : COLOURS.thread);
    forger.scale.setScalar(0.001 + ramp(t, 1.15, 1.75) * (1 - 0.6 * burst));
  }

  /* The last chapter belongs to the visitor: play what the lab really did. */
  function drawReplay(dt) {
    hidePackets();
    storm.material.uniforms.strength.value = 0.3;
    forger.scale.setScalar(1);
    gate.lock = 0;
    bridge.material.uniforms.grow.value = 0;
    shards.mesh.visible = guesses.mesh.visible = false;
    dangerLight.intensity = 0;
    if (!show) { wanted.set(COLOURS.thread); [0, 1, 2, 3].forEach((i) => gate.light(i, 0, COLOURS.hot)); return; }
    const before = show.now;
    show.now += dt * 1000;
    const now = show.now;
    let free = 0;
    for (const flight of show.flights) {
      const k = (now - flight.start) / flight.length;
      if (flight.kind === "guesses") { guesses.draw(k); continue; }
      if (k >= 0 && (k < 1 || (flight.waitUntil && now < flight.waitUntil))) {
        const packet = packets[free++ % packets.length];
        fly(packet, flight.from, flight.to, clamp(k), flight.colour, 1.5, flight.curve);
        packet.words = flight.words || "";
      }
      if (before < flight.start + flight.length && now >= flight.start + flight.length && flight.enters) {
        show.cache = flight.colour; ripple(CACHE, flight.colour); shake = flight.colour === COLOURS.forged ? 1 : 0.35;
      }
    }
    if (show.weighAt !== null) {
      const lit = ramp(now, show.weighAt, show.weighAt + 260) * (1 - ramp(now, show.end, show.end + 900));
      show.signals.forEach((on, i) => gate.light(i, lit, on ? COLOURS.forged : COLOURS.real));
      gate.lock = lit;
    }
    if (show.tcpAt !== null)
      bridge.material.uniforms.grow.value = ramp(now, show.tcpAt - 350, show.tcpAt) * (1 - ramp(now, show.end + 500, show.end + 1200));
    if (show.breakAt !== null) {
      if (before < show.breakAt && now >= show.breakAt) { ripple(HELD, COLOURS.forged); shake = 0.6; }
      shards.draw(HELD, clamp((now - show.breakAt) / 1300));
    }
    wanted.set(show.cache);
    if (!show.told && now > show.end) { show.told = true; show.done(); }
  }

  function fire() {
    if (calm) return;
    const shot = volley[turn++ % volley.length];
    shot.start = clock;
    shot.hit = false;
    nextShot = clock + 1.7 + Math.random() * 1.6;
  }

  function drawVolley(open) {
    if (open && clock > nextShot) fire();
    for (const shot of volley) {
      const age = clock - shot.start, flying = age < 0.85;
      shot.packet.group.visible = shot.shards.mesh.visible = false;
      if (!open) { shot.start = -9; continue; }
      if (flying) fly(shot.packet, shot.from, shot.to, (age / 0.85) ** 1.5, COLOURS.forged, 1.25);
      else {
        if (!shot.hit) { shot.hit = true; gate.kick = 1; shake = 0.45; ripple(shot.to, COLOURS.forged); }
        shot.shards.draw(shot.to, clamp((age - 0.85) / 1.2));
      }
    }
  }

  function hidePackets() { for (const packet of packets) { packet.group.visible = false; packet.words = ""; } score = ""; }

  function fly(packet, a, b, k, hex, size, curve) {
    const path = curve || arc(a, b);
    path.getPoint(k, packet.group.position);
    path.getPoint(clamp(k + 0.012), point);
    if (k < 0.985) packet.group.lookAt(point);
    packet.group.visible = true;
    packet.group.scale.setScalar(size);
    packet.paint(hex, Math.sin(Math.PI * clamp(k)));
    packet.body.rotation.z = clock * (calm ? 0 : 1.4);
  }

  const arcs = new Map();
  function arc(a, b) {
    const name = a.toArray().join() + b.toArray().join();
    if (!arcs.has(name)) {
      const middle = a.clone().lerp(b, 0.5);
      middle.y += a.distanceTo(b) * 0.16;
      arcs.set(name, new T.QuadraticBezierCurve3(a, middle, b));
    }
    return arcs.get(name);
  }

  function ripple(place, hex) {
    floor.material.uniforms.centre.value.set(place.x, place.z);
    floor.material.uniforms.tint.value.set(hex);
    floor.material.uniforms.age.value = 0;
  }

  function frame(dt) {
    const step = Math.min(dt, 0.05);
    clock += calm ? 0 : step;
    const follow = calm ? 1 : 1 - Math.exp(-step * 5.5);
    const was = shown;
    shown += (story - shown) * follow;
    // Scroll fast and the stream of replies rushes with you.
    const speed = step ? Math.min(Math.abs(shown - was) / step, 3) : 0;
    rush += ((calm ? 0 : speed) - rush) * (1 - Math.exp(-step * 6));
    stream += calm ? 0 : step * (1 + rush * 7);
    gate.built = Math.min(1, clock / 1.9);
    if (Math.abs(story - shown) < 0.0004) shown = story;
    eased.x += ((calm ? 0 : pointer.x) - eased.x) * follow * 0.5;
    eased.y += ((calm ? 0 : pointer.y) - eased.y) * follow * 0.5;
    shake *= calm ? 0 : Math.exp(-step * 5);

    shown > 5.55 ? drawReplay(step) : drawStory(shown);
    drawVolley(shown < 0.45 && clock > 1.9);
    placeCamera(shown);
    cacheColour.lerp(wanted, calm ? 1 : 1 - Math.exp(-step * 7));
    cacheLight.color.copy(cacheColour);
    cache.update(clock, cacheColour);
    gate.update(step, calm, clock);
    storm.material.uniforms.time.value = stream;
    bridge.material.uniforms.time.value = clock;
    floor.material.uniforms.time.value = clock;
    floor.material.uniforms.age.value += step;
    floor.material.uniforms.glow.value.copy(cacheColour);
    server.visible = shown > 0.3;  // the camera arrives through that spot
    forger.rotation.y = clock * 0.6;
    server.userData.lamps.material.opacity = 0.75 + 0.25 * Math.sin(clock * 3);
    lens.uniforms.time.value = calm ? 0 : clock % 10;
    lens.uniforms.hit.value = shake + rush * 0.35;
    composer.render(step);
    if (!document.hidden) easeOff(dt);
  }

  /* If a computer cannot keep up, draw fewer pixels instead of stuttering. */
  function easeOff(dt) {
    if (dt > 0.15) return;  // the window was in the background, not slow
    slowFrames.count += 1;
    slowFrames.total += dt;
    if (slowFrames.count < 50) return;
    if (slowFrames.total / slowFrames.count > 1 / 40 && ratio > 0.7) { ratio = Math.max(0.7, ratio * 0.8); resizeTo(ratio); }
    slowFrames.count = slowFrames.total = 0;
  }
  function resizeTo(next) {
    renderer.setPixelRatio(next); renderer.setSize(width, height, false);
    composer.setPixelRatio(next); composer.setSize(width, height);
  }

  /* Turn the lab's own packet list into flights. Nothing is invented here. */
  function replay(side, cached, done) {
    // A real lookup can take long, so it may be slowed down less than the lab.
    const slow = Math.min(SLOW, 4500 / Math.max(1, ...side.packets.map((packet) => packet.ms)));
    const lead = 1100, at = (packet) => lead + packet.ms * slow;
    const flights = [], accepted = side.source === "udp" ? side.label ?? "ANSWER" : null;
    let weighAt = null, tcpAt = null, breakAt = null, end = lead, taken = false;
    const label = { REAL: COLOURS.real, FORGED: COLOURS.forged, ANSWER: COLOURS.hot, TCP: COLOURS.real };
    const recheck = side.packets.find((packet) => packet.what === "tcp query");
    for (const packet of side.packets) {
      const time = at(packet);
      end = Math.max(end, time);
      if (packet.what === "udp query") flights.push({ start: time - 900, length: 900, from: CACHE, to: SERVER, colour: COLOURS.thread });
      if (packet.what === "tcp query") { tcpAt = time; end = time + 500; }
      if (packet.verdict === "wrong_guess") flights.push({ kind: "guesses", start: time - 500, length: 1500 });
      if (packet.verdict !== "ok" || !label[packet.label]) continue;
      const forged = packet.label === "FORGED", overTcp = packet.what === "tcp reply";
      const flight = { words: packet.ips?.[0], start: time - 650, length: 650, from: forged ? FORGER : SERVER, colour: label[packet.label] };
      if (overTcp) Object.assign(flight, { to: CACHE, curve: bridge.curve, enters: true });
      else if (!taken && accepted === packet.label) { Object.assign(flight, { to: CACHE, enters: true }); taken = true; weighAt ??= time - 250; }
      else {
        weighAt ??= time;
        flight.to = HELD;
        flight.waitUntil = recheck ? at(recheck) + 500 : time + 400;
        if (forged) breakAt = flight.waitUntil;
      }
      flights.push(flight);
    }
    const names = ["wrong_guesses", "new_network", "too_fast", "ttl_jump"];
    show = { now: 0, flights, weighAt, tcpAt, breakAt, end: end + 350, told: false, done, cache: COLOURS.thread,
             signals: names.map((name) => side.points[name] > 0) };
  }

  /* Where a thing in the scene is on the page, for its name tag. */
  function screenOf(name) {
    const places = { cache: [CACHE.x, 1.4, 0], gate: [GATE, 1.75, 0], server: [SERVER.x, SERVER.y + 1.9, SERVER.z], forger: [FORGER.x, FORGER.y + 1.35, FORGER.z] };
    return onPage(point.fromArray(places[name]));
  }
  function onPage(place) {
    place.project(camera);
    return { x: (point.x + 1) / 2 * width, y: (1 - point.y) / 2 * height, seen: point.z < 1 };
  }

  resize();
  return {
    frame, resize, replay, screenOf, fire,
    /* Small text tags: the address on each packet, and the score in the scroll story. */
    notes() {
      const found = packets.filter((packet) => packet.group.visible && packet.words)
        .map(({ words, group }) => ({ words, ...onPage(point.copy(group.position).setY(group.position.y + 0.3)) }));
      if (score) found.push({ words: score, ...onPage(point.set(GATE, -1.75, 0)), below: true });
      return found;
    },
    clear() { show = null; },
    setStory(t, now = false) { story = clamp(t, 0, 6); if (now) shown = story; },
    setPointer(x, y) { pointer = { x, y }; },
    get chapter() { return shown; },
    get quality() { return ratio; },
  };
}

// ---------- the things in the scene ----------

/* A few bright panels around the scene, so metal has something to reflect. */
function studioLight(renderer) {
  const room = new T.Scene();
  room.background = colour(0x0d100e);
  for (const [hex, power, x, y, z, w, h] of [[0xffffff, 8, 0, 9, 0, 9, 9], [COLOURS.thread, 5, -9, 2, 4, 3, 9],
                                             [0xffffff, 5, 9, 3, -6, 2, 8], [COLOURS.forged, 2.2, 6, -2, -9, 9, 2]]) {
    const panel = new T.Mesh(new T.PlaneGeometry(w, h), new T.MeshBasicMaterial({ color: colour(hex, power), side: T.DoubleSide }));
    panel.position.set(x, y, z);
    panel.lookAt(0, 0, 0);
    room.add(panel);
  }
  const maker = new T.PMREMGenerator(renderer);
  const light = maker.fromScene(room, 0.03).texture;
  maker.dispose();
  return light;
}

/* Hundreds of threads, one for each reply on its way. They meet at the cube, go
   through its four layers and end in the cache. Red ones are cut off at the cube. */
function makeThreads(count) {
  const STEPS = 56, positions = [], ahead = [], info = [], index = [], bends = [];
  const bend = (a, b, k) => {  // leaves a and reaches b level with the flow
    const s = k * k * (3 - 2 * k);
    return [a[0] + (b[0] - a[0]) * k, a[1] + (b[1] - a[1]) * s, a[2] + (b[2] - a[2]) * s];
  };
  for (let n = 0; n < count; n++) {
    const cell = () => (Math.floor(Math.random() * 7) - 3) * 0.32, y = cell(), z = cell();
    const angle = Math.random() * Math.PI * 2, spread = 1.5 + Math.random() * 6.5;
    const start = [15 + Math.random() * 3, Math.sin(angle) * spread * 0.75 + 0.6, Math.cos(angle) * spread - 1];
    const enter = [GATE + 1.3, y + (Math.random() - 0.5) * 0.2, z + (Math.random() - 0.5) * 0.2], leave = [GATE - 1.3, y, z], end = [CACHE.x + 0.25, y, z];
    const forged = n % 6 === 0 ? 1 : 0, seed = Math.random(), wide = 0.6 + Math.random() ** 3 * 1.8;
    const at = (k) => (k < 0.7 ? bend(start, enter, k / 0.7) : k < 0.8 ? bend(enter, leave, (k - 0.7) / 0.1) : bend(leave, end, (k - 0.8) / 0.2));
    const last = forged ? 0.7 : 1;
    for (let i = 0; i <= STEPS; i++) {
      const k = (i / STEPS) * last, here = at(k), next = at(Math.min(k + 0.004, 1.0)), back = at(Math.max(k - 0.004, 0));
      const way = next.map((value, axis) => value - back[axis]);
      for (const side of [-1, 1]) { positions.push(...here); ahead.push(...way); info.push(k, side, seed, forged); bends.push(wide); }
      if (i < STEPS) { const v = positions.length / 3 - 2; index.push(v, v + 1, v + 2, v + 1, v + 3, v + 2); }
    }
  }
  const shape = new T.BufferGeometry();
  shape.setAttribute("position", new T.BufferAttribute(new Float32Array(positions), 3));
  shape.setAttribute("way", new T.BufferAttribute(new Float32Array(ahead), 3));
  shape.setAttribute("info", new T.BufferAttribute(new Float32Array(info), 4));
  shape.setAttribute("wide", new T.BufferAttribute(new Float32Array(bends), 1));
  shape.setIndex(index);
  const mesh = new T.Mesh(shape, new T.ShaderMaterial({
    transparent: true, depthWrite: false, side: T.DoubleSide, blending: T.AdditiveBlending,
    uniforms: { time: { value: 0 }, strength: { value: 1 }, words: { value: 1 }, screen: { value: new T.Vector2(1, 1) },
                calmColour: { value: colour(COLOURS.thread) }, bad: { value: colour(COLOURS.forged) } },
    vertexShader: `attribute vec3 way; attribute vec4 info; attribute float wide; uniform float time, words; uniform vec2 screen;
      varying float k, side, seed, forged, seen, thin;
      void main(){
        k = info.x; side = info.y; seed = info.z; forged = info.w;
        float loose = 1. - smoothstep(.35, .7, k);
        vec3 p = position;
        p.y += sin(time * .35 + seed * 40. + k * 7.) * .28 * loose;
        p.z += cos(time * .28 + seed * 70. + k * 6.) * .28 * loose;
        vec4 a = projectionMatrix * modelViewMatrix * vec4(p, 1.);
        vec4 b = projectionMatrix * modelViewMatrix * vec4(p + normalize(way) * .05, 1.);
        vec2 d = (b.xy / max(b.w, .01) - a.xy / max(a.w, .01)) * screen;
        d = length(d) > .0001 ? normalize(d) : vec2(1., 0.);
        float pixels = wide * .011 * projectionMatrix[1][1] * screen.y / max(a.w, .1);
        thin = min(pixels / 1.3, 1.);              // too thin to draw: fade instead
        pixels = clamp(pixels, 1.3, 9.);
        a.xy += vec2(-d.y, d.x) * side * pixels / screen * a.w;
        gl_Position = a;
        seen = smoothstep(0., .1, k) * smoothstep(.8, 3., a.w);
        seen *= mix(1., smoothstep(-.32, .08, a.x / a.w) * .97 + .03, words);  // dark behind the words
      }`,
    fragmentShader: `uniform float time, strength; uniform vec3 calmColour, bad; varying float k, side, seed, forged, seen, thin;
      void main(){
        float speed = .045 + .05 * fract(seed * 7.);
        float gap = fract(time * speed + seed * 9.) * 1.25 - k;   // how far behind the moving light
        float light = step(0., gap) * exp(-gap * 26.);
        float end = forged * smoothstep(.55, .7, k);
        vec3 c = mix(calmColour, bad * 1.25, forged);
        float a = (.13 + .12 * fract(seed * 13.) + light * 1.5 + end * .5) * (1. - side * side * .75) * seen * thin;
        gl_FragColor = vec4(c * (1. + light * .9), a * strength); }`,
  }));
  mesh.frustumCulled = false;
  return mesh;
}

/* No pattern on the ground, only the light that falls on it and the wave of a hit. */
function makeFloor() {
  const floor = new T.Mesh(new T.PlaneGeometry(90, 90), new T.ShaderMaterial({
    transparent: true, depthWrite: false,
    uniforms: { time: { value: 0 }, age: { value: 9 }, centre: { value: new T.Vector2() }, tint: { value: colour(COLOURS.thread) }, glow: { value: colour(COLOURS.thread) } },
    vertexShader: "varying vec3 w; void main(){ vec4 p = modelMatrix * vec4(position, 1.); w = p.xyz; gl_Position = projectionMatrix * viewMatrix * p; }",
    fragmentShader: `uniform float time, age; uniform vec2 centre; uniform vec3 tint, glow; varying vec3 w;
      void main(){
        float cube = exp(-dot(w.xz - vec2(${GATE.toFixed(1)}, 0.), w.xz - vec2(${GATE.toFixed(1)}, 0.)) * .06);
        float pool = exp(-length(w.xz - vec2(${CACHE.x.toFixed(1)}, 0.)) * .7);
        float wave = length(w.xz - centre) - age * 9.;
        float hit = exp(-wave * wave * 1.5) * exp(-age * 1.8);
        vec3 c = vec3(.05, .053, .05) * cube + glow * pool * .07 + tint * hit * .22;
        gl_FragColor = vec4(c, 1. * max(cube, max(pool, hit)) * .8); }`,
  }));
  floor.rotation.x = -Math.PI / 2;
  floor.position.y = -2.75;
  return floor;
}

/* DNSGuard: a cube of four layers, one for each signal in detector.py. The layers
   take quarter turns. To check a reply they line up, move apart and show red or green. */
function makeCube() {
  const group = new T.Group(), SIZE = 0.64, half = Math.PI / 2;
  const metal = new T.MeshPhysicalMaterial({ color: 0xa3aaa5, metalness: 0.88, roughness: 0.33, clearcoat: 0.6, clearcoatRoughness: 0.25 });
  const layers = Array.from({ length: 4 }, (_, i) => {
    const layer = new T.Group(), blocks = new T.InstancedMesh(new T.RoundedBoxGeometry(0.56, 0.56, 0.56, 4, 0.06), metal, 16), place = new T.Object3D();
    for (let n = 0; n < 16; n++) {
      place.position.set(0, (n % 4 - 1.5) * SIZE, (Math.floor(n / 4) - 1.5) * SIZE);
      place.updateMatrix();
      blocks.setMatrixAt(n, place.matrix);
    }
    // The light inside. It shows through the gaps between the blocks.
    const lamp = new T.Mesh(new T.BoxGeometry(0.44, SIZE * 4 - 0.14, SIZE * 4 - 0.14), new T.MeshBasicMaterial({ color: colour(COLOURS.thread) }));
    layer.add(blocks, lamp);
    group.add(layer);
    return { layer, lamp, from: 0, to: 0, start: 0, on: 0 };
  });
  group.position.x = GATE;
  const idle = colour(COLOURS.thread, 0.2), lit = new T.Color();
  let next = 1.6, turn = 0;
  return {
    group, lock: 0, kick: 0, built: 0,
    light(i, amount, hex) {
      layers[3 - i].on = amount;  // the first check faces the replies
      layers[3 - i].lamp.material.color.copy(idle).lerp(lit.set(hex).multiplyScalar(2.1), amount);
    },
    update(step, calm, time) {
      this.kick *= Math.exp(-step * 5);
      if (!calm && this.lock < 0.05 && this.built === 1 && time > next) {
        const one = layers[[1, 3, 0, 2][turn++ % 4]];
        one.from = one.to;
        one.to += turn % 3 ? half : -half;
        one.start = time;
        next = time + 1.25;
      }
      layers.forEach((one, i) => {
        const here = calm ? 1 : ramp(this.built, i * 0.14, 0.55 + i * 0.14);
        one.layer.rotation.x = calm ? 0 : one.from + (one.to - one.from) * ramp(time, one.start, one.start + 1.05) + (1 - here) * 2.2;
        one.layer.position.x = (i - 1.5) * SIZE * (1 + this.lock * 0.62) + (1 - here) * (i - 1.5) * 2.6 - this.kick * 0.05 * (i + 1);
        one.layer.scale.setScalar(0.3 + 0.7 * here);
      });
    },
  };
}

/* The cache: a wall of small cells. Every thread that got through ends in one of them. */
function makeCache() {
  const group = new T.Group(), SIDE = 7, cells = SIDE * SIDE;
  group.position.copy(CACHE);
  const wall = new T.InstancedMesh(new T.RoundedBoxGeometry(0.5, 0.27, 0.27, 3, 0.035), new T.MeshStandardMaterial({ color: 0x8b928d, metalness: 0.75, roughness: 0.36 }), cells);
  const ends = new T.InstancedMesh(new T.BoxGeometry(0.02, 0.17, 0.17), new T.MeshBasicMaterial({ color: 0xffffff }), cells);
  const place = new T.Object3D(), shade = new T.Color(), beat = Array.from({ length: cells }, () => Math.random());
  for (let n = 0; n < cells; n++) {
    place.position.set(-0.12 + beat[n] * 0.2, (n % SIDE - 3) * 0.32, (Math.floor(n / SIDE) - 3) * 0.32);
    place.updateMatrix();
    wall.setMatrixAt(n, place.matrix);
    place.position.x += 0.255;
    place.updateMatrix();
    ends.setMatrixAt(n, place.matrix);
    ends.setColorAt(n, shade.set(COLOURS.thread));
  }
  group.add(wall, ends);
  return {
    group,
    update(time, tint) {
      for (let n = 0; n < cells; n++) {
        const far = Math.hypot(n % SIDE - 3, Math.floor(n / SIDE) - 3);
        const power = Math.max(1.05 - far * 0.4, 0.16 + 0.3 * Math.max(0, Math.sin(time * (0.6 + beat[n]) + beat[n] * 30)));
        ends.setColorAt(n, shade.copy(tint).multiplyScalar(power));
      }
      ends.instanceColor.needsUpdate = true;
    },
  };
}

function makeServer() {
  const group = new T.Group();
  const shell = new T.MeshStandardMaterial({ color: 0x7b827e, metalness: 0.85, roughness: 0.34 });
  const slabs = new T.InstancedMesh(new T.RoundedBoxGeometry(1.9, 0.4, 1.7, 4, 0.05), shell, 7);
  const lamps = new T.InstancedMesh(new T.BoxGeometry(0.03, 0.05, 0.13), new T.MeshBasicMaterial({ color: colour(COLOURS.real, 1.8), transparent: true }), 28);
  const place = new T.Object3D();
  for (let i = 0; i < 7; i++) {
    place.position.set(0, (i - 3) * 0.46, 0);
    place.updateMatrix();
    slabs.setMatrixAt(i, place.matrix);
    for (let n = 0; n < 4; n++) {
      place.position.set(-0.96, (i - 3) * 0.46, 0.6 - n * 0.22);
      place.updateMatrix();
      lamps.setMatrixAt(i * 4 + n, place.matrix);
    }
  }
  group.add(slabs, lamps);
  group.position.copy(SERVER);
  group.rotation.y = -0.5;
  group.userData.lamps = lamps;
  return group;
}

/* The forger: the same kind of cube, but broken. */
function makeForger() {
  const group = new T.Group();
  const dark = new T.MeshPhysicalMaterial({ color: 0x7a1420, metalness: 0.6, roughness: 0.32, clearcoat: 0.8, emissive: 0x5a0610, emissiveIntensity: 0.5 });
  const blocks = new T.InstancedMesh(new T.RoundedBoxGeometry(0.4, 0.4, 0.4, 3, 0.045), dark, 27), place = new T.Object3D();
  const odd = (n) => { const x = Math.sin(n * 127.1) * 43758.5; return x - Math.floor(x) - 0.5; };
  for (let n = 0; n < 27; n++) {
    const loose = 1.02 + Math.abs(odd(n)) * 0.75;
    place.position.set((n % 3 - 1) * 0.44 * loose, (Math.floor(n / 3) % 3 - 1) * 0.44 * loose, (Math.floor(n / 9) - 1) * 0.44 * loose);
    place.rotation.set(odd(n + 30) * 0.8, odd(n + 60) * 0.8, odd(n + 90) * 0.8);
    place.scale.setScalar(0.75 + odd(n + 120) * 0.5);
    place.updateMatrix();
    blocks.setMatrixAt(n, place.matrix);
  }
  const core = new T.Mesh(new T.BoxGeometry(0.62, 0.62, 0.62), new T.MeshBasicMaterial({ color: colour(COLOURS.forged, 1.3) }));
  group.add(blocks, core);
  group.position.copy(FORGER);
  return group;
}

/* TCP: a cable of twisted threads that both ends have to build first. */
function makeBridge() {
  const middle = SERVER.clone().lerp(CACHE, 0.5);
  middle.y = -0.35;  // low enough to run through the cube
  const curve = new T.QuadraticBezierCurve3(SERVER.clone(), middle, CACHE.clone());
  const bridge = new T.Mesh(new T.TubeGeometry(curve, 160, 0.2, 24, false), new T.ShaderMaterial({
    transparent: true, depthWrite: false, side: T.DoubleSide, blending: T.AdditiveBlending,
    uniforms: { time: { value: 0 }, grow: { value: 0 }, tint: { value: colour(COLOURS.real) } },
    vertexShader: "varying vec2 u; void main(){ u = uv; gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.); }",
    fragmentShader: `uniform float time, grow; uniform vec3 tint; varying vec2 u;
      void main(){ float reach = min(u.x, 1. - u.x) * 2.; if (reach > grow) discard;
        float strand = pow(.5 + .5 * sin((u.y * 5. + u.x * 13.) * 6.2832), 8.);
        float run = pow(.5 + .5 * sin((u.x * 9. + time * .6) * 6.2832), 6.);
        float tip = smoothstep(grow - .05, grow, reach) * step(grow, .995);
        gl_FragColor = vec4(tint * (strand * (.55 + run * .9) + .05 + tip * 1.6), 1.); }`,
  }));
  bridge.curve = curve;
  return bridge;
}

function makePacket() {
  const group = new T.Group();
  const skin = new T.MeshPhysicalMaterial({ metalness: 0.2, roughness: 0.25, clearcoat: 1 });
  const body = new T.Mesh(new T.RoundedBoxGeometry(0.3, 0.2, 0.42, 4, 0.05), skin);
  const tail = new T.Mesh(new T.CylinderGeometry(0.13, 0, 2.4, 12, 1, true), new T.ShaderMaterial({
    transparent: true, depthWrite: false, side: T.DoubleSide, blending: T.AdditiveBlending,
    uniforms: { tint: { value: new T.Color() }, speed: { value: 0 } },
    vertexShader: "varying float k; void main(){ k = uv.y; gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.); }",
    fragmentShader: "uniform vec3 tint; uniform float speed; varying float k; void main(){ gl_FragColor = vec4(tint * 2., k * k * speed * .8); }",
  }));
  tail.rotation.x = Math.PI / 2;
  tail.position.z = -1.35;
  group.add(body, tail);
  return {
    group, body,
    paint(hex, speed) {
      skin.color.set(hex);
      skin.emissive.set(hex);
      skin.emissiveIntensity = 0.75;
      tail.material.uniforms.tint.value.set(hex);
      tail.material.uniforms.speed.value = speed;
    },
  };
}

/* A dropped reply breaks into pieces. k goes from 0 to 1 and back again. */
function makeShards(count) {
  const mesh = new T.InstancedMesh(new T.OctahedronGeometry(0.075), new T.MeshBasicMaterial({ color: colour(COLOURS.forged, 1.15) }), count);
  mesh.frustumCulled = false;
  const pieces = Array.from({ length: count }, () => {
    const way = new T.Vector3(Math.random() * 1.3 - 0.15, Math.random() * 2 - 0.8, Math.random() * 2 - 1).normalize();
    return { way: way.multiplyScalar(0.6 + Math.random() * 3.4), turn: Math.random() * 9, size: 0.4 + Math.random() * 1.2 };
  });
  const place = new T.Object3D();
  return {
    mesh,
    draw(centre, k) {
      mesh.visible = k > 0 && k < 1;
      if (!mesh.visible) return;
      const out = 1 - (1 - k) ** 3;
      pieces.forEach(({ way, turn, size }, i) => {
        place.position.copy(centre).addScaledVector(way, out);
        place.position.y -= k * k * 2.2;
        place.rotation.set(turn * k, turn * 1.3 * k, 0);
        place.scale.setScalar(size * (1 - k));
        place.updateMatrix();
        mesh.setMatrixAt(i, place.matrix);
      });
      mesh.instanceMatrix.needsUpdate = true;
    },
  };
}

/* Wrong guesses: a swarm from the forger that bounces off the gate. */
function makeGuesses(count) {
  const mesh = new T.InstancedMesh(new T.RoundedBoxGeometry(0.13, 0.09, 0.2, 2, 0.02), new T.MeshBasicMaterial({ color: colour(COLOURS.forged, 1.15) }), count);
  mesh.frustumCulled = false;
  mesh.visible = false;
  const place = new T.Object3D(), hit = new T.Vector3(), away = new T.Vector3();
  const pieces = Array.from({ length: count }, () => ({
    delay: Math.random() * 0.5, angle: Math.random() * Math.PI * 2, radius: 0.5 + Math.random() * 1.8, bounce: 1 + Math.random() * 3 }));
  return {
    mesh,
    draw(k) {
      if (k <= 0 || k >= 1) return;
      mesh.visible = true;
      pieces.forEach(({ delay, angle, radius, bounce }, i) => {
        const t = clamp((k - delay) / 0.5);
        hit.set(GATE + 1.4, Math.cos(angle) * radius * 0.55, Math.sin(angle) * radius * 0.55);
        if (t < 0.6) place.position.lerpVectors(FORGER, hit, t / 0.6);
        else {
          away.set(bounce, Math.cos(angle) * bounce, Math.sin(angle) * bounce);
          place.position.copy(hit).addScaledVector(away, (t - 0.6) / 0.4);
        }
        place.lookAt(hit);
        place.scale.setScalar(t === 0 ? 0.001 : t < 0.6 ? 1 : 1.001 - (t - 0.6) / 0.4);
        place.updateMatrix();
        mesh.setMatrixAt(i, place.matrix);
      });
      mesh.instanceMatrix.needsUpdate = true;
    },
  };
}

/* Write the scene's notes into the page. allowed(x, y) keeps them off the words. */
export function showNotes(scene, box, top, allowed) {
  const found = scene.notes().map((note) => ({ ...note, y: note.y + top })).filter(({ x, y, seen }) => seen && allowed(x, y));
  while (box.querySelectorAll(".note").length < found.length) box.append(Object.assign(document.createElement("b"), { className: "note" }));
  box.querySelectorAll(".note").forEach((tag, i) => {
    tag.hidden = !found[i];
    if (!found[i]) return;
    if (tag.textContent !== found[i].words) tag.textContent = found[i].words;
    tag.style.transform = `translate(${found[i].x}px, ${found[i].y}px) translate(-50%, ${found[i].below ? 0 : -100}%)`;
  });
}
