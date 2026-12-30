/* The 3D scene: a gate of four rings in front of the cache.

   setStory(t) draws the scroll story. t runs from 0 to 6, one step per chapter,
   and the same t always gives the same picture, forwards or backwards.
   replay(side) plays one event with real packets, slowed down. */
import * as T from "./three.min.js";

export const COLOURS = { ember: 0xff9d1f, hot: 0xfff0cf, real: 0x2fe08d, forged: 0xff2436, sky: 0x150d09 };
const SLOW = 12;                       // the lab's milliseconds are stretched this much
const GATE = 2.4;                      // the gate stands here, facing the server
const CACHE = new T.Vector3(-1.9, 0, 0);
const HELD = new T.Vector3(3.7, 0, 0); // a reply waits here while it is weighed
const SERVER = new T.Vector3(11.5, 0.4, -3.2);
const FORGER = new T.Vector3(8.2, 2.2, 4.6);
const RADII = [1.05, 1.42, 1.8, 2.2];

// One camera place per chapter: position, what it looks at, and how far the
// picture slides sideways so the words never sit on top of the subject.
const SHOTS = [
  { at: [9.6, 1.7, -3.2], to: [0.9, 0, 0], slide: 0.265 },
  { at: [-7.6, 2.5, -2.2], to: [2.4, 0.3, -0.3], slide: 0.23 },
  { at: [11.2, 5.4, 13.2], to: [4.2, 0.7, 1.2], slide: 0.235, far: 1.5 },
  { at: [9.4, 1.3, -3.7], to: [2.2, 0, 0.1], slide: 0.22 },
  { at: [-7.4, 4.6, -3.2], to: [3.0, 0.2, 0], slide: 0.24 },
  { at: [-7.6, 1.3, -1.6], to: [-1.2, 0, 0.1], slide: 0.24 },
  { at: [9.6, 4.5, 16.0], to: [4.8, -1.1, 0], slide: 0, far: 2.6 },
];

const clamp = (x, low = 0, high = 1) => Math.min(high, Math.max(low, x));
const ramp = (x, from, to) => { const k = clamp((x - from) / (to - from)); return k * k * (3 - 2 * k); };
const colour = (hex, strength = 1) => new T.Color(hex).multiplyScalar(strength);
const NOISE = `
  float hash(vec3 p){ p = fract(p * .3183099 + .1); p *= 17.; return fract(p.x * p.y * p.z * (p.x + p.y + p.z)); }
  float noise(vec3 x){ vec3 i = floor(x), f = fract(x); f = f*f*(3.-2.*f);
    return mix(mix(mix(hash(i), hash(i+vec3(1,0,0)), f.x), mix(hash(i+vec3(0,1,0)), hash(i+vec3(1,1,0)), f.x), f.y),
               mix(mix(hash(i+vec3(0,0,1)), hash(i+vec3(1,0,1)), f.x), mix(hash(i+vec3(0,1,1)), hash(i+vec3(1,1,1)), f.x), f.y), f.z); }`;

export function createScene(canvas, { calm = false } = {}) {
  const small = Math.min(innerWidth, innerHeight) < 600;
  const renderer = new T.WebGLRenderer({ canvas, antialias: false, powerPreference: "high-performance" });
  renderer.toneMapping = T.NeutralToneMapping;  // keeps red red, where ACES turns it pink
  const scene = new T.Scene();
  scene.background = colour(COLOURS.sky);
  scene.fog = new T.FogExp2(COLOURS.sky, 0.032);
  scene.environment = studioLight(renderer);
  scene.environmentIntensity = 0.5;
  const camera = new T.PerspectiveCamera(38, 1, 0.1, 90);

  const key = new T.DirectionalLight(0xffe0b0, 2.6);
  key.position.set(4, 9, 6);
  const cacheLight = new T.PointLight(COLOURS.ember, 20, 14);
  cacheLight.position.copy(CACHE);
  const dangerLight = new T.PointLight(COLOURS.forged, 0, 10);
  scene.add(key, cacheLight, dangerLight);

  const storm = makeStorm(small ? 1600 : 4200);
  const floor = makeFloor();
  const gate = makeGate();
  const cache = makeCache();
  const server = makeServer();
  const forger = makeForger();
  const bridge = makeBridge();
  const shards = makeShards(small ? 90 : 220);
  const guesses = makeGuesses(100);
  const packets = Array.from({ length: 6 }, makePacket);
  // Opening scene only: forged replies that smash against the rings.
  const volley = [[13, 3.6, 1], [12, -1.6, 2.6], [13.4, 4, -4.4], [12.6, 0.2, 4]].map((from, i) => ({
    packet: makePacket(), shards: makeShards(70), start: -9, hit: true,
    from: new T.Vector3(...from), to: new T.Vector3(GATE + 0.5, [0.9, -0.8, 1.2, -0.2][i], [-0.7, 0.6, 0.9, -1.3][i]) }));
  let nextShot = 2.4, turn = 0;
  scene.add(storm, floor, gate.group, cache.group, server, forger, bridge, shards.mesh, guesses.mesh,
            ...packets.map((packet) => packet.group), ...volley.flatMap(({ packet, shards: bits }) => [packet.group, bits.mesh]));

  // ---------- after the picture is drawn: glow, then lens ----------
  const target = new T.WebGLRenderTarget(1, 1, { type: T.HalfFloatType, samples: small ? 0 : 2 });
  const composer = new T.EffectComposer(renderer, target);
  const bloom = new T.UnrealBloomPass(new T.Vector2(1, 1), 0.42, 0.55, 1.0);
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
  let score = "";  // the words next to the rings
  let turned = 0, turning = 0;  // how far the camera has walked around the rings
  const UP = new T.Vector3(0, 1, 0);
  let story = 0, shown = 0, pointer = { x: 0, y: 0 }, eased = { x: 0, y: 0 };
  let width = 1, height = 1, ratio = 1, show = null, clock = 0, shake = 0, rush = 0, stream = 0;
  const slowFrames = { count: 0, total: 0 };
  const from = new T.Vector3(), to = new T.Vector3(), look = new T.Vector3(), point = new T.Vector3();
  const cacheColour = colour(COLOURS.ember), wanted = new T.Color();

  function resize() {
    width = canvas.clientWidth || innerWidth;
    height = canvas.clientHeight || innerHeight;
    ratio = ratio === 1 ? Math.min(devicePixelRatio, small ? 1.5 : 1.75) : Math.min(ratio, devicePixelRatio);
    renderer.setPixelRatio(ratio);
    renderer.setSize(width, height, false);
    composer.setPixelRatio(ratio);
    composer.setSize(width, height);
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
    if (turned) point.applyAxisAngle(UP, turned);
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

    if (t > 0.72 && t < 1.9) fly(packets[0], CACHE, SERVER, ramp(t, 0.78, 1.85), COLOURS.ember, 1.4), packets[0].words = "shop.test?";
    if (t > 1.62 && burst === 0) {
      const k = ramp(t, 1.66, 2.45);
      fly(packets[1], FORGER, HELD, k, COLOURS.forged, 1.6);
      packets[1].words = "10.66.0.9";
    }
    RADII.forEach((_, i) => gate.light(i, ramp(t, 2.72 + i * 0.16, 2.86 + i * 0.16) * (1 - ramp(t, 4.9, 5.3)), COLOURS.hot));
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
    wanted.set(t > 4.95 ? COLOURS.real : COLOURS.ember);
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
    if (!show) { wanted.set(COLOURS.ember); RADII.forEach((_, i) => gate.light(i, 0, COLOURS.hot)); return; }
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
      show.signals.forEach((on, i) => gate.light(i, on ? lit : 0, COLOURS.hot));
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
    turned = calm ? 0 : turned + (turning - turned) * follow * 0.6;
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
      if (packet.what === "udp query") flights.push({ start: time - 900, length: 900, from: CACHE, to: SERVER, colour: COLOURS.ember });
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
    show = { now: 0, flights, weighAt, tcpAt, breakAt, end: end + 350, told: false, done, cache: COLOURS.ember,
             signals: names.map((name) => side.points[name] > 0) };
  }

  /* Where a thing in the scene is on the page, for its name tag. */
  function screenOf(name) {
    const places = { cache: [CACHE.x, 1.55, 0], gate: [GATE, 2.55, 0], server: [SERVER.x, SERVER.y + 2.4, SERVER.z], forger: [FORGER.x, FORGER.y + 1.35, FORGER.z] };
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
      if (score) found.push({ words: score, ...onPage(point.set(GATE, -2.45, 0)), below: true });
      return found;
    },
    clear() { show = null; },
    setStory(t, now = false) { story = clamp(t, 0, 6); if (now) shown = story; },
    /* One full turn from 0 to 1, so it ends where it began. */
    setTurn(k, now = false) { turning = clamp(k) * Math.PI * 2; if (now) turned = turning; },
    setPointer(x, y) { pointer = { x, y }; },
    get chapter() { return shown; },
    get quality() { return ratio; },
  };
}

// ---------- the things in the scene ----------

/* A few bright panels around the scene, so metal has something to reflect. */
function studioLight(renderer) {
  const room = new T.Scene();
  room.background = colour(0x20130a);
  for (const [hex, power, x, y, z, w, h] of [[0xfff1d8, 9, 0, 9, 0, 9, 9], [COLOURS.ember, 5, -9, 2, 4, 3, 9],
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

/* Replies pour towards the gate. The red ones burn out there. */
function makeStorm(count) {
  const seeds = new Float32Array(count * 4);
  for (let i = 0; i < seeds.length; i++) seeds[i] = Math.random();
  const shape = new T.BufferGeometry();
  shape.setAttribute("position", new T.BufferAttribute(new Float32Array(count * 3), 3));
  shape.setAttribute("seed", new T.BufferAttribute(seeds, 4));
  const points = new T.Points(shape, new T.ShaderMaterial({
    transparent: true, depthWrite: false, blending: T.AdditiveBlending,
    uniforms: { time: { value: 0 }, strength: { value: 1 }, words: { value: 1 }, real: { value: colour(COLOURS.ember) }, bad: { value: colour(COLOURS.forged) } },
    vertexShader: `attribute vec4 seed; uniform float time, words; varying vec3 tint; varying float glow; uniform vec3 real, bad;
      void main(){
        float k = fract(seed.x + time * (.035 + .045 * seed.y));
        bool forged = seed.z > .84;
        float x = mix(17., -1.9, k);
        float open = smoothstep(${GATE.toFixed(1)}, 15., x);
        float inside = smoothstep(-1.9, ${GATE.toFixed(1)}, x);
        float radius = (.12 + .8 * seed.w) * mix(.15 + .85 * inside, 6.2, open * open);
        float angle = seed.y * 40. + (1. - open) * 2.6 + time * .12;
        vec3 p = vec3(x, cos(angle) * radius, sin(angle) * radius - open * 2.);
        float past = ${GATE.toFixed(1)} + .35 - x;
        glow = smoothstep(0., .06, k) * (1. - smoothstep(.97, 1., k));
        tint = forged ? bad * 1.3 : mix(real, vec3(1., .93, .8), .35 + seed.w * .6) * 1.1;
        if (forged && past > 0.) { p.yz *= 1. + past * 1.6; glow *= 1. - smoothstep(0., .9, past); tint *= 2.; }
        vec4 v = modelViewMatrix * vec4(p, 1.);
        gl_PointSize = clamp((forged ? 46. : 30.) * (.35 + seed.w) / -v.z, 1.5, 16.);
        gl_Position = projectionMatrix * v;
        // Dots fade out where the words are.
        glow *= mix(1., smoothstep(-.3, .12, gl_Position.x / gl_Position.w) * .97 + .03, words); }`,
    fragmentShader: `uniform float strength; varying vec3 tint; varying float glow;
      void main(){ float d = length(gl_PointCoord - .5); float a = smoothstep(.5, .05, d);
        gl_FragColor = vec4(tint, a * glow * strength); }`,
  }));
  points.frustumCulled = false;
  return points;
}

function makeFloor() {
  const floor = new T.Mesh(new T.PlaneGeometry(90, 90), new T.ShaderMaterial({
    transparent: true,
    uniforms: { time: { value: 0 }, age: { value: 9 }, centre: { value: new T.Vector2() }, tint: { value: colour(COLOURS.ember) }, glow: { value: colour(COLOURS.ember) } },
    vertexShader: "varying vec3 w; void main(){ vec4 p = modelMatrix * vec4(position, 1.); w = p.xyz; gl_Position = projectionMatrix * viewMatrix * p; }",
    fragmentShader: `uniform float time, age; uniform vec2 centre; uniform vec3 tint, glow; varying vec3 w;
      float line(float x){ float f = abs(fract(x - .5) - .5) / fwidth(x); return 1. - min(f, 1.); }
      void main(){
        float far = length(w.xz - vec2(3., 0.)), near = exp(-far * far * .012);
        float ring = line(length(w.xz - vec2(${CACHE.x.toFixed(1)}, 0.)) * .55);
        float spoke = line(atan(w.z, w.x - ${CACHE.x.toFixed(1)}) * 7.64) * .5;
        float pool = exp(-length(w.xz - vec2(${CACHE.x.toFixed(1)}, 0.)) * .55);
        float wave = length(w.xz - centre) - age * 9.;
        float hit = exp(-wave * wave * 1.5) * exp(-age * 1.6);
        vec3 c = vec3(.03, .018, .011) + (ring + spoke) * near * vec3(.30, .17, .06) + glow * pool * .3 + tint * hit * .9;
        gl_FragColor = vec4(c, near * .95 + hit * .5); }`,
  }));
  floor.rotation.x = -Math.PI / 2;
  floor.position.y = -2.75;
  return floor;
}

/* Four rings, one for each signal in detector.py. */
function makeGate() {
  const group = new T.Group();
  const steel = new T.MeshStandardMaterial({ color: 0xe3b96f, metalness: 1, roughness: 0.24 });
  const bronze = new T.MeshStandardMaterial({ color: 0x5b3a22, metalness: 1, roughness: 0.38 });
  const rings = RADII.map((radius, i) => {
    const ring = new T.Group();
    ring.add(new T.Mesh(new T.TorusGeometry(radius, 0.085, 20, 140), steel));
    const lamp = new T.Mesh(new T.TorusGeometry(radius - 0.1, 0.022, 10, 140), new T.MeshBasicMaterial({ color: colour(COLOURS.ember) }));
    ring.add(lamp);
    const count = 6 + i * 3, teeth = new T.InstancedMesh(new T.RoundedBoxGeometry(0.2, 0.15, 0.34, 3, 0.035), bronze, count);
    const place = new T.Object3D();
    for (let n = 0; n < count; n++) {
      const angle = (n / count) * Math.PI * 2;
      place.position.set(Math.cos(angle) * radius, Math.sin(angle) * radius, 0);
      place.rotation.z = angle;
      place.updateMatrix();
      teeth.setMatrixAt(n, place.matrix);
    }
    ring.add(teeth);
    group.add(ring);
    return { ring, lamp, spin: (i % 2 ? -1 : 1) * (0.34 - i * 0.055), on: 0 };
  });
  group.position.x = GATE;
  group.rotation.y = Math.PI / 2;
  const idle = colour(COLOURS.ember, 0.7), lit = new T.Color();
  return {
    group, lock: 0, kick: 0, built: 0,
    light(i, amount, hex) {
      rings[i].on = amount;
      rings[i].lamp.material.color.copy(idle).lerp(lit.set(hex).multiplyScalar(1.7), amount);
    },
    /* Free rings tumble like a gyroscope. While a reply is weighed they snap into line. */
    update(step, calm, time) {
      this.kick *= Math.exp(-step * 2.2);
      const free = calm ? 0 : 1 - this.lock, swing = (0.42 + this.kick * 0.9) * free;
      rings.forEach(({ ring, spin, on }, i) => {
        const here = calm ? 1 : ramp(this.built, i * 0.16, 0.52 + i * 0.16);
        ring.rotation.x = Math.sin(time * (0.62 + i * 0.17) + i * 1.7) * swing + (1 - here) * (i % 2 ? 4 : -4);
        ring.rotation.y = Math.cos(time * (0.5 + i * 0.13) + i * 2.3) * swing;
        ring.rotation.z += spin * step * free * (1 + this.kick * 9);
        ring.position.z = (i - 1.5) * 0.26 * (1 - free);
        ring.scale.setScalar((1 + on * 0.045) * (1 + (1 - here) * 2.4));
      });
    },
  };
}

/* The cache: a living core inside a cage of glass. */
function makeCache() {
  const group = new T.Group();
  group.position.copy(CACHE);
  const core = new T.Mesh(new T.IcosahedronGeometry(0.78, 24), new T.ShaderMaterial({
    uniforms: { time: { value: 0 }, tint: { value: colour(COLOURS.ember) } },
    vertexShader: `${NOISE} uniform float time; varying vec3 n, v; varying float h;
      void main(){ h = noise(position * 2.6 + time * .5); vec3 p = position + normal * (h - .5) * .3;
        vec4 m = modelViewMatrix * vec4(p, 1.); n = normalize(normalMatrix * normal); v = normalize(-m.xyz); gl_Position = projectionMatrix * m; }`,
    fragmentShader: `uniform vec3 tint; varying vec3 n, v; varying float h;
      void main(){ float rim = pow(1. - max(dot(normalize(n), normalize(v)), 0.), 2.2);
        gl_FragColor = vec4(tint * (.10 + pow(h, 3.) * 1.9 + rim * 1.5), 1.); }`,
  }));
  const glass = new T.Mesh(new T.IcosahedronGeometry(1.2, 1), new T.MeshPhysicalMaterial({
    color: 0xffdca0, metalness: 0, roughness: 0.06, transparent: true, opacity: 0.09,
    clearcoat: 1, flatShading: true, side: T.DoubleSide, depthWrite: false }));
  const cage = new T.Mesh(new T.IcosahedronGeometry(1.215, 1), new T.MeshBasicMaterial({ color: colour(COLOURS.ember, 0.9), wireframe: true, transparent: true, opacity: 0.4 }));
  group.add(core, glass, cage);
  return {
    group,
    update(time, tint) {
      core.material.uniforms.time.value = time;
      core.material.uniforms.tint.value.copy(tint);
      cage.material.color.copy(tint);
      glass.rotation.set(time * 0.11, time * 0.17, 0);
      cage.rotation.copy(glass.rotation);
    },
  };
}

function makeServer() {
  const group = new T.Group();
  const shell = new T.MeshStandardMaterial({ color: 0x8d8178, metalness: 0.9, roughness: 0.32 });
  const slabs = new T.InstancedMesh(new T.RoundedBoxGeometry(2.3, 0.5, 1.7, 4, 0.08), shell, 6);
  const lamps = new T.InstancedMesh(new T.BoxGeometry(0.03, 0.07, 0.16), new T.MeshBasicMaterial({ color: colour(COLOURS.real, 2.6), transparent: true }), 24);
  const place = new T.Object3D();
  for (let i = 0; i < 6; i++) {
    place.position.set(0, (i - 2.6) * 0.62, 0);
    place.updateMatrix();
    slabs.setMatrixAt(i, place.matrix);
    for (let n = 0; n < 4; n++) {
      place.position.set(-1.16, (i - 2.6) * 0.62, 0.55 - n * 0.26);
      place.updateMatrix();
      lamps.setMatrixAt(i * 4 + n, place.matrix);
    }
  }
  group.add(slabs, lamps);
  group.position.copy(SERVER);
  group.rotation.y = -0.35;
  group.userData.lamps = lamps;
  return group;
}

function makeForger() {
  const group = new T.Group();
  const dark = new T.MeshPhysicalMaterial({ color: 0x5c1226, metalness: 0.45, roughness: 0.25, clearcoat: 1, flatShading: true });
  for (const [size, x, y, z, stretch] of [[0.62, 0, 0, 0, 1.7], [0.34, 0.55, -0.25, 0.2, 1.9], [0.28, -0.5, 0.3, -0.25, 1.6], [0.2, 0.1, 0.2, 0.62, 2]]) {
    const shape = new T.OctahedronGeometry(size);
    const spike = new T.Mesh(shape, dark);
    spike.position.set(x, y, z);
    spike.scale.y = stretch;
    spike.rotation.z = x;
    const edge = new T.Mesh(shape, new T.MeshBasicMaterial({ color: colour(COLOURS.forged, 1.3), wireframe: true }));
    edge.scale.setScalar(1.02);
    spike.add(edge);
    group.add(spike);
  }
  group.position.copy(FORGER);
  return group;
}

/* TCP: a connection that both ends have to build first. */
function makeBridge() {
  const middle = SERVER.clone().lerp(CACHE, 0.5);
  middle.y += 0.6;
  const curve = new T.QuadraticBezierCurve3(SERVER.clone(), middle, CACHE.clone());
  const bridge = new T.Mesh(new T.TubeGeometry(curve, 120, 0.34, 20, false), new T.ShaderMaterial({
    transparent: true, depthWrite: false, side: T.DoubleSide, blending: T.AdditiveBlending,
    uniforms: { time: { value: 0 }, grow: { value: 0 }, tint: { value: colour(COLOURS.real) } },
    vertexShader: "varying vec2 u; varying vec3 n, v; void main(){ u = uv; vec4 m = modelViewMatrix * vec4(position, 1.); n = normalMatrix * normal; v = -m.xyz; gl_Position = projectionMatrix * m; }",
    fragmentShader: `uniform float time, grow; uniform vec3 tint; varying vec2 u; varying vec3 n, v;
      void main(){ float reach = min(u.x, 1. - u.x) * 2.; if (reach > grow) discard;
        float rim = pow(1. - abs(dot(normalize(n), normalize(v))), 2.);
        float dash = smoothstep(.42, .5, abs(fract(u.x * 26. - time * .7) - .5));
        float tip = smoothstep(grow - .05, grow, reach) * step(grow, .995);
        gl_FragColor = vec4(tint * (rim * .85 + dash * .35 + tip * 3.), 1.); }`,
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
        hit.set(GATE + 0.45, Math.cos(angle) * radius, Math.sin(angle) * radius);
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
