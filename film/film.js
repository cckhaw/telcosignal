// Telco Signal API: isometric infographic. Everything is a function of t.
import { Iso, PAL, tri, clamp, lerp, seg, ss, eo, eio, back, mix, hex, pin, ring, cutLine, hatch, haloText, TAU, C30, ICON } from './engine.js';
import { TL, SUBS, DUR as DURT } from './timeline.js';
export const DUR = DURT;
const W = 1920, H = 1080, S = 80;

// ---------- palette: one hue, one meaning ----------
const BLUE = PAL.blue;                                   // the request and the API
const BLUE_P = tri(hex(mix('#5A9BCB', '#F2E6D0', .6)));  // an API part not yet lit
const MINT = tri('#5DBB9A');                             // TRUE
const AMBER = PAL.mustard;                               // UNAVAILABLE (unknown)
const CORAL = tri('#E0705A');                            // FALSE
const GRAPH = tri('#7A7480'), GRAPH_D = tri('#4C4854');  // structures
const CREAM = PAL.cream, STONE = PAL.stone;
const TOP = tri('#EDE3CD'), SOIL = PAL.soil, ROCK = tri('#9A9486'), DEEP = tri('#5A5560');

// ---------- helpers ----------
const G = (t, t0, d) => eo(seg(t, t0, t0 + d));
const keyed = (K, t, ease) => { // K = [[t, v], …]
  if (t <= K[0][0]) return K[0][1];
  for (let i = 0; i < K.length - 1; i++) if (t < K[i + 1][0]) { const [a, va] = K[i], [b, vb] = K[i + 1]; const u = (t - a) / (b - a); return lerp(va, vb, ease ? ss(u) : u); }
  return K[K.length - 1][1];
};
function path(pts) {
  const L = [0]; for (let i = 1; i < pts.length; i++) L.push(L[i - 1] + Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]));
  const at = s => { s = clamp(s, 0, L[L.length - 1]); let i = 1; while (i < L.length - 1 && L[i] < s) i++; const u = (s - L[i - 1]) / (L[i] - L[i - 1] || 1); return [lerp(pts[i - 1][0], pts[i][0], u), lerp(pts[i - 1][1], pts[i][1], u)]; };
  return { pts, len: L[L.length - 1], at, upto: s => { const o = [pts[0]]; for (let i = 1; i < pts.length; i++) { if (L[i] <= s) o.push(pts[i]); else { o.push(at(s)); break; } } return o; } };
}
const onPlat = (x, y) => x > 32 && x < 48 && y > 32 && y < 48;
const zOf = (x, y, r = .9) => (onPlat(x, y) ? 1.2 : 0) + r + .05;

// ---------- routes ----------
const R_MAIN = path([[15.5, 60], [22, 60], [22, 40], [32, 40], [48, 40], [56, 40]]);
const R_A = path([[56, 40], [56, 10], [59.2, 10]]);
const R_B = path([[48, 40], [56, 40], [59.2, 40]]);
const R_C = path([[48, 40], [56, 40], [56, 70], [59.2, 70]]);
const BACK_A = path([[59.2, 10], [56, 10], [56, 34], [50.4, 34]]);
const BACK_B = path([[59.2, 40], [50.4, 40]]);
const MAIN_KEYS = [[TL.SEND, 0], [11.6, 36.5], [TL.GATES[0], 39.5], [TL.GATES[0] + .3, 39.5], [TL.GATES[1], 43.5], [TL.GATES[1] + .3, 43.5], [TL.GATES[2], 47.5],
  [TL.GATES[2] + .5, 47.5], [16.7, 50.5], [17.6, 50.5], [18.3, 52.5], [19.0, 60.5], [TL.SEND_A, 60.5]];
const TELCO_Y = [4, 34, 64], TELCO_H = [15, 11, 13], TNAME = ['TELCO A', 'TELCO B', 'TELCO C'], TKIND = ['CAMARA', 'TEXT', 'AGGREGATOR'];
const SOCK_Y = [34, 40, 46];

// ---------- camera ----------
const FIN = 9.2, SHIFT = 330 / (2 * C30 * FIN);
const KF = [
  [0, 40, 40, 0, 9.6], [3.3, 40, 40, 0, 10.8], [4.4, 15, 51, 3, 17], [8.9, 19, 49, 3, 17], [10.6, 30, 41, 2, 19], [12.2, 38.5, 40, 2, 23],
  [17.4, 41, 40, 2, 23], [19.8, 46, 38, 2, 12.4], [24.6, 46, 36, 2, 12.0], [28.0, 52, 32, 2, 12.4], [30.4, 53, 34, 2, 12.5],
  [31.4, 54, 56, 2, 16], [33.4, 54, 58, 2, 18], [36.6, 52, 38, 2, 12.6], [38.9, 44, 28, 2, 14], [40.0, 39, 23.5, 2, 19.5], [48.3, 39, 23.5, 2, 21],
  [50.5, 40 + SHIFT, 40 - SHIFT, 0, FIN], [DUR, 40 + SHIFT, 40 - SHIFT, 0, FIN],
];
function camAt(t) {
  if (t >= KF[KF.length - 1][0]) { const k = KF[KF.length - 1]; return { x: k[1], y: k[2], z: k[3], k: k[4] }; }
  for (let i = 0; i < KF.length - 1; i++) if (t < KF[i + 1][0]) {
    const a = KF[i], b = KF[i + 1], u = (t - a[0]) / (b[0] - a[0]); const e = b === KF[KF.length - 2] || a[0] === 48.3 ? eo(u) : eio(u);
    return { x: lerp(a[1], b[1], e), y: lerp(a[2], b[2], e), z: lerp(a[3], b[3], e), k: Math.exp(lerp(Math.log(a[4]), Math.log(b[4]), e)) };
  }
}

// ---------- scene state at time t ----------
function state(t) {
  const s = {};
  s.title = { in: G(t, TL.TITLE_IN, 1.4), out: G(t, TL.TITLE_OUT, .7) };
  s.bank = G(t, TL.BANK, .8); s.phone = G(t, TL.PHONE, .5);
  s.plat = G(t, TL.PLAT, .9); s.bay = G(t, TL.BAY, .9);
  s.route = G(t, TL.ROUTE[0], TL.ROUTE[1] - TL.ROUTE[0]);
  s.roof = G(t, 10.9, .45);                                  // platform roof slides away
  s.bayRoof = G(t, TL.CUT2 + .3, .45);
  s.gate = TL.GATES.map(g => G(t, g - .15, .35));
  s.telco = TL.TELCO.map(g => G(t, g, .9));
  s.plug = TL.PLUGS.map(g => G(t, g, .35));
  s.shelf = G(t, 24.3, .8);
  // request spheres: [x, y, alive, kind]
  const reqs = [];
  { // A: the main request
    let a = null;
    if (t >= TL.SEND && t < TL.SEND_A) { const p = R_MAIN.at(keyed(MAIN_KEYS, t)); a = p; }
    else if (t >= TL.SEND_A && t < TL.ARR) a = R_A.at(keyed([[TL.SEND_A, 0], [TL.ARR, R_A.len]], t));
    else if (t >= TL.ARR && t < TL.RET_A) a = [59.2, 10];
    if (a) reqs.push({ id: 'A', p: a, c: BLUE, tag: '…01' });
    if (t >= TL.RET_A && t < TL.LAND_A) reqs.push({ id: 'A', p: BACK_A.at(keyed([[TL.RET_A, 0], [TL.LAND_A, BACK_A.len]], t)), c: MINT, ret: true });
  }
  if (t >= TL.SEND_B && t < TL.GARBLE0) reqs.push({ id: 'B', p: R_B.at(keyed([[TL.SEND_B, 0], [TL.ARR, R_B.len]], t)), c: BLUE, tag: '…04' });
  if (t >= TL.GARBLE0 - .6 && t < TL.GARBLE0) reqs.push({ id: 'B', p: [59.2, 40], c: BLUE, tag: '…04' });
  if (t >= TL.SEND_C && t < TL.AMBER - .3) reqs.push({ id: 'C', p: R_C.at(keyed([[TL.SEND_C, 0], [TL.TIMER0, R_C.len]], t)), c: BLUE, tag: '…02' });
  s.reqs = reqs;
  s.desat = ss(seg(t, 30.5, 31.1)) * (1 - ss(seg(t, 33.2, 33.7))) * .85;
  return s;
}

// ---------- drawing ----------
const overlays = []; let TX = [];
const P_ = (id, iso, x, y, z, o) => { // pin + text registry for the reading check
  if ((o.a ?? 1) <= 0) return;
  overlays.push(() => pin(iso, x, y, z, o));
  const [ax, ay] = iso.P(x, y, z), dir = o.dir ?? 1, len = o.len ?? 60, up = o.up ?? 130, tx = ax + dir * (len + 12), ty = ay - up;
  const txt = [o.title, o.num, o.unit].filter(Boolean).join(' ');
  const w = Math.max((o.title || '').length * 20, ((o.num || '').length * (o.ns || 44) * .55) + 80);
  if ((o.a ?? 1) >= .6) TX.push({ id, text: txt, x0: dir > 0 ? tx : tx - w, x1: dir > 0 ? tx + w : tx, y0: ty - 28, y1: ty + (o.num ? (o.ns || 44) + 6 : 8) });
};

function plugShape(iso, kind, x, y, z, c, s = 2) {
  if (kind === 0) iso.cyl(x, y, z, s * .5, s * .7, c, { n: 20 });
  else if (kind === 1) iso.box(x - s * .5, y - s * .5, z, s, s, s * .7, c);
  else iso.prism([[x - s * .55, y + s * .5], [x + s * .55, y + s * .5], [x, y - s * .6]], z, s * .7, c);
}
function cube(iso, x, y, z0, size, c, landT, t) { // falls, lands, squashes
  const dt = t - landT; if (dt < -.5) return;
  const drop = dt < 0 ? 28 * dt * dt : 0, sq = dt >= 0 ? .2 * Math.exp(-dt * 8) * Math.cos(dt * 20) : 0;
  const sh = size * (1 - sq), sw = size * (1 + sq * .5);
  iso.box(x - sw / 2, y - sw / 2, z0 + drop, sw, sw, sh, c, { bias: 4 });
}
function windows(iso, x, y, z0, w, d, h, p) {
  const col = '#FBF4E6';
  for (let r = 0; r < 5; r++) {
    const z = z0 + 2 + r * 2.2; if (z + 1.3 > z0 + h * p) break;
    for (let c = 0; c < 3; c++) {
      const a = y + 1.4 + c * 2.9; iso.face3([[x + w + .02, a, z], [x + w + .02, a + 1.6, z], [x + w + .02, a + 1.6, z + 1.3], [x + w + .02, a, z + 1.3]], null, { color: col, out: [1, 0, 0] });
      const b = x + 1.4 + c * 2.9; iso.face3([[b, y + d + .02, z], [b + 1.6, y + d + .02, z], [b + 1.6, y + d + .02, z + 1.3], [b, y + d + .02, z + 1.3]], null, { color: col, out: [0, 1, 0] });
    }
  }
}
function telco(iso, i, st, t, litUntil, keepC) {
  const y0 = TELCO_Y[i], p = st.telco[i]; if (p <= 0) return;
  const k0 = iso.keep; if (keepC) iso.keep = true;
  iso.box(61, y0, 0, 12, 12, .6 * p + .01, CREAM, { bias: -200 });
  const th = TELCO_H[i] * p, gx = 65, gy = y0 + 3;
  iso.box(gx, gy, .6, 1.2, 1.2, th, GRAPH);
  if (p > .7) for (let a = 0; a < 3; a++) iso.box(gx - 1.2, gy - .1 + (a - 1) * .0, .6 + th - 1.1 - a * 1.6, 3.6, .5, .4, GRAPH_D);
  iso.sphere(gx + .6, gy + .6, .6 + th + .5, .5, GRAPH_D);
  for (let c = 0; c < 3; c++) iso.prism(Array.from({ length: 6 }, (_, q) => [68 + c * 1.9 - (c === 1 ? 0 : 0) + Math.cos(q / 6 * TAU) * 1.1, y0 + 8.4 + (c % 2) * .9 + Math.sin(q / 6 * TAU) * 1.1]), .6, .4 * p, STONE);
  const lit = t > TL.ARR - .2 && t < litUntil;
  iso.box(62, y0 + 6.8, .6, 4.2, 3.6, 2.8 * p, GRAPH_D);
  if (p > .8) iso.box(66.25, y0 + 7.4, 1.2, .1, 2.4, .7, lit ? BLUE : tri('#9AA0A8'), { bias: 2 });
  const ps = st.plug[i];
  plugShape(iso, i, 62, y0 + 6, .6, GRAPH, 2 * ps);
  // adapter on the API side (blue), slides in and clicks
  const ax = lerp(55.6, 59.6, ps), at = TL.PLUGS[i];
  if (t >= at - .6) plugShape(iso, i, ax, y0 + 6, .15, BLUE, 2);
  iso.keep = k0;
}

function world(iso, t, st) {
  // board (strata on the two front faces)
  const bb = -1000;
  iso.box(0, 0, -6, S, S, 1.4, DEEP, { bias: bb, cull: false }); iso.box(0, 0, -4.6, S, S, 1.5, ROCK, { bias: bb, cull: false });
  iso.box(0, 0, -3.1, S, S, 1.6, SOIL, { bias: bb, cull: false }); iso.box(0, 0, -1.5, S, S, 1.5, TOP, { bias: bb, cull: false });
  // dashed station plates
  const dash = (x, y, w, d, z = .02) => iso.line3([[x, y, z], [x + w, y, z], [x + w, y + d, z], [x, y + d, z], [x, y, z]], PAL.ink, 1.6, { dash: [7, 6], bias: -150, a: .6 });
  // bank
  if (st.bank > 0) {
    const h = 13 * st.bank;
    iso.box(5, 55, 0, 10, 10, h, GRAPH); iso.box(4.4, 54.4, h, 11.2, 11.2, .8 * st.bank, GRAPH_D);
    if (st.bank > .9) iso.add(78, () => windows(iso, 5, 55, 0, 10, 10, h, 1));
    iso.box(14.4, 59, 0, 1.2, 2, 2.2 * st.bank, BLUE_P, { bias: 3 }); // door
  }
  if (st.phone > 0) {
    iso.box(8, 38.5, 0, 3.6, 3.6, 1 * st.phone, CREAM, { bias: -150 }); iso.box(9, 39.4, 1, 1.5, .8, 3 * st.phone, GRAPH_D);
    if (st.phone > .9) iso.add(52, () => iso.face3([[9.2, 40.22, 1.4], [10.3, 40.22, 1.4], [10.3, 40.22, 3.4], [9.2, 40.22, 3.4]], null, { color: '#BFD9EC', out: [0, 1, 0] }));
  }
  // API platform
  if (st.plat > 0) {
    iso.box(32, 32, 0, 16, 16, 1.2 * st.plat, CREAM, { bias: -200 });
    dash(31.5, 31.5, 17, 17, 1.25);
    for (let i = 0; i < 3; i++) {
      const gx = 35 + i * 4, p = st.plat > .9 ? 1 : 0, on = st.gate[i]; if (!p) continue;
      const c = on > .5 ? BLUE : BLUE_P;
      iso.box(gx - .4, 37.4, 1.2, .8, .8, 3.2, c); iso.box(gx - .4, 42, 1.2, .8, .8, 3.2, c); iso.box(gx - .4, 37.4, 4.4, .8, 5.4, .8, c, { bias: 1 });
    }
    // consent stamp
    if (st.plat > .9) {
      const press = keyed([[TL.STAMP - .5, 7], [TL.STAMP, 3.2], [TL.STAMP + .15, 1.35], [TL.STAMP + .6, 1.35], [TL.STAMP + 1.2, 7]], t, true);
      iso.cyl(46, 40, 1.2 + press, .9, .7, BLUE_P, { n: 18 }); iso.box(45.7, 40 - .4, 1.2 + press + .7, .6, .8, 2.2, BLUE_P);
    }
    // roof (slides up and away at the cut)
    if (st.roof < 1) {
      const lift = 7 * st.roof, a = 1 - ss(seg(st.roof, .1, .75));
      const a0 = iso.alpha; iso.alpha = a0 * a; iso.box(32, 32, 1.2 + lift, 16, 16, 1.6, BLUE, { bias: 100, cull: false }); iso.alpha = a0;
    }
  }
  // result sockets on the platform's east face
  if (st.plat > .9) for (let i = 0; i < 3; i++) iso.box(48, SOCK_Y[i] - 1.7, 0, 2.6, 3.4, .5, CREAM, { bias: -150 });
  if (t > TL.FALSE - .5) iso.box(48, 28 - 1.7, 0, 2.6, 3.4, .5 * G(t, TL.FALSE - .5, .3), CREAM, { bias: -150 });
  // signal bay
  if (st.bay > 0) {
    iso.box(22, 17, 0, 32, 7, 1.4 * st.bay, CREAM, { bias: -200 });
    if (st.bay > .9) {
      for (let i = 0; i < 8; i++) { const on = t >= TL.SIGNALS[i]; iso.box(24.2 + 3.6 * i - .9, 19.6 - .9, 1.4, 1.8, 1.8, 1.6 * (on ? 1 + .35 * Math.exp(-(t - TL.SIGNALS[i]) * 5) * Math.cos((t - TL.SIGNALS[i]) * 18) : 1), on ? BLUE : STONE); }
      if (st.bayRoof < 1) { const a0 = iso.alpha, lift = 7 * st.bayRoof; iso.alpha = a0 * (1 - ss(seg(st.bayRoof, .1, .75))); iso.box(22, 17, 1.4 + lift, 32, 7, 2, BLUE_P, { bias: 100, cull: false }); iso.alpha = a0; }
    }
  }
  // routes (ink dashes)
  if (st.route > 0) {
    iso.line3(R_MAIN.upto(R_MAIN.len * st.route).map(p => [p[0], p[1], onPlat(p[0], p[1]) ? 1.25 : .06]), PAL.ink, 2.2, { dash: [9, 7], bias: -100 });
  }
  if (st.telco[0] > .5) { iso.line3(R_A.pts.map(p => [p[0], p[1], .06]), PAL.ink, 2.2, { dash: [9, 7], bias: -100, a: G(t, TL.TELCO[0] + .3, .6) }); }
  if (st.telco[1] > .5) { iso.line3(R_B.pts.map(p => [p[0], p[1], onPlat(p[0], p[1]) ? 1.25 : .06]), PAL.ink, 2.2, { dash: [9, 7], bias: -100, a: G(t, TL.TELCO[1] + .3, .6) }); }
  if (st.telco[2] > .5) { iso.line3(R_C.pts.map(p => [p[0], p[1], .06]), PAL.ink, 2.2, { dash: [9, 7], bias: -100, a: G(t, TL.TELCO[2] + .3, .6) }); }
  // telcos (C keeps its colour while everything else greys out)
  for (let i = 0; i < 3; i++) telco(iso, i, st, t, i === 0 ? TL.RET_A : i === 1 ? TL.GARBLE0 : TL.AMBER, i === 2);
  // answers: A mint cube, B garbled cubes then amber, C amber
  const landA = TL.LAND_A, k0 = iso.keep;
  if (t > landA - .5) cube(iso, 49.7, SOCK_Y[0], .5, 1.9, MINT, landA, t);
  if (t > TL.GARBLE0 && t < TL.GARBLE1 + .8) { // garbled: jittering cubes drifting toward the socket, then crumbling
    const u = clamp((t - TL.GARBLE0) / (TL.GARBLE1 - TL.GARBLE0)), shrink = 1 - ss(seg(t, TL.GARBLE1, TL.GARBLE1 + .8));
    for (let q = 0; q < 6; q++) {
      const hx = Math.sin(t * 11 + q * 2.1) * .5, hy = Math.cos(t * 9 + q * 1.3) * .7, x = lerp(58.6, 51, u) + hx - q * .5, y = 40 + hy + (q - 2.5) * .3;
      iso.box(x - .5 * shrink, y - .5 * shrink, .3 + Math.abs(Math.sin(t * 7 + q)) * .8, shrink, shrink, shrink, q % 2 ? GRAPH : GRAPH_D, { bias: 4 });
    }
  }
  if (t > TL.AMBER - .5) { iso.keep = true; cube(iso, 49.7, SOCK_Y[2], .5, 1.9, AMBER, TL.AMBER, t); iso.keep = k0; cube(iso, 49.7, SOCK_Y[1], .5, 1.9, AMBER, TL.AMBER + .12, t); }
  if (t > TL.FALSE) cube(iso, 49.7, 28, .5, 1.9, CORAL, TL.FALSE, t);
  // request spheres
  for (const r of st.reqs) {
    const [x, y] = r.p, z = zOf(x, y), kk = iso.keep; if (r.id === 'C') iso.keep = true;
    iso.sphere(x, y, z, .9, r.c, { bias: 6 });
    iso.keep = kk;
  }
}

// ---------- title / legend / subtitle ----------
function titleText(iso, str, t0, t, y0, x0, size, a = 1, rise = 0) {
  const p = G(t, t0, 1.1); if (p <= 0 || a <= 0) return;
  const words = str.split(' '); let off = 0;
  const ch = size * .74;
  words.forEach((w, i) => {
    const wp = G(t, t0 + i * .3, .6); if (wp > 0) iso.text3(w, x0, y0 - off * ch, wp * 0 + (1 - wp) * -2.4 + .08 + rise, { plane: 'xy', size, extrude: .9, tri: BLUE, face: BLUE[0], weight: 700, track: 6, a: a * clamp(wp * 2), bias: 50 });
    off += w.length + 1.5;
  });
}
function signalIcon(g, i, s, c) {
  g.lineWidth = .1; g.lineCap = g.lineJoin = 'round'; g.strokeStyle = PAL.ink; g.fillStyle = c;
  const rr = (x, y, w, h, r) => { g.beginPath(); g.roundRect(x, y, w, h, r); };
  if (i === 0) { g.beginPath(); g.moveTo(-.4, -.55); g.lineTo(.15, -.55); g.lineTo(.4, -.3); g.lineTo(.4, .55); g.lineTo(-.4, .55); g.closePath(); g.fill(); g.stroke(); g.fillStyle = PAL.paper; rr(-.2, -.1, .4, .4, .06); g.fill(); g.stroke(); }
  else if (i === 1) { g.fillStyle = c; rr(-.62, -.45, .5, .9, .08); g.fill(); g.stroke(); g.fillStyle = PAL.paper; rr(.12, -.45, .5, .9, .08); g.fill(); g.stroke(); g.beginPath(); g.moveTo(-.1, -.05); g.lineTo(.1, -.05); g.moveTo(.0, -.15); g.lineTo(.1, -.05); g.lineTo(.0, .05); g.stroke(); }
  else if (i === 2) { g.fillStyle = c; rr(-.55, -.45, .45, .9, .08); g.fill(); g.stroke(); g.beginPath(); g.moveTo(-.05, 0); g.lineTo(.55, 0); g.moveTo(.35, -.18); g.lineTo(.55, 0); g.lineTo(.35, .18); g.stroke(); }
  else if (i === 3) { rr(-.6, -.4, 1.2, .8, .1); g.fill(); g.stroke(); g.fillStyle = PAL.paper; g.beginPath(); g.arc(-.25, -.08, .15, 0, TAU); g.fill(); g.beginPath(); g.moveTo(.05, -.15); g.lineTo(.45, -.15); g.moveTo(.05, .08); g.lineTo(.45, .08); g.moveTo(-.45, .25); g.lineTo(-.05, .25); g.stroke(); }
  else if (i === 4) { g.beginPath(); g.arc(0, 0, .45, .3, TAU * .8); g.stroke(); g.beginPath(); g.moveTo(.1, -.55); g.lineTo(.4, -.4); g.lineTo(.2, -.15); g.stroke(); g.beginPath(); g.arc(0, 0, .18, 0, TAU); g.fill(); }
  else if (i === 5) { rr(-.5, -.45, 1, .9, .1); g.fillStyle = PAL.paper; g.fill(); g.stroke(); g.fillStyle = c; g.fillRect(-.5, -.45, 1, .28); g.strokeRect(-.5, -.45, 1, .28); for (let q = 0; q < 3; q++) { g.beginPath(); g.arc(-.25 + q * .25, .1, .07, 0, TAU); g.fillStyle = c; g.fill(); } }
  else if (i === 6) { g.beginPath(); g.moveTo(0, .6); g.bezierCurveTo(-.55, -.05, -.45, -.6, 0, -.6); g.bezierCurveTo(.45, -.6, .55, -.05, 0, .6); g.closePath(); g.fill(); g.stroke(); g.fillStyle = PAL.paper; g.beginPath(); g.arc(0, -.2, .16, 0, TAU); g.fill(); }
  else { g.beginPath(); g.arc(0, 0, .5, 0, TAU); g.fillStyle = c; g.fill(); g.stroke(); g.beginPath(); g.ellipse(0, 0, .22, .5, 0, 0, TAU); g.stroke(); g.moveTo(-.5, 0); g.lineTo(.5, 0); g.stroke(); }
}
const SIGNAL_NAMES = ['SIM SWAP', 'DEVICE SWAP', 'CALL FORWARDING', 'KYC MATCH', 'NUMBER RECYCLING', 'KYC TENURE', 'LOCATION', 'ROAMING'];

function legend(g, t) {
  const a = G(t, TL.LEGEND, .8); if (a <= 0) return;
  const x0 = 1280 + (1 - a) * 700, y0 = 130, w = 570, h = 700;
  g.save(); g.fillStyle = 'rgba(46,37,34,.14)'; g.beginPath(); g.roundRect(x0 + 8, y0 + 12, w, h, 14); g.fill();
  g.fillStyle = PAL.paper; g.strokeStyle = PAL.ink; g.lineWidth = 2.5; g.beginPath(); g.roundRect(x0, y0, w, h, 14); g.fill(); g.stroke();
  const T = (s, x, y, o = {}) => haloText(g, s, x, y, { halo: false, ...o });
  T('TELCO SIGNAL API', x0 + 36, y0 + 64, { font: '700 40px Jost', track: 4 });
  T('ONE API · EIGHT FRAUD SIGNALS', x0 + 36, y0 + 98, { font: '500 22px Jost', track: 3, color: 'rgba(46,37,34,.7)' });
  g.beginPath(); g.moveTo(x0 + 36, y0 + 120); g.lineTo(x0 + w - 36, y0 + 120); g.stroke();
  const rows = [['3', 'CHECKS', 3, (x, y, i) => ICON.box(g, x, y, 34, BLUE)], ['3', 'TELCOS', 3, (x, y, i) => ICON.box(g, x, y, 34, GRAPH)], ['8', 'SIGNALS', 8, (x, y, i) => ICON.box(g, x, y, 26, BLUE)]];
  rows.forEach((r, ri) => {
    const y = y0 + 190 + ri * 84, p = G(t, TL.LEGEND + .5 + ri * .35, .5);
    T(r[0], x0 + 36, y + 14, { font: '400 52px Jost' }); T(r[1], x0 + 86, y + 14, { font: '600 22px Jost', track: 3 });
    for (let i = 0; i < r[2]; i++) { const on = clamp(p * r[2] - i), sc = on > 0 ? back(on, 2.2) : 0; g.save(); g.translate(x0 + 300 + i * (r[2] > 4 ? 30 : 46), y + 4); g.scale(sc, sc); r[3](0, 0, i); g.restore(); }
  });
  const y = y0 + 190 + 3 * 84; T('4', x0 + 36, y + 14, { font: '400 52px Jost' }); T('RESULTS', x0 + 86, y + 14, { font: '600 22px Jost', track: 3 });
  const res = [[MINT, 'TRUE'], [CORAL, 'FALSE'], [AMBER, 'UNAVAILABLE'], [GRAPH, 'NOT SUPPORTED']];
  res.forEach((r, i) => { const p = G(t, TL.LEGEND + 1.6 + i * .2, .4); g.save(); g.translate(x0 + 60 + (i % 2) * 250, y + 70 + ((i / 2) | 0) * 40); g.scale(p, p); ICON.box(g, 0, 0, 24, r[0]); g.restore(); if (p > .3) T(r[1], x0 + 82 + (i % 2) * 250, y + 76 + ((i / 2) | 0) * 40, { font: '500 20px Jost', track: 1.5 }); });
  g.beginPath(); g.moveTo(x0 + 36, y0 + h - 118); g.lineTo(x0 + w - 36, y0 + h - 118); g.stroke();
  T('UNKNOWN IS NOT SAFE', x0 + 36, y0 + h - 76, { font: '700 28px Jost', track: 3 });
  T('SANDBOX · SYNTHETIC DATA · NOT TO SCALE', x0 + 36, y0 + h - 36, { font: '500 19px Jost', track: 2, color: 'rgba(46,37,34,.7)' });
  g.restore();
  if (a >= 1) [['lt', 'TELCO SIGNAL API ONE API EIGHT FRAUD SIGNALS', 36, 20, 536, 110], ['lr', '3 CHECKS 3 TELCOS 8 SIGNALS 4 RESULTS', 36, 150, 400, 480], ['lk', 'TRUE FALSE UNAVAILABLE NOT SUPPORTED', 36, 480, 536, 560], ['lu', 'UNKNOWN IS NOT SAFE', 36, 580, 400, 620], ['lf', 'SANDBOX SYNTHETIC DATA NOT TO SCALE', 36, 640, 536, 680]].forEach(q => TX.push({ id: q[0], text: q[1], x0: x0 + q[2], x1: x0 + q[4], y0: y0 + q[3], y1: y0 + q[5] }));
}
function subtitle(g, t) {
  const s = SUBS.find(q => t >= q.t0 && t < q.t1); if (!s) return;
  const a = clamp((t - s.t0) / .2) , ex = clamp((s.t1 - t) / .2), p = (t - s.t0);
  g.save(); g.font = '500 42px Jost'; const tw = g.measureText(s.text).width, w = tw + 110, h = 78, x = (W - w) / 2, y = H - 64 - h + (1 - ex) * 8;
  g.globalAlpha = ex; g.fillStyle = PAL.paper; g.beginPath(); g.roundRect(x, y, w, h, 10); g.fill();
  g.strokeStyle = PAL.ink; g.lineWidth = 2; g.setLineDash([2 * (w + h) * eo(a), 4000]); g.beginPath(); g.roundRect(x, y, w, h, 10); g.stroke(); g.setLineDash([]);
  g.translate(x + 38, y + h / 2 + 4); ICON.box(g, 0, 0, 30, BLUE);
  g.setTransform(1, 0, 0, 1, 0, 0); g.beginPath(); g.rect(x + 66, y, (w - 66) * eo(seg(p, .12, .5)), h); g.clip();
  g.fillStyle = PAL.ink; g.textBaseline = 'middle'; g.fillText(s.text, x + 72, y + h / 2 + 2); g.restore();
}

// ---------- frame ----------
export function render(g, t, Q) {
  overlays.length = 0; TX = [];
  const iso = new Iso(g, W, H), st = state(t);
  iso.cam = camAt(t); if (Q?.has('k')) iso.cam = { x: +Q.get('cx'), y: +Q.get('cy'), z: +(Q.get('cz') || 0), k: +Q.get('k') };
  iso.desat = st.desat;
  g.fillStyle = PAL.bg; g.fillRect(0, 0, W, H);
  // dot lattice + shadow
  g.save(); g.fillStyle = 'rgba(46,37,34,.16)';
  for (let x = -40; x <= 120; x += 8) for (let y = -40; y <= 120; y += 8) { const [sx, sy] = iso.P(x, y, -7); if (sx > 0 && sx < W && sy > 0 && sy < H) g.fillRect(sx - 1.5, sy - 1.5, 3, 3); }
  g.restore();
  g.save(); g.filter = 'blur(20px)'; g.fillStyle = 'rgba(46,37,34,.22)'; g.beginPath(); [[0, 0], [S, 0], [S, S], [0, S]].forEach((p, i) => { const q = iso.P(p[0] + 4, p[1] + 4, -6.5); i ? g.lineTo(q[0], q[1]) : g.moveTo(q[0], q[1]); }); g.fill(); g.restore();
  world(iso, t, st);
  // titles on the ground plane (queued with the world)
  const ta = st.title.in * (1 - st.title.out);
  if (ta > 0) titleText(iso, 'IS THIS SIM NEW?', TL.TITLE_IN, t, 66, 36, 5.2, 1 - st.title.out, 0);
  if (t >= TL.TITLE2) { titleText(iso, 'UNKNOWN IS', TL.TITLE2, t, 36, 5, 4.6, 1, 0); titleText(iso, 'NOT SAFE', TL.TITLE2 + .9, t, 36, 11, 4.6, 1, 0); }
  iso.flush();
  // ---- infographic layer
  const k = iso.cam.k;
  const F = (x, y, z) => iso.P(x, y, z);
  P_('bank', iso, 10, 60, 14.2, { title: 'BANK', a: G(t, 4.2, .9) * (1 - G(t, 9.3, .5)), dir: -1, up: 110, len: 50 });
  P_('phone', iso, 9.7, 40.2, 4, { title: 'SIM SWAPPED?', num: '+6099900…', ns: 28, a: G(t, 5.3, 1) * (1 - G(t, 9.3, .5)), dir: 1, up: 120, len: 50 });
  P_('api', iso, 40, 40, 2.8, { title: 'THE API', a: G(t, 8.0, 1) * (1 - G(t, 10.5, .4)), dir: -1, up: 150, len: 40 });
  [['CERTIFICATE', null, null, -1, 190, 60], ['TOKEN', '5', 'MIN MAX', 1, 235, 30], ['SIGNATURE', null, null, 1, 135, 60]].forEach((q, i) => P_('gate' + i, iso, 35 + i * 4, 40, 5.2, { title: q[0], num: q[1], unit: q[2], a: G(t, TL.GATES[i] - .3, .8) * (1 - G(t, 17.9, .6)), dir: q[3], up: q[4], len: q[5] }));
  P_('consent', iso, 46, 40, 3.8, { title: 'CONSENT REF', a: G(t, TL.STAMP - .3, .9) * (1 - G(t, 19.4, .6)), dir: 1, up: 60, len: 50 });
  for (let i = 0; i < 3; i++) P_('telco' + i, iso, 65.6, TELCO_Y[i] + 3.6, TELCO_H[i] + 1.4, { title: TNAME[i], num: TKIND[i], ns: 30, a: G(t, TL.TELCO[i] + .5, .9), dir: i === 2 ? -1 : 1, up: 40, len: 36 });
  P_('rA', iso, 49.7, SOCK_Y[0], 3.2, { title: 'TRUE', a: G(t, TL.LAND_A + .2, .7) * (1 - G(t, 39.3, .5)), dir: -1, up: 90, len: 40 });
  P_('rB', iso, 49.7, SOCK_Y[1], 3.2, { title: t < TL.AMBER ? 'GARBLED' : 'UNAVAILABLE', a: G(t, TL.GARBLE1 - .6, .7) * (1 - G(t, 39.3, .5)), dir: -1, up: 90, len: 40 });
  P_('rC', iso, 49.7, SOCK_Y[2], 3.2, { title: 'UNAVAILABLE', a: G(t, TL.AMBER + .2, .7) * (1 - G(t, 39.3, .5)), dir: -1, up: 90, len: 40 });
  P_('rF', iso, 49.7, 28, 3.2, { title: 'FALSE', num: 'ONLY AN EXPLICIT NO', ns: 24, a: G(t, TL.FALSE + .2, .7) * (1 - G(t, 39.3, .5)), dir: -1, up: 175, len: 40 });
  P_('bay', iso, 38, 20, 3.6, { title: 'EIGHT SIGNALS', num: '8', a: G(t, TL.BAY + .5, .9) * (1 - G(t, 11.0, .4)) * 0 + G(t, 38.5, .6) * (1 - G(t, 41.6, .5)) + G(t, 50.8, .6), dir: 1, up: 130, len: 40 });
  // signal icons float above their slots
  if (st.bayRoof > .5) for (let i = 0; i < 8; i++) {
    const p = G(t, TL.SIGNALS[i], .35); if (p <= 0) continue;
    iso.bill(24.2 + 3.6 * i, 19.6, 3.6 + 1.3 * p, (gg) => { gg.save(); gg.scale(p * 2.3, p * 2.3); signalIcon(gg, i, 1, BLUE[1]); gg.restore(); }, { r: 3 });
  }
  // the eight signals as a legend table (top right), one row per spoken name
  if (t > TL.SIGNALS[0] - .2 && t < 51.2) {
    const fo = 1 - G(t, 50.6, .5);
    SIGNAL_NAMES.forEach((nm, i) => {
      const p = G(t, TL.SIGNALS[i], .35); if (p <= 0 || fo <= 0) return;
      const x = 1240, y = 190 + i * 52;
      overlays.push(() => { g.save(); g.globalAlpha = p * fo; g.translate(x, y - 8); ICON.box(g, 0, 0, 30, BLUE); g.setTransform(1, 0, 0, 1, 0, 0); haloText(g, String(i + 1), x + 34, y + 2, { font: '400 34px Jost' }); haloText(g, nm, x + 76, y + 2, { font: '600 26px Jost', track: 3 }); g.restore(); });
    });
    SIGNAL_NAMES.forEach((nm, i) => { if (t > TL.SIGNALS[i] + .35 && fo > .6) TX.push({ id: 'sig' + i, text: nm, x0: 1240, x1: 1640, y0: 160 + i * 52, y1: 195 + i * 52 }); });
  }
  iso.flush();
  // rings on the tracked requests
  for (const r of st.reqs) { const [sx, sy] = F(r.p[0], r.p[1], zOf(r.p[0], r.p[1])); overlays.push(() => { ring(g, sx, sy, 1.9 * k, 1, t, r.tag, { color: r.c === MINT ? MINT[2] : BLUE[2], ts: 24, ang: -.9 }); }); }
  // timer ring at telco C: two seconds
  if (t > TL.TIMER0 - .1 && t < TL.AMBER) overlays.push(() => {
    const [sx, sy] = F(59.2, 70, 2), u = clamp((t - TL.TIMER0) / (TL.TIMER1 - TL.TIMER0)), R = 2.4 * k;
    g.save(); g.lineWidth = 6; g.lineCap = 'round'; g.strokeStyle = 'rgba(46,37,34,.18)'; g.beginPath(); g.arc(sx, sy, R, 0, TAU); g.stroke();
    g.strokeStyle = AMBER[1]; g.beginPath(); g.arc(sx, sy, R, -Math.PI / 2, -Math.PI / 2 + TAU * u); g.stroke();
    for (let q = 0; q < 8; q++) { const an = -Math.PI / 2 + q / 8 * TAU, on = u > q / 8; g.strokeStyle = on ? PAL.ink : 'rgba(46,37,34,.35)'; g.lineWidth = 3; g.beginPath(); g.moveTo(sx + Math.cos(an) * (R - 9), sy + Math.sin(an) * (R - 9)); g.lineTo(sx + Math.cos(an) * (R + 9), sy + Math.sin(an) * (R + 9)); g.stroke(); }
    haloText(g, '2 S', sx + R + 18, sy + 8, { font: '600 34px Jost', track: 3 }); g.restore();
    TX.push({ id: 'timer', text: '2 S', x0: sx + R, y0: sy - 24, x1: sx + R + 90, y1: sy + 20 });
  });
  // cutaway: cut line then hatched rims
  const cl = (t0, pts, a) => overlays.push(() => cutLine(g, pts.map(p => F(p[0], p[1], p[2])), a));
  if (t > TL.CUT1 && st.roof < .02) cl(TL.CUT1, [[32, 32, 2.8], [48, 32, 2.8], [48, 48, 2.8], [32, 48, 2.8], [32, 32, 2.8]], G(t, TL.CUT1, .3) * (1 - G(t, TL.CUT1 + .65, .2)));
  if (t > TL.CUT2 - .1 && st.bayRoof < .02) cl(TL.CUT2, [[22, 17, 3.4], [54, 17, 3.4], [54, 24, 3.4], [22, 24, 3.4], [22, 17, 3.4]], G(t, TL.CUT2 - .1, .3) * (1 - G(t, TL.CUT2 + .4, .2)));
  if (t > 11.5) overlays.push(() => { const a = G(t, 11.6, .6) * (1 - G(t, 18.4, .6)); if (a <= 0) return; g.save(); g.globalAlpha = a; hatch(g, [F(32, 47.2, 1.2), F(48, 47.2, 1.2), F(48, 48, 1.2), F(32, 48, 1.2)], { sp: 6 }); hatch(g, [F(47.2, 32, 1.2), F(48, 32, 1.2), F(48, 47.2, 1.2), F(47.2, 47.2, 1.2)], { sp: 6 }); g.restore(); });
  overlays.forEach(f => f());
  legend(g, t); subtitle(g, t);
}
export const texts = t => { const c = document.getElementById('c').getContext('2d'); render(c, t, new URLSearchParams()); return TX; };

// ---------- sound events for the mixer ----------
export function events() {
  const E = [], a = (t, type, o = {}) => E.push({ t: +t.toFixed(3), type, ...o });
  a(TL.TITLE_IN + .3, 'extrude'); a(TL.TITLE_OUT, 'sink');
  a(TL.BANK, 'rise'); a(TL.PHONE, 'plink', { n: 0 }); a(TL.PLAT, 'rise'); a(TL.BAY, 'rise');
  a(TL.ROUTE[0], 'draw'); a(TL.SEND, 'whoosh');
  a(TL.CUT1, 'cut'); a(TL.CUT1 + .35, 'slide');
  TL.GATES.forEach((g, i) => a(g, 'gate', { n: i }));
  a(TL.STAMP + .15, 'stamp');
  TL.TELCO.forEach((g, i) => { a(g, 'telco', { n: i }); a(TL.PLUGS[i], 'plug', { n: i }); });
  a(TL.SEND_A, 'whoosh'); a(TL.SEND_B, 'whoosh'); a(TL.SEND_C, 'whoosh');
  a(TL.RET_A, 'whoosh'); a(TL.LAND_A, 'land', { n: 0 });
  for (let q = TL.GARBLE0; q < TL.GARBLE1; q += .22) a(q, 'scramble');
  a(TL.GARBLE1, 'crumble');
  for (let q = TL.TIMER0; q < TL.TIMER1 - .01; q += .25) a(q, 'tick');
  a(TL.AMBER, 'land', { n: 1 }); a(TL.AMBER + .12, 'land', { n: 2 });
  a(TL.FALSE, 'land', { n: 3 });
  a(TL.CUT2, 'cut'); a(TL.CUT2 + .35, 'slide');
  TL.SIGNALS.forEach((s, i) => a(s, 'pop', { n: i }));
  a(TL.PULL + .45, 'pull'); a(TL.TITLE2, 'extrude'); a(TL.LEGEND, 'legend');
  return E;
}
