/* VulnScan stage: a dependency-free 3D dotted globe rendered on canvas.
 * Illustrative only: it reacts to the scanner state (body.scanning) but never
 * represents scan progress or real network data. */
(function () {
'use strict';
const root = document.documentElement;
root.classList.add('js');
const reduceMotion = matchMedia('(prefers-reduced-motion: reduce)');
const finePointer = matchMedia('(hover: hover) and (pointer: fine)');
const INK = '23,21,15', ACCENT = '212,71,28', GOLD = '156,122,69';
const LIGHT = norm([-0.55, 0.62, 0.7]);

function norm(v) { const l = Math.hypot(v[0], v[1], v[2]) || 1; return [v[0] / l, v[1] / l, v[2] / l]; }
function fromLatLon(lat, lon) {
  const a = lat * Math.PI / 180, b = lon * Math.PI / 180, r = Math.cos(a);
  return [r * Math.cos(b), Math.sin(a), r * Math.sin(b)];
}
function slerp(a, b, t) {
  const d = Math.max(-1, Math.min(1, a[0] * b[0] + a[1] * b[1] + a[2] * b[2]));
  const w = Math.acos(d), s = Math.sin(w) || 1;
  const p = Math.sin((1 - t) * w) / s, q = Math.sin(t * w) / s;
  return [a[0] * p + b[0] * q, a[1] * p + b[1] * q, a[2] * p + b[2] * q];
}
// Smooth pseudo-continents: deterministic, no map data required.
function terrain(x, y, z) {
  return Math.sin(x * 4.1 + 1.2) * Math.cos(y * 3.7 - 0.5) + Math.sin(z * 3.3 + 2.1) * Math.cos(x * 4.4 + 0.9) +
    0.8 * Math.sin((y + z) * 3.9 + 0.4) * Math.cos(x * 2.7) + 0.35 * Math.sin(x * 9 + y * 7 - z * 5) + 0.2 * Math.cos(y * 13 - z * 11) - 0.45 * y * y;
}

function Globe(canvas, options) {
  const o = Object.assign({dots: 2400, rings: 2, anchors: [], scale: 0.31, interactive: true, arcs: true}, options || {});
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  const stage = canvas.parentElement;
  // Sphere dots on a Fibonacci lattice, classified as land or sea.
  const pts = [], golden = Math.PI * (3 - Math.sqrt(5));
  for (let i = 0; i < o.dots; i++) {
    const y = 1 - 2 * (i + 0.5) / o.dots, r = Math.sqrt(1 - y * y), th = i * golden;
    const p = [Math.cos(th) * r, y, Math.sin(th) * r];
    pts.push({p: p, n: terrain(p[0], p[1], p[2]), land: false});
  }
  const cut = pts.map((d) => d.n).sort((a, b) => b - a)[Math.floor(pts.length * 0.36)];
  const landPts = [];
  pts.forEach((d) => { d.land = d.n >= cut; if (d.land) landPts.push(d.p); });

  const rings = [];
  for (let i = 0; i < o.rings; i++) {
    rings.push({radius: 1.32 + i * 0.24, tilt: i ? -0.42 : 0.5, roll: i ? 0.5 : -0.28, speed: i ? -0.00011 : 0.00016,
      phase: i * 2.1, satSpeed: i ? 0.00034 : -0.00048, count: 150 + i * 40});
  }
  const anchors = o.anchors.map((el) => ({el: el, p: fromLatLon(+el.dataset.lat, +el.dataset.lon), pulse: Math.random() * 6}));

  let w = 0, h = 0, dpr = 1, cx = 0, cy = 0, R = 0;
  let yaw = 0.6, pitch = -0.32, yawVel = 0, speed = 0.00015, parX = 0, parY = 0, tParX = 0, tParY = 0;
  let dragging = false, lastX = 0, lastY = 0, dragPitch = 0, visible = true, raf = 0, last = 0, clock = 0, spawnIn = 400;
  let arcs = [], ripples = [];

  function resize() {
    const box = canvas.getBoundingClientRect();
    dpr = Math.min(2, window.devicePixelRatio || 1);
    w = Math.max(1, box.width); h = Math.max(1, box.height);
    canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
    cx = w / 2; cy = h / 2; R = Math.min(h * (o.scale + 0.03), w * o.scale);
    anchors.forEach((a) => { a.w = 0; });
    if (!running()) draw();
  }

  // Rotation: yaw around Y, then pitch around X. Returns camera space; +z faces the viewer.
  let cyw = 1, syw = 0, cpt = 1, spt = 0;
  function setRot(yw, pt) { cyw = Math.cos(yw); syw = Math.sin(yw); cpt = Math.cos(pt); spt = Math.sin(pt); }
  function rot(p, out) {
    const x1 = p[0] * cyw + p[2] * syw, z1 = -p[0] * syw + p[2] * cyw;
    out[0] = x1; out[1] = p[1] * cpt - z1 * spt; out[2] = p[1] * spt + z1 * cpt; return out;
  }
  function project(v, out) {
    const k = 3.4 / (3.4 - v[2]);
    out[0] = cx + v[0] * R * k; out[1] = cy - v[1] * R * k; out[2] = k; return out;
  }
  const hidden = (v) => v[2] < 0 && v[0] * v[0] + v[1] * v[1] < 0.985;

  function spawnArc(scanning) {
    if (!o.arcs || landPts.length < 2) return;
    let a, b, d, tries = 0;
    do {
      a = landPts[(Math.random() * landPts.length) | 0]; b = landPts[(Math.random() * landPts.length) | 0];
      d = Math.acos(Math.max(-1, Math.min(1, a[0] * b[0] + a[1] * b[1] + a[2] * b[2])));
    } while ((d < 0.5 || d > 1.9) && ++tries < 20);
    arcs.push({a: a, b: b, lift: 0.12 + d * 0.13, age: 0, dur: (scanning ? 1500 : 2600) + Math.random() * 900, hot: scanning || Math.random() < 0.45});
  }

  const tmp = [0, 0, 0], scr = [0, 0, 0];
  const buckets = 7;
  const front = Array.from({length: buckets}, () => []), back = [], sea = [], hot = [];

  function draw() {
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    const scanning = document.body.classList.contains('scanning') || o.alwaysScan;
    setRot(yaw + parX, pitch + parY + dragPitch);
    const band = Math.sin(clock * 0.0011) * 0.92;

    // Contact shadow on the paper.
    const sh = ctx.createRadialGradient(cx, cy + R * 1.32, 0, cx, cy + R * 1.32, R * 1.15);
    sh.addColorStop(0, 'rgba(70,48,18,.20)'); sh.addColorStop(1, 'rgba(70,48,18,0)');
    ctx.save(); ctx.translate(cx, cy + R * 1.32); ctx.scale(1, 0.16); ctx.translate(-cx, -(cy + R * 1.32));
    ctx.fillStyle = sh; ctx.beginPath(); ctx.arc(cx, cy + R * 1.32, R * 1.15, 0, Math.PI * 2); ctx.fill(); ctx.restore();

    // Warm halo.
    const halo = ctx.createRadialGradient(cx, cy, R * 0.9, cx, cy, R * 1.75);
    halo.addColorStop(0, scanning ? 'rgba(' + ACCENT + ',.10)' : 'rgba(' + GOLD + ',.10)'); halo.addColorStop(1, 'rgba(' + GOLD + ',0)');
    ctx.fillStyle = halo; ctx.beginPath(); ctx.arc(cx, cy, R * 1.75, 0, Math.PI * 2); ctx.fill();

    // Sort dots into passes.
    for (let i = 0; i < buckets; i++) front[i].length = 0;
    back.length = 0; sea.length = 0; hot.length = 0;
    for (let i = 0; i < pts.length; i++) {
      const d = pts[i], v = rot(d.p, tmp);
      project(v, scr);
      if (v[2] < 0) { if (d.land) back.push(scr[0], scr[1]); continue; }
      if (scanning && Math.abs(v[1] - band) < 0.055) { hot.push(scr[0], scr[1], scr[2]); continue; }
      if (!d.land) { if (v[2] > 0.08) sea.push(scr[0], scr[1], v[2]); continue; }
      const lambert = Math.max(0, v[0] * LIGHT[0] + v[1] * LIGHT[1] + v[2] * LIGHT[2]);
      const shade = Math.min(buckets - 1, Math.floor((0.25 + 0.75 * lambert) * Math.min(1, v[2] * 3 + 0.25) * buckets));
      front[shade].push(scr[0], scr[1], scr[2]);
    }

    drawRings(false, scanning);
    // Far hemisphere, seen through the glass.
    ctx.fillStyle = 'rgba(' + INK + ',.10)';
    ctx.beginPath();
    for (let i = 0; i < back.length; i += 2) ctx.rect(back[i] - 0.6, back[i + 1] - 0.6, 1.2, 1.2);
    ctx.fill();

    // Glass body with highlight and rim.
    const body = ctx.createRadialGradient(cx - R * 0.42, cy - R * 0.48, R * 0.05, cx, cy, R * 1.02);
    body.addColorStop(0, 'rgba(255,252,244,.92)'); body.addColorStop(0.55, 'rgba(246,240,228,.72)'); body.addColorStop(1, 'rgba(214,201,176,.55)');
    ctx.fillStyle = body; ctx.beginPath(); ctx.arc(cx, cy, R * 1.005, 0, Math.PI * 2); ctx.fill();
    ctx.strokeStyle = 'rgba(' + INK + ',.10)'; ctx.lineWidth = 1; ctx.stroke();

    // Ocean grain, fading toward the limb.
    for (let pass = 0; pass < 2; pass++) {
      ctx.fillStyle = 'rgba(' + INK + ',' + (pass ? '.20' : '.09') + ')'; ctx.beginPath();
      for (let i = 0; i < sea.length; i += 3) if ((sea[i + 2] > 0.45) === !!pass) ctx.rect(sea[i] - 0.55, sea[i + 1] - 0.55, 1.1, 1.1);
      ctx.fill();
    }
    // Land, shaded by light.
    const base = Math.max(0.9, R / 175);
    for (let b = 0; b < buckets; b++) {
      const list = front[b]; if (!list.length) continue;
      ctx.fillStyle = 'rgba(' + INK + ',' + (0.18 + 0.82 * (b + 1) / buckets).toFixed(3) + ')';
      ctx.beginPath();
      for (let i = 0; i < list.length; i += 3) { const s = base * list[i + 2]; ctx.moveTo(list[i] + s, list[i + 1]); ctx.arc(list[i], list[i + 1], s, 0, Math.PI * 2); }
      ctx.fill();
    }
    if (hot.length) {
      ctx.fillStyle = 'rgba(' + ACCENT + ',.95)'; ctx.beginPath();
      for (let i = 0; i < hot.length; i += 3) { const s = base * 1.35 * hot[i + 2]; ctx.moveTo(hot[i] + s, hot[i + 1]); ctx.arc(hot[i], hot[i + 1], s, 0, Math.PI * 2); }
      ctx.fill();
      // Sweep plane.
      const ry = Math.abs(Math.cos(pitch + parY + dragPitch)) * 0.22 * R, rx = Math.sqrt(Math.max(0, 1 - band * band)) * R;
      ctx.strokeStyle = 'rgba(' + ACCENT + ',.45)'; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.ellipse(cx, cy - band * R, rx, ry * Math.sqrt(Math.max(0, 1 - band * band)), 0, 0, Math.PI); ctx.stroke();
    }

    drawArcs(scanning);
    drawRings(true, scanning);
    drawAnchors();
    drawRipples();
  }

  function drawRings(frontPass, scanning) {
    for (let r = 0; r < rings.length; r++) {
      const ring = rings[r], spin = ring.phase + clock * ring.speed * (scanning ? 2.4 : 1);
      const ct = Math.cos(ring.tilt), st = Math.sin(ring.tilt), cr = Math.cos(ring.roll), sr = Math.sin(ring.roll);
      const sat = ring.phase + clock * ring.satSpeed * (scanning ? 2.2 : 1);
      ctx.fillStyle = 'rgba(' + INK + ',' + (frontPass ? '.42' : '.16') + ')';
      ctx.beginPath();
      for (let i = 0; i < ring.count; i++) {
        const a = spin + i / ring.count * Math.PI * 2;
        ringPoint(ring.radius, a, ct, st, cr, sr);
        if ((tmp[2] >= 0) !== frontPass || hidden(tmp)) continue;
        project(tmp, scr); const s = 0.75 * scr[2];
        ctx.moveTo(scr[0] + s, scr[1]); ctx.arc(scr[0], scr[1], s, 0, Math.PI * 2);
      }
      ctx.fill();
      // Satellite with fading trail.
      for (let k = 14; k >= 0; k--) {
        ringPoint(ring.radius, sat - k * 0.035 * Math.sign(ring.satSpeed), ct, st, cr, sr);
        if ((tmp[2] >= 0) !== frontPass || hidden(tmp)) continue;
        project(tmp, scr);
        const lead = k === 0, s = (lead ? 3.6 : 2.2 - k * 0.12) * scr[2];
        if (lead) {
          const g = ctx.createRadialGradient(scr[0], scr[1], 0, scr[0], scr[1], s * 4.5);
          g.addColorStop(0, 'rgba(' + ACCENT + ',.35)'); g.addColorStop(1, 'rgba(' + ACCENT + ',0)');
          ctx.fillStyle = g; ctx.beginPath(); ctx.arc(scr[0], scr[1], s * 4.5, 0, Math.PI * 2); ctx.fill();
        }
        ctx.fillStyle = 'rgba(' + ACCENT + ',' + (lead ? 1 : 0.5 - k * 0.032).toFixed(3) + ')';
        ctx.beginPath(); ctx.arc(scr[0], scr[1], Math.max(0.4, s), 0, Math.PI * 2); ctx.fill();
      }
    }
  }
  function ringPoint(radius, a, ct, st, cr, sr) {
    const x = Math.cos(a) * radius, z = Math.sin(a) * radius;
    const y1 = -z * st, z1 = z * ct;                 // tilt around X
    const x2 = x * cr - y1 * sr, y2 = x * sr + y1 * cr; // roll around Z
    // Rings follow camera pitch but keep their own spin.
    tmp[0] = x2; tmp[1] = y2 * cpt - z1 * spt; tmp[2] = y2 * spt + z1 * cpt;
  }

  const seg = [0, 0, 0];
  function arcPoint(arc, t) {
    const p = slerp(arc.a, arc.b, t), lift = 1 + arc.lift * Math.sin(Math.PI * t);
    seg[0] = p[0] * lift; seg[1] = p[1] * lift; seg[2] = p[2] * lift; return rot(seg, tmp);
  }
  function drawArcs(scanning) {
    const steps = 42;
    for (let i = arcs.length - 1; i >= 0; i--) {
      const arc = arcs[i], life = arc.age / arc.dur;
      if (life >= 1.35) { arcs.splice(i, 1); continue; }
      const fade = life < 0.15 ? life / 0.15 : life > 1 ? 1 - (life - 1) / 0.35 : 1;
      const head = Math.min(1, life * 1.25), tail = Math.max(0, head - 0.38);
      // Ghost track.
      ctx.strokeStyle = 'rgba(' + INK + ',' + (0.16 * fade).toFixed(3) + ')'; ctx.lineWidth = 0.8; ctx.setLineDash([2, 3]);
      strokeRange(arc, 0, head, steps);
      ctx.setLineDash([]);
      // Bright pulse.
      const color = arc.hot ? ACCENT : INK;
      for (let k = 0; k < 6; k++) {
        const a = tail + (head - tail) * k / 6, b = tail + (head - tail) * (k + 1) / 6;
        ctx.strokeStyle = 'rgba(' + color + ',' + ((0.12 + 0.88 * (k + 1) / 6) * fade).toFixed(3) + ')';
        ctx.lineWidth = 0.6 + 1.4 * (k + 1) / 6; strokeRange(arc, a, b, 8);
      }
      if (life >= 1 && !arc.landed) {
        arc.landed = true; rot(arc.b, tmp);
        if (tmp[2] > 0.02) ripples.push({p: arc.b, age: 0, hot: arc.hot});
      }
    }
  }
  function strokeRange(arc, a, b, steps) {
    if (b <= a) return;
    ctx.beginPath(); let pen = false;
    for (let s = 0; s <= steps; s++) {
      const v = arcPoint(arc, a + (b - a) * s / steps);
      if (v[2] < 0.02) { pen = false; continue; }
      project(v, scr);
      if (pen) ctx.lineTo(scr[0], scr[1]); else { ctx.moveTo(scr[0], scr[1]); pen = true; }
    }
    ctx.stroke();
  }
  function drawRipples() {
    for (let i = ripples.length - 1; i >= 0; i--) {
      const r = ripples[i]; if (r.age > 1400) { ripples.splice(i, 1); continue; }
      rot(r.p, tmp); if (hidden(tmp)) continue; project(tmp, scr);
      const t = r.age / 1400;
      ctx.strokeStyle = 'rgba(' + (r.hot ? ACCENT : INK) + ',' + (0.6 * (1 - t)).toFixed(3) + ')'; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.ellipse(scr[0], scr[1], 3 + t * 18, (3 + t * 18) * Math.max(0.3, tmp[2]), 0, 0, Math.PI * 2); ctx.stroke();
    }
  }
  function drawAnchors() {
    const box = anchors.length ? canvas.getBoundingClientRect() : null;
    const sbox = anchors.length ? stage.getBoundingClientRect() : null;
    anchors.forEach((a) => {
      rot(a.p, tmp); const z = tmp[2]; project(tmp, scr);
      const vis = Math.max(0, Math.min(1, (z - 0.08) * 4));
      if (z > -0.05) {
        const pulse = ((clock + a.pulse * 1000) % 2200) / 2200;
        ctx.strokeStyle = 'rgba(' + ACCENT + ',' + (0.55 * (1 - pulse) * vis).toFixed(3) + ')'; ctx.lineWidth = 1;
        ctx.beginPath(); ctx.arc(scr[0], scr[1], 3 + pulse * 12, 0, Math.PI * 2); ctx.stroke();
        ctx.fillStyle = 'rgba(' + ACCENT + ',' + vis.toFixed(3) + ')';
        ctx.beginPath(); ctx.arc(scr[0], scr[1], 2.6, 0, Math.PI * 2); ctx.fill();
      }
      if (!a.w) a.w = a.el.offsetWidth;
      const x = Math.max(4, Math.min(scr[0] + box.left - sbox.left, sbox.width - a.w - 22)), y = scr[1] + box.top - sbox.top;
      a.el.style.transform = 'translate3d(' + x.toFixed(1) + 'px,' + y.toFixed(1) + 'px,0)';
      a.el.style.opacity = vis.toFixed(3);
      a.el.classList.toggle('is-back', vis < 0.3);
    });
  }

  function step(now) {
    raf = 0;
    const dt = Math.min(50, last ? now - last : 16); last = now;
    const scanning = document.body.classList.contains('scanning') || o.alwaysScan;
    clock += dt * (scanning ? 1.6 : 1);
    speed += ((scanning ? 0.00055 : 0.00015) - speed) * 0.04;
    if (!dragging) { yaw += speed * dt + yawVel * dt; yawVel *= Math.pow(0.94, dt / 16); dragPitch *= Math.pow(0.97, dt / 16); }
    parX += (tParX - parX) * 0.06; parY += (tParY - parY) * 0.06;
    arcs.forEach((a) => { a.age += dt * (scanning ? 1.4 : 1); });
    ripples.forEach((r) => { r.age += dt; });
    spawnIn -= dt;
    if (spawnIn <= 0 && arcs.length < (scanning ? 18 : 9)) { spawnArc(scanning); spawnIn = scanning ? 240 : 760 + Math.random() * 500; }
    draw();
    if (running()) raf = requestAnimationFrame(step);
  }
  function running() { return visible && !document.hidden && !reduceMotion.matches; }
  function kick() { if (!raf && running()) { last = 0; raf = requestAnimationFrame(step); } }

  if (o.interactive) {
    canvas.addEventListener('pointerdown', (e) => {
      dragging = true; lastX = e.clientX; lastY = e.clientY; yawVel = 0;
      canvas.setPointerCapture(e.pointerId); canvas.classList.add('is-dragging');
    });
    canvas.addEventListener('pointermove', (e) => {
      if (!dragging) return;
      const dx = e.clientX - lastX, dy = e.clientY - lastY; lastX = e.clientX; lastY = e.clientY;
      yaw += dx * 0.0062; yawVel = dx * 0.00042; dragPitch = Math.max(-0.5, Math.min(0.5, dragPitch + dy * 0.004));
      if (!running()) draw();
    });
    const end = () => { dragging = false; canvas.classList.remove('is-dragging'); };
    canvas.addEventListener('pointerup', end); canvas.addEventListener('pointercancel', end);
    stage.addEventListener('pointermove', (e) => {
      if (!finePointer.matches || dragging) return;
      const b = stage.getBoundingClientRect();
      tParX = ((e.clientX - b.left) / b.width - 0.5) * 0.5; tParY = ((e.clientY - b.top) / b.height - 0.5) * 0.24;
    });
    stage.addEventListener('pointerleave', () => { tParX = 0; tParY = 0; });
  }

  if ('ResizeObserver' in window) new ResizeObserver(resize).observe(canvas); else window.addEventListener('resize', resize);
  if ('IntersectionObserver' in window) new IntersectionObserver((entries) => { visible = entries[0].isIntersecting; kick(); }).observe(canvas);
  document.addEventListener('visibilitychange', kick);
  reduceMotion.addEventListener && reduceMotion.addEventListener('change', () => { resize(); kick(); });
  new MutationObserver(kick).observe(document.body, {attributes: true, attributeFilter: ['class']});
  resize();
  if (reduceMotion.matches) { arcs = []; draw(); }
  kick();
}

// Cursor-following dot spotlight on the paper texture.
function spotlight() {
  if (!finePointer.matches || reduceMotion.matches) return;
  let x = -999, y = -999, queued = false;
  window.addEventListener('pointermove', (e) => {
    x = e.clientX; y = e.clientY;
    if (queued) return; queued = true;
    requestAnimationFrame(() => { queued = false; root.style.setProperty('--mx', x + 'px'); root.style.setProperty('--my', y + 'px'); });
  }, {passive: true});
}

// Gentle 3D tilt with a moving glare on marked surfaces.
function tilt() {
  if (!finePointer.matches || reduceMotion.matches) return;
  document.querySelectorAll('[data-tilt]').forEach((el) => {
    el.addEventListener('pointermove', (e) => {
      const b = el.getBoundingClientRect(), px = (e.clientX - b.left) / b.width, py = (e.clientY - b.top) / b.height;
      el.style.setProperty('--ry', ((px - 0.5) * 7).toFixed(2) + 'deg'); el.style.setProperty('--rx', ((0.5 - py) * 7).toFixed(2) + 'deg');
      el.style.setProperty('--gx', (px * 100).toFixed(1) + '%'); el.style.setProperty('--gy', (py * 100).toFixed(1) + '%');
      el.classList.add('is-tilting');
    });
    el.addEventListener('pointerleave', () => { el.style.setProperty('--rx', '0deg'); el.style.setProperty('--ry', '0deg'); el.classList.remove('is-tilting'); });
  });
}

function reveal() {
  const els = document.querySelectorAll('[data-reveal]');
  if (!('IntersectionObserver' in window) || reduceMotion.matches) { els.forEach((el) => el.classList.add('in')); return; }
  const io = new IntersectionObserver((entries) => entries.forEach((e) => {
    if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); }
  }), {rootMargin: '0px 0px -8% 0px'});
  els.forEach((el) => io.observe(el));
}

function headerState() {
  const top = document.querySelector('.top'); if (!top) return;
  const update = () => top.classList.toggle('is-stuck', window.scrollY > 12);
  window.addEventListener('scroll', update, {passive: true}); update();
}

const hero = document.getElementById('globe');
if (hero) Globe(hero, {dots: innerWidth < 700 ? 7000 : 12000, rings: 2, anchors: Array.from(document.querySelectorAll('.stage-anchor')), scale: 0.3});
const mini = document.getElementById('miniglobe');
if (mini) Globe(mini, {dots: 3200, rings: 1, scale: 0.27, interactive: false});
spotlight(); tilt(); reveal(); headerState();
})();
