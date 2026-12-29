/* The light field: one cloud of points that forms IRIS, then whatever she is checking.
 * Raw WebGL2, no library, presentation only: it reads no data and makes no request beyond its two own pictures.
 *
 * Any element <div class="slot" data-shape="iris|globe|device|wallet|letter|coin|pro"> is a place the light can go;
 * the slot nearest the middle of the screen gets it. Pages may call, always with ?. because it can be absent:
 *   IRISStage.refresh()          after slots were added, removed or resized
 *   IRISStage.scan(n), .stopScan()   n passes of the scanning band (Infinity while a check runs)
 *   IRISStage.pulse()            one bright beat, for something finished or cut
 *   IRISStage.home(lat, lon)     where the globe faces and the pin stands; home(null) removes the pin
 * Without WebGL, without a graphics chip, or under reduced motion, pages keep a still picture and work the same.
 * A slow machine gets fewer pixels, then fewer points, then a light that only moves when the page does. */
window.IRISStage = (() => {
  'use strict';
  const root = document.documentElement;
  const none = () => {};
  const asleep = Object.freeze({ ok: false, refresh: none, scan: none, stopScan: none, pulse: none, home: none, recenter: none, drag: none });
  try { return start(); } catch { root.classList.add('no-gl'); return asleep; }
  function start() {
  const glow = document.createElement('div'); glow.id = 'glow'; glow.setAttribute('aria-hidden', 'true');
  const canvas = document.createElement('canvas'); canvas.id = 'gl'; canvas.setAttribute('aria-hidden', 'true');
  const pin = document.createElement('div'); pin.id = 'pin'; pin.setAttribute('aria-hidden', 'true'); pin.innerHTML = '<i></i><span>You, roughly</span>';
  document.body.prepend(glow, canvas, pin);
  const calm = matchMedia('(prefers-reduced-motion: reduce)');
  const small = Math.min(innerWidth, innerHeight) < 600;
  const N = small ? 42000 : 84000;
  const SHADE = Math.round(N * 0.09);           // soft dark points that give each shape a body
  let HOME = { lat: 22, lon: 8 }, located = false; // where the globe faces until the connection is found
  const gl = canvas.getContext('webgl2', { alpha: true, antialias: false, premultipliedAlpha: true, powerPreference: 'high-performance', failIfMajorPerformanceCaveat: true });
  if (!gl) { root.classList.add('no-gl'); return asleep; }
  // Points drawn by the processor would make the whole page stutter: those machines keep the still picture.
  const chip = gl.getExtension('WEBGL_debug_renderer_info');
  if (/swiftshader|llvmpipe|softpipe|software|basic render/i.test(gl.getParameter(chip ? chip.UNMASKED_RENDERER_WEBGL : gl.RENDERER))) { canvas.remove(); pin.remove(); root.classList.add('no-gl'); return asleep; }
  const api = { ok: true };

  const VS = `#version 300 es
  precision highp float;
  layout(location=0) in vec4 a; layout(location=1) in vec4 b; layout(location=2) in vec4 r;
  uniform float uT,uTime,uScale,uDpr,uScan,uPulse,uBack,uLive,uFade; uniform vec2 uCenter,uRes,uRot;
  out float vL; out float vK; out float vA;
  void main(){
    float d=r.x*.42; float p=clamp((uT-d)/.58,0.,1.); p=p*p*(3.-2.*p);
    vec3 q=mix(a.xyz,b.xyz,p); float l=mix(a.w,b.w,p);
    float arc=sin(p*3.14159);
    vec3 dir=normalize(r.yzx-.5+1e-4);
    float ang=arc*(.7+r.y*1.1); float c0=cos(ang),s0=sin(ang);
    q=mix(q,vec3(q.x*c0-q.z*s0,q.y,q.x*s0+q.z*c0),arc*.8)+dir*arc*(.10+.42*r.z*r.z);
    q+=uLive*.0045*vec3(sin(uTime*1.1+r.y*40.),cos(uTime*.9+r.z*40.),sin(uTime*1.3+r.x*40.));
    q+=dir*uPulse*.05*r.z;
    float cy=cos(uRot.x),sy=sin(uRot.x),cx=cos(uRot.y),sx=sin(uRot.y);
    q=vec3(q.x*cy+q.z*sy,q.y,-q.x*sy+q.z*cy);
    q=vec3(q.x,q.y*cx-q.z*sx,q.y*sx+q.z*cx);
    float persp=1./(1.-q.z*.2);
    vec2 px=uCenter+q.xy*vec2(1.,-1.)*persp*uScale;
    gl_Position=vec4(px/uRes*vec2(2.,-2.)+vec2(-1.,1.),0.,1.);
    float hide=mix(1.,smoothstep(-.12,.3,q.z),uBack);
    float beam=exp(-pow((q.y-uScan)*11.,2.));
    float tw=.86+.14*sin(uTime*(1.2+r.y*2.4)+r.z*60.)*uLive;
    vK=r.w; float k=uScale/420.;
    if(r.w>.5){ gl_PointSize=clamp(64.*k*uDpr*persp,4.,220.); vL=0.; vA=.062*l*hide*(1.-arc*.8)*uFade; }
    else { vL=clamp(l*tw+beam*.9+uPulse*.35,0.,1.6);
      gl_PointSize=clamp((.85+l*1.15+beam*1.3+uPulse*.6)*uDpr*persp*mix(.72,1.12,clamp(k,0.,1.2)),1.,9.);
      vA=clamp((.2+.85*l+beam*.8)*hide,0.,1.)*uFade; }
  }`;
  const FS = `#version 300 es
  precision mediump float; in float vL; in float vK; in float vA; uniform vec3 uShade,uLow,uHigh; out vec4 o;
  void main(){ vec2 c=gl_PointCoord-.5; float d=length(c)*2.;
    if(vK>.5){ float m=exp(-d*d*3.2)*smoothstep(1.,.7,d)*vA; o=vec4(uShade*m,m); return; }
    float m=smoothstep(1.,.55,d)*vA; vec3 col=mix(uLow,uHigh,clamp(vL,0.,1.)); o=vec4(col*m,m); }`;
  const sh = (t, s) => { const x = gl.createShader(t); gl.shaderSource(x, s); gl.compileShader(x); if (!gl.getShaderParameter(x, gl.COMPILE_STATUS)) throw Error(gl.getShaderInfoLog(x)); return x; };
  const prog = gl.createProgram(); gl.attachShader(prog, sh(gl.VERTEX_SHADER, VS)); gl.attachShader(prog, sh(gl.FRAGMENT_SHADER, FS)); gl.linkProgram(prog); gl.useProgram(prog);
  const U = {}; for (const n of ['uT', 'uTime', 'uScale', 'uDpr', 'uScan', 'uPulse', 'uBack', 'uLive', 'uFade', 'uCenter', 'uRes', 'uRot', 'uShade', 'uLow', 'uHigh']) U[n] = gl.getUniformLocation(prog, n);
  const buf = i => { const b = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.bufferData(gl.ARRAY_BUFFER, N * 16, i === 2 ? gl.STATIC_DRAW : gl.DYNAMIC_DRAW); gl.enableVertexAttribArray(i); gl.vertexAttribPointer(i, 4, gl.FLOAT, false, 0, 0); return b; };
  const bA = buf(0), bB = buf(1), bR = buf(2);
  gl.enable(gl.BLEND); gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA); gl.disable(gl.DEPTH_TEST);

  canvas.addEventListener('webglcontextlost', () => { root.classList.add('no-gl'); ready = false; });

  // Repeatable randomness, so the shapes are the same on every visit.
  let seed = 7; const rnd = () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 4294967296; };
  const R = new Float32Array(N * 4);
  for (let i = 0; i < N; i++) { R[i * 4] = rnd(); R[i * 4 + 1] = rnd(); R[i * 4 + 2] = rnd(); R[i * 4 + 3] = i < SHADE ? 1 : 0; }
  gl.bindBuffer(gl.ARRAY_BUFFER, bR); gl.bufferSubData(gl.ARRAY_BUFFER, 0, R);

  // ---- helpers for building shapes -------------------------------------------------
  const blank = () => { const f = new Float32Array(N * 4); f.at = 0; return f; };
  function pick(weights, count, each) {              // choose pixels in proportion to their weight
    const cum = new Float64Array(weights.length); let t = 0;
    for (let i = 0; i < weights.length; i++) { t += weights[i]; cum[i] = t; }
    for (let n = 0; n < count; n++) { const x = (n + rnd()) / count * t; let lo = 0, hi = cum.length - 1; while (lo < hi) { const m = (lo + hi) >> 1; cum[m] < x ? lo = m + 1 : hi = m; } each(lo, n); }
  }
  const order = (() => { const o = new Uint32Array(N - SHADE); for (let i = 0; i < o.length; i++) o[i] = SHADE + i; for (let i = o.length - 1; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); const t = o[i]; o[i] = o[j]; o[j] = t; } return o; })();
  const put = (f, x, y, z, l) => { if (f.at >= order.length) return; const i = order[f.at++] * 4; f[i] = x; f[i + 1] = y; f[i + 2] = z; f[i + 3] = l; };
  const shade = (f, fn) => { for (let i = 0; i < SHADE; i++) { const [x, y, z, l] = fn(rnd(), rnd()); f.set([x, y, z, l ?? 1], i * 4); } };
  function plane(f, share, w, h, draw, place, edge = 1) { // draw on paper, then place each dot in space
    const c = document.createElement('canvas'); c.width = w; c.height = h; const g = c.getContext('2d', { willReadFrequently: true });
    g.strokeStyle = g.fillStyle = '#fff'; g.lineCap = g.lineJoin = 'round'; draw(g, w, h);
    const d = g.getImageData(0, 0, w, h).data, W = new Float32Array(w * h);
    for (let i = 0; i < W.length; i++) W[i] = d[i * 4 + 3] / 255 * d[i * 4] / 255;
    pick(W, Math.floor(order.length * share), i => { const u = (i % w + rnd()) / w, v = (Math.floor(i / w) + rnd()) / h; const p = place(u, v, W[i]); if (p) put(f, p[0], p[1], p[2], .16 + .84 * Math.pow(W[i], .8) * edge); });
  }
  const spin = ([x, y, z], yaw, pitch = 0) => { const c = Math.cos(yaw), s = Math.sin(yaw), X = x * c + z * s, Z = -x * s + z * c, a = Math.cos(pitch), b = Math.sin(pitch); return [X, y * a - Z * b, y * b + Z * a]; };
  const dust = f => { while (f.at < order.length) { const a = rnd() * 6.283, r = 1.05 + rnd() * .5; put(f, Math.cos(a) * r, Math.sin(a) * r * .9, rnd() - .5, .12 + rnd() * .2); } };

  // ---- IRIS, from her own portrait ---------------------------------------------------
  const depth = (x, y) => {                          // 400 x 400 picture space to relief
    const fx = (x - 213) / 63, fy = (y - 142) / 90, fr = Math.hypot(fx, fy);
    const hx = (x - 198) / 128, hy = (y - 168) / 146, hr = Math.min(1, Math.hypot(hx, hy));
    const sx = (x - 192) / 178; const chest = Math.max(0, 1 - sx * sx);
    let z = .5 * Math.sqrt(1 - hr * hr) - .06;
    if (fr < 1) z = Math.max(z - .1, .3 + .3 * Math.sqrt(1 - fr * fr));
    else if (fr < 1.35) z += .16 * (1 - (fr - 1) / .35);
    if (y > 250) { const k = Math.min(1, (y - 250) / 60); z = z * (1 - k) + (.34 * Math.sqrt(chest) - .02) * k; }
    return z;
  };
  let art, land, spot = null;
  function iris(f, share = 1, s = 1, dy = 0) {
    const W = new Float32Array(160000), L = new Float32Array(160000);
    for (let i = 0; i < 160000; i++) { const x = i % 400, y = i / 400 | 0, l = (art[i * 4] * .5 + art[i * 4 + 1] * .3 + art[i * 4 + 2] * .2) / 255; const v = Math.max(0, l - .27) / .73; L[i] = v; const edge = Math.min(1, x / 26, (400 - x) / 26, (400 - y) / 34, y / 14); W[i] = Math.pow(v, 1.5) * edge * (y > 112 && y < 156 && x > 148 && x < 280 && v > .7 ? 2.1 : 1); }
    pick(W, Math.floor(order.length * share), i => { const x = i % 400 + rnd(), y = (i / 400 | 0) + rnd(); put(f, (x - 200) / 200 * s, (200 - y) / 200 * s + dy, (depth(x, y) - .12) * s + (rnd() - .5) * .012, Math.min(1.15, .04 + Math.pow(L[i], 1.7) * 1.5)); });
    shade(f, (a, b) => { let x, y; for (let t = 0; t < 40; t++) { x = 30 + rnd() * 310; y = 45 + rnd() * 340; const inHead = Math.hypot((x - 206) / 74, (y - 172) / 112) < 1, inBody = y > 300 && Math.abs(x - 186) < 128; if (inHead || inBody && rnd() < .5) break; } const face = Math.hypot((x - 213) / 60, (y - 142) / 86) < 1; return [(x - 200) / 200 * s, (200 - y) / 200 * s + dy, depth(x, y) * s - .1, face ? 1.5 : .7]; });
  }

  const build = {
    iris() { const f = blank(); iris(f); dust(f); return f; },
    pro() {
      const f = blank(); iris(f, .8, .86, -.08);
      for (const [r, tilt, roll, n] of [[1.12, 1.18, .32, .085], [1.24, 1.3, -.26, .075]]) for (let i = 0, m = Math.floor(order.length * n); i < m; i++) { const a = i / m * 6.2832, j = (rnd() - .5) * .016; let p = [Math.cos(a) * (r + j), 0, Math.sin(a) * (r + j)]; p = spin(p, 0, tilt - .86); const c = Math.cos(roll), s = Math.sin(roll); put(f, p[0] * c - p[1] * s, p[0] * s + p[1] * c - .02, p[2], .5 + .5 * Math.pow(Math.abs(Math.sin(a * 1.5)), 3)); }
      dust(f); return f;
    },
    globe() {
      const f = blank(), r = .92, la0 = HOME.lat * Math.PI / 180;
      const at = (lat, lon) => { const a = lat * Math.PI / 180, o = (lon - HOME.lon) * Math.PI / 180; const v = [Math.cos(a) * Math.sin(o) * r, Math.sin(a) * r, Math.cos(a) * Math.cos(o) * r]; return spin(v, 0, la0 * .72); };
      spot = at(HOME.lat, HOME.lon);
      const isLand = (lat, lon) => { if (Math.abs(lat) > 84) return lat < 0; const y = (1 - Math.asinh(Math.tan(lat * Math.PI / 180)) / Math.PI) / 2, x = (lon + 180) / 360; return land[((Math.min(1023, y * 1024) | 0) * 1024 + (Math.min(1023, x * 1024) | 0)) * 4] > 128; };
      const M = 230000, want = Math.floor(order.length * .8); let got = 0;   // an even lattice, land only
      for (let i = 0; i < M && got < want; i++) { const j = (i * 104729) % M, y = 1 - 2 * (j + .5) / M, lat = Math.asin(y) * 180 / Math.PI, lon = ((j * 137.50776405) % 360) - 180; if (isLand(lat, lon)) { const p = at(lat, lon); put(f, p[0], p[1], p[2], .42 + rnd() * .4); got++; } }
      for (let i = 0, m = Math.floor(order.length * .1); i < m; i++) { const par = i % 2; const lat = par ? (Math.floor(rnd() * 11) - 5) * 15 : rnd() * 160 - 80, lon = par ? rnd() * 360 : Math.floor(rnd() * 24) * 15; const p = at(lat, lon); put(f, p[0], p[1], p[2], .1); }
      while (f.at < order.length) { const a = rnd() * 6.2832, q = 1.0 + Math.pow(rnd(), 3) * .1; put(f, Math.cos(a) * r * q, Math.sin(a) * r * q, .12, .34); }
      shade(f, () => { const a = rnd() * 6.2832, q = Math.sqrt(rnd()) * .84; return [Math.cos(a) * q, Math.sin(a) * q, .2, 1]; });
      return f;
    },
    device() {
      const f = blank(), yaw = -.5, pit = .2;
      plane(f, .6, 640, 420, (g, w, h) => {
        g.lineWidth = 9; g.beginPath(); g.roundRect(8, 8, w - 16, h - 16, 26); g.globalAlpha = .1; g.fill(); g.globalAlpha = 1; g.stroke();
        g.lineWidth = 9; g.beginPath(); const X = w / 2, Y = h / 2; g.moveTo(X, Y - 128); g.lineTo(X + 100, Y - 90); g.lineTo(X + 100, Y + 4); g.quadraticCurveTo(X + 92, Y + 88, X, Y + 128); g.quadraticCurveTo(X - 92, Y + 88, X - 100, Y + 4); g.lineTo(X - 100, Y - 90); g.closePath(); g.globalAlpha = .34; g.fill(); g.globalAlpha = 1; g.stroke();
        g.lineWidth = 15; g.beginPath(); g.moveTo(X - 56, Y - 22); g.lineTo(X + 56, Y - 22); g.moveTo(X - 56, Y + 12); g.lineTo(X + 56, Y + 12); g.stroke(); // her visor: no verdict, the results give that
      }, (u, v) => { const y = (1 - v) * 1.12, tilt = .17; return spin([(u - .5) * 1.72, y * Math.cos(tilt) - .42, -y * Math.sin(tilt) - .3 + (rnd() - .5) * .015], yaw, pit); });
      plane(f, .37, 640, 400, (g, w, h) => {
        g.globalAlpha = .1; g.beginPath(); g.roundRect(4, 4, w - 8, h - 8, 22); g.fill(); g.globalAlpha = 1; g.lineWidth = 7; g.stroke();
        for (let r = 0; r < 5; r++) for (let c = 0; c < 14; c++) { g.globalAlpha = .55; g.beginPath(); g.roundRect(46 + c * 39.6, 26 + r * 38, 31, 29, 6); g.fill(); }
        g.globalAlpha = .9; g.lineWidth = 4; g.beginPath(); g.roundRect(w / 2 - 92, 236, 184, 130, 12); g.stroke();
      }, (u, v) => spin([(u - .5) * 1.72, -.44 - (rnd() > .85 ? .045 * rnd() : 0), -.3 + v * 1.12], yaw, pit), .85);
      shade(f, (a, b) => rnd() < .62 ? spin([(a - .5) * 1.6, b * 1.02 - .38, -.42], yaw, pit) : spin([(a - .5) * 1.6, -.5, -.3 + b * 1.05], yaw, pit));
      dust(f); return f;
    },
    wallet() {
      const f = blank(), yaw = -.42, pit = .16, T = .17;
      const body = (g, w, h) => {
        g.globalAlpha = .17; g.beginPath(); g.roundRect(8, 70, w - 16, h - 78, 44); g.fill(); g.globalAlpha = 1; g.lineWidth = 9; g.stroke();
        g.setLineDash([13, 13]); g.lineWidth = 4; g.globalAlpha = .75; g.beginPath(); g.roundRect(30, 92, w - 60, h - 122, 28); g.stroke(); g.setLineDash([]);
        g.globalCompositeOperation = 'destination-out'; g.globalAlpha = 1; g.beginPath(); g.roundRect(w - 206, h / 2 - 28, 206, 124, 40); g.fill(); g.globalCompositeOperation = 'source-over';
      };
      plane(f, .46, 640, 460, body, (u, v) => spin([(u - .5) * 1.74, (.5 - v) * 1.25 - .06, T + (rnd() - .5) * .02], yaw, pit));
      plane(f, .1, 640, 460, (g, w, h) => { g.lineWidth = 9; g.globalAlpha = .7; g.beginPath(); g.roundRect(8, 70, w - 16, h - 78, 44); g.stroke(); }, (u, v) => spin([(u - .5) * 1.74, (.5 - v) * 1.25 - .06, T - rnd() * T * 2], yaw, pit), .7);
      plane(f, .17, 260, 150, (g, w, h) => { g.globalAlpha = .4; g.beginPath(); g.roundRect(5, 5, w - 10, h - 10, 46); g.fill(); g.globalAlpha = 1; g.lineWidth = 8; g.stroke(); g.lineWidth = 9; g.beginPath(); g.arc(74, h / 2, 19, 0, 7); g.stroke(); }, (u, v) => spin([.32 + u * .62, (.5 - v) * .36 - .13, T + .06 + (rnd() - .5) * .02], yaw, pit));
      [[-.02, .06, .5], [-.09, .17, .36]].forEach(([dx, up, al], k) => plane(f, .1, 560, 150, (g, w, h) => { g.globalAlpha = .16; g.beginPath(); g.roundRect(5, 5, w - 10, h + 60, 30); g.fill(); g.globalAlpha = 1; g.lineWidth = 7; g.stroke(); g.globalAlpha = .8; g.lineWidth = 9; g.beginPath(); g.moveTo(44, 54); g.lineTo(150 + k * 60, 54); g.stroke(); }, (u, v) => spin([(u - .5) * 1.4 + dx, .36 + up + (1 - v) * .3 - .06, .04 - k * .12], yaw, pit), .9 - k * .2));
      shade(f, (a, b) => spin([(a - .5) * 1.6, (b - .5) * .98 - .15, .05], yaw, pit));
      dust(f); return f;
    },
    letter() {
      const f = blank(), yaw = .42, pit = .1;
      plane(f, .36, 640, 420, (g, w, h) => {
        g.globalAlpha = .2; g.beginPath(); g.moveTo(10, 14); g.lineTo(w / 2, h * .62); g.lineTo(w - 10, 14); g.lineTo(w - 10, h - 34); g.quadraticCurveTo(w - 10, h - 8, w - 36, h - 8); g.lineTo(36, h - 8); g.quadraticCurveTo(10, h - 8, 10, h - 34); g.closePath(); g.fill(); g.globalAlpha = 1; g.lineWidth = 9; g.stroke();
        g.lineWidth = 6; g.beginPath(); g.moveTo(18, h - 20); g.lineTo(w / 2 - 70, h * .52); g.moveTo(w - 18, h - 20); g.lineTo(w / 2 + 70, h * .52); g.stroke();
      }, (u, v) => spin([(u - .5) * 1.66, (.5 - v) * 1.08 - .4, .1 + (rnd() - .5) * .015], yaw, pit));
      plane(f, .33, 520, 520, (g, w, h) => {
        g.globalAlpha = .16; g.beginPath(); g.roundRect(8, 8, w - 16, h + 40, 22); g.fill(); g.globalAlpha = 1; g.lineWidth = 8; g.stroke();
        g.font = '600 170px "Funnel Display",sans-serif'; g.textBaseline = 'middle'; g.fillText('@', 40, 124);
        g.globalAlpha = .62; for (const [x, y, W] of [[230, 84, 220], [230, 132, 150]]) { g.beginPath(); g.roundRect(x, y, W, 20, 10); g.fill(); }
        g.globalAlpha = 1; for (let i = 0; i < 8; i++) { g.beginPath(); g.arc(66 + i * 44, 266, 13, 0, 7); g.fill(); }
      }, (u, v) => { const x = (u - .5) * 1.3, y = .84 - v * 1.12; return y < .07 - (1 - Math.abs(x) / .81) * .6 ? null : spin([x, y, (rnd() - .5) * .012], yaw, pit); });
      for (let i = 0, m = Math.floor(order.length * .1); i < m; i++) { const h = Math.pow(rnd(), .8), a = rnd() * 6.283, w = .12 + h * .7; const p = spin([Math.cos(a) * w * (.4 + rnd()) + .35 * h, .55 + h * .62, Math.sin(a) * w * .5], yaw, pit); put(f, p[0], p[1], p[2], (.9 - h * .7) * (.4 + rnd() * .6)); }
      shade(f, (a, b) => rnd() < .6 ? spin([(a - .5) * 1.54, (b - .5) * .96 - .4, .02], yaw, pit) : spin([(a - .5) * 1.2, .1 + b * .68, -.05], yaw, pit));
      dust(f); return f;
    },
    coin() {
      const f = blank(), yaw = -.44, pit = .14, r = .86, mark = new Path2D('M157 150H193A7 7 0 0 1 200 157V243L256 187L312 243V157A7 7 0 0 1 319 150H355A7 7 0 0 1 362 157V256A106 106 0 0 1 150 256V157A7 7 0 0 1 157 150ZM256 234L234 256L256 278L278 256Z');
      plane(f, .4, 512, 512, g => { g.translate(256, 256); g.scale(1.5, 1.5); g.translate(-256, -256); g.globalAlpha = .62; g.fill(mark, 'evenodd'); g.globalAlpha = 1; g.lineWidth = 4; g.stroke(mark); }, (u, v) => spin([(u - .5) * 2 * r, (.5 - v) * 2 * r, .15], yaw, pit));
      plane(f, .24, 512, 512, g => { g.globalAlpha = .12; g.beginPath(); g.arc(256, 256, 250, 0, 7); g.fill(); g.globalAlpha = 1; g.lineWidth = 7; g.beginPath(); g.arc(256, 256, 248, 0, 7); g.stroke(); g.globalAlpha = .6; g.lineWidth = 4; g.beginPath(); g.arc(256, 256, 226, 0, 7); g.stroke(); }, (u, v) => spin([(u - .5) * 2 * r, (.5 - v) * 2 * r, .1], yaw, pit));
      for (let i = 0, m = Math.floor(order.length * .2); i < m; i++) { const a = Math.floor(rnd() * 150) / 150 * 6.2832 + rnd() * .012, z = .1 - rnd() * .24; const p = spin([Math.cos(a) * r, Math.sin(a) * r, z], yaw, pit); put(f, p[0], p[1], p[2], .5); }
      for (let i = 0, m = Math.floor(order.length * .12); i < m; i++) { const a = rnd() * 6.2832, q = r * (1.16 + (rnd() < .5 ? .1 : 0)); const p = spin([Math.cos(a) * q, Math.sin(a) * q, -.05], yaw, pit); put(f, p[0], p[1], p[2], .22); }
      shade(f, () => { const a = rnd() * 6.2832, q = Math.sqrt(rnd()) * .8; return spin([Math.cos(a) * q, Math.sin(a) * q, 0], yaw, pit); });
      dust(f); return f;
    }
  };

  // ---- running state ---------------------------------------------------------------
  const cache = {}; const get = n => cache[n] ||= build[n]();
  let from, to = null, name = '', T = 1, tStart = 0, back0 = 0, back1 = 0, slotEl = null, last = null, k = 1, kStart = 0, prev = null;
  let yaw = 0, pitch = 0, mx = 0, my = 0, dragYaw = 0, dragPitch = 0, homing = false, scanAt = -9, scanLoops = 0, pulseAt = -9, ready = false, wanted = null, dpr = 1, t0 = performance.now(), drew = false, first = true;
  const DUR = 1500, now = () => performance.now();
  const smooth = x => x * x * (3 - 2 * x), clamp = (x, a, b) => Math.min(b, Math.max(a, x));
  function thin() { for (const [i, b] of [[0, bA], [1, bB], [2, bR]]) { gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.vertexAttribPointer(i, 4, gl.FLOAT, false, 32, 0); } } // every other point
  function load() { gl.bindBuffer(gl.ARRAY_BUFFER, bA); gl.bufferSubData(gl.ARRAY_BUFFER, 0, from); gl.bindBuffer(gl.ARRAY_BUFFER, bB); gl.bufferSubData(gl.ARRAY_BUFFER, 0, to); }
  function snapshot() { if (T >= 1) return to; const o = new Float32Array(N * 4); for (let i = 0; i < N; i++) { const p = smooth(clamp((T - R[i * 4] * .42) / .58, 0, 1)); for (let j = 0; j < 4; j++) o[i * 4 + j] = from[i * 4 + j] + (to[i * 4 + j] - from[i * 4 + j]) * p; } return o; }
  const shape = (n, el) => {
    wanted = [n, el]; if (!ready) return;
    if (el !== slotEl) { prev = last; slotEl = el; k = prev && !calm.matches ? 0 : 1; kStart = now(); }
    if (n === name) return;
    from = to ? snapshot() : scatter(); to = get(n); back0 = back0 + (back1 - back0) * smooth(T); back1 = n === 'globe' ? 1 : 0; name = n; load();
    T = calm.matches ? 1 : 0; tStart = now(); dragYaw = dragPitch = 0; homing = false; still = 0; canvas.dataset.shape = n;
  };
  function scatter() { const o = new Float32Array(N * 4); for (let i = 0; i < N; i++) { const a = R[i * 4] * 6.283, r = 1.1 + R[i * 4 + 1] * 1.5; o.set([Math.cos(a) * r, (R[i * 4 + 2] - .5) * 2.6, Math.sin(a) * r * .6, i < SHADE ? 0 : .16], i * 4); } return o; }
  api.scan = (loops = 1) => { scanAt = now(); scanLoops = loops; };
  api.stopScan = () => { scanLoops = Math.min(scanLoops, Math.ceil((now() - scanAt) / 1500)); };
  api.pulse = () => { pulseAt = now(); };
  api.drag = (dx, dy) => { dragYaw += dx * .006; dragPitch = clamp(dragPitch + dy * .005, -.9, .9); homing = false; };
  api.recenter = () => { homing = true; };
  const project = p => { const cy = Math.cos(yaw), sy = Math.sin(yaw), cx = Math.cos(pitch), sx = Math.sin(pitch); let x = p[0] * cy + p[2] * sy, z = -p[0] * sy + p[2] * cy, y = p[1]; const y2 = y * cx - z * sx, z2 = y * sx + z * cx, s = 1 / (1 - z2 * .2); return last ? { x: last.x + x * s * last.s, y: last.y - y2 * s * last.s, front: z2 > .12 } : null; };
  addEventListener('pointermove', e => { if (e.pointerType === 'mouse') { mx = e.clientX / innerWidth * 2 - 1; my = e.clientY / innerHeight * 2 - 1; } }, { passive: true });
  const rectOf = el => { if (!el?.isConnected) return null; const r = el.getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2, s: Math.min(r.width, r.height) / 2, top: r.top, bottom: r.bottom }; };
  root.dataset.light = 'on';
  const palettes = { uv: [[.055, .015, .27], [.56, .45, 1], [1, .985, 1]], hans: [[.01, .025, .13], [.33, .5, 1], [.96, .98, 1]] }; let pal = palettes.uv.map(x => x.slice());
  const palette = () => root.dataset.world === 'hans' ? 'hans' : 'uv';
  let beat = -1e4;
  // Watch the pace: under about 24 frames a second for a while, draw less. It never climbs back within a visit.
  let load3 = 0, pace = 16, seen = 0, seat = '';
  function frame() {
    requestAnimationFrame(frame);
    const n = now(), gap = n - beat; beat = n; still = 0;
    if (gap < 250 && drew) { pace += (gap - pace) * .05; if (pace > 42 && ++seen > 30 && load3 < 3) { load3++; pace = 16; seen = 0; if (load3 === 2) thin(); } else if (pace <= 42) seen = 0; }
    if (load3 === 3 && T >= 1 && k >= 1 && scanLoops * 1500 < n - scanAt && n - pulseAt > 900) {
      const box = rectOf(slotEl), now3 = box ? `${name} ${Math.round(box.x)} ${Math.round(box.y)} ${Math.round(box.s)} ${dragYaw.toFixed(2)}` : '';
      if (now3 === seat) return; seat = now3;
    }
    paint();
  }
  // A covered page gets no animation frames: draw the finished shape a couple of times instead, then rest.
  let still = 0;
  setInterval(() => { if (ready && slotEl && still < 3 && now() - beat > 700) { still++; paint(true); } }, 500);
  function paint(finished) {
    if (!ready || !slotEl) return; if (finished) { tStart = -1e5; kStart = -1e5; }
    const n = now(), time = (n - t0) / 1000, W = innerWidth, H = innerHeight;
    const D = Math.min(devicePixelRatio || 1, load3 ? 1 : 2); if (canvas.width !== Math.round(W * D) || canvas.height !== Math.round(H * D)) { dpr = D; canvas.width = Math.round(W * D); canvas.height = Math.round(H * D); gl.viewport(0, 0, canvas.width, canvas.height); }
    if (T < 1) T = clamp((n - tStart) / (first ? 2100 : DUR), 0, 1); if (T >= 1) first = false;
    if (k < 1) k = clamp((n - kStart) / 1150, 0, 1);
    const r = rectOf(slotEl); if (!r) return; const e = smooth(k); last = prev && k < 1 ? { x: prev.x + (r.x - prev.x) * e, y: prev.y + (r.y - prev.y) * e, s: prev.s + (r.s - prev.s) * e } : { x: r.x, y: r.y, s: r.s };
    const visible = last.y + last.s * 1.5 > 0 && last.y - last.s * 1.5 < H;
    if (!visible) { if (drew) { gl.clearColor(0, 0, 0, 0); gl.clear(gl.COLOR_BUFFER_BIT); drew = false; } mark(); return; }
    if (homing) { dragYaw *= .9; dragPitch *= .9; }
    const live = calm.matches ? 0 : 1, globe = name === 'globe';
    const ty = live * (globe ? dragYaw + Math.sin(time * .16) * .1 + mx * .06 : mx * .3 + Math.sin(time * .5) * .05 + (name === 'coin' ? Math.sin(time * .7) * .35 : 0)) + (live ? 0 : dragYaw);
    const tp = globe ? dragPitch + live * my * .04 : live * (my * .11 + Math.sin(time * .37) * .02);
    yaw += (ty - yaw) * .075; pitch += (tp - pitch) * .075;
    const sEl = n - scanAt, loops = sEl / 1500, scan = loops < scanLoops ? 1.25 - 2.5 * smooth(loops % 1) : 9, pulse = Math.max(0, 1 - (n - pulseAt) / 900) ** 2;
    palettes[palette()].forEach((c, i) => c.forEach((v, j) => pal[i][j] += (v - pal[i][j]) * .05));
    gl.clearColor(0, 0, 0, 0); gl.clear(gl.COLOR_BUFFER_BIT);
    gl.uniform1f(U.uT, T); gl.uniform1f(U.uTime, live * time); gl.uniform1f(U.uScale, last.s * dpr); gl.uniform1f(U.uDpr, dpr); gl.uniform1f(U.uScan, scan); gl.uniform1f(U.uPulse, pulse * live);
    gl.uniform1f(U.uBack, back0 + (back1 - back0) * smooth(T)); gl.uniform1f(U.uLive, live); gl.uniform1f(U.uFade, 1);
    gl.uniform2f(U.uCenter, last.x * dpr, last.y * dpr); gl.uniform2f(U.uRes, canvas.width, canvas.height); gl.uniform2f(U.uRot, yaw, pitch);
    gl.uniform3fv(U.uShade, pal[0]); gl.uniform3fv(U.uLow, pal[1]); gl.uniform3fv(U.uHigh, pal[2]);
    gl.drawArrays(gl.POINTS, 0, load3 > 1 ? N >> 1 : N); drew = true; mark();
  }
  const pixels = (src, w) => new Promise((ok, no) => { const i = new Image(); i.onload = () => { const c = document.createElement('canvas'); c.width = c.height = w; const g = c.getContext('2d', { willReadFrequently: true }); g.drawImage(i, 0, 0, w, w); ok(g.getImageData(0, 0, w, w).data); }; i.onerror = no; i.src = src; });
  Promise.all([pixels('/assets/iris-light-portrait.jpg', 400), pixels('/assets/iris-light-land.png', 1024), Promise.race([document.fonts?.load('600 100px "Funnel Display"').catch(() => 0), new Promise(ok => setTimeout(ok, 1500))])]).then(([a, l]) => {
    art = a; land = l; ready = true;
    // Coming from another page of the app, the light starts in the shape it had there.
    let before = null; try { before = sessionStorage.getItem('iris-light'); } catch {}
    if (before && build[before] && !calm.matches) { to = get(before); name = before; back1 = before === 'globe' ? 1 : 0; first = false; }
    aim();
    const soon = window.requestIdleCallback || (f => setTimeout(f, 200)), rest = () => { const n = slots().map(s => s.dataset.shape).concat(document.querySelector('.portal-sidebar') && document.getElementById('modal') ? ['iris', 'globe', 'device', 'wallet', 'letter'] : []).find(x => build[x] && !cache[x]); if (n) soon(() => { get(n); rest(); }); };
    setTimeout(rest, 2300);
  }).catch(() => root.classList.add('no-gl'));

  // ---- which scene has the light -----------------------------------------------------
  const slots = () => [...document.querySelectorAll('.slot[data-shape]')].filter(el => el.offsetParent !== null && build[el.dataset.shape]);
  function aim() {
    const mid = innerHeight / 2; let best = null, far = Infinity;
    for (const el of slots()) { const r = el.getBoundingClientRect(), d = Math.abs(r.top + r.height / 2 - mid); if (d < far) { far = d; best = el; } }
    if (best) shape(best.dataset.shape, best);
    else { slotEl = null; wanted = null; if (drew) { gl.clear(gl.COLOR_BUFFER_BIT); drew = false; } pin.classList.remove('on'); }
  }
  api.refresh = aim;
  addEventListener('scroll', aim, { passive: true });
  addEventListener('resize', aim);
  addEventListener('pagehide', () => { try { if (name) sessionStorage.setItem('iris-light', name); } catch {} });
  function mark() {
    const q = located && name === 'globe' && T >= 1 && spot ? project(spot) : null;
    pin.classList.toggle('on', !!(q && q.front && q.y > 40 && q.y < innerHeight - 20));
    if (q) pin.style.transform = `translate(${q.x}px,${q.y}px)`;
  }
  api.home = (lat, lon) => {
    located = Number.isFinite(lat) && Number.isFinite(lon);
    if (!located) return;
    HOME = { lat, lon }; delete cache.globe;
    if (name === 'globe') { from = snapshot(); to = get('globe'); load(); T = calm.matches ? 1 : 0; tStart = now(); still = 0; dragYaw = dragPitch = 0; }
  };

  // ---- turn the globe by hand ----------------------------------------------------------
  let held = null;
  const globe = target => target instanceof Element && target.closest('.slot[data-shape="globe"]');
  addEventListener('pointerdown', e => { const el = globe(e.target); if (!el || e.button) return; held = [e.clientX, e.clientY]; el.setPointerCapture(e.pointerId); });
  addEventListener('pointermove', e => { if (!held) return; api.drag(e.clientX - held[0], e.pointerType === 'mouse' ? e.clientY - held[1] : 0); held = [e.clientX, e.clientY]; });
  for (const end of ['pointerup', 'pointercancel']) addEventListener(end, () => { held = null; });

  requestAnimationFrame(frame);
  return Object.freeze(api);
  }
})();
