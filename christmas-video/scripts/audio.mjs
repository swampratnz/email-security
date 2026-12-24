// Synthesises the whole soundtrack to public/soundtrack.wav. No samples, no recordings.
// Melodies: "Silent Night" (1818) and "Jingle Bells" (1857), both public domain.
import {writeFileSync, mkdirSync} from 'node:fs';

const SR = 44100;
const DUR = 19;
const N = SR * DUR;
const bus = () => ({L: new Float32Array(N), R: new Float32Array(N)});
const master = bus();

const NOTE = {C: 0, D: 2, E: 4, F: 5, G: 7, A: 9, B: 11};
const hz = (name) => 440 * 2 ** ((NOTE[name[0]] + (Number(name[1]) - 4) * 12 - 9) / 12);
let seed = 2026;
const rand = () => ((seed = (seed * 1664525 + 1013904223) >>> 0) / 2 ** 32) - 0.5;
const add = (b, i, v, pan = 0) => {
  if (i < 0 || i >= N) return;
  b.L[i] += v * (1 - Math.max(0, pan));
  b.R[i] += v * (1 + Math.min(0, pan));
};

// ---------- instruments ----------
// Karplus-Strong plucked string. bright 0..1 sets how hard the pick is.
const pluck = (b, t0, f, len, vol, pan = 0, bright = 0.5, damp = 0.996) => {
  const period = Math.max(2, Math.round(SR / f));
  const line = new Float32Array(period);
  let lp = 0;
  for (let i = 0; i < period; i++) {
    lp += (0.15 + bright * 0.85) * (rand() * 2 - lp);
    line[i] = lp;
  }
  const n = Math.floor(len * SR);
  const s = Math.floor(t0 * SR);
  let idx = 0;
  for (let i = 0; i < n; i++) {
    const nxt = (idx + 1) % period;
    const out = line[idx];
    line[idx] = (line[idx] + line[nxt]) * 0.5 * damp;
    idx = nxt;
    add(b, s + i, out * vol * Math.min(1, (n - i) / (0.03 * SR)), pan);
  }
};
const strum = (b, t0, notes, vol, up = false, bright = 0.8) => {
  const order = up ? [...notes].reverse() : notes;
  order.forEach((n, i) => pluck(b, t0 + i * 0.011, hz(n), 0.55, vol, (i - 1.5) * 0.15, bright, 0.99));
};
const bell = (b, t0, f, len, vol, pan = 0) => {
  const n = Math.floor(len * SR);
  const s = Math.floor(t0 * SR);
  for (let i = 0; i < n; i++) {
    const t = i / SR;
    const v = Math.sin(2 * Math.PI * f * t) * Math.exp(-t * 3) + 0.4 * Math.sin(2 * Math.PI * f * 2.76 * t) * Math.exp(-t * 7) + 0.2 * Math.sin(2 * Math.PI * f * 5.4 * t) * Math.exp(-t * 12);
    add(b, s + i, v * Math.min(1, t / 0.002) * vol, pan);
  }
};
const pad = (b, t0, f, len, vol) => {
  const n = Math.floor(len * SR);
  const s = Math.floor(t0 * SR);
  for (let i = 0; i < n; i++) {
    const t = i / SR;
    const env = Math.min(1, t / 1.2) * Math.min(1, (len - t) / 0.3);
    const v = Math.sin(2 * Math.PI * f * t) + 0.5 * Math.sin(2 * Math.PI * f * 1.004 * t);
    add(b, s + i, v * env * vol, 0.3);
    add(b, s + i, v * env * vol, -0.3);
  }
};
const jingle = (b, t0, vol) => {
  const n = Math.floor(0.14 * SR);
  const s = Math.floor(t0 * SR);
  let prev = 0;
  for (let i = 0; i < n; i++) {
    const t = i / SR;
    const x = rand();
    const hp = x - prev;
    prev = x;
    const ringing = Math.sin(2 * Math.PI * 5200 * t) + Math.sin(2 * Math.PI * 6900 * t) + Math.sin(2 * Math.PI * 8300 * t);
    const v = (hp * 0.9 + ringing * 0.22) * Math.exp(-t * 32) * vol;
    add(b, s + i, v, 0.4);
    add(b, s + i, v, -0.4);
  }
};
// Shaped noise: cutoff(p) and env(p) are functions of progress 0..1. hp=true for a bright hiss.
const noise = (b, t0, len, vol, cutoff, env, pan = () => 0, hp = false) => {
  const n = Math.floor(len * SR);
  const s = Math.floor(t0 * SR);
  let a = 0;
  let c = 0;
  for (let i = 0; i < n; i++) {
    const p = i / n;
    const k = 1 - Math.exp((-2 * Math.PI * cutoff(p)) / SR);
    const x = rand() * 2;
    a += k * (x - a);
    c += k * (a - c);
    add(b, s + i, (hp ? x - c : c) * env(p) * vol, pan(p));
  }
};
const thud = (b, t0, vol) => {
  const n = Math.floor(1.1 * SR);
  const s = Math.floor(t0 * SR);
  let phase = 0;
  let lp = 0;
  for (let i = 0; i < n; i++) {
    const t = i / SR;
    phase += (2 * Math.PI * (42 + 120 * Math.exp(-t * 26))) / SR;
    lp += 0.1 * (rand() - lp);
    const v = Math.sin(phase) * Math.exp(-t * 5) + lp * 6 * Math.exp(-t * 40);
    add(b, s + i, Math.tanh(v * 1.9) * vol);
  }
};
const bloop = (b, t0, f0, f1, len, vol, pan = 0) => {
  const n = Math.floor(len * SR);
  const s = Math.floor(t0 * SR);
  let phase = 0;
  for (let i = 0; i < n; i++) {
    const p = i / n;
    phase += (2 * Math.PI * (f0 + (f1 - f0) * p * p)) / SR;
    add(b, s + i, Math.sin(phase) * Math.sin(Math.PI * p) ** 0.6 * vol, pan);
  }
};

// ---------- effects ----------
const reverb = (b, wet) => {
  for (const ch of [b.L, b.R]) {
    const src = Float32Array.from(ch);
    const offs = ch === b.L ? 0 : 23;
    const out = new Float32Array(N);
    for (const [d, g] of [[1557, 0.8], [1617, 0.79], [1491, 0.81], [1422, 0.82], [1277, 0.83]]) {
      const buf = new Float32Array(d + offs);
      let k = 0;
      let lp = 0;
      for (let i = 0; i < N; i++) {
        const y = buf[k];
        lp += 0.45 * (y - lp);
        buf[k] = src[i] + lp * g;
        k = (k + 1) % buf.length;
        out[i] += y * 0.2;
      }
    }
    for (const d of [225, 556]) {
      const buf = new Float32Array(d);
      let k = 0;
      for (let i = 0; i < N; i++) {
        const y = buf[k];
        const x = out[i];
        buf[k] = x + y * 0.5;
        out[i] = y - x * 0.5;
        k = (k + 1) % d;
      }
    }
    for (let i = 0; i < N; i++) ch[i] += out[i] * wet;
  }
};
// Two-pole lowpass whose cutoff follows cutoffAt(seconds).
const sweepLowpass = (b, cutoffAt) => {
  for (const ch of [b.L, b.R]) {
    let a = 0;
    let c = 0;
    for (let i = 0; i < N; i++) {
      const k = 1 - Math.exp((-2 * Math.PI * cutoffAt(i / SR)) / SR);
      a += k * (ch[i] - a);
      c += k * (a - c);
      ch[i] = c;
    }
  }
};
const mix = (b, gain = 1) => {
  for (let i = 0; i < N; i++) {
    master.L[i] += b.L[i] * gain;
    master.R[i] += b.R[i] * gain;
  }
};

// ================= 0s - 7s: Silent Night on a quiet guitar =================
{
  const a = bus();
  const e = 0.4; // one quaver
  const mel = [['G4', 1.5], ['A4', 0.5], ['G4', 1], ['E4', 3], ['G4', 1.5], ['A4', 0.5], ['G4', 1], ['E4', 3], ['D5', 2], ['D5', 1], ['B4', 3]];
  let t = 0.06;
  for (const [n, d] of mel) {
    pluck(a, t, hz(n), 2.6, 0.34, 0.12, 0.42, 0.9975);
    bell(a, t, hz(n) * 2, 1.4, 0.035, -0.25);
    t += d * e;
  }
  const arps = [['C3', 'G3', 'C4', 'E4', 'C4', 'G3'], ['C3', 'G3', 'C4', 'E4', 'C4', 'G3'], ['G2', 'D3', 'G3', 'B3', 'G3', 'D3']];
  arps.forEach((bar, bi) => bar.forEach((n, k) => pluck(a, 0.06 + (bi * 6 + k) * e, hz(n), 2.2, k === 0 ? 0.26 : 0.15, -0.2 + k * 0.06, 0.25, 0.997)));
  for (const n of ['C3', 'G3', 'E4']) pad(a, 0, hz(n), 4.9, 0.022);
  for (const n of ['G2', 'D3', 'B3']) pad(a, 4.7, hz(n), 2.6, 0.022);
  reverb(a, 0.9);
  // the camera goes under at about 5.2s, and the music goes with it
  sweepLowpass(a, (s) => (s < 4.7 ? 16000 : s > 6.0 ? 420 : 16000 * (420 / 16000) ** ((s - 4.7) / 1.3)));
  // The cut. Nothing musical survives past 7.000s.
  const cut = 7 * SR;
  const fade = Math.floor(0.004 * SR);
  for (let i = cut - fade; i < N; i++) {
    const g = i < cut ? (cut - i) / fade : 0;
    a.L[i] *= g;
    a.R[i] *= g;
  }
  mix(a, 0.9);
}
// harbour wash above, pressure below
noise(master, 0, 5.6, 0.05, () => 900, (p) => (0.55 + 0.45 * Math.sin(p * 5.6 * 1.6)) * Math.min(1, p * 8) * Math.min(1, (1 - p) * 5));
noise(master, 5.0, 6.3, 0.2, () => 110, (p) => Math.min(1, p * 6) * Math.min(1, (1 - p) * 12) * (0.8 + 0.2 * Math.sin(p * 40)));
for (let k = 0; k < 16; k++) bloop(master, 5.05 + Math.abs(rand()) * 1.7, 300 + Math.abs(rand()) * 500, 900 + Math.abs(rand()) * 900, 0.05 + Math.abs(rand()) * 0.08, 0.05, rand() * 1.4);

// ================= 7s - 11s: the bait leaves; so does the music =================
noise(master, 7.0, 0.34, 0.5, (p) => 900 + 5200 * p, (p) => Math.sin(Math.PI * Math.min(1, p * 1.15)) ** 0.7 * (0.55 + 0.45 * Math.sign(Math.sin(p * p * 260))), () => 0, true);
thud(master, 7.6, 0.85);
thud(master, 9.3, 0.95);
bloop(master, 10.34, 240, 620, 0.16, 0.2, 0.1); // one bubble. It says everything.

// ================= 11s onward: Jingle Bells, far too pleased with itself =================
noise(master, 10.98, 0.5, 0.5, (p) => 300 + 5200 * p * p, (p) => p ** 1.5 * Math.min(1, (1 - p) * 9));
noise(master, 11.42, 0.9, 0.32, () => 4200, (p) => Math.exp(-p * 5) * Math.min(1, p * 60), () => 0, true);
{
  const c = bus();
  const b = 0.27;
  const t0 = 11.4;
  const mel = [['E5', 1], ['E5', 1], ['E5', 2], ['E5', 1], ['E5', 1], ['E5', 2], ['E5', 1], ['G5', 1], ['C5', 1.5], ['D5', 0.5], ['E5', 4], ['G5', 1], ['G5', 1], ['F5', 1], ['D5', 1], ['C5', 4]];
  let t = t0;
  for (const [n, d] of mel) {
    bell(c, t, hz(n) * 2, 0.9, 0.11, 0.2);
    pluck(c, t, hz(n), Math.max(0.4, d * b * 1.3), 0.3, -0.1, 0.9, 0.994);
    t += d * b;
  }
  const end = t - 4 * b; // downbeat of the last bar
  const C = ['G4', 'C4', 'E4', 'C5'];
  const G7 = ['G4', 'D4', 'F4', 'B4'];
  for (let beat = 0; beat < 20; beat++) {
    const ch = beat >= 16 ? G7 : C;
    const bt = t0 + beat * b;
    strum(c, bt, ch, beat % 2 ? 0.2 : 0.13);
    strum(c, bt + b / 2, ch, 0.1, true);
    if (beat % 2 === 0) pluck(c, bt, hz(beat >= 16 ? 'G2' : beat % 4 ? 'G2' : 'C3'), 0.5, 0.5, 0, 0.3, 0.995);
    jingle(c, bt, 0.1);
    jingle(c, bt + b / 2, 0.055);
  }
  // big finish
  strum(c, end, ['C4', 'E4', 'G4', 'C5'], 0.34);
  pluck(c, end, hz('C2'), 2.2, 0.6, 0, 0.3, 0.998);
  ['C5', 'E5', 'G5', 'C6', 'E6', 'G6', 'C7'].forEach((n, i) => bell(c, end + i * 0.05, hz(n), 2.4, 0.07, (i - 3) / 5));
  for (let k = 0; k < 8; k++) jingle(c, end + k * 0.07, 0.1 * (1 - k / 10));
  reverb(c, 0.35);
  mix(c, 1);
}
// the gust, the fish, the hat
noise(master, 12.6, 3.0, 0.6, (p) => 250 + 1500 * Math.sin(Math.PI * p) ** 2, (p) => Math.sin(Math.PI * p) ** 1.6 * (0.75 + 0.25 * Math.sin(p * 31)), (p) => -0.7 + 1.4 * p);
noise(master, 13.05, 0.7, 0.26, () => 3600, (p) => Math.exp(-p * 6) * Math.min(1, p * 50), () => -0.3, true);
bloop(master, 13.03, 160, 90, 0.18, 0.3, -0.3);
bloop(master, 14.6, 190, 80, 0.11, 0.34, -0.3); // hat, landing
jingle(master, 14.62, 0.09);
bloop(master, 17.62, 260, 560, 0.12, 0.1, -0.3); // one last blink

// ---------- master: soft limit, final fade, 16-bit stereo WAV ----------
const fadeStart = 18.3 * SR;
const buf = Buffer.alloc(44 + N * 4);
buf.write('RIFF', 0);
buf.writeUInt32LE(36 + N * 4, 4);
buf.write('WAVEfmt ', 8);
buf.writeUInt32LE(16, 16);
buf.writeUInt16LE(1, 20);
buf.writeUInt16LE(2, 22);
buf.writeUInt32LE(SR, 24);
buf.writeUInt32LE(SR * 4, 28);
buf.writeUInt16LE(4, 32);
buf.writeUInt16LE(16, 34);
buf.write('data', 36);
buf.writeUInt32LE(N * 4, 40);
let peak = 0;
for (let i = 0; i < N; i++) {
  const g = i > fadeStart ? Math.max(0, 1 - (i - fadeStart) / (N - fadeStart)) : 1;
  const l = Math.tanh(master.L[i] * 1.4) * g;
  const r = Math.tanh(master.R[i] * 1.4) * g;
  peak = Math.max(peak, Math.abs(l), Math.abs(r));
  buf.writeInt16LE(Math.round(l * 32000), 44 + i * 4);
  buf.writeInt16LE(Math.round(r * 32000), 46 + i * 4);
}
mkdirSync(new URL('../public/', import.meta.url), {recursive: true});
writeFileSync(new URL('../public/soundtrack.wav', import.meta.url), buf);
console.log('soundtrack.wav written, peak', peak.toFixed(3));
