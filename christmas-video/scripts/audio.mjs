// Synthesises the whole soundtrack to public/soundtrack.wav.
// Melodies: "Silent Night" (1818) and "Jingle Bells" (1857), both public domain.
import {writeFileSync, mkdirSync} from 'node:fs';

const SR = 44100;
const DUR = 18;
const N = SR * DUR;
const L = new Float32Array(N);
const R = new Float32Array(N);

const NOTE = {C: 0, D: 2, E: 4, F: 5, G: 7, A: 9, B: 11};
const hz = (name) => {
  const semis = NOTE[name[0]] + (Number(name[1]) - 4) * 12 - 9;
  return 440 * 2 ** (semis / 12);
};
let seed = 12345;
const rand = () => {
  seed = (seed * 1664525 + 1013904223) >>> 0;
  return seed / 2 ** 32 - 0.5;
};
const add = (i, v, pan = 0) => {
  if (i < 0 || i >= N) return;
  L[i] += v * (1 - Math.max(0, pan));
  R[i] += v * (1 + Math.min(0, pan));
};

// Soft music-box / bell tone with a long decay.
const bell = (t0, f, len, vol, pan = 0) => {
  const n = Math.floor(len * SR);
  const s = Math.floor(t0 * SR);
  for (let i = 0; i < n; i++) {
    const t = i / SR;
    const env = Math.min(1, t / 0.012) * Math.exp(-t * 2.2);
    const v =
      Math.sin(2 * Math.PI * f * t) +
      0.35 * Math.sin(2 * Math.PI * f * 2 * t) * Math.exp(-t * 4) +
      0.12 * Math.sin(2 * Math.PI * f * 4.01 * t) * Math.exp(-t * 9);
    add(s + i, v * env * vol, pan);
  }
};
// Warm slow pad.
const pad = (t0, f, len, vol) => {
  const n = Math.floor(len * SR);
  const s = Math.floor(t0 * SR);
  for (let i = 0; i < n; i++) {
    const t = i / SR;
    const env = Math.min(1, t / 0.9) * Math.min(1, (len - t) / 0.3);
    const v =
      Math.sin(2 * Math.PI * f * t) + 0.5 * Math.sin(2 * Math.PI * f * 1.004 * t);
    add(s + i, v * env * vol, 0.3);
    add(s + i, v * env * vol, -0.3);
  }
};
// Bright, slightly obnoxious toy-organ pluck.
const toy = (t0, f, len, vol, pan = 0) => {
  const n = Math.floor(len * SR);
  const s = Math.floor(t0 * SR);
  for (let i = 0; i < n; i++) {
    const t = i / SR;
    const env = Math.min(1, t / 0.004) * Math.exp(-t * 5) * Math.min(1, (len - t) / 0.02);
    let v = 0;
    for (let h = 1; h <= 7; h += 2) v += Math.sin(2 * Math.PI * f * h * t) / h; // square-ish
    v += 0.4 * Math.sin(2 * Math.PI * f * 2 * t);
    add(s + i, v * env * vol, pan);
  }
};
const bass = (t0, f, len, vol) => {
  const n = Math.floor(len * SR);
  const s = Math.floor(t0 * SR);
  for (let i = 0; i < n; i++) {
    const t = i / SR;
    const env = Math.min(1, t / 0.005) * Math.exp(-t * 7);
    const v = Math.sin(2 * Math.PI * f * t) + 0.3 * Math.sin(2 * Math.PI * f * 2 * t);
    add(s + i, v * env * vol);
  }
};
// Sleigh-bell shake: high-passed noise burst with a metallic ring.
const jingle = (t0, vol) => {
  const n = Math.floor(0.14 * SR);
  const s = Math.floor(t0 * SR);
  let prev = 0;
  for (let i = 0; i < n; i++) {
    const t = i / SR;
    const x = rand();
    const hp = x - prev;
    prev = x;
    const env = Math.exp(-t * 32);
    const ring =
      Math.sin(2 * Math.PI * 5200 * t) + Math.sin(2 * Math.PI * 6900 * t) + Math.sin(2 * Math.PI * 8300 * t);
    add(s + i, (hp * 0.9 + ring * 0.22) * env * vol, 0.4);
    add(s + i, (hp * 0.9 + ring * 0.22) * env * vol, -0.4);
  }
};
// Heavy thud for the text slams.
const thud = (t0, vol) => {
  const n = Math.floor(0.7 * SR);
  const s = Math.floor(t0 * SR);
  let phase = 0;
  let lp = 0;
  for (let i = 0; i < n; i++) {
    const t = i / SR;
    const f = 48 + 110 * Math.exp(-t * 28);
    phase += (2 * Math.PI * f) / SR;
    lp += 0.12 * (rand() - lp);
    const v = Math.sin(phase) * Math.exp(-t * 7) + lp * 5 * Math.exp(-t * 45);
    add(s + i, Math.tanh(v * 1.8) * vol);
  }
};
// Wellington gust: swept band of noise.
const gust = (t0, len, vol) => {
  const n = Math.floor(len * SR);
  const s = Math.floor(t0 * SR);
  let a = 0;
  let b = 0;
  for (let i = 0; i < n; i++) {
    const p = i / n;
    const env = Math.sin(Math.PI * p) ** 1.6 * (0.75 + 0.25 * Math.sin(p * 31));
    const cutoff = 0.02 + 0.16 * Math.sin(Math.PI * p) ** 2;
    a += cutoff * (rand() - a);
    b += cutoff * (a - b);
    const pan = -0.7 + 1.4 * p; // blows left to right
    add(s + i, b * env * vol * 9, pan);
  }
};

// ---- 0s-7s: Silent Night, sincere, cut dead mid-phrase ----
{
  const e = 0.4; // one quaver
  const mel = [
    ['G4', 1.5], ['A4', 0.5], ['G4', 1], ['E4', 3],
    ['G4', 1.5], ['A4', 0.5], ['G4', 1], ['E4', 3],
    ['D5', 2], ['D5', 1], ['B4', 3],
  ];
  let t = 0.05;
  for (const [n, d] of mel) {
    bell(t, hz(n), 2.6, 0.2, 0.15);
    bell(t, hz(n) * 2, 1.6, 0.05, -0.2);
    t += d * e;
  }
  for (const n of ['C3', 'G3', 'E4']) pad(0, hz(n), 4.9, 0.035);
  for (const n of ['G2', 'D3', 'B3']) pad(4.7, hz(n), 2.6, 0.035);
  // The cut. Nothing survives past 7.000s.
  const cut = 7 * SR;
  const fade = Math.floor(0.004 * SR);
  for (let i = cut - fade; i < N; i++) {
    const g = i < cut ? (cut - i) / fade : 0;
    L[i] *= g;
    R[i] *= g;
  }
}

// ---- 7s-11s: silence, apart from the slams ----
thud(7.5, 0.85);
thud(9.2, 0.95);

// ---- 11s-18s: Jingle Bells, far too pleased with itself ----
{
  const b = 0.27;
  const t0 = 11.0;
  const mel = [
    ['E5', 1], ['E5', 1], ['E5', 2],
    ['E5', 1], ['E5', 1], ['E5', 2],
    ['E5', 1], ['G5', 1], ['C5', 1.5], ['D5', 0.5],
    ['E5', 4],
    ['G5', 1], ['G5', 1], ['F5', 1], ['D5', 1],
    ['C5', 4],
  ];
  let t = t0;
  for (const [n, d] of mel) {
    toy(t, hz(n), Math.max(0.3, d * b * 1.1), 0.1, 0.1);
    toy(t, hz(n) * 2, 0.25, 0.03, -0.3);
    t += d * b;
  }
  const end = t - 4 * b; // downbeat of the final bar
  const chords = [
    ['C3', ['E4', 'G4']], ['C3', ['E4', 'G4']], ['C3', ['E4', 'G4']], ['C3', ['E4', 'G4']],
    ['G2', ['D4', 'F4']],
  ];
  chords.forEach(([root, up], bar) => {
    for (let beat = 0; beat < 4; beat++) {
      const bt = t0 + (bar * 4 + beat) * b;
      if (beat % 2 === 0) bass(bt, hz(root) * (beat === 2 ? 1.5 : 1), 0.4, 0.2);
      else for (const u of up) toy(bt, hz(u), 0.16, 0.035, -0.25);
    }
  });
  for (let k = 0; k < 20 * 2; k++) jingle(t0 + k * b * 0.5, k % 2 === 0 ? 0.11 : 0.06);
  // Big finish.
  bass(end, hz('C2') * 2, 1.2, 0.3);
  ['C4', 'E4', 'G4', 'C5', 'E5', 'G5', 'C6'].forEach((n, i) => bell(end + i * 0.045, hz(n), 2.6, 0.075, (i - 3) / 5));
  for (let k = 0; k < 7; k++) jingle(end + k * 0.07, 0.1 * (1 - k / 9));
}
gust(12.5, 3.0, 0.32);

// ---- master: soft limit, final fade, write 16-bit stereo WAV ----
const fadeStart = 17.2 * SR;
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
  const l = Math.tanh(L[i] * 1.5) * g;
  const r = Math.tanh(R[i] * 1.5) * g;
  peak = Math.max(peak, Math.abs(l), Math.abs(r));
  buf.writeInt16LE(Math.round(l * 32000), 44 + i * 4);
  buf.writeInt16LE(Math.round(r * 32000), 46 + i * 4);
}
mkdirSync(new URL('../public/', import.meta.url), {recursive: true});
writeFileSync(new URL('../public/soundtrack.wav', import.meta.url), buf);
console.log('soundtrack.wav written, peak', peak.toFixed(3));
