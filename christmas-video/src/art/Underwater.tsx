import React from 'react';
import {random} from 'remotion';
import {DEPTH, W, range} from '../timeline';
import {Fish} from './Fish';
import {Gift} from './Props';
import {ROD_TIP} from './Surface';

// Local coordinates: y = 0 is the surface, y = DEPTH is the bottom of the frame at full depth.
export const BAIT = {x: 300, y: 2180}; // the line drifts a little on the way down
export const FISH_SCALE = 1.25;

export type FishState = {x: number; y: number; rot: number; sy: number; mouth: number; pupil: number; lid: number; brow: number; sparkle: number};

const Kelp: React.FC<{x: number; base: number; h: number; t: number; ph: number; col: string; w: number}> = ({x, base, h, t, ph, col, w}) => {
  const n = 16;
  const pts = range(n + 1).map((i) => ({
    x: x + Math.sin(t * 0.035 + i * 0.42 + ph) * (4 + i * 3.2),
    y: base - (i * h) / n,
  }));
  return (
    <g>
      <path d={`M ${pts.map((p) => `${p.x} ${p.y}`).join(' L ')}`} stroke={col} strokeWidth={w} fill="none" strokeLinecap="round" strokeLinejoin="round" />
      {pts.slice(2).map((p, i) => {
        const side = i % 2 ? 1 : -1;
        const a = side * (38 + Math.sin(t * 0.04 + i + ph) * 10);
        return <ellipse key={i} cx={p.x + side * 34} cy={p.y - 10} rx={44} ry={10} fill={col} transform={`rotate(${a} ${p.x} ${p.y})`} />;
      })}
    </g>
  );
};

const Kina: React.FC<{x: number; y: number; r: number}> = ({x, y, r}) => (
  <g transform={`translate(${x} ${y})`}>
    {range(22).map((k) => {
      const a = (k / 22) * Math.PI * 2;
      return <line key={k} x1={0} y1={0} x2={Math.cos(a) * r * 1.7} y2={Math.sin(a) * r * 1.7} stroke="#1a1230" strokeWidth={3} strokeLinecap="round" />;
    })}
    <circle r={r} fill="#2a1c44" />
  </g>
);

export const Underwater: React.FC<{t: number; frame: number; camY: number; fish: FishState | null; baitLift: number; glow: number; bubble: number}> = ({t, frame, camY, fish, baitLift, glow, bubble}) => {
  const par = (k: number) => (camY - DEPTH) * k; // parallax: zero once the camera is at depth
  const baitY = BAIT.y - baitLift;
  return (
    <svg width={W} height={DEPTH} viewBox={`0 0 ${W} ${DEPTH}`} style={{position: 'absolute', left: 0, top: 1920}}>
      <defs>
        <linearGradient id="deep" x1="0" y1="0" x2="0" y2={DEPTH} gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#6fd0cf" />
          <stop offset="0.07" stopColor="#2b93a8" />
          <stop offset="0.3" stopColor="#1b5f7e" />
          <stop offset="0.58" stopColor="#1d3a58" />
          <stop offset="0.82" stopColor="#10273f" />
          <stop offset="1" stopColor="#0b1c2e" />
        </linearGradient>
        <linearGradient id="ray" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#d8fff6" stopOpacity="0.5" />
          <stop offset="1" stopColor="#d8fff6" stopOpacity="0" />
        </linearGradient>
        <radialGradient id="giftGlow">
          <stop offset="0" stopColor="#ffe9a8" stopOpacity="0.75" />
          <stop offset="0.4" stopColor="#f0b84a" stopOpacity="0.25" />
          <stop offset="1" stopColor="#f0b84a" stopOpacity="0" />
        </radialGradient>
        <radialGradient id="spot" cx="540" cy="2200" r="700" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#5aa3bf" stopOpacity="0.62" />
          <stop offset="1" stopColor="#3f7f9a" stopOpacity="0" />
        </radialGradient>
      </defs>
      <rect width={W} height={DEPTH} fill="url(#deep)" />
      <rect width={W} height={DEPTH} fill="url(#spot)" />

      {/* the underside of the surface */}
      <path d={`M 0 0 L 0 34 ${range(9).map((i) => `q 60 ${i % 2 ? -26 : 26} 120 0`).join(' ')} L ${W} 0 Z`} fill="#c9fbf2" opacity={0.75} />
      {range(40).map((i) => (
        <circle key={i} cx={random(`bx${i}`) * W} cy={40 + random(`by${i}`) * 620 - ((frame * (2 + random(`bs${i}`) * 3)) % 200)} r={4 + random(`br${i}`) * 13} fill="none" stroke="#e4fffb" strokeWidth={2.5} opacity={0.55} />
      ))}

      {/* light shafts */}
      {range(6).map((i) => {
        const x = 80 + i * 190 + Math.sin(t * 0.02 + i) * 30;
        const w = 50 + random(`rw${i}`) * 70;
        return <path key={i} d={`M ${x} 0 L ${x + w} 0 L ${x + w + 260} 1900 L ${x + 120} 1900 Z`} fill="url(#ray)" opacity={0.2 + 0.1 * Math.sin(t * 0.05 + i * 2)} />;
      })}

      {/* a school going about its business, far off */}
      <g transform={`translate(0 ${par(-0.12)})`} fill="#143049" opacity={0.8}>
        {range(16).map((i) => {
          const x = 1150 - ((t * 1.6 + random(`fx${i}`) * 500) % 1500) + random(`fo${i}`) * 200;
          const y = 1250 + random(`fy${i}`) * 260 + Math.sin(t * 0.08 + i) * 8;
          return <path key={i} d={`M ${x} ${y} q 20 -12 40 0 l 14 -9 l 0 18 l -14 -9 q -20 12 -40 0 Z`} />;
        })}
      </g>

      {/* kelp, back then front */}
      <g transform={`translate(0 ${par(-0.08)})`}>
        <Kelp x={170} base={2760} h={1150} t={t} ph={1} col="#12303c" w={12} />
        <Kelp x={900} base={2760} h={1300} t={t} ph={3} col="#12303c" w={12} />
        <Kelp x={760} base={2760} h={700} t={t} ph={5} col="#143744" w={10} />
      </g>

      {/* marine snow */}
      {range(70).map((i) => {
        const x = (random(`mx${i}`) * 1200 + Math.sin(t * 0.03 + i) * 20 + t * 0.2) % 1200 - 60;
        const y = 900 + ((random(`my${i}`) * 1800 + t * (0.3 + random(`ms${i}`) * 0.5)) % 1800);
        return <circle key={i} cx={x} cy={y} r={1.5 + random(`mr${i}`) * 3} fill="#d6f2f5" opacity={0.12 + random(`mo${i}`) * 0.3} />;
      })}

      {/* reef */}
      <path d={`M 0 ${DEPTH} L 0 2590 C 80 2550 170 2570 240 2610 C 320 2660 420 2640 520 2664 C 640 2690 720 2640 820 2600 C 900 2570 1000 2560 1080 2590 L 1080 ${DEPTH} Z`} fill="#081523" />
      <Kina x={300} y={2618} r={22} />
      <Kina x={372} y={2642} r={15} />
      {/* a crayfish with opinions of its own */}
      <g transform="translate(868 2584)">
        <path d={`M 0 0 Q -70 ${-90 + Math.sin(t * 0.13) * 16} -150 ${-70 + Math.sin(t * 0.13) * 26}`} stroke="#c4522e" strokeWidth={5} fill="none" strokeLinecap="round" />
        <path d={`M 10 0 Q -30 ${-120 + Math.cos(t * 0.11) * 16} -84 ${-150 + Math.cos(t * 0.11) * 22}`} stroke="#c4522e" strokeWidth={5} fill="none" strokeLinecap="round" />
        <ellipse cx={22} cy={6} rx={40} ry={24} fill="#a83e26" />
        <circle cx={-2} cy={-10} r={6} fill="#0b1118" />
      </g>
      <path d={`M 760 ${DEPTH} L 780 2610 C 840 2580 940 2590 1080 2560 L 1080 ${DEPTH} Z`} fill="#06111d" />
      <g transform={`translate(0 ${par(0.06)})`}>
        <Kelp x={40} base={2780} h={900} t={t} ph={0} col="#0a1d27" w={16} />
        <Kelp x={1040} base={2780} h={620} t={t} ph={2} col="#0a1d27" w={16} />
      </g>

      {/* line and bait */}
      {baitLift < 2400 ? (
        <g>
          <line x1={ROD_TIP.x} y1={-10} x2={BAIT.x} y2={baitY} stroke="#fff1c2" strokeWidth={2.5} opacity={0.6} />
          <g transform={`translate(${BAIT.x} ${baitY}) rotate(${baitLift > 0 ? 0 : Math.sin(t * 0.07) * 5})`}>
            <Gift t={t} glow={glow} />
          </g>
        </g>
      ) : null}

      {fish ? (
        <g transform={`translate(${fish.x} ${fish.y}) rotate(${fish.rot}) scale(${FISH_SCALE} ${FISH_SCALE * fish.sy})`}>
          <Fish id="deepfish" t={t} mouth={fish.mouth} pupil={fish.pupil} lid={fish.lid} brow={fish.brow} sparkle={fish.sparkle} />
        </g>
      ) : null}
      {fish && bubble > 0 && bubble < 1 ? (
        <circle cx={fish.x - 14 + Math.sin(bubble * 14) * 12} cy={fish.y - 4 - bubble * 520} r={13 + bubble * 14} fill="none" stroke="#e4fffb" strokeWidth={3.5} opacity={0.9 - bubble * 0.5} />
      ) : null}
    </svg>
  );
};
