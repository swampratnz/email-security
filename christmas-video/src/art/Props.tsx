import React from 'react';
import {random} from 'remotion';
import {range} from '../timeline';

export const SantaHat: React.FC = () => (
  <g>
    <path d="M -100 40 Q -70 -112 38 -124 Q 128 -130 150 -26 Q 108 -82 62 -62 Q 100 -8 100 40 Z" fill="#dc1f2b" />
    <path d="M 20 -100 Q 70 -70 100 40 L 60 40 Q 50 -40 20 -100 Z" fill="#a50f1d" opacity={0.6} />
    <rect x={-118} y={22} width={236} height={56} rx={28} fill="#fffaf0" />
    <rect x={-118} y={52} width={236} height={26} rx={13} fill="#e3d8c8" opacity={0.75} />
    <circle cx={152} cy={-18} r={30} fill="#fffaf0" />
  </g>
);

// The bait: a small, sincere-looking present on a hook. Origin at the top of the hook.
export const Gift: React.FC<{t: number; glow: number}> = ({t, glow}) => (
  <g>
    <circle cx={0} cy={96} r={210} fill="url(#giftGlow)" opacity={glow} />
    <path d="M 0 0 L 0 26 Q 0 44 -14 44" stroke="#d9e2ea" strokeWidth={5} fill="none" strokeLinecap="round" />
    <path d="M -8 46 C -58 8 -70 62 -8 54 Z" fill="#e02a36" />
    <path d="M 8 46 C 58 8 70 62 8 54 Z" fill="#c21a28" />
    <rect x={-70} y={52} width={140} height={112} rx={8} fill="#e9bd52" />
    <rect x={-70} y={52} width={140} height={30} rx={8} fill="#f6d67c" />
    <rect x={-14} y={52} width={28} height={112} fill="#d4202f" />
    <rect x={-70} y={96} width={140} height={24} fill="#d4202f" />
    <circle cx={0} cy={50} r={11} fill="#f04652" />
    {range(6).map((i) => {
      const a = (i / 6) * Math.PI * 2 + t * 0.02;
      const d = 120 + 26 * Math.sin(t * 0.1 + i * 2);
      const s = (0.5 + 0.5 * Math.sin(t * 0.25 + i * 1.9)) * glow;
      return (
        <path
          key={i}
          transform={`translate(${Math.cos(a) * d} ${96 + Math.sin(a) * d}) scale(${s})`}
          d="M 0 -16 L 4 -4 L 16 0 L 4 4 L 0 16 L -4 4 L -16 0 L -4 -4 Z"
          fill="#fff3c4"
        />
      );
    })}
  </g>
);

const BULBS = ['#ff4a4a', '#ffd43b', '#3fe07c', '#58b8ff', '#ff86d8'];

// A swag of fairy lights between two points.
export const Swag: React.FC<{x0: number; y0: number; x1: number; y1: number; sag: number; n: number; frame: number; swing: number; seed: number; size?: number; on?: number}> = ({x0, y0, x1, y1, sag, n, frame, swing, seed, size = 1, on = 1}) => {
  const cx = (x0 + x1) / 2 + swing * sag * 0.9;
  const cy = (y0 + y1) / 2 + sag * 2 * (1 - Math.abs(swing) * 0.25);
  return (
    <g>
      <path d={`M ${x0} ${y0} Q ${cx} ${cy} ${x1} ${y1}`} stroke="#0a1420" strokeWidth={4 * size} fill="none" />
      {range(n).map((k) => {
        const u = (k + 0.5) / n;
        const x = (1 - u) * (1 - u) * x0 + 2 * u * (1 - u) * cx + u * u * x1;
        const y = (1 - u) * (1 - u) * y0 + 2 * u * (1 - u) * cy + u * u * y1;
        const col = BULBS[(k + seed) % BULBS.length];
        const lit = on > 0 && (k + seed + Math.floor(frame / 8)) % 3 !== 0;
        return (
          <g key={k} transform={`translate(${x} ${y + 11 * size}) rotate(${swing * -28}) scale(${size})`}>
            <rect x={-5} y={-14} width={10} height={9} fill="#0a1420" />
            <circle r={40} fill={col} opacity={lit ? 0.28 * on : 0} />
            <ellipse rx={12} ry={16} cy={4} fill={col} opacity={lit ? 1 : 0.45} />
            <ellipse rx={4} ry={6} cx={-3} cy={0} fill="#ffffff" opacity={lit ? 0.85 : 0.2} />
          </g>
        );
      })}
    </g>
  );
};

// ---------- pohutukawa canopy ----------
const LEAF = ['#122a1c', '#1b3a26', '#264d31', '#34633c', '#4d7444'];
type Clump = {x: number; y: number; r: number; id: string};
const canopy: Clump[] = [
  ...range(30).map((i) => ({x: random(`cx${i}`) * 1180 - 50, y: random(`cy${i}`) * 220 - 30, r: 80 + random(`cr${i}`) * 50, id: `top${i}`})),
  {x: 20, y: 250, r: 90, id: 'l1'},
  {x: 80, y: 190, r: 100, id: 'l2'},
  {x: 1050, y: 290, r: 95, id: 'r1'},
  {x: 990, y: 205, r: 100, id: 'r2'},
  {x: 1075, y: 400, r: 72, id: 'r3'},
];

const Flower: React.FC<{x: number; y: number; r: number; id: string}> = ({x, y, r, id}) => (
  <g transform={`translate(${x} ${y})`}>
    <circle r={r * 0.55} fill="#8a0c1d" />
    {range(30).map((k) => {
      const a = (k / 30) * Math.PI * 2 + random(`${id}a${k}`) * 0.2;
      const len = r * (0.78 + random(`${id}l${k}`) * 0.3);
      const ex = Math.cos(a) * len;
      const ey = Math.sin(a) * len;
      return (
        <g key={k}>
          <line x1={0} y1={0} x2={ex} y2={ey} stroke={k % 3 === 0 ? '#ff5252' : '#dc1a30'} strokeWidth={2.6} strokeLinecap="round" />
          <circle cx={ex} cy={ey} r={2.4} fill="#ffd97a" />
        </g>
      );
    })}
  </g>
);

export const Pohutukawa: React.FC<{sway: number; lean: number}> = ({sway, lean}) => (
  <g>
    <g fill="none" stroke="#1d1210" strokeLinecap="round">
      <path d="M 1120 520 C 1060 300 860 150 600 150 C 420 150 260 115 60 170" strokeWidth={46} />
      <path d="M 780 160 C 640 90 480 60 320 36" strokeWidth={30} />
    </g>
    <g transform={`translate(${lean} 0)`}>
      {canopy.map((c) => {
        const rot = Math.sin(sway * 0.05 + random(`${c.id}p`) * 6) * 1.6;
        const nf = random(`${c.id}fn`) > 0.3 ? 1 + Math.floor(random(`${c.id}fm`) * 2) : 0;
        return (
          <g key={c.id} transform={`rotate(${rot} ${c.x} ${c.y - c.r})`}>
            <circle cx={c.x} cy={c.y} r={c.r * 0.72} fill="#0e2016" />
            {range(26).map((k) => {
              const a = random(`${c.id}la${k}`) * Math.PI * 2;
              const d = Math.sqrt(random(`${c.id}ld${k}`)) * c.r;
              const lx = c.x + Math.cos(a) * d;
              const ly = c.y + Math.sin(a) * d * 0.8;
              return <ellipse key={k} cx={lx} cy={ly} rx={30} ry={11} fill={LEAF[Math.floor(random(`${c.id}lc${k}`) * LEAF.length)]} transform={`rotate(${random(`${c.id}lr${k}`) * 180} ${lx} ${ly})`} />;
            })}
            {range(nf).map((k) => (
              <Flower key={k} id={`${c.id}f${k}`} x={c.x + (random(`${c.id}fx${k}`) - 0.5) * c.r * 1.1} y={c.y + (random(`${c.id}fy${k}`) - 0.2) * c.r * 0.8} r={30 + random(`${c.id}fr${k}`) * 12} />
            ))}
          </g>
        );
      })}
    </g>
  </g>
);
