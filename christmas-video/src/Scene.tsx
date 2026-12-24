import React from 'react';
import {random} from 'remotion';

const W = 1080;
const H = 1920;
const HORIZON = 1060;
const SUN_X = 330;

const range = (n: number) => Array.from({length: n}, (_, i) => i);
const LEAF = ['#16301f', '#1f4029', '#2a5234', '#3a6a3f', '#557a45'];

// ---------- pohutukawa ----------
type Clump = {x: number; y: number; r: number; id: string; flowers: number};

const canopy: Clump[] = [
  ...range(30).map((i) => ({
    x: random(`cx${i}`) * 1180 - 50,
    y: random(`cy${i}`) * 230 - 20,
    r: 80 + random(`cr${i}`) * 50,
    id: `top${i}`,
    flowers: random(`cf${i}`) > 0.35 ? 1 : 0,
  })),
  // drooping ends, kept to the edges so the middle stays clear for text
  {x: 20, y: 270, r: 90, id: 'l1', flowers: 1},
  {x: 70, y: 200, r: 100, id: 'l2', flowers: 1},
  {x: 1050, y: 300, r: 95, id: 'r1', flowers: 1},
  {x: 990, y: 215, r: 100, id: 'r2', flowers: 1},
  {x: 1070, y: 420, r: 70, id: 'r3', flowers: 1},
  // lower branch
  {x: 800, y: 1545, r: 80, id: 'b1', flowers: 1},
  {x: 690, y: 1525, r: 70, id: 'b2', flowers: 1},
  {x: 900, y: 1500, r: 85, id: 'b3', flowers: 1},
  {x: 1040, y: 1440, r: 80, id: 'b4', flowers: 1},
];

const Flower: React.FC<{x: number; y: number; r: number; id: string}> = ({x, y, r, id}) => (
  <g transform={`translate(${x} ${y})`}>
    <circle r={r * 0.55} fill="#8f0d1f" />
    {range(30).map((k) => {
      const a = (k / 30) * Math.PI * 2 + random(`${id}a${k}`) * 0.2;
      const len = r * (0.78 + random(`${id}l${k}`) * 0.3);
      const ex = Math.cos(a) * len;
      const ey = Math.sin(a) * len;
      return (
        <g key={k}>
          <line x1={0} y1={0} x2={ex} y2={ey} stroke={k % 3 === 0 ? '#ff4b4b' : '#dd1830'} strokeWidth={2.6} strokeLinecap="round" />
          <circle cx={ex} cy={ey} r={2.4} fill="#ffd76a" />
        </g>
      );
    })}
  </g>
);

const ClumpView: React.FC<{c: Clump; sway: number}> = ({c, sway}) => {
  const phase = random(`${c.id}p`) * 6;
  const rot = Math.sin(sway * 0.05 + phase) * 1.6;
  return (
    <g transform={`rotate(${rot} ${c.x} ${c.y - c.r})`}>
      <circle cx={c.x} cy={c.y} r={c.r * 0.72} fill="#12261a" />
      {range(26).map((k) => {
        const a = random(`${c.id}la${k}`) * Math.PI * 2;
        const d = Math.sqrt(random(`${c.id}ld${k}`)) * c.r;
        const lx = c.x + Math.cos(a) * d;
        const ly = c.y + Math.sin(a) * d * 0.8;
        const col = LEAF[Math.floor(random(`${c.id}lc${k}`) * LEAF.length)];
        return (
          <ellipse
            key={k}
            cx={lx}
            cy={ly}
            rx={30}
            ry={11}
            fill={col}
            transform={`rotate(${random(`${c.id}lr${k}`) * 180} ${lx} ${ly})`}
          />
        );
      })}
      {range(c.flowers ? 1 + Math.floor(random(`${c.id}fn`) * 2) : 0).map((k) => (
        <Flower
          key={k}
          id={`${c.id}f${k}`}
          x={c.x + (random(`${c.id}fx${k}`) - 0.5) * c.r * 1.1}
          y={c.y + (random(`${c.id}fy${k}`) - 0.2) * c.r * 0.8}
          r={30 + random(`${c.id}fr${k}`) * 12}
        />
      ))}
    </g>
  );
};

// ---------- harakeke (flax) ----------
const Flax: React.FC<{x: number; y: number; s: number; bend: number; id: string}> = ({x, y, s, bend, id}) => (
  <g>
    {range(13).map((k) => {
      const a = -Math.PI / 2 + (k - 6) * 0.17 + bend * 0.25;
      const len = s * (0.75 + random(`${id}${k}`) * 0.4);
      const tx = x + Math.cos(a) * len + bend * 60;
      const ty = y + Math.sin(a) * len;
      const mx = x + Math.cos(a) * len * 0.5 - (k - 6) * 3;
      const my = y + Math.sin(a) * len * 0.62;
      return (
        <path
          key={k}
          d={`M ${x - 9} ${y} Q ${mx} ${my} ${tx} ${ty} Q ${mx + 14} ${my + 6} ${x + 9} ${y} Z`}
          fill={k % 2 ? '#1c3524' : '#27482d'}
        />
      );
    })}
  </g>
);

// ---------- the whole harbour ----------
// t: scene clock in frames (frozen during the deadpan beat). gust: 0..1 wind strength.
export const Scene: React.FC<{t: number; gust: number}> = ({t, gust}) => {
  const sway = t + gust * 60 * Math.sin(t * 0.5);
  const lean = gust * 16;
  const bob = Math.sin(t * 0.06) * 5;
  return (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`} style={{position: 'absolute', inset: 0}}>
      <defs>
        <linearGradient id="sky" x1="0" y1="0" x2="0" y2={HORIZON} gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#1a1440" />
          <stop offset="0.45" stopColor="#56286a" />
          <stop offset="0.74" stopColor="#b2446c" />
          <stop offset="0.9" stopColor="#ee8348" />
          <stop offset="1" stopColor="#ffd58a" />
        </linearGradient>
        <linearGradient id="sea" x1="0" y1={HORIZON} x2="0" y2="1750" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#ffc884" />
          <stop offset="0.18" stopColor="#e37a5c" />
          <stop offset="0.5" stopColor="#6d3470" />
          <stop offset="1" stopColor="#1b183c" />
        </linearGradient>
        <radialGradient id="glow" cx={SUN_X} cy={1010} r="620" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#fff3c4" stopOpacity="0.95" />
          <stop offset="0.25" stopColor="#ffc46b" stopOpacity="0.55" />
          <stop offset="1" stopColor="#ff9a4a" stopOpacity="0" />
        </radialGradient>
      </defs>

      <rect width={W} height={HORIZON} fill="url(#sky)" />
      <rect width={W} height={HORIZON} fill="url(#glow)" />
      <circle cx={SUN_X} cy={1010} r={74} fill="#fff6d2" />

      {/* long evening clouds */}
      {[
        [760, 905, 330, 16, '#ffb37a', 0.55],
        [180, 870, 260, 13, '#ff9d7d', 0.5],
        [560, 955, 380, 12, '#ffd9a0', 0.6],
        [930, 975, 240, 10, '#ffc890', 0.5],
      ].map(([x, y, rx, ry, c, o], i) => (
        <ellipse key={i} cx={(x as number) + t * 0.12 * (i % 2 ? 1 : 0.6)} cy={y as number} rx={rx as number} ry={ry as number} fill={c as string} opacity={o as number} />
      ))}

      {/* gulls */}
      {[0, 1].map((i) => {
        const gx = 620 + i * 90 + t * 0.5;
        const gy = 1000 - i * 26 + Math.sin(t * 0.05 + i) * 6;
        const flap = Math.sin(t * 0.25 + i * 2) * 5;
        return <path key={i} d={`M ${gx - 16} ${gy - flap} Q ${gx - 6} ${gy - 8} ${gx} ${gy} Q ${gx + 6} ${gy - 8} ${gx + 16} ${gy - flap}`} stroke="#3a2146" strokeWidth={3} fill="none" strokeLinecap="round" />;
      })}

      {/* far hills */}
      <path d={`M 0 ${HORIZON} L 0 1005 C 120 985 200 1000 300 1012 C 420 1022 500 990 640 978 C 760 968 860 1000 960 988 C 1020 982 1060 990 1080 996 L 1080 ${HORIZON} Z`} fill="#8a4470" />
      {/* nearer hills with the turbine and a few lit windows */}
      <path d={`M 480 ${HORIZON} C 560 1040 620 1010 700 985 C 780 960 840 925 910 932 C 980 940 1040 970 1080 965 L 1080 ${HORIZON} Z`} fill="#4c2a5e" />
      <path d={`M 0 ${HORIZON} L 0 1028 C 60 1020 130 1030 190 1046 C 220 1054 240 1058 260 ${HORIZON} Z`} fill="#4c2a5e" />
      {range(16).map((i) => (
        <rect key={i} x={640 + random(`hx${i}`) * 420} y={1000 + random(`hy${i}`) * 50} width={5} height={4} fill="#ffd98a" opacity={0.55 + 0.45 * Math.sin(t * 0.08 + i)} />
      ))}
      <g transform="translate(905 932)">
        <rect x={-2.5} y={-74} width={5} height={76} fill="#f3e4dc" />
        <g transform={`translate(0 -74) rotate(${t * 2.2 + gust * t * 14})`}>
          {[0, 120, 240].map((a) => (
            <path key={a} d="M 0 0 L 5 -22 L 0 -46 L -4 -22 Z" fill="#fff4ea" transform={`rotate(${a})`} />
          ))}
        </g>
      </g>

      {/* harbour */}
      <rect y={HORIZON} width={W} height={H - HORIZON} fill="url(#sea)" />
      {range(46).map((i) => {
        const depth = random(`gy${i}`);
        const y = HORIZON + 6 + depth * depth * 560;
        const spread = 30 + depth * 190;
        const x = SUN_X + (random(`gx${i}`) - 0.5) * spread * 2;
        const w = 22 + depth * 90 * random(`gw${i}`) + 14;
        const o = 0.35 + 0.5 * Math.sin(t * 0.16 + i * 1.7);
        return <rect key={i} x={x - w / 2} y={y} width={w} height={3 + depth * 5} rx={3} fill="#fff1c2" opacity={Math.max(0, o) * (1 - depth * 0.5)} />;
      })}
      {range(26).map((i) => {
        const y = HORIZON + 40 + random(`wy${i}`) * 600;
        const x = ((random(`wx${i}`) * 1300 + t * (0.4 + gust * 5)) % 1300) - 110;
        return <rect key={i} x={x} y={y} width={50 + random(`ww${i}`) * 90} height={2.5} rx={2} fill="#ffd9b0" opacity={0.16} />;
      })}

      {/* interisland ferry, far off */}
      <g transform={`translate(${650 + t * 0.14} ${HORIZON + 24})`} fill="#2b1838">
        <path d="M -62 0 L 62 0 L 54 14 L -54 14 Z" />
        <rect x={-40} y={-12} width={76} height={12} />
        <rect x={-22} y={-22} width={40} height={10} />
        <rect x={2} y={-34} width={10} height={12} />
      </g>

      {/* dinghy with a rod out, nobody home */}
      <g transform={`translate(${250 + gust * 10} ${1345 + bob}) rotate(${Math.sin(t * 0.06 + 1) * 2.5 + gust * 5})`}>
        <path d="M -95 0 L 95 0 Q 84 36 60 38 L -62 38 Q -86 34 -95 0 Z" fill="#1d1230" />
        <rect x={-95} y={-5} width={190} height={8} rx={4} fill="#3a2350" />
        <path d="M 40 -2 Q 100 -110 190 -128" stroke="#1d1230" strokeWidth={4} fill="none" strokeLinecap="round" />
        <path d={`M 190 -128 Q ${196 + gust * 20} -40 ${200 + gust * 30} 46`} stroke="#fff1c2" strokeWidth={1.3} fill="none" opacity={0.75} />
        <rect x={32} y={-22} width={22} height={20} rx={3} fill="#1d1230" />
      </g>
      <ellipse cx={250} cy={1390 + bob * 0.3} rx={130} ry={7} fill="#140e26" opacity={0.35} />

      {/* foreground shore */}
      <path d={`M 0 ${H} L 0 1700 C 140 1668 300 1690 470 1722 C 640 1754 820 1700 1080 1650 L 1080 ${H} Z`} fill="#130f22" />
      <Flax id="f1" x={120} y={1760} s={250} bend={Math.sin(sway * 0.04) * 0.08 + gust * 0.9} />
      <Flax id="f2" x={330} y={1800} s={190} bend={Math.sin(sway * 0.04 + 1) * 0.08 + gust * 0.9} />
      <Flax id="f3" x={-10} y={1830} s={210} bend={Math.sin(sway * 0.04 + 2) * 0.08 + gust * 0.9} />

      {/* pohutukawa: trunk, boughs, then foliage */}
      <g fill="none" strokeLinecap="round" strokeLinejoin="round">
        <path d="M 1075 1940 C 1040 1700 1085 1400 1058 1100 C 1040 800 1090 560 1066 300" stroke="#241512" strokeWidth={112} />
        <path d="M 1052 1900 C 1020 1650 1056 1400 1034 1120" stroke="#4a2a1d" strokeWidth={14} opacity={0.8} />
        <path d="M 1060 420 C 1000 250 820 140 600 150 C 420 158 260 120 80 170" stroke="#241512" strokeWidth={44} />
        <path d="M 760 150 C 640 90 480 60 330 40" stroke="#241512" strokeWidth={30} />
        <path d="M 1050 1470 C 960 1540 840 1560 700 1535" stroke="#241512" strokeWidth={34} />
      </g>
      <g transform={`translate(${lean} 0)`}>
        {canopy.map((c) => (
          <ClumpView key={c.id} c={c} sway={sway} />
        ))}
      </g>
    </svg>
  );
};
