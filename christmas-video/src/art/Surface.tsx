import React from 'react';
import {random} from 'remotion';
import {H, W, range} from '../timeline';
import {Fish} from './Fish';
import {Gift, Pohutukawa, SantaHat, Swag} from './Props';

const HORIZON = 1060;
const SUN_X = 790;
export const BOAT = {x: 250, y: 1262};
export const ROD_TIP = {x: 420, y: 1075};
export const WATERLINE = 1548; // where the fish breaks the surface
export const FISH_ANGLE = 48;
const FISH_AT = {x: 628, y: 1322};
const FISH_SCALE = 1.3;
export const HAT_ON = {x: 176, y: -150, rot: -12}; // where the hat sits, in fish coordinates

// Where a point in the fish's own coordinates lands in the scene.
export const fishToWorld = (lx: number, ly: number, sink: number) => {
  const a = (FISH_ANGLE * Math.PI) / 180;
  return {
    x: FISH_AT.x + FISH_SCALE * (lx * Math.cos(a) - ly * Math.sin(a)) + sink * Math.cos(a),
    y: FISH_AT.y + FISH_SCALE * (lx * Math.sin(a) + ly * Math.cos(a)) + sink * Math.sin(a),
  };
};

export type SurfaceProps = {
  t: number;
  frame: number;
  gust: number;
  festive: number; // 0..1, lights dropped in
  reeled: boolean; // bait is back up at the rod tip
  fish: null | {sink: number; lid: number; splash: number; hatOn: boolean; hatSquash: number};
  hat: null | {x: number; y: number; rot: number};
};

const Flax: React.FC<{x: number; y: number; s: number; bend: number; id: string}> = ({x, y, s, bend, id}) => (
  <g>
    {range(13).map((k) => {
      const a = -Math.PI / 2 + (k - 6) * 0.17 + bend * 0.25;
      const len = s * (0.75 + random(`${id}${k}`) * 0.4);
      const tx = x + Math.cos(a) * len + bend * 60;
      const ty = y + Math.sin(a) * len;
      const mx = x + Math.cos(a) * len * 0.5 - (k - 6) * 3;
      const my = y + Math.sin(a) * len * 0.62;
      return <path key={k} d={`M ${x - 9} ${y} Q ${mx} ${my} ${tx} ${ty} Q ${mx + 14} ${my + 6} ${x + 9} ${y} Z`} fill={k % 2 ? '#10283a' : '#17364a'} />;
    })}
  </g>
);

const Boat: React.FC<{t: number; frame: number; gust: number; festive: number}> = ({t, frame, gust, festive}) => (
  <g>
    <ellipse cx={10} cy={20} rx={270} ry={12} fill="#0a1626" opacity={0.4} />
    {/* outboard */}
    <rect x={-246} y={-92} width={30} height={62} rx={7} fill="#13273d" />
    <rect x={-236} y={-34} width={10} height={54} fill="#13273d" />
    {/* hull */}
    <path d="M -216 -48 L 214 -48 L 254 -74 L 238 -18 Q 222 14 190 16 L -190 16 Q -214 12 -216 -48 Z" fill="#0c1d30" />
    <path d="M -216 -48 L 214 -48 L 254 -74" stroke="#d9a94a" strokeWidth={7} fill="none" strokeLinecap="round" />
    <path d="M -210 -26 L 244 -40" stroke="#1d3a58" strokeWidth={8} />
    <text x={96} y={-6} fontFamily="Anton" fontSize={27} letterSpacing={4} fill="#e7c880">DAVE</text>
    {/* windscreen and aerial */}
    <path d="M 108 -50 L 136 -98 L 150 -98 L 150 -50 Z" fill="#9cc4dc" opacity={0.45} />
    <path d="M 108 -50 L 136 -98 L 150 -98 L 150 -50" stroke="#0c1d30" strokeWidth={6} fill="none" />
    <line x1={150} y1={-98} x2={150} y2={-200} stroke="#0c1d30" strokeWidth={4} />
    {/* chilly bin */}
    <rect x={-178} y={-84} width={64} height={38} rx={4} fill="#e8eef2" />
    <rect x={-182} y={-92} width={72} height={14} rx={4} fill="#2f6fa8" />
    {/* the narrator: rod in one hand, laptop on the knee */}
    <path d="M -62 -48 L -62 -112 Q -60 -140 -32 -140 Q -6 -140 -4 -112 L 8 -82 L 40 -74 L 40 -48 Z" fill="#0a1626" />
    <circle cx={-30} cy={-160} r={21} fill="#0a1626" />
    <path d="M -52 -168 Q -30 -190 -8 -170 L 14 -164 L 14 -158 L -52 -158 Z" fill="#0a1626" />
    <path d="M -18 -118 L 30 -104" stroke="#0a1626" strokeWidth={13} strokeLinecap="round" />
    <circle cx={22} cy={-76} r={46} fill="#a8dcff" opacity={0.16 + 0.04 * Math.sin(t * 0.4)} />
    <path d="M 6 -76 L 44 -76 L 56 -112 L 22 -112 Z" fill="#bfe6ff" />
    <path d="M 0 -72 L 46 -72" stroke="#0a1626" strokeWidth={6} strokeLinecap="round" />
    <path d="M 26 -102 Q 110 -172 170 -187" stroke="#0a1626" strokeWidth={5} fill="none" strokeLinecap="round" />
    {festive > 0 ? (
      <g opacity={Math.min(1, festive * 1.5)}>
        <Swag x0={-232} y0={-92} x1={150} y1={-200} sag={18} n={6} frame={frame} swing={gust * 0.6} seed={1} size={0.6} />
        <Swag x0={150} y0={-200} x1={254} y1={-76} sag={8} n={3} frame={frame} swing={gust * 0.6} seed={3} size={0.6} />
      </g>
    ) : null}
  </g>
);

export const Surface: React.FC<SurfaceProps> = ({t, frame, gust, festive, reeled, fish, hat}) => {
  const sway = t + gust * 60 * Math.sin(t * 0.5);
  const bob = Math.sin(t * 0.06) * 5;
  const boatRot = Math.sin(t * 0.06 + 1) * 1.8 + gust * 3;
  // the rod tip rides with the boat
  const tip = {x: ROD_TIP.x + gust * 6, y: ROD_TIP.y + bob};
  const swingLights = Math.sin(frame * 0.09) * 0.06 + gust * (0.75 + 0.25 * Math.sin(frame * 0.6));
  return (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`} style={{position: 'absolute', left: 0, top: 0}}>
      <defs>
        <linearGradient id="sky" x1="0" y1="0" x2="0" y2={HORIZON} gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#0b1c2e" />
          <stop offset="0.36" stopColor="#1d3a58" />
          <stop offset="0.62" stopColor="#6d5a78" />
          <stop offset="0.8" stopColor="#d98258" />
          <stop offset="0.92" stopColor="#f4b65e" />
          <stop offset="1" stopColor="#ffe6a8" />
        </linearGradient>
        <linearGradient id="sea" x1="0" y1={HORIZON} x2="0" y2={H} gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#ffd58c" />
          <stop offset="0.1" stopColor="#e59a64" />
          <stop offset="0.34" stopColor="#3f6c84" />
          <stop offset="0.7" stopColor="#173f5a" />
          <stop offset="1" stopColor="#0e2c44" />
        </linearGradient>
        <radialGradient id="glow" cx={SUN_X} cy={1010} r="640" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#fff3c4" stopOpacity="0.95" />
          <stop offset="0.22" stopColor="#ffc46b" stopOpacity="0.5" />
          <stop offset="1" stopColor="#ff9a4a" stopOpacity="0" />
        </radialGradient>
        <radialGradient id="giftGlow">
          <stop offset="0" stopColor="#ffe9a8" stopOpacity="0.75" />
          <stop offset="0.4" stopColor="#f0b84a" stopOpacity="0.25" />
          <stop offset="1" stopColor="#f0b84a" stopOpacity="0" />
        </radialGradient>
        <clipPath id="aboveWater">
          <rect x={0} y={0} width={W} height={WATERLINE} />
        </clipPath>
      </defs>

      <rect width={W} height={HORIZON} fill="url(#sky)" />
      {/* first stars, up where the sky is already navy */}
      {range(26).map((i) => (
        <circle key={i} cx={random(`stx${i}`) * W} cy={260 + random(`sty${i}`) * 380} r={1.2 + random(`str${i}`) * 1.6} fill="#fff6dc" opacity={(0.25 + 0.3 * Math.sin(t * 0.1 + i * 2.1)) * (1 - random(`sty${i}`) * 0.7)} />
      ))}
      <rect width={W} height={HORIZON} fill="url(#glow)" />
      <circle cx={SUN_X} cy={1010} r={78} fill="#fff6d2" />
      {[
        [300, 900, 330, 15, '#f3a470', 0.5],
        [840, 860, 250, 12, '#e98f6c', 0.45],
        [560, 950, 400, 12, '#ffd9a0', 0.55],
        [150, 985, 230, 9, '#ffc890', 0.5],
      ].map(([x, y, rx, ry, c, o], i) => (
        <ellipse key={i} cx={(x as number) + t * 0.1 * (i % 2 ? 1 : 0.6)} cy={y as number} rx={rx as number} ry={ry as number} fill={c as string} opacity={o as number} />
      ))}
      {[0, 1, 2].map((i) => {
        const gx = 180 + i * 70 + t * 0.45;
        const gy = 940 - i * 30 + Math.sin(t * 0.05 + i) * 6;
        const flap = Math.sin(t * 0.25 + i * 2) * 5;
        return <path key={i} d={`M ${gx - 16} ${gy - flap} Q ${gx - 6} ${gy - 8} ${gx} ${gy} Q ${gx + 6} ${gy - 8} ${gx + 16} ${gy - flap}`} stroke="#2a2740" strokeWidth={3} fill="none" strokeLinecap="round" />;
      })}

      {/* far hills, then the harbour heads */}
      <path d={`M 0 ${HORIZON} L 0 1000 C 120 984 220 1004 320 1014 C 440 1024 520 992 660 984 C 780 978 880 1010 980 1000 C 1030 996 1060 1002 1080 1006 L 1080 ${HORIZON} Z`} fill="#7c5f7c" />
      <path d={`M 0 ${HORIZON} L 0 962 C 70 944 150 950 230 978 C 300 1004 360 1036 430 ${HORIZON} Z`} fill="#263a56" />
      <path d="M 0 962 C 70 944 150 950 230 978 C 300 1004 360 1036 430 1060" stroke="#f2b566" strokeWidth={3} fill="none" opacity={0.55} />
      <path d={`M 880 ${HORIZON} C 930 1040 990 1010 1080 1000 L 1080 ${HORIZON} Z`} fill="#263a56" />
      {range(12).map((i) => (
        <rect key={i} x={20 + random(`hx${i}`) * 300} y={990 + random(`hy${i}`) * 50} width={5} height={4} fill="#ffd98a" opacity={0.5 + 0.45 * Math.sin(t * 0.08 + i)} />
      ))}
      {/* wind turbine */}
      <g transform="translate(118 950)">
        <rect x={-2.5} y={-70} width={5} height={72} fill="#f3e4dc" />
        <g transform={`translate(0 -70) rotate(${t * 2.2 + gust * t * 14})`}>
          {[0, 120, 240].map((a) => (
            <path key={a} d="M 0 0 L 5 -22 L 0 -44 L -4 -22 Z" fill="#fff4ea" transform={`rotate(${a})`} />
          ))}
        </g>
      </g>
      {/* lighthouse on the far head */}
      <g transform="translate(1010 1008)">
        <path d="M -9 0 L -6 -44 L 6 -44 L 9 0 Z" fill="#f6efe6" />
        <rect x={-8} y={-54} width={16} height={10} fill="#22344e" />
        <circle cx={0} cy={-49} r={30} fill="#fff0b0" opacity={0.25 + 0.25 * Math.sin(t * 0.14)} />
        <circle cx={0} cy={-49} r={5} fill="#fff6d2" />
      </g>

      {/* harbour */}
      <rect y={HORIZON} width={W} height={H - HORIZON} fill="url(#sea)" />
      {range(54).map((i) => {
        const depth = random(`gy${i}`);
        const y = HORIZON + 6 + depth * depth * 640;
        const spread = 30 + depth * 210;
        const x = SUN_X + (random(`gx${i}`) - 0.5) * spread * 2;
        const w = 30 + depth * 100 * random(`gw${i}`);
        const o = 0.35 + 0.5 * Math.sin(t * 0.16 + i * 1.7);
        return <rect key={i} x={x - w / 2} y={y} width={w} height={3 + depth * 5} rx={3} fill="#fff1c2" opacity={Math.max(0, o) * (1 - depth * 0.55)} />;
      })}
      {range(34).map((i) => {
        const y = HORIZON + 40 + random(`wy${i}`) * 820;
        const x = ((random(`wx${i}`) * 1300 + t * (0.4 + gust * 5)) % 1300) - 110;
        return <rect key={i} x={x} y={y} width={50 + random(`ww${i}`) * 110} height={2.5} rx={2} fill="#cfe6ee" opacity={0.13} />;
      })}
      {/* interisland ferry */}
      <g transform={`translate(${560 + t * 0.14} ${HORIZON + 22})`} fill="#1f2c44">
        <path d="M -62 0 L 62 0 L 54 14 L -54 14 Z" />
        <rect x={-40} y={-12} width={76} height={12} />
        <rect x={-22} y={-22} width={40} height={10} />
        <rect x={2} y={-34} width={10} height={12} />
      </g>

      {/* the line: down from the rod tip, into the deep */}
      {reeled ? (
        <g transform={`translate(${tip.x} ${tip.y}) rotate(${Math.sin(frame * 0.12) * 7 - gust * 24})`}>
          <line x1={0} y1={0} x2={0} y2={66} stroke="#fff1c2" strokeWidth={2} opacity={0.85} />
          <g transform="translate(0 66) scale(0.5)">
            <Gift t={t} glow={0.5} />
          </g>
        </g>
      ) : (
        <g>
          <line x1={tip.x} y1={tip.y} x2={ROD_TIP.x} y2={1296} stroke="#fff1c2" strokeWidth={2} opacity={0.85} />
          <line x1={ROD_TIP.x} y1={1296} x2={ROD_TIP.x} y2={H} stroke="#fff1c2" strokeWidth={2} opacity={0.3} />
          <ellipse cx={ROD_TIP.x} cy={1296} rx={16 + 8 * Math.sin(t * 0.1)} ry={3} fill="none" stroke="#fff1c2" strokeWidth={1.5} opacity={0.5} />
        </g>
      )}

      <g transform={`translate(${BOAT.x + gust * 6} ${BOAT.y + bob}) rotate(${boatRot})`}>
        <Boat t={t} frame={frame} gust={gust} festive={festive} />
      </g>

      {/* the offended party, surfacing */}
      {fish ? (
        <g>
          {range(3).map((i) => {
            const p = ((frame * 0.02 + i / 3) % 1 + 1) % 1;
            return <ellipse key={i} cx={850} cy={WATERLINE + 6} rx={150 + p * 190} ry={16 + p * 26} fill="none" stroke="#e8f4f6" strokeWidth={3} opacity={(1 - p) * 0.4} />;
          })}
          <g clipPath="url(#aboveWater)">
            <g transform={`translate(${fishToWorld(0, 0, fish.sink).x} ${fishToWorld(0, 0, fish.sink).y}) rotate(${FISH_ANGLE}) scale(${FISH_SCALE})`}>
              <Fish id="top" t={t} lid={fish.lid} brow={1} pupil={0.8} />
              {fish.hatOn ? (
                <g transform={`translate(${HAT_ON.x} ${HAT_ON.y}) rotate(${HAT_ON.rot}) scale(${1 / FISH_SCALE} ${(1 - fish.hatSquash) / FISH_SCALE})`}>
                  <SantaHat />
                </g>
              ) : null}
            </g>
          </g>
          <path d={`M 690 ${WATERLINE} q 45 -16 90 0 t 90 0 t 90 0 t 90 0`} stroke="#f2fbfc" strokeWidth={9} fill="none" strokeLinecap="round" opacity={0.85} />
          <ellipse cx={860} cy={WATERLINE + 12} rx={190} ry={20} fill="#0e2c44" opacity={0.35} />
          {fish.splash > 0 && fish.splash < 1
            ? range(16).map((i) => {
                const p = fish.splash;
                const vx = (random(`dx${i}`) - 0.5) * 520;
                const vy = -(260 + random(`dy${i}`) * 420);
                return <circle key={i} cx={850 + vx * p} cy={WATERLINE + vy * p + 760 * p * p} r={5 + random(`dr${i}`) * 9} fill="#eaf7fa" opacity={1 - p} />;
              })
            : null}
        </g>
      ) : null}

      {hat ? (
        <g transform={`translate(${hat.x} ${hat.y}) rotate(${hat.rot})`}>
          <SantaHat />
        </g>
      ) : null}

      {/* near shore: rock and harakeke, bottom left */}
      <path d={`M 0 ${H} L 0 1650 C 90 1630 190 1668 250 1730 C 300 1784 330 1850 350 ${H} Z`} fill="#081523" />
      <path d={`M 1080 ${H} L 1080 1800 C 1020 1796 960 1840 930 ${H} Z`} fill="#081523" />
      <Flax id="f1" x={110} y={1720} s={250} bend={Math.sin(sway * 0.04) * 0.08 + gust * 0.9} />
      <Flax id="f2" x={250} y={1800} s={180} bend={Math.sin(sway * 0.04 + 1) * 0.08 + gust * 0.9} />
      <Flax id="f3" x={-10} y={1790} s={210} bend={Math.sin(sway * 0.04 + 2) * 0.08 + gust * 0.9} />

      <Pohutukawa sway={sway} lean={gust * 16} />
      {festive > 0 ? (
        <g transform={`translate(0 ${(1 - festive) * -520})`}>
          <Swag x0={-20} y0={282} x1={560} y1={268} sag={44} n={7} frame={frame} swing={swingLights} seed={0} />
          <Swag x0={560} y0={268} x1={1100} y1={330} sag={40} n={7} frame={frame} swing={swingLights} seed={2} />
        </g>
      ) : null}

      {/* what the gust carries */}
      {gust > 0
        ? range(9).map((i) => {
            const p = (((frame - 372) / 34 + random(`s${i}`) * 1.4) % 1.4) / 1.4;
            const x = -420 + p * 1900;
            const y = 420 + random(`sy${i}`) * 1100 + Math.sin(p * 6 + i) * 20;
            const len = 180 + random(`sl${i}`) * 220;
            return <path key={i} d={`M ${x} ${y} q ${len / 2} -18 ${len} 0`} stroke="#fff8ea" strokeWidth={4} strokeLinecap="round" fill="none" opacity={gust * 0.45} />;
          })
        : null}
      {range(22).map((i) => {
        const start = 384 + random(`ps${i}`) * 60;
        const p = (frame - start) / (26 + random(`pd${i}`) * 16);
        if (p < 0 || p > 1) return null;
        const x = -60 + p * 1240;
        const y = 160 + random(`py${i}`) * 300 + p * (500 + random(`pf${i}`) * 800) + Math.sin(p * 12 + i) * 30;
        return (
          <g key={i} transform={`translate(${x} ${y}) rotate(${frame * (14 + i) + i * 40})`}>
            {i % 3 === 0 ? <ellipse rx={20} ry={7} fill="#2f5a37" /> : <path d="M -16 0 L 16 0 M -12 -7 L 12 7 M -12 7 L 12 -7" stroke="#e8192f" strokeWidth={3} strokeLinecap="round" />}
          </g>
        );
      })}
    </svg>
  );
};
