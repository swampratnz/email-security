import React from 'react';
import {AbsoluteFill, Audio, Easing, interpolate, random, spring, staticFile, useCurrentFrame, useVideoConfig} from 'remotion';
import {loadFont} from '@remotion/fonts';
import {Scene} from './Scene';

loadFont({family: 'Great Vibes', url: staticFile('great-vibes.woff2')});
loadFont({family: 'Anton', url: staticFile('anton.woff2')});

// Beat sheet, in frames at 30fps.
const CUT = 210; // 7.0s  music dies
const SLAM_2 = 225; // 7.5s  "work on yourself,"
const SLAM_3 = 276; // 9.2s  "be better,"
const CHEER = 330; // 11.0s music returns
const HAT_IN = 385;
const HAT_OUT = 455;

const clamp = {extrapolateLeft: 'clamp', extrapolateRight: 'clamp'} as const;
const range = (n: number) => Array.from({length: n}, (_, i) => i);

const center: React.CSSProperties = {
  position: 'absolute',
  left: 0,
  width: 1080,
  textAlign: 'center',
};

// ---------- line 1: the "apology" ----------
const LINE_1 = ['To anyone', 'I\u2019ve upset', 'or offended', 'this year,'];

const Sincere: React.FC<{frame: number}> = ({frame}) => (
  <div style={{...center, top: 300, fontFamily: 'Great Vibes', fontSize: 148, lineHeight: 1.03, color: '#fff6e2', textShadow: '0 4px 6px rgba(30,10,50,0.85), 0 0 34px rgba(30,10,50,0.75)'}}>
    {LINE_1.map((l, i) => {
      const p = interpolate(frame, [15 + i * 14, 39 + i * 14], [0, 1], {...clamp, easing: Easing.out(Easing.cubic)});
      return (
        <div key={l} style={{opacity: p, transform: `translateY(${(1 - p) * 26}px)`}}>
          {l}
        </div>
      );
    })}
  </div>
);

// ---------- lines 2 and 3: the slam ----------
const Slam: React.FC<{frame: number; at: number; top: number; children: React.ReactNode}> = ({frame, at, top, children}) => {
  const p = interpolate(frame, [at - 4, at], [0, 1], {...clamp, easing: Easing.in(Easing.cubic)});
  if (frame < at - 4) return null;
  return (
    <div style={{...center, top, fontFamily: 'Anton', fontSize: 236, lineHeight: 1.04, color: '#ffffff', transform: `scale(${3 - 2 * p})`, opacity: Math.min(1, p * 3), transformOrigin: '50% 50%'}}>
      {children}
    </div>
  );
};

// ---------- line 4 and the trimmings ----------
const BULBS = ['#ff4040', '#ffd43b', '#37d671', '#4fb0ff', '#ff7fd4'];

const Swag: React.FC<{x0: number; y0: number; x1: number; y1: number; sag: number; n: number; frame: number; swing: number; seed: number}> = ({x0, y0, x1, y1, sag, n, frame, swing, seed}) => {
  const cx = (x0 + x1) / 2 + swing * sag * 0.9;
  const cy = (y0 + y1) / 2 + sag * 2 * (1 - Math.abs(swing) * 0.25);
  return (
    <g>
      <path d={`M ${x0} ${y0} Q ${cx} ${cy} ${x1} ${y1}`} stroke="#0d1a12" strokeWidth={5} fill="none" />
      {range(n).map((k) => {
        const u = (k + 0.5) / n;
        const x = (1 - u) * (1 - u) * x0 + 2 * u * (1 - u) * cx + u * u * x1;
        const y = (1 - u) * (1 - u) * y0 + 2 * u * (1 - u) * cy + u * u * y1;
        const col = BULBS[(k + seed) % BULBS.length];
        const on = (k + seed + Math.floor(frame / 8)) % 3 !== 0;
        return (
          <g key={k} transform={`translate(${x} ${y + 12}) rotate(${swing * -28})`}>
            <rect x={-5} y={-14} width={10} height={9} fill="#0d1a12" />
            <circle r={34} fill={col} opacity={on ? 0.3 : 0.06} />
            <ellipse rx={12} ry={16} cy={4} fill={col} opacity={on ? 1 : 0.5} />
            <ellipse rx={4} ry={6} cx={-3} cy={0} fill="#ffffff" opacity={on ? 0.85 : 0.25} />
          </g>
        );
      })}
    </g>
  );
};

const SantaHat: React.FC = () => (
  <g>
    <path d="M -100 40 Q -70 -112 38 -124 Q 128 -130 150 -26 Q 108 -82 62 -62 Q 100 -8 100 40 Z" fill="#e3202b" />
    <path d="M 20 -100 Q 70 -70 100 40 L 60 40 Q 50 -40 20 -100 Z" fill="#b3101f" opacity={0.55} />
    <rect x={-118} y={22} width={236} height={56} rx={28} fill="#fffaf2" />
    <rect x={-118} y={52} width={236} height={26} rx={13} fill="#e6dccf" opacity={0.7} />
    <circle cx={152} cy={-18} r={30} fill="#fffaf2" />
  </g>
);

const Festive: React.FC<{frame: number; gust: number}> = ({frame, gust}) => {
  const {fps} = useVideoConfig();
  const f = frame - CHEER;
  const drop = spring({frame: f, fps, config: {damping: 9, stiffness: 90}});
  const pop = spring({frame: f - 5, fps, config: {damping: 8, stiffness: 140}});
  const swing = Math.sin(frame * 0.09) * 0.06 + gust * (0.75 + 0.25 * Math.sin(frame * 0.6));
  const settle = interpolate(frame, [470, 482], [1, 0], clamp); // stop bouncing for the final read
  const bounce = 1 + 0.018 * Math.sin((f / (0.27 * 30)) * Math.PI * 2) * settle;
  const hat = interpolate(frame, [HAT_IN, HAT_OUT], [0, 1], clamp);
  return (
    <AbsoluteFill>
      <svg width={1080} height={1920} viewBox="0 0 1080 1920" style={{position: 'absolute', inset: 0}}>
        <g transform={`translate(0 ${(1 - drop) * -560})`}>
          <Swag x0={-20} y0={300} x1={560} y1={290} sag={70} n={7} frame={frame} swing={swing} seed={0} />
          <Swag x0={560} y0={290} x1={1100} y1={330} sag={64} n={7} frame={frame} swing={swing} seed={2} />
        </g>
        <g transform={`translate(0 ${(1 - drop) * 520})`}>
          <Swag x0={-20} y0={1560} x1={700} y1={1500} sag={46} n={8} frame={frame} swing={swing} seed={1} />
        </g>

        {/* things the gust takes with it */}
        {range(9).map((i) => {
          const p = (((frame - 372) / 34 + random(`s${i}`) * 1.4) % 1.4) / 1.4;
          const x = -420 + p * 1900;
          const y = 520 + random(`sy${i}`) * 1000 + Math.sin(p * 6 + i) * 20;
          const len = 180 + random(`sl${i}`) * 220;
          return <path key={i} d={`M ${x} ${y} q ${len / 2} -18 ${len} 0`} stroke="#fff8ea" strokeWidth={4} strokeLinecap="round" fill="none" opacity={gust * 0.5} />;
        })}
        {range(22).map((i) => {
          const start = 378 + random(`ps${i}`) * 60;
          const p = (frame - start) / (26 + random(`pd${i}`) * 16);
          if (p < 0 || p > 1) return null;
          const x = -60 + p * 1240;
          const y = 180 + random(`py${i}`) * 500 + p * (300 + random(`pf${i}`) * 700) + Math.sin(p * 12 + i) * 30;
          const leaf = i % 3 === 0;
          return (
            <g key={i} transform={`translate(${x} ${y}) rotate(${frame * (14 + i) + i * 40})`}>
              {leaf ? <ellipse rx={20} ry={7} fill="#2f5a37" /> : <path d="M -16 0 L 16 0 M -12 -7 L 12 7 M -12 7 L 12 -7" stroke="#e8192f" strokeWidth={3} strokeLinecap="round" />}
            </g>
          );
        })}
        {hat > 0 && hat < 1 ? (
          <g transform={`translate(${-240 + hat * 1560} ${1440 - 150 * Math.sin(hat * Math.PI) + 34 * Math.sin(hat * 11)}) rotate(${-200 + 360 * hat + 12 * Math.sin(hat * 20)}) scale(1.25)`}>
            <SantaHat />
          </g>
        ) : null}
      </svg>

      <div
        style={{
          ...center,
          top: 455,
          fontFamily: 'Anton',
          fontSize: 122,
          lineHeight: 1.12,
          color: '#fff8e8',
          textShadow: '0 6px 0 rgba(40,12,50,0.9), 0 0 40px rgba(40,12,50,0.7)',
          transform: `scale(${pop * bounce}) skewX(${-gust * 5}deg) rotate(${gust * -1.2}deg)`,
          transformOrigin: '50% 50%',
        }}
      >
        <div>so I don’t have to</div>
        <div>do it again</div>
        <div style={{color: '#ffd84a', fontSize: 172, lineHeight: 1.1}}>next year!</div>
      </div>
    </AbsoluteFill>
  );
};

// ---------- the film ----------
export const Christmas: React.FC = () => {
  const frame = useCurrentFrame();
  const deadpan = frame >= CUT && frame < CHEER;
  const cheer = frame >= CHEER;

  // The harbour freezes with the music, then carries on as if nothing happened.
  const t = frame < CUT ? frame : deadpan ? CUT : frame - (CHEER - CUT);
  const gust = cheer
    ? interpolate(frame, [372, 398, 440, 474], [0, 1, 1, 0], {...clamp, easing: Easing.inOut(Easing.quad)})
    : 0;
  const zoom = 1 + 0.05 * (t / 420);

  const sinceSlam = frame >= SLAM_3 ? frame - SLAM_3 : frame >= SLAM_2 ? frame - SLAM_2 : 99;
  const shake = sinceSlam < 10 ? (1 - sinceSlam / 10) * 22 : 0;
  const sx = (random(`shx${frame}`) - 0.5) * 2 * shake;
  const sy = (random(`shy${frame}`) - 0.5) * 2 * shake;

  return (
    <AbsoluteFill style={{backgroundColor: '#0b0914'}}>
      <Audio src={staticFile('soundtrack.wav')} />
      <AbsoluteFill style={{transform: `translate(${sx}px, ${sy}px)`}}>
        <AbsoluteFill
          style={{
            transform: `scale(${zoom})`,
            transformOrigin: '50% 55%',
            filter: deadpan ? 'grayscale(1) brightness(0.3) contrast(1.15)' : cheer ? 'saturate(1.4) brightness(1.06)' : 'none',
          }}
        >
          <Scene t={t} gust={gust} />
        </AbsoluteFill>

        {frame < CUT ? <Sincere frame={frame} /> : null}
        {deadpan ? (
          <>
            <Slam frame={frame} at={SLAM_2} top={400}>
              <div>work on</div>
              <div>yourself,</div>
            </Slam>
            <Slam frame={frame} at={SLAM_3} top={990}>
              be better,
            </Slam>
          </>
        ) : null}
        {cheer ? <Festive frame={frame} gust={gust} /> : null}
      </AbsoluteFill>
    </AbsoluteFill>
  );
};
