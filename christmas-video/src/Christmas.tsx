import React from 'react';
import {AbsoluteFill, Audio, Easing, interpolate, random, spring, staticFile, useCurrentFrame} from 'remotion';
import {loadFont} from '@remotion/fonts';
import {BLINK, CHEER, CUT, DEPTH, DIVE_END, DIVE_START, FISH_IN, FISH_UP, FPS, HAT_IN, HAT_LAND, L4, SLAM_2, SLAM_3, SURFACED, range} from './timeline';
import {Surface, fishToWorld, FISH_ANGLE, HAT_ON} from './art/Surface';
import {BAIT, FishState, Underwater} from './art/Underwater';

loadFont({family: 'Great Vibes', url: staticFile('great-vibes.woff2')});
loadFont({family: 'Anton', url: staticFile('anton.woff2')});

const clamp = {extrapolateLeft: 'clamp', extrapolateRight: 'clamp'} as const;
const center: React.CSSProperties = {position: 'absolute', left: 0, width: 1080, textAlign: 'center'};
const ring = (d: number, amp: number, decay: number, period: number) => (d < 0 ? 0 : amp * Math.exp(-d / decay) * Math.cos(d / period));

// ---------- camera ----------
const camAt = (f: number) => {
  if (f < DIVE_START) return 36 * (f / DIVE_START);
  if (f < DIVE_END) return interpolate(f, [DIVE_START, DIVE_END], [36, DEPTH], {easing: Easing.inOut(Easing.cubic)});
  if (f < CHEER) return DEPTH;
  if (f < SURFACED) return interpolate(f, [CHEER, SURFACED], [DEPTH, 0], {easing: Easing.inOut(Easing.quad)});
  return Math.abs(ring(f - SURFACED, 46, 5, 2.4));
};

// ---------- the fish's performance, underwater ----------
const fishAt = (f: number, t: number): FishState | null => {
  if (f < FISH_IN - 4) return null;
  const enter = interpolate(f, [FISH_IN, FISH_IN + 26], [760, 0], {...clamp, easing: Easing.out(Easing.cubic)});
  const lean = interpolate(f, [198, CUT], [0, -35], {...clamp, easing: Easing.in(Easing.quad)});
  // lunges at where the present was, and ends up centre frame with nothing
  const recoil = interpolate(f, [CUT + 1, CUT + 10], [0, -165], {...clamp, easing: Easing.out(Easing.cubic)});
  const d2 = f - SLAM_2;
  const d3 = f - SLAM_3;
  const blink = interpolate(f, [BLINK, BLINK + 4, BLINK + 8, BLINK + 13], [0, 1, 1, 0], clamp);
  const sulk = interpolate(f, [SLAM_3 + 6, SLAM_3 + 14], [0, 0.46], clamp);
  return {
    x: 415 + enter + lean + recoil + ring(d2, 26, 8, 3) + ring(d3, 14, 6, 3),
    y: 2200 + Math.sin(t * 0.08) * 6 + ring(d2, 52, 7, 3.2) + ring(d3, 34, 6, 3),
    rot: ring(d2, 7, 8, 3) + ring(d3, 4, 6, 3) + interpolate(f, [SLAM_3 + 10, SLAM_3 + 30], [0, -3], clamp),
    sy: 1 - Math.max(0, ring(d3, 0.14, 4, 100)),
    mouth: f < CUT ? interpolate(f, [198, 209], [0, 0.8], clamp) : interpolate(f, [SLAM_2 + 4, SLAM_2 + 14], [1, 0], clamp),
    pupil: f < CUT ? 1.12 : f < SLAM_2 + 10 ? 0.42 : 0.8,
    sparkle: f < CUT ? 1 : 0,
    brow: f < CUT ? -1 : interpolate(f, [SLAM_2 + 6, SLAM_2 + 14, SLAM_3 + 4, SLAM_3 + 12], [-0.6, 0.5, 0.5, 1], clamp),
    lid: Math.max(sulk, blink),
  };
};

// ---------- line 1: the "apology" ----------
const LINE_1 = ['To anyone', 'I\u2019ve upset', 'or offended', 'this year,'];
const Sincere: React.FC<{frame: number}> = ({frame}) => (
  <div style={{...center, top: 312, fontFamily: 'Great Vibes', fontSize: 146, lineHeight: 1.04, color: '#fff3d6', textShadow: '0 3px 5px rgba(6,16,28,0.9), 0 0 36px rgba(6,16,28,0.8), 0 0 70px rgba(6,16,28,0.5)'}}>
    {LINE_1.map((l, i) => {
      // written on, left to right, a line at a time
      const p = interpolate(frame, [16 + i * 19, 40 + i * 19], [0, 1], {...clamp, easing: Easing.inOut(Easing.quad)});
      const edge = -20 + p * 140;
      const mask = `linear-gradient(100deg, #000 ${edge - 20}%, transparent ${edge}%)`;
      return (
        <div key={l} style={{WebkitMaskImage: mask, maskImage: mask, transform: `translateY(${(1 - p) * 10}px)`}}>
          {l}
        </div>
      );
    })}
  </div>
);

// ---------- lines 2 and 3: the slam ----------
const Slam: React.FC<{frame: number; at: number; top: number; size: number; children: React.ReactNode}> = ({frame, at, top, size, children}) => {
  if (frame < at - 3) return null;
  const p = interpolate(frame, [at - 3, at], [0, 1], {...clamp, easing: Easing.in(Easing.cubic)});
  const settle = 1 + Math.max(0, ring(frame - at, 0.05, 3, 100));
  return (
    <div style={{...center, top, fontFamily: 'Anton', fontSize: size, lineHeight: 1.02, color: '#ffffff', transform: `scale(${(3.2 - 2.2 * p) * settle})`, opacity: Math.min(1, p * 2.5), transformOrigin: '50% 50%'}}>
      {children}
    </div>
  );
};

const Shock: React.FC<{frame: number; at: number; y: number}> = ({frame, at, y}) => {
  const d = frame - at;
  if (d < 0 || d > 16) return null;
  const p = d / 16;
  return (
    <svg width={1080} height={1920} style={{position: 'absolute', inset: 0}}>
      <ellipse cx={540} cy={y} rx={200 + p * 900} ry={120 + p * 620} fill="none" stroke="#ffffff" strokeWidth={14 * (1 - p)} opacity={(1 - p) * 0.55} />
      {d < 3 ? <rect width={1080} height={1920} fill="#ffffff" opacity={0.32 * (1 - d / 3)} /> : null}
    </svg>
  );
};

// ---------- line 4 ----------
const Row: React.FC<{frame: number; at: number; children: React.ReactNode; style?: React.CSSProperties}> = ({frame, at, children, style}) => {
  const s = spring({frame: frame - at, fps: FPS, config: {damping: 9, stiffness: 170}});
  return <div style={{transform: `scale(${s}) rotate(${(1 - s) * -6}deg)`, opacity: frame < at ? 0 : 1, ...style}}>{children}</div>;
};

const Cheery: React.FC<{frame: number; gust: number}> = ({frame, gust}) => {
  const settle = interpolate(frame, [470, 484], [1, 0], clamp); // stand still for the final read
  const bounce = 1 + 0.016 * Math.sin(((frame - 342) / 8.1) * Math.PI * 2) * settle;
  return (
    <div
      style={{
        ...center,
        top: 418,
        fontFamily: 'Anton',
        fontSize: 124,
        lineHeight: 1.12,
        color: '#fff6e0',
        textShadow: '0 6px 0 rgba(8,20,36,0.95), 0 0 44px rgba(8,20,36,0.75)',
        transform: `scale(${bounce}) skewX(${-gust * 5}deg) rotate(${gust * -1.2}deg)`,
        transformOrigin: '50% 50%',
      }}
    >
      <Row frame={frame} at={L4[0]}>so I don’t have to</Row>
      <Row frame={frame} at={L4[1]}>do it again</Row>
      <Row frame={frame} at={L4[2]} style={{color: '#ffcf4a', fontSize: 176, lineHeight: 1.1}}>
        next year!
      </Row>
    </div>
  );
};

// ---------- the film ----------
export const Christmas: React.FC = () => {
  const frame = useCurrentFrame();
  const deadpan = frame >= CUT && frame < CHEER;
  const cheer = frame >= CHEER;

  const camY = camAt(frame);
  const speed = Math.abs(camAt(frame + 0.5) - camAt(frame - 0.5));
  const blur = Math.min(46, speed * 0.32);

  // The sea keeps its own time, and holds its breath with the music.
  const t = frame < CUT ? frame : deadpan ? CUT + (frame - CUT) * 0.35 : frame - (CHEER - CUT) * 0.65;

  const gust = cheer ? interpolate(frame, [380, 404, 442, 472], [0, 1, 1, 0], {...clamp, easing: Easing.inOut(Easing.quad)}) : 0;
  const festive = cheer ? spring({frame: frame - SURFACED + 2, fps: FPS, config: {damping: 9, stiffness: 90}}) : 0;

  // push in on the fish while it takes the news
  const zoom = frame < DIVE_END ? 1 + 0.03 * Math.min(1, frame / DIVE_START) : frame < CHEER ? interpolate(frame, [DIVE_END, CHEER], [1.03, 1.1]) : 1 + 0.025 * Math.min(1, (frame - SURFACED) / 200);

  const since = frame >= SLAM_3 ? frame - SLAM_3 : frame >= SLAM_2 ? frame - SLAM_2 : 99;
  const shake = since >= 0 && since < 10 ? (1 - since / 10) * 24 : 0;
  const sx = (random(`shx${frame}`) - 0.5) * 2 * shake;
  const sy = (random(`shy${frame}`) - 0.5) * 2 * shake;

  // bait: lowered with care, removed without it
  const baitLift = frame < CUT ? 0 : (frame - CUT) * (frame - CUT) * 34 + (frame - CUT) * 60;

  // finale: the fish surfaces, and the wind finds it a hat
  const up = spring({frame: frame - FISH_UP, fps: FPS, config: {damping: 11, stiffness: 110}});
  const landed = frame >= HAT_LAND;
  const sink = (1 - up) * 330 + ring(frame - HAT_LAND, 20, 5, 2.2) + Math.sin(frame * 0.07) * 4;
  const hatP = interpolate(frame, [HAT_IN, HAT_LAND], [0, 1], clamp);
  const hatTarget = fishToWorld(HAT_ON.x, HAT_ON.y, 0);
  const hat =
    cheer && frame >= HAT_IN && !landed
      ? {
          x: interpolate(hatP, [0, 1], [-260, hatTarget.x]),
          y: interpolate(hatP, [0, 1], [1720, hatTarget.y]) - 90 * Math.sin(hatP * Math.PI) + 26 * Math.sin(hatP * 10) * (1 - hatP),
          rot: interpolate(hatP, [0, 1], [-340, FISH_ANGLE + HAT_ON.rot], {easing: Easing.out(Easing.quad)}),
        }
      : null;
  const finalBlink = interpolate(frame, [526, 530, 534, 539], [0, 1, 1, 0], clamp);

  const showSurface = camY < 1960;
  const showDeep = camY > 0 && frame < SURFACED;

  return (
    <AbsoluteFill style={{backgroundColor: '#0b1c2e'}}>
      <Audio src={staticFile('soundtrack.wav')} />
      <svg width={0} height={0} style={{position: 'absolute'}}>
        <filter id="vblur" x="-5%" y="-20%" width="110%" height="140%">
          <feGaussianBlur stdDeviation={`0 ${blur}`} />
        </filter>
        <filter id="grain">
          <feTurbulence type="fractalNoise" baseFrequency="0.85" numOctaves="2" seed={frame % 12} />
          <feColorMatrix values="0 0 0 0 0.5  0 0 0 0 0.5  0 0 0 0 0.5  0.9 0.9 0.9 0 -0.75" />
        </filter>
      </svg>

      <AbsoluteFill style={{transform: `translate(${sx}px, ${sy}px) scale(${zoom})`, transformOrigin: '52% 72%', filter: deadpan ? 'grayscale(0.55) brightness(0.96) contrast(1.06)' : cheer ? 'saturate(1.3) brightness(1.04)' : 'none'}}>
        <div style={{position: 'absolute', left: 0, top: 0, width: 1080, transform: `translateY(${-camY}px)`, filter: blur > 1.5 ? 'url(#vblur)' : 'none'}}>
          {showSurface ? (
            <Surface
              t={t}
              frame={frame}
              gust={gust}
              festive={festive}
              reeled={cheer}
              fish={cheer && frame >= FISH_UP - 2 ? {sink, lid: Math.max(0.46, finalBlink), splash: (frame - FISH_UP) / 26, hatOn: landed, hatSquash: Math.max(0, ring(frame - HAT_LAND, 0.22, 4, 100))} : null}
              hat={hat}
            />
          ) : null}
          {showDeep ? (
            <Underwater t={t} frame={frame} camY={camY} fish={fishAt(frame, t)} baitLift={baitLift} glow={frame < CUT ? 1 : 0.4} bubble={(frame - (BLINK + 4)) / 22} />
          ) : null}
        </div>
      </AbsoluteFill>

      {/* a little grain and a vignette so it reads as film, not clip art */}
      <AbsoluteFill style={{background: 'radial-gradient(ellipse 75% 62% at 50% 50%, rgba(0,0,0,0) 55%, rgba(4,10,20,0.5) 100%)'}} />
      <AbsoluteFill style={{background: `rgba(3,8,16,${deadpan ? 0.12 : 0})`}} />
      <svg width={1080} height={1920} style={{position: 'absolute', inset: 0, mixBlendMode: 'overlay', opacity: 0.5}}>
        <rect width={1080} height={1920} filter="url(#grain)" />
      </svg>

      {/* surfacing spray */}
      {frame >= SURFACED - 5 && frame < SURFACED + 20 ? (
        <svg width={1080} height={1920} style={{position: 'absolute', inset: 0}}>
          {range(40).map((i) => {
            const p = (frame - (SURFACED - 5)) / 25;
            const x = random(`spx${i}`) * 1080 + (random(`spv${i}`) - 0.5) * 300 * p;
            const y = 1920 - (700 + random(`spy${i}`) * 1900) * p + 2300 * p * p;
            return <circle key={i} cx={x} cy={y} r={6 + random(`spr${i}`) * 16} fill="#eafcff" opacity={(1 - p) * 0.85} />;
          })}
        </svg>
      ) : null}

      <AbsoluteFill style={{transform: `translate(${sx}px, ${sy}px)`}}>
        {frame < CUT ? <Sincere frame={frame} /> : null}
        {deadpan ? (
          <>
            <Shock frame={frame} at={SLAM_2} y={560} />
            <Shock frame={frame} at={SLAM_3} y={940} />
            <Slam frame={frame} at={SLAM_2} top={318} size={226}>
              <div>work on</div>
              <div>yourself,</div>
            </Slam>
            <Slam frame={frame} at={SLAM_3} top={812} size={226}>
              be better,
            </Slam>
          </>
        ) : null}
        {cheer ? <Cheery frame={frame} gust={gust} /> : null}
      </AbsoluteFill>
    </AbsoluteFill>
  );
};
