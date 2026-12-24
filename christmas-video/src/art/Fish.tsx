import React from 'react';

// A hapuku, drawn facing left with its snout at the origin. About 520px long.
// mouth 0..1 open, pupil scale, lid 0..1 closed, brow -1 hopeful .. 1 unimpressed.
export const Fish: React.FC<{id: string; t: number; mouth?: number; pupil?: number; lid?: number; brow?: number; sparkle?: number}> = ({id, t, mouth = 0, pupil = 1, lid = 0, brow = 0, sparkle = 0}) => {
  const tail = Math.sin(t * 0.2) * 9;
  const fin = Math.sin(t * 0.27) * 13;
  const o = mouth;
  return (
    <g>
      <defs>
        <linearGradient id={`${id}-body`} x1="0" y1="-105" x2="0" y2="105" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#2c4054" />
          <stop offset="0.42" stopColor="#587186" />
          <stop offset="0.74" stopColor="#aebcc7" />
          <stop offset="1" stopColor="#e6ebee" />
        </linearGradient>
        <clipPath id={`${id}-eye`}>
          <circle cx={74} cy={-36} r={31} />
        </clipPath>
        <clipPath id={`${id}-clip`}>
          <path d="M -10 24 C 0 6 2 -2 8 -8 C 40 -62 110 -96 200 -100 C 300 -102 390 -70 440 -30 L 440 30 C 390 76 300 106 200 100 C 120 98 44 80 -10 24 Z" />
        </clipPath>
      </defs>

      {/* tail */}
      <g transform={`rotate(${tail} 432 0)`}>
        <path d="M 420 -30 L 524 -96 Q 498 0 524 96 L 420 30 Z" fill="#2a3c4f" />
        <path d="M 440 -14 L 506 -52 M 446 0 L 504 0 M 440 14 L 506 52" stroke="#1d2c3b" strokeWidth={4} strokeLinecap="round" opacity={0.6} />
      </g>
      {/* fins behind the body */}
      <path d="M 156 -94 L 172 -152 L 194 -106 L 212 -162 L 233 -106 L 252 -158 L 272 -104 L 288 -144 L 304 -98 Z" fill="#2a3c4f" />
      <path d="M 306 -96 Q 356 -154 402 -112 L 422 -50 Z" fill="#2a3c4f" />
      <path d="M 318 90 Q 362 146 402 98 L 418 48 Z" fill="#33485c" />
      <path d="M 168 96 L 204 152 L 228 94 Z" fill="#33485c" />

      {/* lower jaw drops when the mouth opens */}
      {o > 0.03 ? <path d={`M ${-12 - 8 * o} ${24 + 44 * o} Q 34 ${62 + 84 * o} 100 58 L 78 30 Z`} fill="#c3ced6" /> : null}

      <path d="M -10 24 C 0 6 2 -2 8 -8 C 40 -62 110 -96 200 -100 C 300 -102 390 -70 440 -30 L 440 30 C 390 76 300 106 200 100 C 120 98 44 80 -10 24 Z" fill={`url(#${id}-body)`} />
      <g clipPath={`url(#${id}-clip)`}>
        {/* light from above, a few blotches, scale suggestion */}
        <path d="M 14 -30 C 70 -96 240 -112 436 -36" stroke="#cfe6f2" strokeWidth={12} fill="none" opacity={0.5} />
        {[[250, -40, 46, 22], [330, -10, 40, 18], [180, -20, 34, 16], [390, 6, 26, 12]].map(([x, y, rx, ry], i) => (
          <ellipse key={i} cx={x} cy={y} rx={rx} ry={ry} fill="#24364a" opacity={0.28} />
        ))}
        <path d="M 150 6 Q 300 -14 436 0" stroke="#24364a" strokeWidth={3} fill="none" opacity={0.4} />
      </g>
      {/* gill cover */}
      <path d="M 138 -74 Q 172 0 134 78" stroke="#1f3043" strokeWidth={6} fill="none" strokeLinecap="round" opacity={0.75} />
      {/* pectoral fin */}
      <g transform={`rotate(${fin} 172 26)`}>
        <path d="M 170 14 Q 244 6 276 62 Q 222 76 170 42 Z" fill="#33485c" stroke="#1f3043" strokeWidth={3} />
      </g>

      {/* mouth */}
      {o > 0.03 ? <path d={`M -4 8 Q 36 ${6 - 22 * o} 78 32 Q 40 ${34 + 76 * o} ${-12 - 8 * o} ${22 + 42 * o} Z`} fill="#2b0d1c" /> : null}
      <path d={`M -4 ${9 + o * 2} Q 40 ${15 - 20 * o} 76 32 Q 86 ${40} 88 ${56}`} stroke="#172433" strokeWidth={7} fill="none" strokeLinecap="round" />

      {/* eye */}
      <circle cx={74} cy={-36} r={31} fill="#f3e6bf" />
      <circle cx={74} cy={-36} r={31} fill="none" stroke="#172433" strokeWidth={5} />
      <g clipPath={`url(#${id}-eye)`}>
        <circle cx={70} cy={-34} r={18 * pupil} fill="#0b1118" />
        <circle cx={63} cy={-42} r={6 + 3 * sparkle} fill="#ffffff" />
        {sparkle > 0.1 ? <circle cx={80} cy={-27} r={4 * sparkle} fill="#ffffff" /> : null}
        <rect x={38} y={-72} width={74} height={6 + lid * 56} fill="#3b5165" />
        <rect x={38} y={-2 - lid * 8} width={74} height={20} fill="#587186" opacity={lid > 0.2 ? 1 : 0} />
        <line x1={40} x2={110} y1={-66 + lid * 56} y2={-66 + lid * 56} stroke="#172433" strokeWidth={5} opacity={lid > 0.05 ? 1 : 0} />
      </g>
      {/* brow */}
      <line x1={38} y1={-74 + brow * 13 - Math.max(0, -brow) * 6} x2={108} y2={-84 - brow * 9} stroke="#172433" strokeWidth={10} strokeLinecap="round" />
    </g>
  );
};
