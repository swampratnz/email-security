// Beat sheet, in frames at 30fps. 19 seconds.
export const FPS = 30;
export const DURATION = 570;

export const DIVE_START = 132; // 4.4s  camera follows the line down
export const DIVE_END = 192; // 6.4s  arrives at the bait
export const FISH_IN = 174; //        the offended party swims in, hopeful
export const CUT = 210; // 7.0s  music dies, bait is yanked away
export const SLAM_2 = 228; // 7.6s  "work on yourself,"
export const SLAM_3 = 279; // 9.3s  "be better,"
export const BLINK = 306; // 10.2s one slow blink
export const CHEER = 330; // 11.0s music returns, whip back to the surface
export const SURFACED = 345;
export const L4 = [350, 366, 382]; // line 4, row by row, on the beat
export const FISH_UP = 392; // 13.1s
export const HAT_IN = 402;
export const HAT_LAND = 438; // 14.6s

export const DEPTH = 2700; // how far the camera travels down, px
export const W = 1080;
export const H = 1920;

export const range = (n: number) => Array.from({length: n}, (_, i) => i);
