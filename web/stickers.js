// VelvetLock Animated Sticker Engine & Custom Sticker Studio
// 18 handcrafted animated inline SVG stickers across 3 packs + Custom Animated SVG Studio

let svgSeq = 0;
function nextUid() {
  svgSeq += 1;
  return `vlsvg${svgSeq}`;
}

export function escapeXml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export const STICKER_PACKS = [
  { id: 'cute', name: '软萌贴贴', en: 'Cute', accent: '#ff85c0', icon: '🐱' },
  { id: 'flirty', name: '微醺撩人', en: 'Flirty', accent: '#ff3d81', icon: '💋' },
  { id: 'velvet', name: '暗夜密语', en: 'Cyber-Velvet', accent: '#a855f7', icon: '🔒' },
];

export const STICKERS = [
  // Pack 1: 软萌贴贴 (Cute)
  { id: 'cute_blush_cat', pack: 'cute', name: '害羞猫猫', caption: '贴贴嘛~', bg: '#2b1229', fg: '#ff9ad5', accent: '#ff4d94' },
  { id: 'cute_strawberry_bunny', pack: 'cute', name: '草莓兔兔', caption: '给你吃一口🍓', bg: '#2a1020', fg: '#ffd1e8', accent: '#ff4d6d' },
  { id: 'cute_sleepy_mochi', pack: 'cute', name: '软糯团子', caption: '困困贴贴💤', bg: '#1e1633', fg: '#ffe5f1', accent: '#c084fc' },
  { id: 'cute_sparkle_pout', pack: 'cute', name: '委屈嘟嘴', caption: '不许顶嘴🥺', bg: '#261230', fg: '#fbcfe8', accent: '#f472b6' },
  { id: 'cute_headpat_fox', pack: 'cute', name: '摸头小狐', caption: '乖乖的哦~', bg: '#2b161e', fg: '#ffbe98', accent: '#ff758f' },
  { id: 'cute_heart_envelope', pack: 'cute', name: '心动密信', caption: '只给你看💌', bg: '#2a1228', fg: '#ffd6eb', accent: '#ff4d94' },

  // Pack 2: 微醺撩人 (Flirty)
  { id: 'flirty_velvet_kiss', pack: 'flirty', name: '丝绒飞吻', caption: 'Mua~ 💋', bg: '#26081a', fg: '#ff2e7a', accent: '#ff85b3' },
  { id: 'flirty_devil_wink', pack: 'flirty', name: '小恶魔眨眼', caption: '坏小孩哦~😈', bg: '#21071e', fg: '#e879f9', accent: '#ff2a85' },
  { id: 'flirty_crimson_rose', pack: 'flirty', name: '微醺红玫瑰', caption: '今晚别睡🌹', bg: '#240614', fg: '#ff1e56', accent: '#ff75a0' },
  { id: 'flirty_silk_ribbon', pack: 'flirty', name: '丝带捆绑', caption: '乖，别乱动🎀', bg: '#28081e', fg: '#ff4da6', accent: '#ffd166' },
  { id: 'flirty_wine_blush', pack: 'flirty', name: '微醺红酒', caption: '有点上头🍷', bg: '#220618', fg: '#ff3366', accent: '#ffb3c6' },
  { id: 'flirty_heartbeat_collar', pack: 'flirty', name: '心跳锁死', caption: '全都是我的💞', bg: '#200516', fg: '#ff2a6d', accent: '#ff9ebb' },

  // Pack 3: 暗夜密语 (Cyber-Velvet)
  { id: 'velvet_padlock_pulse', pack: 'velvet', name: '丝绒秘锁', caption: 'E2EE 锁死🔒', bg: '#120a24', fg: '#c084fc', accent: '#f472b6' },
  { id: 'velvet_burn_flame', pack: 'velvet', name: '阅后即焚', caption: '烧掉证据🔥', bg: '#1f0a14', fg: '#ff6b35', accent: '#ffd166' },
  { id: 'velvet_ghost_sealed', pack: 'velvet', name: '隐身幽灵', caption: '无痕隐匿👻', bg: '#100c24', fg: '#e2e8f0', accent: '#818cf8' },
  { id: 'velvet_onion_layers', pack: 'velvet', name: '洋葱多层', caption: '多跳匿名🧅', bg: '#160a28', fg: '#d8b4fe', accent: '#38bdf8' },
  { id: 'velvet_fridge_stealth', pack: 'velvet', name: '冰箱密探', caption: '3.5°C 密聊🧊', bg: '#0b1a2a', fg: '#7dd3fc', accent: '#38bdf8' },
  { id: 'velvet_blackberry_2006', pack: 'velvet', name: '黑莓2006', caption: '经典永流传📱', bg: '#101820', fg: '#4ade80', accent: '#22d3ee' },
];

export const STICKER_MAP = new Map(STICKERS.map((s) => [s.id, s]));

function svgShell(uid, bg, accent, defsInner, bodyInner, size = 128) {
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 140 140" width="${size}" height="${size}" class="vl-sticker-svg" role="img">
  <defs>
    <radialGradient id="${uid}_bg" cx="50%" cy="35%" r="70%">
      <stop offset="0%" stop-color="${accent}" stop-opacity="0.28"/>
      <stop offset="65%" stop-color="${bg}" stop-opacity="0.96"/>
      <stop offset="100%" stop-color="#090510" stop-opacity="1"/>
    </radialGradient>
    <filter id="${uid}_glow" x="-25%" y="-25%" width="150%" height="150%">
      <feGaussianBlur stdDeviation="3" result="blur"/>
      <feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge>
    </filter>
    ${defsInner}
  </defs>
  <rect x="4" y="4" width="132" height="132" rx="28" fill="url(#${uid}_bg)" stroke="${accent}" stroke-opacity="0.4" stroke-width="1.8"/>
  ${bodyInner}
</svg>`;
}

const ART_RENDERERS = {
  // 1. 害羞猫猫
  cute_blush_cat(u, s, size) {
    const defs = `
      <linearGradient id="${u}_fur" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="#fff0f7"/>
        <stop offset="100%" stop-color="#ffc2e2"/>
      </linearGradient>`;
    const body = `
      <g>
        <animateTransform attributeName="transform" type="translate" values="0,0;0,-4;0,0" dur="1.8s" repeatCount="indefinite"/>
        <!-- Left Ear -->
        <g transform="translate(36 42)">
          <animateTransform attributeName="transform" type="rotate" values="-5 0 0;7 0 0;-5 0 0" dur="1.6s" repeatCount="indefinite" additive="sum"/>
          <path d="M-12,8 L-4,-24 L16,-2 Z" fill="url(#${u}_fur)" stroke="#ff85c0" stroke-width="2" stroke-linejoin="round"/>
          <path d="M-7,2 L-2,-15 L9,-2 Z" fill="#ff7ab8"/>
        </g>
        <!-- Right Ear -->
        <g transform="translate(104 42)">
          <animateTransform attributeName="transform" type="rotate" values="5 0 0;-7 0 0;5 0 0" dur="1.6s" repeatCount="indefinite" additive="sum"/>
          <path d="M12,8 L4,-24 L-16,-2 Z" fill="url(#${u}_fur)" stroke="#ff85c0" stroke-width="2" stroke-linejoin="round"/>
          <path d="M7,2 L2,-15 L-9,-2 Z" fill="#ff7ab8"/>
        </g>
        <!-- Head -->
        <ellipse cx="70" cy="74" rx="44" ry="37" fill="url(#${u}_fur)" stroke="#ff85c0" stroke-width="2"/>
        <!-- Whiskers -->
        <g stroke="#d977a6" stroke-width="1.8" stroke-linecap="round" opacity="0.7">
          <line x1="20" y1="74" x2="32" y2="76"/><line x1="20" y1="83" x2="33" y2="82"/>
          <line x1="120" y1="74" x2="108" y2="76"/><line x1="120" y1="83" x2="107" y2="82"/>
        </g>
        <!-- Glossy Blinking Eyes -->
        <g>
          <ellipse cx="53" cy="70" rx="6.5" ry="7.5" fill="#2d1030">
            <animate attributeName="ry" values="7.5;7.5;0.8;7.5;7.5" keyTimes="0;0.78;0.83;0.88;1" dur="3.2s" repeatCount="indefinite"/>
          </ellipse>
          <circle cx="51" cy="67" r="2.3" fill="#ffffff"/>
          <circle cx="55.5" cy="72.5" r="1.1" fill="#ffc2e2"/>
          <ellipse cx="87" cy="70" rx="6.5" ry="7.5" fill="#2d1030">
            <animate attributeName="ry" values="7.5;7.5;0.8;7.5;7.5" keyTimes="0;0.78;0.83;0.88;1" dur="3.2s" repeatCount="indefinite"/>
          </ellipse>
          <circle cx="85" cy="67" r="2.3" fill="#ffffff"/>
          <circle cx="89.5" cy="72.5" r="1.1" fill="#ffc2e2"/>
        </g>
        <!-- Pulsing Rosy Cheeks -->
        <ellipse cx="40" cy="82" rx="9" ry="5.5" fill="#ff4d94">
          <animate attributeName="opacity" values="0.45;0.88;0.45" dur="1.4s" repeatCount="indefinite"/>
        </ellipse>
        <ellipse cx="100" cy="82" rx="9" ry="5.5" fill="#ff4d94">
          <animate attributeName="opacity" values="0.45;0.88;0.45" dur="1.4s" repeatCount="indefinite"/>
        </ellipse>
        <!-- Nose & :3 Mouth -->
        <polygon points="70,76 66.5,72.5 73.5,72.5" fill="#ff5c9e"/>
        <path d="M62,81 Q66,86 70,81 Q74,86 78,81" fill="none" stroke="#6b2149" stroke-width="2.2" stroke-linecap="round"/>
      </g>
      <!-- Floating Mini Hearts -->
      <path d="M114,38 c-2,-4 -7,-4 -7,0 c0,4 7,8 7,8 c0,0 7,-4 7,-8 c0,-4 -5,-4 -7,0 Z" fill="#ff4d94" filter="url(#${u}_glow)">
        <animateTransform attributeName="transform" type="translate" values="0,8;4,-12;0,-22" dur="2.1s" repeatCount="indefinite"/>
        <animate attributeName="opacity" values="0;1;0" dur="2.1s" repeatCount="indefinite"/>
      </path>
      <path d="M26,44 c-1.5,-3 -5,-3 -5,0 c0,3 5,6 5,6 c0,0 5,-3 5,-6 c0,-3 -3.5,-3 -5,0 Z" fill="#ff85c0">
        <animateTransform attributeName="transform" type="translate" values="0,10;-4,-10;-2,-20" dur="2.6s" begin="0.8s" repeatCount="indefinite"/>
        <animate attributeName="opacity" values="0;0.95;0" dur="2.6s" begin="0.8s" repeatCount="indefinite"/>
      </path>`;
    return svgShell(u, s.bg, s.accent, defs, body, size);
  },

  // 2. 草莓兔兔
  cute_strawberry_bunny(u, s, size) {
    const defs = `
      <linearGradient id="${u}_berry" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="#ff5c7c"/>
        <stop offset="100%" stop-color="#d9164d"/>
      </linearGradient>`;
    const body = `
      <g>
        <animateTransform attributeName="transform" type="translate" values="0,2;0,-6;0,2" dur="1.3s" repeatCount="indefinite"/>
        <!-- Hopping Bunny Ears -->
        <g transform="translate(54 38)">
          <animateTransform attributeName="transform" type="rotate" values="-12 0 12;-4 0 12;-12 0 12" dur="1.3s" repeatCount="indefinite" additive="sum"/>
          <ellipse cx="0" cy="-10" rx="10" ry="24" fill="#fff5fa" stroke="#ff9ad5" stroke-width="2"/>
          <ellipse cx="0" cy="-9" rx="5" ry="16" fill="#ff9cc2"/>
        </g>
        <g transform="translate(86 38)">
          <animateTransform attributeName="transform" type="rotate" values="12 0 12;4 0 12;12 0 12" dur="1.3s" repeatCount="indefinite" additive="sum"/>
          <ellipse cx="0" cy="-10" rx="10" ry="24" fill="#fff5fa" stroke="#ff9ad5" stroke-width="2"/>
          <ellipse cx="0" cy="-9" rx="5" ry="16" fill="#ff9cc2"/>
        </g>
        <!-- Bunny Face -->
        <ellipse cx="70" cy="68" rx="36" ry="30" fill="#fff5fa" stroke="#ff9ad5" stroke-width="2"/>
        <circle cx="56" cy="64" r="4.5" fill="#2d1030"/><circle cx="54.5" cy="62.5" r="1.6" fill="#fff"/>
        <circle cx="84" cy="64" r="4.5" fill="#2d1030"/><circle cx="82.5" cy="62.5" r="1.6" fill="#fff"/>
        <ellipse cx="45" cy="73" rx="6.5" ry="4" fill="#ff7aa8" opacity="0.65"/>
        <ellipse cx="95" cy="73" rx="6.5" ry="4" fill="#ff7aa8" opacity="0.65"/>
        <path d="M66,72 Q70,76 74,72" fill="none" stroke="#6b2149" stroke-width="2" stroke-linecap="round"/>
        <!-- Glossy Strawberry -->
        <g transform="translate(70 100)">
          <animateTransform attributeName="transform" type="rotate" values="-6 0 0;6 0 0;-6 0 0" dur="0.9s" repeatCount="indefinite" additive="sum"/>
          <path d="M-16,-6 C-16,-16 16,-16 16,-6 C16,10 6,20 0,22 C-6,20 -16,10 -16,-6 Z" fill="url(#${u}_berry)" stroke="#ff85a1" stroke-width="1.5"/>
          <path d="M-12,-12 L-4,-6 L0,-14 L4,-6 L12,-12 L5,-2 L-5,-2 Z" fill="#4ade80"/>
          <circle cx="-6" cy="2" r="1.2" fill="#fde047"/><circle cx="6" cy="2" r="1.2" fill="#fde047"/>
          <circle cx="0" cy="8" r="1.2" fill="#fde047"/><circle cx="-4" cy="12" r="1.1" fill="#fde047"/>
          <circle cx="5" cy="11" r="1.1" fill="#fde047"/>
          <ellipse cx="-6" cy="-4" rx="2.5" ry="5" fill="#fff" opacity="0.35" transform="rotate(-20 -6 -4)"/>
        </g>
        <!-- Tiny Paws -->
        <ellipse cx="52" cy="96" rx="7" ry="5" fill="#fff5fa" stroke="#ff9ad5" stroke-width="1.5"/>
        <ellipse cx="88" cy="96" rx="7" ry="5" fill="#fff5fa" stroke="#ff9ad5" stroke-width="1.5"/>
      </g>
      <!-- Sparkles -->
      <path d="M24,34 L27,26 L30,34 L38,37 L30,40 L27,48 L24,40 L16,37 Z" fill="#ffd166">
        <animate attributeName="opacity" values="0.2;1;0.2" dur="1.4s" repeatCount="indefinite"/>
      </path>
      <path d="M112,78 L114,72 L116,78 L122,80 L116,82 L114,88 L112,82 L106,80 Z" fill="#ff85c0">
        <animate attributeName="opacity" values="1;0.2;1" dur="1.6s" repeatCount="indefinite"/>
      </path>`;
    return svgShell(u, s.bg, s.accent, defs, body, size);
  },

  // 3. 软糯团子
  cute_sleepy_mochi(u, s, size) {
    const defs = `
      <radialGradient id="${u}_mochi" cx="40%" cy="32%" r="65%">
        <stop offset="0%" stop-color="#ffffff"/>
        <stop offset="70%" stop-color="#ffe4f2"/>
        <stop offset="100%" stop-color="#e9c8f7"/>
      </radialGradient>`;
    const body = `
      <!-- Soft shadow -->
      <ellipse cx="70" cy="112" rx="40" ry="7" fill="#000" opacity="0.35">
        <animate attributeName="rx" values="40;46;40" dur="2.2s" repeatCount="indefinite"/>
      </ellipse>
      <!-- Squishy Elastic Mochi -->
      <g transform="translate(70 108)">
        <animateTransform attributeName="transform" type="scale" values="1 1;1.12 0.86;0.94 1.07;1 1" dur="2.2s" repeatCount="indefinite" additive="sum"/>
        <path d="M-44,-4 C-46,-46 -28,-66 0,-66 C28,-66 46,-46 44,-4 C44,8 -44,8 -44,-4 Z" fill="url(#${u}_mochi)" stroke="#d8b4fe" stroke-width="2"/>
        <!-- Gloss highlight -->
        <ellipse cx="-16" cy="-48" rx="12" ry="6" fill="#fff" opacity="0.7" transform="rotate(-18 -16 -48)"/>
        <!-- Sleepy Closed Eyes -->
        <path d="M-22,-30 Q-15,-23 -8,-30" fill="none" stroke="#4a205c" stroke-width="2.6" stroke-linecap="round"/>
        <path d="M8,-30 Q15,-23 22,-30" fill="none" stroke="#4a205c" stroke-width="2.6" stroke-linecap="round"/>
        <!-- Blushes -->
        <ellipse cx="-26" cy="-21" rx="7" ry="4" fill="#ff79b0" opacity="0.65"/>
        <ellipse cx="26" cy="-21" rx="7" ry="4" fill="#ff79b0" opacity="0.65"/>
        <!-- Sleepy Mouth Bubble -->
        <circle cx="4" cy="-16" r="4.5" fill="#a5f3fc" fill-opacity="0.55" stroke="#e0f2fe" stroke-width="1.2">
          <animate attributeName="r" values="3.5;6.5;3.5" dur="2.2s" repeatCount="indefinite"/>
        </circle>
      </g>
      <!-- Floating Zzz -->
      <text x="96" y="42" fill="#e9d5ff" font-size="14" font-weight="800" font-family="sans-serif">Z
        <animateTransform attributeName="transform" type="translate" values="0,8;6,-10;10,-22" dur="2.4s" repeatCount="indefinite"/>
        <animate attributeName="opacity" values="0;1;0" dur="2.4s" repeatCount="indefinite"/>
      </text>
      <text x="108" y="34" fill="#f9a8d4" font-size="11" font-weight="800" font-family="sans-serif">z
        <animateTransform attributeName="transform" type="translate" values="0,12;5,-8;8,-18" dur="2.4s" begin="0.8s" repeatCount="indefinite"/>
        <animate attributeName="opacity" values="0;1;0" dur="2.4s" begin="0.8s" repeatCount="indefinite"/>
      </text>
      <text x="116" y="28" fill="#c084fc" font-size="9" font-weight="800" font-family="sans-serif">z
        <animateTransform attributeName="transform" type="translate" values="0,14;4,-6;7,-15" dur="2.4s" begin="1.5s" repeatCount="indefinite"/>
        <animate attributeName="opacity" values="0;0.9;0" dur="2.4s" begin="1.5s" repeatCount="indefinite"/>
      </text>`;
    return svgShell(u, s.bg, s.accent, defs, body, size);
  },

  // 4. 委屈嘟嘴
  cute_sparkle_pout(u, s, size) {
    const defs = `
      <radialGradient id="${u}_face" cx="50%" cy="40%" r="60%">
        <stop offset="0%" stop-color="#fff0f6"/>
        <stop offset="100%" stop-color="#fbcfe8"/>
      </radialGradient>`;
    const body = `
      <g>
        <animateTransform attributeName="transform" type="translate" values="-1.5,0;1.5,-1;-1.5,1;1.5,0;-1.5,0" dur="0.55s" repeatCount="indefinite"/>
        <circle cx="70" cy="74" r="44" fill="url(#${u}_face)" stroke="#f472b6" stroke-width="2.2"/>
        <!-- Sad tilted eyebrows -->
        <path d="M40,51 Q48,46 56,50" fill="none" stroke="#831843" stroke-width="2.5" stroke-linecap="round"/>
        <path d="M100,51 Q92,46 84,50" fill="none" stroke="#831843" stroke-width="2.5" stroke-linecap="round"/>
        <!-- Giant Teary Starlight Eyes -->
        <g>
          <ellipse cx="52" cy="70" rx="11" ry="12.5" fill="#2e1038"/>
          <ellipse cx="88" cy="70" rx="11" ry="12.5" fill="#2e1038"/>
          <!-- Watery shimmer bottom -->
          <ellipse cx="52" cy="77" rx="8" ry="4" fill="#7dd3fc" opacity="0.75">
            <animate attributeName="opacity" values="0.5;0.95;0.5" dur="1.1s" repeatCount="indefinite"/>
          </ellipse>
          <ellipse cx="88" cy="77" rx="8" ry="4" fill="#7dd3fc" opacity="0.75">
            <animate attributeName="opacity" values="0.5;0.95;0.5" dur="1.1s" repeatCount="indefinite"/>
          </ellipse>
          <!-- Big Sparkle Catchlights -->
          <circle cx="48" cy="64" r="4.2" fill="#ffffff"/>
          <circle cx="56" cy="72" r="2" fill="#ffffff"/>
          <circle cx="84" cy="64" r="4.2" fill="#ffffff"/>
          <circle cx="92" cy="72" r="2" fill="#ffffff"/>
        </g>
        <!-- Glistening Tear Drops -->
        <path d="M42,82 Q39,88 42,91 Q45,88 42,82 Z" fill="#bae6fd">
          <animateTransform attributeName="transform" type="translate" values="0,0;0,8;0,14" dur="1.6s" repeatCount="indefinite"/>
          <animate attributeName="opacity" values="0.9;1;0" dur="1.6s" repeatCount="indefinite"/>
        </path>
        <path d="M98,82 Q95,88 98,91 Q101,88 98,82 Z" fill="#bae6fd">
          <animateTransform attributeName="transform" type="translate" values="0,0;0,8;0,14" dur="1.6s" begin="0.6s" repeatCount="indefinite"/>
          <animate attributeName="opacity" values="0.9;1;0" dur="1.6s" begin="0.6s" repeatCount="indefinite"/>
        </path>
        <!-- Cheeks & Cute Pout -->
        <ellipse cx="37" cy="84" rx="7" ry="4.5" fill="#fb7185" opacity="0.6"/>
        <ellipse cx="103" cy="84" rx="7" ry="4.5" fill="#fb7185" opacity="0.6"/>
        <path d="M62,92 Q70,86 78,92" fill="none" stroke="#831843" stroke-width="2.6" stroke-linecap="round"/>
      </g>
      <!-- Twinkling Stars -->
      <path d="M24,30 L26,24 L28,30 L34,32 L28,34 L26,40 L24,34 L18,32 Z" fill="#fde047">
        <animate attributeName="opacity" values="0.3;1;0.3" dur="1s" repeatCount="indefinite"/>
      </path>
      <path d="M114,34 L116,28 L118,34 L124,36 L118,38 L116,44 L114,38 L108,36 Z" fill="#f9a8d4">
        <animate attributeName="opacity" values="1;0.2;1" dur="1.2s" repeatCount="indefinite"/>
      </path>`;
    return svgShell(u, s.bg, s.accent, defs, body, size);
  },

  // 5. 摸头小狐
  cute_headpat_fox(u, s, size) {
    const defs = `
      <linearGradient id="${u}_fox" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="#ffb580"/>
        <stop offset="100%" stop-color="#ff7a59"/>
      </linearGradient>`;
    const body = `
      <!-- Wagging Tail -->
      <g transform="translate(100 100)">
        <animateTransform attributeName="transform" type="rotate" values="-12 0 0;16 0 0;-12 0 0" dur="0.9s" repeatCount="indefinite" additive="sum"/>
        <path d="M0,0 C20,-4 30,-22 22,-36 C12,-34 2,-22 -4,-6 Z" fill="url(#${u}_fox)"/>
        <path d="M15,-22 C21,-26 24,-31 22,-36 C16,-35 12,-31 10,-25 Z" fill="#fff7ed"/>
      </g>
      <!-- Fox Head squishing gently under pat -->
      <g transform="translate(70 108)">
        <animateTransform attributeName="transform" type="scale" values="1 1;1.07 0.91;1 1" dur="1.1s" repeatCount="indefinite" additive="sum"/>
        <!-- Big Fox Ears -->
        <path d="M-34,-34 L-44,-70 L-10,-48 Z" fill="url(#${u}_fox)" stroke="#ffd4b8" stroke-width="1.5" stroke-linejoin="round"/>
        <path d="M-32,-40 L-38,-60 L-17,-47 Z" fill="#fff1e6"/>
        <path d="M34,-34 L44,-70 L10,-48 Z" fill="url(#${u}_fox)" stroke="#ffd4b8" stroke-width="1.5" stroke-linejoin="round"/>
        <path d="M32,-40 L38,-60 L17,-47 Z" fill="#fff1e6"/>
        <!-- Face -->
        <path d="M-40,-24 C-42,-52 42,-52 40,-24 C38,-2 16,6 0,6 C-16,6 -38,-2 -40,-24 Z" fill="url(#${u}_fox)"/>
        <!-- Cream Cheeks -->
        <path d="M-39,-20 C-26,-22 -14,-12 0,-10 C14,-12 26,-22 39,-20 C34,-2 16,6 0,6 C-16,6 -34,-2 -39,-20 Z" fill="#fff7ed"/>
        <!-- Happy Squinted Eyes -->
        <path d="M-24,-26 Q-16,-34 -8,-26" fill="none" stroke="#451a03" stroke-width="2.8" stroke-linecap="round"/>
        <path d="M8,-26 Q16,-34 24,-26" fill="none" stroke="#451a03" stroke-width="2.8" stroke-linecap="round"/>
        <ellipse cx="-24" cy="-16" rx="6.5" ry="4" fill="#ff758f" opacity="0.65"/>
        <ellipse cx="24" cy="-16" rx="6.5" ry="4" fill="#ff758f" opacity="0.65"/>
        <polygon points="0,-13 -4,-17 4,-17" fill="#451a03"/>
        <path d="M-6,-9 Q0,-4 6,-9" fill="none" stroke="#451a03" stroke-width="2" stroke-linecap="round"/>
      </g>
      <!-- Gentle Headpat Hand -->
      <g>
        <animateTransform attributeName="transform" type="translate" values="0,-8;0,5;0,-8" dur="1.1s" repeatCount="indefinite"/>
        <path d="M46,28 C46,16 94,16 94,28 C94,35 84,40 70,40 C56,40 46,35 46,28 Z" fill="#ffe0cc" stroke="#f9a8d4" stroke-width="1.8"/>
        <line x1="60" y1="22" x2="60" y2="34" stroke="#e2a88c" stroke-width="1.5" stroke-linecap="round"/>
        <line x1="70" y1="20" x2="70" y2="35" stroke="#e2a88c" stroke-width="1.5" stroke-linecap="round"/>
        <line x1="80" y1="22" x2="80" y2="34" stroke="#e2a88c" stroke-width="1.5" stroke-linecap="round"/>
      </g>
      <!-- Happy Heart Spark -->
      <path d="M26,48 c-2,-4 -6,-4 -6,0 c0,4 6,7 6,7 c0,0 6,-3 6,-7 c0,-4 -4,-4 -6,0 Z" fill="#ff758f">
        <animate attributeName="opacity" values="0;1;0" dur="1.1s" repeatCount="indefinite"/>
      </path>`;
    return svgShell(u, s.bg, s.accent, defs, body, size);
  },

  // 6. 心动密信
  cute_heart_envelope(u, s, size) {
    const defs = `
      <linearGradient id="${u}_env" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0%" stop-color="#ffe6f2"/>
        <stop offset="100%" stop-color="#f9a8d4"/>
      </linearGradient>`;
    const body = `
      <!-- Rising Glowing Love Hearts -->
      <g filter="url(#${u}_glow)">
        <path d="M70,56 c-4,-8 -14,-8 -14,0 c0,8 14,16 14,16 c0,0 14,-8 14,-16 c0,-8 -10,-8 -14,0 Z" fill="#ff3d81">
          <animateTransform attributeName="transform" type="translate" values="0,12;0,-26" dur="2s" repeatCount="indefinite"/>
          <animate attributeName="opacity" values="0;1;1;0" dur="2s" repeatCount="indefinite"/>
        </path>
        <path d="M52,62 c-2,-4 -7,-4 -7,0 c0,4 7,8 7,8 c0,0 7,-4 7,-8 c0,-4 -5,-4 -7,0 Z" fill="#ff85c0">
          <animateTransform attributeName="transform" type="translate" values="0,8;-10,-28" dur="2.3s" begin="0.5s" repeatCount="indefinite"/>
          <animate attributeName="opacity" values="0;1;0" dur="2.3s" begin="0.5s" repeatCount="indefinite"/>
        </path>
        <path d="M88,62 c-2,-4 -7,-4 -7,0 c0,4 7,8 7,8 c0,0 7,-4 7,-8 c0,-4 -5,-4 -7,0 Z" fill="#c084fc">
          <animateTransform attributeName="transform" type="translate" values="0,8;10,-26" dur="2.1s" begin="1s" repeatCount="indefinite"/>
          <animate attributeName="opacity" values="0;1;0" dur="2.1s" begin="1s" repeatCount="indefinite"/>
        </path>
      </g>
      <!-- Bobbing Velvet Envelope -->
      <g>
        <animateTransform attributeName="transform" type="translate" values="0,2;0,-5;0,2" dur="2.2s" repeatCount="indefinite"/>
        <rect x="26" y="62" width="88" height="56" rx="10" fill="url(#${u}_env)" stroke="#ff4d94" stroke-width="2"/>
        <!-- Open top flap -->
        <path d="M26,64 L70,38 L114,64 Z" fill="#ffd6eb" stroke="#ff4d94" stroke-width="1.8" stroke-linejoin="round"/>
        <!-- Front fold lines -->
        <path d="M26,64 L70,94 L114,64" fill="none" stroke="#ff4d94" stroke-width="2" stroke-linejoin="round"/>
        <path d="M28,116 L56,88 M112,116 L84,88" stroke="#f472b6" stroke-width="1.6" opacity="0.65"/>
        <!-- Glowing Wax Heart Seal -->
        <g transform="translate(70 92)">
          <animateTransform attributeName="transform" type="scale" values="1;1.15;1" dur="1.2s" repeatCount="indefinite" additive="sum"/>
          <circle cx="0" cy="0" r="11" fill="#ff2a7a" filter="url(#${u}_glow)"/>
          <path d="M0,-3 c-2,-4 -6,-4 -6,0 c0,4 6,7 6,7 c0,0 6,-3 6,-7 c0,-4 -4,-4 -6,0 Z" fill="#fff0f6"/>
        </g>
      </g>`;
    return svgShell(u, s.bg, s.accent, defs, body, size);
  },

  // 7. 丝绒飞吻
  flirty_velvet_kiss(u, s, size) {
    const defs = `
      <linearGradient id="${u}_lip" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="#ff4d8d"/>
        <stop offset="55%" stop-color="#e11d5a"/>
        <stop offset="100%" stop-color="#9d174d"/>
      </linearGradient>`;
    const body = `
      <!-- Blown Floating Neon Hearts -->
      <g filter="url(#${u}_glow)">
        <path d="M96,60 c-4,-8 -14,-8 -14,0 c0,8 14,16 14,16 c0,0 14,-8 14,-16 c0,-8 -10,-8 -14,0 Z" fill="#ff3d81">
          <animateTransform attributeName="transform" type="translate" values="-22,6;16,-24" dur="1.7s" repeatCount="indefinite"/>
          <animateTransform attributeName="transform" type="scale" values="0.5;1.15" dur="1.7s" repeatCount="indefinite" additive="sum"/>
          <animate attributeName="opacity" values="0;1;1;0" dur="1.7s" repeatCount="indefinite"/>
        </path>
        <path d="M94,70 c-2.5,-5 -8,-5 -8,0 c0,5 8,9 8,9 c0,0 8,-4 8,-9 c0,-5 -5.5,-5 -8,0 Z" fill="#ff99c8">
          <animateTransform attributeName="transform" type="translate" values="-18,8;24,-10" dur="2s" begin="0.6s" repeatCount="indefinite"/>
          <animate attributeName="opacity" values="0;1;0" dur="2s" begin="0.6s" repeatCount="indefinite"/>
        </path>
      </g>
      <!-- Glossy Crimson Velvet Lips -->
      <g transform="translate(58 76)">
        <animateTransform attributeName="transform" type="scale" values="1 1;0.9 1.12;1.05 0.96;1 1" dur="1.7s" repeatCount="indefinite" additive="sum"/>
        <!-- Upper lip -->
        <path d="M-38,-2 C-26,-22 -8,-22 0,-11 C8,-22 26,-22 38,-2 C20,-4 10,2 0,0 C-10,2 -20,-4 -38,-2 Z" fill="url(#${u}_lip)" filter="url(#${u}_glow)"/>
        <!-- Lower lip -->
        <path d="M-36,0 C-22,26 22,26 36,0 C18,6 -18,6 -36,0 Z" fill="url(#${u}_lip)"/>
        <!-- Lip gloss highlights -->
        <path d="M-16,10 Q0,17 16,10" fill="none" stroke="#ffd6e7" stroke-width="3.2" stroke-linecap="round" opacity="0.85"/>
        <ellipse cx="-14" cy="-9" rx="6" ry="2.2" fill="#ffe4ef" opacity="0.55" transform="rotate(-14 -14 -9)"/>
      </g>
      <!-- Shimmer sparkles -->
      <path d="M30,42 L32,36 L34,42 L40,44 L34,46 L32,52 L30,46 L24,44 Z" fill="#ffd166">
        <animate attributeName="opacity" values="0.2;1;0.2" dur="1.2s" repeatCount="indefinite"/>
      </path>`;
    return svgShell(u, s.bg, s.accent, defs, body, size);
  },

  // 8. 小恶魔眨眼
  flirty_devil_wink(u, s, size) {
    const defs = `
      <linearGradient id="${u}_imp" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0%" stop-color="#c026d3"/>
        <stop offset="100%" stop-color="#7e22ce"/>
      </linearGradient>`;
    const body = `
      <!-- Swishing Spade Tail -->
      <g transform="translate(96 102)">
        <animateTransform attributeName="transform" type="rotate" values="-14 0 0;18 0 0;-14 0 0" dur="1.4s" repeatCount="indefinite" additive="sum"/>
        <path d="M0,0 C22,0 28,-22 18,-32" fill="none" stroke="#ff2a85" stroke-width="4" stroke-linecap="round"/>
        <polygon points="18,-42 10,-28 26,-28" fill="#ff2a85" filter="url(#${u}_glow)"/>
      </g>
      <g>
        <animateTransform attributeName="transform" type="translate" values="0,0;0,-4;0,0" dur="2s" repeatCount="indefinite"/>
        <!-- Neon Devil Horns -->
        <path d="M40,46 C26,32 28,16 42,20 C38,28 44,34 52,40 Z" fill="#ff2a85" filter="url(#${u}_glow)"/>
        <path d="M100,46 C114,32 112,16 98,20 C102,28 96,34 88,40 Z" fill="#ff2a85" filter="url(#${u}_glow)"/>
        <!-- Face -->
        <circle cx="70" cy="74" r="38" fill="url(#${u}_imp)" stroke="#f0abfc" stroke-width="2"/>
        <!-- Left Gleaming Eye -->
        <ellipse cx="54" cy="70" rx="7" ry="8.5" fill="#1e0629"/>
        <circle cx="52" cy="67" r="2.8" fill="#fdf4ff"/>
        <circle cx="57" cy="73" r="1.4" fill="#ff2a85"/>
        <!-- Right Playful Wink -->
        <path d="M79,71 Q87,64 95,71" fill="none" stroke="#fdf4ff" stroke-width="3.2" stroke-linecap="round">
          <animate attributeName="d" values="M79,71 Q87,64 95,71;M79,69 Q87,74 95,69;M79,71 Q87,64 95,71" dur="2.2s" repeatCount="indefinite"/>
        </path>
        <!-- Blushes & Cheeky Smirk -->
        <ellipse cx="44" cy="82" rx="7" ry="4" fill="#ff2a85" opacity="0.6"/>
        <ellipse cx="96" cy="82" rx="7" ry="4" fill="#ff2a85" opacity="0.6"/>
        <path d="M58,88 Q72,97 86,84" fill="none" stroke="#fdf4ff" stroke-width="2.6" stroke-linecap="round"/>
        <!-- Little fang -->
        <polygon points="81,87 84,93 86,85" fill="#ffffff"/>
      </g>`;
    return svgShell(u, s.bg, s.accent, defs, body, size);
  },

  // 9. 微醺红玫瑰
  flirty_crimson_rose(u, s, size) {
    const defs = `
      <radialGradient id="${u}_rose" cx="45%" cy="40%" r="60%">
        <stop offset="0%" stop-color="#ff5c8a"/>
        <stop offset="55%" stop-color="#e11d48"/>
        <stop offset="100%" stop-color="#881337"/>
      </radialGradient>`;
    const body = `
      <!-- Swaying Velvet Rose -->
      <g transform="translate(70 122)">
        <animateTransform attributeName="transform" type="rotate" values="-5 0 0;5 0 0;-5 0 0" dur="3.2s" repeatCount="indefinite" additive="sum"/>
        <!-- Stem & Leaves -->
        <path d="M0,0 Q-4,-28 0,-56" fill="none" stroke="#22c55e" stroke-width="4.5" stroke-linecap="round"/>
        <path d="M-2,-24 C-22,-24 -26,-38 -12,-42 C-4,-38 -2,-30 -2,-24 Z" fill="#16a34a"/>
        <path d="M1,-34 C22,-36 26,-50 12,-52 C4,-48 1,-40 1,-34 Z" fill="#22c55e"/>
        <!-- Layered Rose Blossom -->
        <g transform="translate(0 -72)" filter="url(#${u}_glow)">
          <circle cx="-14" cy="4" r="18" fill="#9f1239"/>
          <circle cx="14" cy="4" r="18" fill="#be123c"/>
          <circle cx="0" cy="-10" r="20" fill="#e11d48"/>
          <circle cx="0" cy="4" r="22" fill="url(#${u}_rose)"/>
          <!-- Spiral Petals -->
          <path d="M-12,-4 C-14,-16 14,-18 14,-2 C14,12 -10,14 -12,2 C-12,-6 6,-8 6,0 C6,5 -4,6 -4,0" fill="none" stroke="#ff9ebb" stroke-width="2.4" stroke-linecap="round"/>
        </g>
      </g>
      <!-- Drifting Glowing Petals -->
      <ellipse cx="104" cy="52" rx="7" ry="4" fill="#ff4d79" transform="rotate(30 104 52)">
        <animateTransform attributeName="transform" type="translate" values="0,0;14,42;8,64" dur="3.4s" repeatCount="indefinite"/>
        <animate attributeName="opacity" values="0;0.95;0" dur="3.4s" repeatCount="indefinite"/>
      </ellipse>
      <ellipse cx="34" cy="46" rx="6" ry="3.5" fill="#ff75a0" transform="rotate(-25 34 46)">
        <animateTransform attributeName="transform" type="translate" values="0,0;-12,38;-4,58" dur="3.8s" begin="1.2s" repeatCount="indefinite"/>
        <animate attributeName="opacity" values="0;0.9;0" dur="3.8s" begin="1.2s" repeatCount="indefinite"/>
      </ellipse>`;
    return svgShell(u, s.bg, s.accent, defs, body, size);
  },

  // 10. 丝带捆绑
  flirty_silk_ribbon(u, s, size) {
    const defs = `
      <linearGradient id="${u}_rib" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0%" stop-color="#ff85c0"/>
        <stop offset="50%" stop-color="#ff2e88"/>
        <stop offset="100%" stop-color="#be185d"/>
      </linearGradient>`;
    const body = `
      <g transform="translate(70 68)">
        <animateTransform attributeName="transform" type="scale" values="1;1.06;1" dur="1.6s" repeatCount="indefinite" additive="sum"/>
        <!-- Flowing Ribbon Tails -->
        <path d="M-8,8 C-16,32 -28,46 -36,52 L-22,48 L-16,56 C-8,40 -2,24 0,10 Z" fill="url(#${u}_rib)"/>
        <path d="M8,8 C16,32 28,46 36,52 L22,48 L16,56 C8,40 2,24 0,10 Z" fill="url(#${u}_rib)"/>
        <!-- Left & Right Satin Bow Loops -->
        <path d="M-6,0 C-36,-34 -54,-10 -46,12 C-38,28 -16,18 -6,6 Z" fill="url(#${u}_rib)" stroke="#ffd6ea" stroke-width="1.5" filter="url(#${u}_glow)"/>
        <path d="M6,0 C36,-34 54,-10 46,12 C38,28 16,18 6,6 Z" fill="url(#${u}_rib)" stroke="#ffd6ea" stroke-width="1.5" filter="url(#${u}_glow)"/>
        <!-- Satin Inner Folds -->
        <path d="M-12,2 C-28,-12 -36,0 -28,8" fill="none" stroke="#ffd6ea" stroke-width="2" opacity="0.65" stroke-linecap="round"/>
        <path d="M12,2 C28,-12 36,0 28,8" fill="none" stroke="#ffd6ea" stroke-width="2" opacity="0.65" stroke-linecap="round"/>
        <!-- Center Satin Knot -->
        <rect x="-11" y="-10" width="22" height="22" rx="8" fill="#ff4da6" stroke="#ffd166" stroke-width="1.8"/>
      </g>
      <!-- Golden Sparkles -->
      <path d="M30,30 L33,22 L36,30 L44,33 L36,36 L33,44 L30,36 L22,33 Z" fill="#ffd166">
        <animate attributeName="opacity" values="0.2;1;0.2" dur="1.3s" repeatCount="indefinite"/>
      </path>
      <path d="M108,34 L110,28 L112,34 L118,36 L112,38 L110,44 L108,38 L102,36 Z" fill="#ffd166">
        <animate attributeName="opacity" values="1;0.2;1" dur="1.5s" repeatCount="indefinite"/>
      </path>`;
    return svgShell(u, s.bg, s.accent, defs, body, size);
  },

  // 11. 微醺红酒
  flirty_wine_blush(u, s, size) {
    const defs = `
      <linearGradient id="${u}_wine" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="#ff3366"/>
        <stop offset="100%" stop-color="#880e35"/>
      </linearGradient>
      <clipPath id="${u}_bowl">
        <path d="M44,34 L96,34 C96,68 86,84 70,84 C54,84 44,68 44,34 Z"/>
      </clipPath>`;
    const body = `
      <!-- Rising Blush Hearts -->
      <path d="M88,28 c-2,-4 -6,-4 -6,0 c0,4 6,7 6,7 c0,0 6,-3 6,-7 c0,-4 -4,-4 -6,0 Z" fill="#ff75a0">
        <animateTransform attributeName="transform" type="translate" values="0,12;6,-14" dur="2.1s" repeatCount="indefinite"/>
        <animate attributeName="opacity" values="0;1;0" dur="2.1s" repeatCount="indefinite"/>
      </path>
      <!-- Tilted Wine Glass -->
      <g transform="translate(70 116)">
        <animateTransform attributeName="transform" type="rotate" values="-8 0 0;8 0 0;-8 0 0" dur="2.6s" repeatCount="indefinite" additive="sum"/>
        <g transform="translate(-70 -116)">
          <!-- Swirling Crimson Liquid clipped to bowl -->
          <g clip-path="url(#${u}_bowl)">
            <path d="M36,56 Q55,48 70,56 T104,56 L104,90 L36,90 Z" fill="url(#${u}_wine)">
              <animate attributeName="d" values="M36,56 Q55,48 70,56 T104,56 L104,90 L36,90 Z;M36,56 Q55,64 70,56 T104,56 L104,90 L36,90 Z;M36,56 Q55,48 70,56 T104,56 L104,90 L36,90 Z" dur="2s" repeatCount="indefinite"/>
            </path>
            <!-- Bubbles -->
            <circle cx="62" cy="74" r="2.2" fill="#ffb3c6">
              <animate attributeName="cy" values="78;48" dur="1.5s" repeatCount="indefinite"/>
              <animate attributeName="opacity" values="0;1;0" dur="1.5s" repeatCount="indefinite"/>
            </circle>
            <circle cx="78" cy="70" r="1.8" fill="#ffd6e0">
              <animate attributeName="cy" values="76;46" dur="1.8s" begin="0.5s" repeatCount="indefinite"/>
              <animate attributeName="opacity" values="0;1;0" dur="1.8s" begin="0.5s" repeatCount="indefinite"/>
            </circle>
          </g>
          <!-- Glass Outline & Specular -->
          <path d="M44,34 L96,34 C96,68 86,84 70,84 C54,84 44,68 44,34 Z" fill="rgba(255,255,255,0.06)" stroke="#f5d0fe" stroke-width="2.4"/>
          <path d="M51,42 C51,58 55,70 60,74" fill="none" stroke="#ffffff" stroke-width="2.2" stroke-linecap="round" opacity="0.55"/>
          <line x1="70" y1="84" x2="70" y2="114" stroke="#f5d0fe" stroke-width="3" stroke-linecap="round"/>
          <ellipse cx="70" cy="115" rx="20" ry="4.5" fill="rgba(245,208,254,0.22)" stroke="#f5d0fe" stroke-width="2.2"/>
        </g>
      </g>`;
    return svgShell(u, s.bg, s.accent, defs, body, size);
  },

  // 12. 心跳锁死
  flirty_heartbeat_collar(u, s, size) {
    const defs = `
      <radialGradient id="${u}_heart" cx="38%" cy="35%" r="65%">
        <stop offset="0%" stop-color="#ff85b3"/>
        <stop offset="50%" stop-color="#ff2a6d"/>
        <stop offset="100%" stop-color="#9d174d"/>
      </radialGradient>`;
    const body = `
      <!-- Expanding Heartbeat Aura Ring -->
      <circle cx="70" cy="68" r="32" fill="none" stroke="#ff2a6d" stroke-width="2.5">
        <animate attributeName="r" values="28;56" dur="1.2s" repeatCount="indefinite"/>
        <animate attributeName="opacity" values="0.8;0" dur="1.2s" repeatCount="indefinite"/>
      </circle>
      <!-- Lub-Dub Beating Velvet Heart -->
      <g transform="translate(70 70)">
        <animateTransform attributeName="transform" type="scale" values="1;1.16;0.98;1.12;1;1" keyTimes="0;0.14;0.26;0.4;0.56;1" dur="1.2s" repeatCount="indefinite" additive="sum"/>
        <path d="M0,-22 C-16,-44 -46,-30 -44,-4 C-42,20 -14,34 0,44 C14,34 42,20 44,-4 C46,-30 16,-44 0,-22 Z" fill="url(#${u}_heart)" filter="url(#${u}_glow)" stroke="#ffb3d1" stroke-width="1.6"/>
        <ellipse cx="-16" cy="-14" rx="8" ry="4.5" fill="#fff" opacity="0.45" transform="rotate(-30 -16 -14)"/>
      </g>
      <!-- Animated Glowing EKG Pulse Line -->
      <polyline points="14,74 44,74 52,58 60,88 70,46 80,82 88,74 126,74" fill="none" stroke="#fff0f6" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" stroke-dasharray="180" filter="url(#${u}_glow)">
        <animate attributeName="stroke-dashoffset" values="180;0;-180" dur="1.2s" repeatCount="indefinite"/>
      </polyline>`;
    return svgShell(u, s.bg, s.accent, defs, body, size);
  },

  // 13. 丝绒秘锁
  velvet_padlock_pulse(u, s, size) {
    const defs = `
      <linearGradient id="${u}_lock" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0%" stop-color="#c084fc"/>
        <stop offset="100%" stop-color="#7c3aed"/>
      </linearGradient>`;
    const body = `
      <!-- Shield Pulse Aura -->
      <polygon points="70,14 114,34 110,84 70,124 30,84 26,34" fill="none" stroke="#a855f7" stroke-width="2" opacity="0.55">
        <animate attributeName="opacity" values="0.25;0.85;0.25" dur="2s" repeatCount="indefinite"/>
      </polygon>
      <!-- Clicking Shackle -->
      <path d="M50,64 L50,46 C50,32 90,32 90,46 L90,64" fill="none" stroke="#e9d5ff" stroke-width="8" stroke-linecap="round">
        <animateTransform attributeName="transform" type="translate" values="0,-8;0,0;0,0;0,-8" keyTimes="0;0.2;0.85;1" dur="2.6s" repeatCount="indefinite"/>
      </path>
      <!-- Padlock Body -->
      <rect x="38" y="60" width="64" height="50" rx="13" fill="url(#${u}_lock)" stroke="#f472b6" stroke-width="2.2" filter="url(#${u}_glow)"/>
      <!-- Glowing Keyhole -->
      <circle cx="70" cy="81" r="7" fill="#090510"/>
      <polygon points="66,84 74,84 76,98 64,98" fill="#090510"/>
      <circle cx="70" cy="81" r="3.5" fill="#f472b6">
        <animate attributeName="opacity" values="0.4;1;0.4" dur="1.4s" repeatCount="indefinite"/>
      </circle>`;
    return svgShell(u, s.bg, s.accent, defs, body, size);
  },

  // 14. 阅后即焚
  velvet_burn_flame(u, s, size) {
    const defs = `
      <linearGradient id="${u}_flm1" x1="0" y1="1" x2="0" y2="0">
        <stop offset="0%" stop-color="#ff2a6d"/>
        <stop offset="50%" stop-color="#ff6b35"/>
        <stop offset="100%" stop-color="#ffd166"/>
      </linearGradient>`;
    const body = `
      <!-- Outer Flickering Flame -->
      <g transform="translate(70 112)" filter="url(#${u}_glow)">
        <animateTransform attributeName="transform" type="scale" values="1 1;1.05 0.94;0.96 1.07;1 1" dur="0.7s" repeatCount="indefinite" additive="sum"/>
        <path d="M0,4 C-34,4 -40,-34 -18,-56 C-16,-42 -8,-40 -6,-48 C-10,-68 6,-86 12,-92 C14,-74 28,-64 32,-42 C38,-14 26,4 0,4 Z" fill="url(#${u}_flm1)"/>
        <!-- Inner Gold Core -->
        <path d="M0,0 C-18,0 -20,-22 -6,-38 C-4,-28 2,-30 6,-44 C14,-30 20,-16 14,-4 C10,0 4,0 0,0 Z" fill="#fef08a"/>
      </g>
      <!-- Rising Ember Sparks -->
      <circle cx="54" cy="46" r="3" fill="#ffd166">
        <animateTransform attributeName="transform" type="translate" values="0,10;-8,-30" dur="1.3s" repeatCount="indefinite"/>
        <animate attributeName="opacity" values="0;1;0" dur="1.3s" repeatCount="indefinite"/>
      </circle>
      <circle cx="88" cy="52" r="2.5" fill="#ff6b35">
        <animateTransform attributeName="transform" type="translate" values="0,12;10,-32" dur="1.6s" begin="0.4s" repeatCount="indefinite"/>
        <animate attributeName="opacity" values="0;1;0" dur="1.6s" begin="0.4s" repeatCount="indefinite"/>
      </circle>
      <circle cx="70" cy="36" r="2.2" fill="#ff3d81">
        <animateTransform attributeName="transform" type="translate" values="0,8;2,-24" dur="1.1s" begin="0.7s" repeatCount="indefinite"/>
        <animate attributeName="opacity" values="0;1;0" dur="1.1s" begin="0.7s" repeatCount="indefinite"/>
      </circle>`;
    return svgShell(u, s.bg, s.accent, defs, body, size);
  },

  // 15. 隐身幽灵
  velvet_ghost_sealed(u, s, size) {
    const defs = `
      <linearGradient id="${u}_gh" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="#f8fafc" stop-opacity="0.95"/>
        <stop offset="100%" stop-color="#a5b4fc" stop-opacity="0.48"/>
      </linearGradient>`;
    const body = `
      <!-- Zero-Trace Ripple -->
      <ellipse cx="70" cy="116" rx="28" ry="6" fill="none" stroke="#818cf8" stroke-width="1.6" opacity="0.5">
        <animate attributeName="rx" values="18;38" dur="2.2s" repeatCount="indefinite"/>
        <animate attributeName="opacity" values="0.7;0" dur="2.2s" repeatCount="indefinite"/>
      </ellipse>
      <!-- Floating Translucent Phantom -->
      <g>
        <animateTransform attributeName="transform" type="translate" values="0,4;0,-8;0,4" dur="2.4s" repeatCount="indefinite"/>
        <path d="M36,74 C36,40 48,26 70,26 C92,26 104,40 104,74 L104,104 C96,96 90,96 84,104 C78,96 72,96 66,104 C60,96 54,96 48,104 C42,96 36,100 36,104 Z" fill="url(#${u}_gh)" stroke="#c7d2fe" stroke-width="1.8" filter="url(#${u}_glow)"/>
        <!-- Glowing Eyes -->
        <ellipse cx="57" cy="64" rx="5.5" ry="7.5" fill="#312e81"/>
        <ellipse cx="83" cy="64" rx="5.5" ry="7.5" fill="#312e81"/>
        <circle cx="57" cy="63" r="2.6" fill="#38bdf8">
          <animate attributeName="opacity" values="0.5;1;0.5" dur="1.5s" repeatCount="indefinite"/>
        </circle>
        <circle cx="83" cy="63" r="2.6" fill="#38bdf8">
          <animate attributeName="opacity" values="0.5;1;0.5" dur="1.5s" repeatCount="indefinite"/>
        </circle>
        <!-- Tiny "shh" blush -->
        <ellipse cx="46" cy="74" rx="5" ry="3" fill="#c084fc" opacity="0.6"/>
        <ellipse cx="94" cy="74" rx="5" ry="3" fill="#c084fc" opacity="0.6"/>
      </g>`;
    return svgShell(u, s.bg, s.accent, defs, body, size);
  },

  // 16. 洋葱多层
  velvet_onion_layers(u, s, size) {
    const defs = `
      <radialGradient id="${u}_core" cx="50%" cy="50%" r="50%">
        <stop offset="0%" stop-color="#f0abfc"/>
        <stop offset="100%" stop-color="#7c3aed"/>
      </radialGradient>`;
    const body = `
      <g transform="translate(70 70)">
        <!-- Outer Rotating Ring -->
        <circle r="48" fill="none" stroke="#38bdf8" stroke-width="3" stroke-dasharray="18 10" opacity="0.8">
          <animateTransform attributeName="transform" type="rotate" from="0" to="360" dur="9s" repeatCount="indefinite"/>
        </circle>
        <!-- Middle Counter-Rotating Ring -->
        <circle r="36" fill="none" stroke="#c084fc" stroke-width="3.5" stroke-dasharray="22 8" opacity="0.9">
          <animateTransform attributeName="transform" type="rotate" from="360" to="0" dur="6s" repeatCount="indefinite"/>
        </circle>
        <!-- Inner Fast Ring -->
        <circle r="24" fill="none" stroke="#ff3d81" stroke-width="3" stroke-dasharray="12 6">
          <animateTransform attributeName="transform" type="rotate" from="0" to="360" dur="3.5s" repeatCount="indefinite"/>
        </circle>
        <!-- Glowing Onion Core -->
        <path d="M0,-16 C12,-6 16,6 10,14 C5,18 -5,18 -10,14 C-16,6 -12,-6 0,-16 Z" fill="url(#${u}_core)" filter="url(#${u}_glow)">
          <animateTransform attributeName="transform" type="scale" values="0.95;1.08;0.95" dur="1.8s" repeatCount="indefinite"/>
        </path>
        <circle cx="0" cy="4" r="4" fill="#ffffff" opacity="0.85"/>
      </g>`;
    return svgShell(u, s.bg, s.accent, defs, body, size);
  },

  // 17. 冰箱密探
  velvet_fridge_stealth(u, s, size) {
    const defs = `
      <linearGradient id="${u}_fr" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0%" stop-color="#e0f2fe"/>
        <stop offset="100%" stop-color="#7dd3fc"/>
      </linearGradient>`;
    const body = `
      <!-- Shivering Smart Fridge -->
      <g>
        <animateTransform attributeName="transform" type="translate" values="-1.5,0;1.5,0;-1.5,0;0,0" dur="0.45s" repeatCount="indefinite"/>
        <rect x="42" y="22" width="56" height="96" rx="10" fill="url(#${u}_fr)" stroke="#38bdf8" stroke-width="2.2"/>
        <!-- Door Split -->
        <line x1="42" y1="74" x2="98" y2="74" stroke="#0284c7" stroke-width="2.5"/>
        <!-- Handles -->
        <rect x="88" y="42" width="4" height="22" rx="2" fill="#0369a1"/>
        <rect x="88" y="84" width="4" height="20" rx="2" fill="#0369a1"/>
        <!-- Smart Screen -->
        <rect x="50" y="32" width="32" height="32" rx="5" fill="#0b1a2a" stroke="#38bdf8" stroke-width="1.5"/>
        <text x="66" y="47" text-anchor="middle" fill="#38bdf8" font-size="9" font-weight="800" font-family="monospace">3.5°C</text>
        <text x="66" y="58" text-anchor="middle" fill="#a855f7" font-size="7" font-weight="700" font-family="monospace">VL1</text>
        <!-- Secret Lock LED -->
        <circle cx="56" cy="84" r="3.5" fill="#ff3d81" filter="url(#${u}_glow)">
          <animate attributeName="opacity" values="0.25;1;0.25" dur="1.1s" repeatCount="indefinite"/>
        </circle>
      </g>
      <!-- Drifting Snowflakes -->
      <text x="20" y="42" fill="#bae6fd" font-size="14">❄
        <animateTransform attributeName="transform" type="translate" values="0,-6;4,24" dur="2.5s" repeatCount="indefinite"/>
        <animate attributeName="opacity" values="0;1;0" dur="2.5s" repeatCount="indefinite"/>
      </text>
      <text x="108" y="50" fill="#7dd3fc" font-size="12">❄
        <animateTransform attributeName="transform" type="translate" values="0,-8;-4,26" dur="2.9s" begin="0.8s" repeatCount="indefinite"/>
        <animate attributeName="opacity" values="0;1;0" dur="2.9s" begin="0.8s" repeatCount="indefinite"/>
      </text>`;
    return svgShell(u, s.bg, s.accent, defs, body, size);
  },

  // 18. 黑莓2006
  velvet_blackberry_2006(u, s, size) {
    const defs = `
      <linearGradient id="${u}_bb" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0%" stop-color="#334155"/>
        <stop offset="100%" stop-color="#0f172a"/>
      </linearGradient>`;
    const keys = [];
    for (let r = 0; r < 3; r++) {
      for (let c = 0; c < 7; c++) {
        keys.push(`<rect x="${45 + c * 7.2}" y="${83 + r * 8}" width="5.5" height="5.5" rx="1.2" fill="#475569"/>`);
      }
    }
    const body = `
      <!-- Retro BlackBerry 8700c Chassis -->
      <rect x="36" y="18" width="68" height="104" rx="14" fill="url(#${u}_bb)" stroke="#64748b" stroke-width="2.2"/>
      <!-- Blinking Emerald Notification LED -->
      <circle cx="92" cy="28" r="3.5" fill="#4ade80" filter="url(#${u}_glow)">
        <animate attributeName="opacity" values="0.15;1;0.15" dur="0.9s" repeatCount="indefinite"/>
      </circle>
      <!-- Speaker grill -->
      <rect x="60" y="26" width="20" height="3" rx="1.5" fill="#64748b"/>
      <!-- LCD Screen -->
      <rect x="44" y="36" width="52" height="38" rx="4" fill="#052e16" stroke="#22c55e" stroke-width="1.5"/>
      <!-- Scrolling Matrix Cipher Lines -->
      <g fill="#4ade80" font-family="monospace" font-size="7.5" font-weight="700">
        <text x="48" y="47">VL1::X25519
          <animate attributeName="opacity" values="0.4;1;0.4" dur="1.4s" repeatCount="indefinite"/>
        </text>
        <text x="48" y="57">0x9F A4 7C E1
          <animate attributeName="opacity" values="1;0.3;1" dur="1.1s" repeatCount="indefinite"/>
        </text>
        <text x="48" y="67">[SEALED OK]
          <animate attributeName="opacity" values="0.3;1;0.3" dur="1.6s" repeatCount="indefinite"/>
        </text>
      </g>
      <!-- Tactile QWERTY Keypad -->
      ${keys.join('')}
      <rect x="57" y="108" width="26" height="5" rx="2" fill="#64748b"/>`;
    return svgShell(u, s.bg, s.accent, defs, body, size);
  },
};

export function renderStickerSVG(stickerOrId, size = 124) {
  if (stickerOrId && typeof stickerOrId === 'object' && stickerOrId.custom) {
    return renderCustomStickerSVG(stickerOrId, size);
  }
  const id = typeof stickerOrId === 'string' ? stickerOrId : stickerOrId?.id;
  const meta = STICKER_MAP.get(id) || STICKERS[0];
  const fn = ART_RENDERERS[meta.id] || ART_RENDERERS.cute_blush_cat;
  return fn(nextUid(), meta, size);
}

// ============================================================================
// Custom Animated Sticker Renderer
// spec = { custom: true, emoji, text, bg, fg, anim, fx }
// ============================================================================

export function renderCustomStickerSVG(spec = {}, size = 132) {
  const u = nextUid();
  const emoji = escapeXml(spec.emoji || '💋');
  const text = escapeXml((spec.text || 'VelvetLock').slice(0, 18));
  const bg = /^#[0-9a-fA-F]{3,8}$/.test(spec.bg || '') ? spec.bg : '#240822';
  const fg = /^#[0-9a-fA-F]{3,8}$/.test(spec.fg || '') ? spec.fg : '#ff3d81';
  const anim = spec.anim || 'heartbeat';
  const fx = spec.fx || 'hearts';

  let animTag = '';
  switch (anim) {
    case 'heartbeat':
      animTag = `<animateTransform attributeName="transform" type="scale" values="1;1.18;0.96;1.14;1;1" keyTimes="0;0.14;0.28;0.42;0.58;1" dur="1.3s" repeatCount="indefinite" additive="sum"/>`;
      break;
    case 'bounce':
      animTag = `<animateTransform attributeName="transform" type="translate" values="0,5;0,-9;0,5" dur="1.1s" repeatCount="indefinite" additive="sum"/>`;
      break;
    case 'wink':
      animTag = `<animateTransform attributeName="transform" type="rotate" values="-10;10;-10" dur="1.5s" repeatCount="indefinite" additive="sum"/>`;
      break;
    case 'float':
      animTag = `<animateTransform attributeName="transform" type="translate" values="0,4;0,-7;0,4" dur="2.4s" repeatCount="indefinite" additive="sum"/>`;
      break;
    case 'spin':
      animTag = `<animateTransform attributeName="transform" type="rotate" from="0" to="360" dur="4s" repeatCount="indefinite" additive="sum"/>`;
      break;
    case 'glow':
    default:
      animTag = `<animate attributeName="opacity" values="0.72;1;0.72" dur="1.4s" repeatCount="indefinite"/>`;
      break;
  }

  let fxLayer = '';
  if (fx === 'hearts') {
    fxLayer = `
      <text x="24" y="42" font-size="14" fill="${fg}">♥<animateTransform attributeName="transform" type="translate" values="0,12;-4,-16" dur="2s" repeatCount="indefinite"/><animate attributeName="opacity" values="0;1;0" dur="2s" repeatCount="indefinite"/></text>
      <text x="106" y="48" font-size="12" fill="#ff85c0">♥<animateTransform attributeName="transform" type="translate" values="0,10;6,-18" dur="2.4s" begin="0.6s" repeatCount="indefinite"/><animate attributeName="opacity" values="0;1;0" dur="2.4s" begin="0.6s" repeatCount="indefinite"/></text>
      <text x="98" y="28" font-size="10" fill="#ffd166">♥<animateTransform attributeName="transform" type="translate" values="0,14;2,-14" dur="1.8s" begin="1s" repeatCount="indefinite"/><animate attributeName="opacity" values="0;1;0" dur="1.8s" begin="1s" repeatCount="indefinite"/></text>`;
  } else if (fx === 'sparkles') {
    fxLayer = `
      <path d="M26,32 L29,24 L32,32 L40,35 L32,38 L29,46 L26,38 L18,35 Z" fill="#ffd166"><animate attributeName="opacity" values="0.15;1;0.15" dur="1.1s" repeatCount="indefinite"/></path>
      <path d="M110,36 L112,30 L114,36 L120,38 L114,40 L112,46 L110,40 L104,38 Z" fill="${fg}"><animate attributeName="opacity" values="1;0.15;1" dur="1.3s" repeatCount="indefinite"/></path>
      <path d="M104,88 L106,83 L108,88 L113,90 L108,92 L106,97 L104,92 L99,90 Z" fill="#e9d5ff"><animate attributeName="opacity" values="0.2;1;0.2" dur="1.5s" begin="0.4s" repeatCount="indefinite"/></path>`;
  } else if (fx === 'petals') {
    fxLayer = `
      <ellipse cx="28" cy="30" rx="6" ry="3.5" fill="${fg}"><animateTransform attributeName="transform" type="translate" values="0,0;18,60" dur="3s" repeatCount="indefinite"/><animate attributeName="opacity" values="0;0.95;0" dur="3s" repeatCount="indefinite"/></ellipse>
      <ellipse cx="112" cy="26" rx="5.5" ry="3" fill="#ff85c0"><animateTransform attributeName="transform" type="translate" values="0,0;-16,66" dur="3.4s" begin="0.8s" repeatCount="indefinite"/><animate attributeName="opacity" values="0;0.9;0" dur="3.4s" begin="0.8s" repeatCount="indefinite"/></ellipse>`;
  } else if (fx === 'matrix') {
    fxLayer = `
      <g fill="#4ade80" font-family="monospace" font-size="9" opacity="0.7">
        <text x="16" y="34">01<animateTransform attributeName="transform" type="translate" values="0,-10;0,70" dur="2.1s" repeatCount="indefinite"/><animate attributeName="opacity" values="0;0.9;0" dur="2.1s" repeatCount="indefinite"/></text>
        <text x="112" y="28">10<animateTransform attributeName="transform" type="translate" values="0,-8;0,76" dur="1.8s" begin="0.5s" repeatCount="indefinite"/><animate attributeName="opacity" values="0;0.9;0" dur="1.8s" begin="0.5s" repeatCount="indefinite"/></text>
        <text x="98" y="22">VL<animateTransform attributeName="transform" type="translate" values="0,-4;0,66" dur="2.5s" begin="0.9s" repeatCount="indefinite"/><animate attributeName="opacity" values="0;0.85;0" dur="2.5s" begin="0.9s" repeatCount="indefinite"/></text>
      </g>`;
  } else if (fx === 'flames') {
    fxLayer = `
      <circle cx="30" cy="92" r="4" fill="#ff6b35"><animateTransform attributeName="transform" type="translate" values="0,0;-6,-48" dur="1.5s" repeatCount="indefinite"/><animate attributeName="opacity" values="0;1;0" dur="1.5s" repeatCount="indefinite"/></circle>
      <circle cx="110" cy="96" r="3.5" fill="#ffd166"><animateTransform attributeName="transform" type="translate" values="0,0;6,-54" dur="1.8s" begin="0.4s" repeatCount="indefinite"/><animate attributeName="opacity" values="0;1;0" dur="1.8s" begin="0.4s" repeatCount="indefinite"/></circle>`;
  }

  const body = `
    <circle cx="70" cy="60" r="42" fill="none" stroke="${fg}" stroke-width="1.6" stroke-dasharray="6 6" opacity="0.45">
      <animateTransform attributeName="transform" type="rotate" from="0 70 60" to="360 70 60" dur="12s" repeatCount="indefinite"/>
    </circle>
    ${fxLayer}
    <g transform="translate(70 64)">
      ${animTag}
      <text x="0" y="14" text-anchor="middle" font-size="48" filter="url(#${u}_glow)">${emoji}</text>
    </g>
    <rect x="16" y="106" width="108" height="22" rx="11" fill="rgba(9,6,15,0.78)" stroke="${fg}" stroke-opacity="0.7" stroke-width="1.2"/>
    <text x="70" y="121" text-anchor="middle" fill="#fff5fa" font-size="11.5" font-weight="700" font-family="system-ui, -apple-system, sans-serif">${text}</text>`;

  return svgShell(u, bg, fg, '', body, size);
}
