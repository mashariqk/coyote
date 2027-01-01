// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * File Purpose: Stateless offline website brand icon marks, deterministic domain/IP/title monogram
 * palettes, and icon-variant styling helpers for Coyote Desktop.
 *
 * Never caches `window`, `document`, or mutable DOM state at module evaluation time so repeated
 * auxiliary-window boots (`?aux_mini_boot=1`) remain isolated.
 */

export const KNOWN_WEBSITE_BRANDS = [
  [["github.com", "githubusercontent.com"], { symbol: "brand-github-symbol", monogram: "GH", keywords: ["github"], bg: "rgba(36, 41, 47, 0.92)", fg: "#f0f6fc", border: "rgba(240, 246, 252, 0.24)" }],
  [["youtube.com", "youtu.be"], { symbol: "brand-youtube-symbol", monogram: "YT", keywords: ["youtube"], bg: "rgba(239, 68, 68, 0.2)", fg: "#f87171", border: "rgba(248, 113, 113, 0.34)" }],
  [["google.com", "gmail.com", "googleapis.com"], { symbol: "brand-google-symbol", monogram: "G", keywords: ["google", "gmail"], bg: "rgba(66, 133, 244, 0.18)", fg: "#8ab4f8", border: "rgba(138, 180, 248, 0.32)" }],
  [["apple.com", "icloud.com", "me.com"], { symbol: "brand-apple-symbol", monogram: "AP", keywords: ["apple", "icloud"], bg: "rgba(31, 35, 43, 0.94)", fg: "#f5f5f7", border: "rgba(245, 245, 247, 0.24)" }],
  [["microsoft.com", "live.com", "outlook.com", "office.com", "azure.com", "hotmail.com"], { symbol: "brand-microsoft-symbol", monogram: "MS", keywords: ["microsoft", "outlook", "azure"], bg: "rgba(0, 164, 239, 0.18)", fg: "#63c7ff", border: "rgba(99, 199, 255, 0.32)" }],
  [["cloudflare.com", "workers.dev", "pages.dev"], { symbol: "brand-cloudflare-symbol", monogram: "CF", keywords: ["cloudflare"], bg: "rgba(246, 130, 31, 0.18)", fg: "#fb923c", border: "rgba(251, 146, 60, 0.32)" }],
  [["gitlab.com"], { symbol: "brand-gitlab-symbol", monogram: "GL", keywords: ["gitlab"], bg: "rgba(252, 109, 38, 0.18)", fg: "#fb923c", border: "rgba(251, 146, 60, 0.32)" }],
  [["amazon.com", "amazon.co.uk", "amazon.de", "amazon.ca", "aws.amazon.com"], { symbol: "brand-amazon-symbol", monogram: "AW", keywords: ["amazon", "aws"], bg: "rgba(255, 153, 0, 0.18)", fg: "#fbbf24", border: "rgba(251, 191, 36, 0.32)" }],
  [["stripe.com"], { symbol: "brand-stripe-symbol", monogram: "S", keywords: ["stripe"], bg: "rgba(99, 91, 255, 0.2)", fg: "#a5b4fc", border: "rgba(165, 180, 252, 0.34)" }],
  [["proton.me", "protonmail.com", "protonvpn.com"], { symbol: "brand-proton-symbol", monogram: "P", keywords: ["proton", "protonmail"], bg: "rgba(109, 74, 255, 0.2)", fg: "#c4b5fd", border: "rgba(196, 181, 253, 0.34)" }],
  [["simplelogin.io", "8shield.net", "slmail.me"], { monogram: "SL", keywords: ["simplelogin"], bg: "rgba(236, 72, 153, 0.18)", fg: "#f472b6", border: "rgba(244, 114, 182, 0.32)" }],
  [["discord.com", "discordapp.com"], { symbol: "brand-discord-symbol", monogram: "DC", keywords: ["discord"], bg: "rgba(88, 101, 242, 0.2)", fg: "#93c5fd", border: "rgba(147, 197, 253, 0.32)" }],
  [["slack.com"], { symbol: "brand-slack-symbol", monogram: "SL", keywords: ["slack"], bg: "rgba(224, 30, 90, 0.18)", fg: "#f472b6", border: "rgba(244, 114, 182, 0.3)" }],
  [["openai.com", "chatgpt.com"], { symbol: "brand-openai-symbol", monogram: "AI", keywords: ["openai", "chatgpt"], bg: "rgba(16, 163, 127, 0.18)", fg: "#34d399", border: "rgba(52, 211, 153, 0.32)" }],
  [["anthropic.com", "claude.ai"], { monogram: "CL", keywords: ["anthropic", "claude"], bg: "rgba(217, 119, 87, 0.2)", fg: "#fdba74", border: "rgba(253, 186, 116, 0.32)" }],
  [["netflix.com"], { monogram: "N", keywords: ["netflix"], bg: "rgba(229, 9, 20, 0.2)", fg: "#f87171", border: "rgba(248, 113, 113, 0.34)" }],
  [["spotify.com"], { symbol: "brand-spotify-symbol", monogram: "SP", keywords: ["spotify"], bg: "rgba(29, 185, 84, 0.18)", fg: "#4ade80", border: "rgba(74, 222, 128, 0.32)" }],
  [["linear.app"], { monogram: "LN", keywords: ["linear"], bg: "rgba(94, 106, 210, 0.2)", fg: "#a5b4fc", border: "rgba(165, 180, 252, 0.32)" }],
  [["figma.com"], { monogram: "FG", keywords: ["figma"], bg: "rgba(162, 89, 255, 0.18)", fg: "#c4b5fd", border: "rgba(196, 181, 253, 0.32)" }],
  [["notion.so"], { monogram: "N", keywords: ["notion"], bg: "rgba(148, 163, 184, 0.18)", fg: "#e2e8f0", border: "rgba(226, 232, 240, 0.28)" }],
  [["dropbox.com"], { monogram: "DB", keywords: ["dropbox"], bg: "rgba(0, 97, 255, 0.19)", fg: "#60a5fa", border: "rgba(96, 165, 250, 0.32)" }],
  [["vercel.com"], { monogram: "▲", keywords: ["vercel"], bg: "rgba(23, 25, 34, 0.94)", fg: "#f8fafc", border: "rgba(248, 250, 252, 0.22)" }],
  [["tailscale.com"], { monogram: "TS", keywords: ["tailscale"], bg: "rgba(56, 189, 248, 0.18)", fg: "#7dd3fc", border: "rgba(125, 211, 252, 0.3)" }],
  [["docker.com"], { monogram: "DK", keywords: ["docker"], bg: "rgba(13, 183, 237, 0.18)", fg: "#38bdf8", border: "rgba(56, 189, 248, 0.32)" }],
  [["paypal.com"], { monogram: "PP", keywords: ["paypal"], bg: "rgba(0, 112, 186, 0.2)", fg: "#60a5fa", border: "rgba(96, 165, 250, 0.32)" }],
  [["reddit.com"], { symbol: "brand-reddit-symbol", monogram: "RD", keywords: ["reddit"], bg: "rgba(255, 69, 0, 0.19)", fg: "#fb923c", border: "rgba(251, 146, 60, 0.32)" }],
  [["linkedin.com"], { monogram: "in", keywords: ["linkedin"], bg: "rgba(10, 102, 194, 0.22)", fg: "#60a5fa", border: "rgba(96, 165, 250, 0.34)" }],
  [["x.com", "twitter.com"], { symbol: "brand-x-symbol", monogram: "X", keywords: ["twitter"], bg: "rgba(24, 27, 34, 0.94)", fg: "#f1f5f9", border: "rgba(241, 245, 249, 0.22)" }],
  [["fastmail.com"], { monogram: "FM", keywords: ["fastmail"], bg: "rgba(59, 130, 246, 0.2)", fg: "#93c5fd", border: "rgba(147, 197, 253, 0.32)" }],
  [["bitbucket.org"], { monogram: "BB", keywords: ["bitbucket"], bg: "rgba(38, 132, 255, 0.19)", fg: "#60a5fa", border: "rgba(96, 165, 250, 0.32)" }],
  [["digitalocean.com"], { monogram: "DO", keywords: ["digitalocean"], bg: "rgba(0, 128, 255, 0.19)", fg: "#60a5fa", border: "rgba(96, 165, 250, 0.32)" }],
  [["instagram.com"], { monogram: "IG", keywords: ["instagram"], bg: "rgba(225, 48, 108, 0.2)", fg: "#f472b6", border: "rgba(244, 114, 182, 0.34)" }],
  [["facebook.com", "meta.com"], { monogram: "FB", keywords: ["facebook", "meta"], bg: "rgba(24, 119, 242, 0.2)", fg: "#60a5fa", border: "rgba(96, 165, 250, 0.34)" }],
  [["twitch.tv"], { monogram: "TW", keywords: ["twitch"], bg: "rgba(145, 70, 255, 0.2)", fg: "#c084fc", border: "rgba(192, 132, 252, 0.34)" }],
  [["steampowered.com", "steamcommunity.com"], { monogram: "ST", keywords: ["steam"], bg: "rgba(30, 58, 95, 0.85)", fg: "#93c5fd", border: "rgba(147, 197, 253, 0.3)" }],
  [["chase.com"], { monogram: "CH", keywords: ["chase"], bg: "rgba(17, 122, 202, 0.22)", fg: "#60a5fa", border: "rgba(96, 165, 250, 0.34)" }],
  [["coinbase.com"], { monogram: "CB", keywords: ["coinbase"], bg: "rgba(0, 82, 255, 0.22)", fg: "#60a5fa", border: "rgba(96, 165, 250, 0.34)" }],
  [["supabase.com"], { monogram: "SB", keywords: ["supabase"], bg: "rgba(62, 207, 142, 0.18)", fg: "#34d399", border: "rgba(52, 211, 153, 0.32)" }],
  [["crates.io", "rust-lang.org"], { monogram: "RS", keywords: ["crates", "rust"], bg: "rgba(217, 119, 6, 0.2)", fg: "#fbbf24", border: "rgba(251, 191, 36, 0.32)" }],
  [["npmjs.com"], { monogram: "NP", keywords: ["npm"], bg: "rgba(203, 56, 55, 0.2)", fg: "#f87171", border: "rgba(248, 113, 113, 0.32)" }],
  [["atlassian.com", "jira.com"], { monogram: "AT", keywords: ["atlassian", "jira"], bg: "rgba(0, 82, 204, 0.22)", fg: "#60a5fa", border: "rgba(96, 165, 250, 0.34)" }],
  [["zoom.us"], { monogram: "ZM", keywords: ["zoom"], bg: "rgba(45, 140, 255, 0.2)", fg: "#60a5fa", border: "rgba(96, 165, 250, 0.32)" }],
  [["adobe.com"], { monogram: "Ad", keywords: ["adobe"], bg: "rgba(250, 15, 0, 0.2)", fg: "#f87171", border: "rgba(248, 113, 113, 0.32)" }]
];

export const DOMAIN_MONOGRAM_PALETTES = [
  { bg: "rgba(99, 102, 241, 0.2)", fg: "#a5b4fc", border: "rgba(165, 180, 252, 0.32)" },
  { bg: "rgba(16, 185, 129, 0.18)", fg: "#34d399", border: "rgba(52, 211, 153, 0.3)" },
  { bg: "rgba(245, 158, 11, 0.18)", fg: "#fbbf24", border: "rgba(251, 191, 36, 0.3)" },
  { bg: "rgba(139, 92, 246, 0.2)", fg: "#c4b5fd", border: "rgba(196, 181, 253, 0.32)" },
  { bg: "rgba(14, 165, 233, 0.18)", fg: "#38bdf8", border: "rgba(56, 189, 248, 0.3)" },
  { bg: "rgba(244, 63, 94, 0.18)", fg: "#fb7185", border: "rgba(251, 113, 133, 0.3)" },
  { bg: "rgba(59, 130, 246, 0.2)", fg: "#60a5fa", border: "rgba(96, 165, 250, 0.32)" },
  { bg: "rgba(20, 184, 166, 0.18)", fg: "#2dd4bf", border: "rgba(45, 212, 191, 0.3)" },
  { bg: "rgba(236, 72, 153, 0.19)", fg: "#f472b6", border: "rgba(244, 114, 182, 0.32)" },
  { bg: "rgba(249, 115, 22, 0.19)", fg: "#fb923c", border: "rgba(251, 146, 60, 0.32)" },
  { bg: "rgba(6, 182, 212, 0.19)", fg: "#22d3ee", border: "rgba(34, 211, 238, 0.32)" },
  { bg: "rgba(132, 204, 22, 0.18)", fg: "#a3e635", border: "rgba(163, 230, 53, 0.3)" },
  { bg: "rgba(168, 85, 247, 0.2)", fg: "#d8b4fe", border: "rgba(216, 180, 254, 0.32)" },
  { bg: "rgba(234, 179, 8, 0.18)", fg: "#fde047", border: "rgba(253, 224, 71, 0.3)" },
  { bg: "rgba(56, 189, 248, 0.22)", fg: "#bae6fd", border: "rgba(186, 230, 253, 0.34)" },
  { bg: "rgba(244, 114, 182, 0.2)", fg: "#fbcfe8", border: "rgba(251, 207, 232, 0.34)" }
];

const GENERIC_SUBDOMAINS = new Set([
  "www", "accounts", "account", "login", "signin", "sso", "id", "auth",
  "app", "my", "portal", "mail", "webmail", "api", "console", "dashboard", "admin"
]);

/**
 * Computes deterministic 32-bit FNV-1a unsigned hash over `text` for stable offline domain-monogram
 * palette assignment and icon-seed variation.
 * @param {string} text - Input string to hash.
 * @returns {number} Unsigned 32-bit FNV-1a hash integer.
 */
export function fnv1aHash(text) {
  let hash = 2166136261;
  const str = String(text || "");
  for (let i = 0; i < str.length; i += 1) {
    hash ^= str.charCodeAt(i);
    hash = Math.imul(hash, 16777619) >>> 0;
  }
  return hash >>> 0;
}

/**
 * Extracts a 1- or 2-character uppercase Unicode monogram from a title or brand token (first
 * letters of the first two words, or leading characters of a single word).
 * @param {string} rawLabel - Item title or registrable domain token.
 * @returns {string} Uppercase 1–2 character monogram, or `""` when no alphanumeric characters exist.
 */
export function deriveMonogramFromLabel(rawLabel) {
  const words = String(rawLabel || "")
    .trim()
    .split(/[^\p{L}\p{N}]+/u)
    .filter(Boolean);
  if (words.length >= 2) {
    const first = [...words[0]][0] || "";
    const second = [...words[1]][0] || "";
    const pair = `${first}${second}`.toUpperCase();
    if (pair) return pair;
  }
  if (words.length === 1) {
    const chars = [...words[0]];
    if (chars.length >= 2) return `${chars[0]}${chars[1]}`.toUpperCase();
    if (chars.length === 1) return chars[0].toUpperCase();
  }
  return "";
}

/**
 * Extracts the primary brand label from a hostname by stripping common generic subdomains (`www`,
 * `login`, `auth`, `app`, `api`, etc.) and handling two-part country-code suffixes (such as `.co.uk`).
 * @param {string} host - Lowercased URL hostname.
 * @returns {string} Core registrable brand label, or `""` if empty.
 */
export function registrableBrandToken(host) {
  const labels = String(host || "")
    .split(".")
    .map((part) => part.trim())
    .filter(Boolean);
  while (labels.length > 2 && GENERIC_SUBDOMAINS.has(labels[0])) {
    labels.shift();
  }
  if (labels.length === 0) return "";
  if (labels.length >= 3 && labels[labels.length - 1].length === 2 && labels[labels.length - 2].length <= 3) {
    return labels[labels.length - 3];
  }
  return labels.length >= 2 ? labels[labels.length - 2] : labels[0];
}

/**
 * Transforms a base brand or monogram avatar descriptor using a positive user-selected `seed`,
 * cycling deterministically across `DOMAIN_MONOGRAM_PALETTES` and 4 visual phases (SVG symbol,
 * two-letter monogram, single initial, or title-case/fallback symbol).
 * @param {Object} base - Base avatar descriptor (`host`, `symbol`/`monogram`, `bg`, `fg`, `border`).
 * @param {number} seed - Variant seed integer (`0` keeps `base` unchanged).
 * @param {string} [fallbackTitle=""] - Item title used to derive fallback initials.
 * @param {string} [fallbackSymbol="globe-symbol"] - Sprite symbol used in phase-0 fallback for monogram-only items.
 * @returns {Object} Styled brand/monogram descriptor with palette colors applied.
 */
export function applySeedVariantToDescriptor(base, seed, fallbackTitle = "", fallbackSymbol = "globe-symbol") {
  if (!seed || seed <= 0) return base;
  const paletteIdx = (fnv1aHash(base.host || fallbackTitle || base.monogram || "coyote") + seed * 5) % DOMAIN_MONOGRAM_PALETTES.length;
  const palette = DOMAIN_MONOGRAM_PALETTES[paletteIdx];
  const baseTwo = base.monogram || deriveMonogramFromLabel(fallbackTitle || base.host) || "★";
  const singleInitial = [...baseTwo][0] || "★";
  const titleCasePair = baseTwo.length >= 2 ? `${baseTwo[0]}${baseTwo.slice(1).toLowerCase()}` : baseTwo;
  const stylePhase = seed % 4;
  if (stylePhase === 1) {
    return {
      host: base.host,
      ...(base.symbol ? { symbol: base.symbol } : { monogram: baseTwo }),
      ...palette
    };
  }
  if (stylePhase === 2) {
    return { host: base.host, monogram: baseTwo, ...palette };
  }
  if (stylePhase === 3) {
    return { host: base.host, monogram: singleInitial, ...palette };
  }
  return {
    host: base.host,
    ...(base.symbol ? { monogram: titleCasePair } : { symbol: fallbackSymbol }),
    ...palette
  };
}

/**
 * Maps a vault item category (`login`, `payment_card`, `secure_note`, `identity`, `ssh_key`,
 * `api_credential`) to its default SVG sprite symbol ID.
 * @param {string} type - Vault item category identifier.
 * @returns {string} Sprite `<symbol>` ID for the item category.
 */
export function defaultTypeSymbol(type) {
  return ({
    login: "login-symbol",
    payment_card: "card-symbol",
    secure_note: "note-symbol",
    identity: "identity-symbol",
    ssh_key: "key-symbol",
    api_credential: "api-symbol"
  })[type] || "file-symbol";
}
