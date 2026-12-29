// Copyright © 2026 HANS Society Foundation. GPL-3.0-only.
// Two facts about an installed extension, without the browser: its id is on a public list of known malicious
// extensions, or its name reads as a well-known wallet while its id is not one that wallet's maker publishes.

// Letters that look like Latin ones (Cyrillic, Greek, IPA, full-width digits are handled by NFKC first).
const LOOKALIKE = {
  'а': 'a', 'ɑ': 'a', 'α': 'a', 'в': 'b', 'ь': 'b', 'с': 'c', 'ϲ': 'c', 'ԁ': 'd', 'е': 'e', 'ё': 'e', 'ε': 'e',
  'ɡ': 'g', 'һ': 'h', 'і': 'i', 'ї': 'i', 'ι': 'i', 'ı': 'i', 'ј': 'j', 'к': 'k', 'κ': 'k', 'ӏ': 'l', 'м': 'm',
  'μ': 'm', 'ո': 'n', 'п': 'n', 'η': 'n', 'о': 'o', 'ο': 'o', 'σ': 'o', 'ө': 'o', 'р': 'p', 'ρ': 'p', 'ԛ': 'q', 'г': 'r',
  'ѕ': 's', 'т': 't', 'τ': 't', 'ս': 'u', 'υ': 'u', 'ν': 'v', 'ѵ': 'v', 'ԝ': 'w', 'ω': 'w', 'х': 'x', 'χ': 'x',
  'у': 'y', 'ү': 'y', 'γ': 'y', 'ʏ': 'y', 'ᴢ': 'z',
};
const DIGIT = { 0: 'o', 1: 'l', 3: 'e', 4: 'a', 5: 's', 7: 't', 8: 'b', 9: 'g' };

// A comparable form of a name: look-alike letters and digits become the Latin letters they imitate, accents and
// invisible characters go, and the letters people mix up (I and l, rn and m, vv and w) become one.
export function skeleton(text) {
  let s = String(text).normalize('NFKC').toLowerCase().normalize('NFD').replace(/\p{M}/gu, '');
  s = [...s].map(ch => LOOKALIKE[ch] ?? ch).join('');
  s = s.replace(/[\u200b-\u200f\u2060-\u2064\ufeff\u00ad]/g, '');
  // Digits count as letters only inside words that also have letters (M3taMask), never on their own (Wallet 2).
  s = s.replace(/[\p{L}\p{N}]+/gu, word => /\p{L}/u.test(word) ? word.replace(/[0-9]/g, d => DIGIT[d] ?? d) : word);
  return s.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/[il|]/g, 'l');
}

// Words that say what kind of thing it is, not whose it is. Stripped before names are compared.
const GENERIC = ['wallet', 'wallets', 'extension', 'extensions', 'official', 'crypto', 'web3', 'web', 'app', 'apps',
  'browser', 'chrome', 'plugin', 'addon', 'add', 'on', 'the', 'for', 'defi', 'login', 'connect', 'secure', 'safe',
  'evm', 'eth', 'ethereum', 'solana', 'sol', 'bitcoin', 'btc', 'multichain', 'chain', 'blockchain', 'nft', 'nfts',
  'token', 'tokens', 'coin', 'coins', 'digital', 'new', 'lite', 'pro', 'plus', 'beta', 'version', 'edition', 'v2', 'v3',
  'ai', 'and', 'by', 'with', 'your', 'my', 'multi', 'formerly', 'polkadot', 'aptos', 'cosmos', 'avalanche', 'avax', 'ton',
  'tron', 'bnb', 'arbitrum', 'polygon', 'base', 'starknet', 'ordinals', 'stacks', 'runes'];
// Of those, the ones that make a common-word name (Core, Trust, Phantom) read as a wallet.
const SIGNAL = ['wallet', 'wallets', 'crypto', 'web3', 'defi', 'evm', 'eth', 'ethereum', 'solana', 'bitcoin', 'btc',
  'multichain', 'blockchain', 'nft', 'nfts', 'token', 'tokens', 'coin', 'coins'];
const GENERIC_SET = new Set(GENERIC.map(skeleton)), SIGNAL_SET = new Set(SIGNAL.map(skeleton));
const GLUED = [...GENERIC_SET].filter(w => w.length >= 4).sort((a, b) => b.length - a.length);

// The name's own part with generic words removed, as one string ("Meta Mask Wallet" -> "metamask"), then the
// same with generic words glued on at either end taken off ("MetaMaskWallet" -> "metamask"), in that order, so
// "Coinbase" is still read as "coinbase" before "base". signal: the name also says wallet, crypto or similar.
export function nameKeys(name) {
  const words = skeleton(name).split(/[^\p{L}\p{N}]+/u).filter(Boolean);
  const joined = words.filter(w => !GENERIC_SET.has(w)).join('');
  const signal = words.some(w => SIGNAL_SET.has(w)) || GLUED.some(w => SIGNAL_SET.has(w) && joined.includes(w));
  const keys = [joined];
  for (let key = joined, changed = true; changed;) {
    changed = false;
    for (const word of GLUED) {
      if (key.length < word.length + 3) continue;
      if (key.endsWith(word)) key = key.slice(0, -word.length);
      else if (key.startsWith(word)) key = key.slice(word.length);
      else continue;
      keys.push(key); changed = true; break;
    }
  }
  return { keys, signal };
}

// wallets: data/wallets.json `wallets`. Names map to wallets; every published id maps to its wallet.
export function walletIndex(wallets) {
  const byKey = new Map(), byId = new Map();
  for (const wallet of Array.isArray(wallets) ? wallets : []) {
    if (!wallet || typeof wallet.name !== 'string' || !Array.isArray(wallet.chrome)) continue;
    for (const id of [...wallet.chrome, ...(wallet.edge || [])]) byId.set(id, wallet);
    for (const name of wallet.names || [wallet.name]) {
      const key = nameKeys(name).keys[0];
      if (key.length >= 3 && !byKey.has(key)) byKey.set(key, wallet);
    }
  }
  return { byKey, byId };
}

// Which store an extension came from, from its update address.
export function storeOf(info) {
  const url = typeof info?.updateUrl === 'string' ? info.updateUrl : '';
  if (/^https:\/\/clients2\.google\.com\/service\/update2\/crx(?:$|[?#])/.test(url)) return 'chrome';
  if (/^https:\/\/edge\.microsoft\.com\//.test(url)) return 'edge';
  return url ? 'other' : 'none';
}

// null, {kind:'malicious'}, {kind:'real', wallet} or {kind:'not-real', wallet, publisher}.
export function extensionThreat(info, malicious, wallets) {
  if (!info || typeof info.id !== 'string') return null;
  if (malicious?.has(info.id)) return { kind: 'malicious' };
  const real = wallets?.byId?.get(info.id);
  if (real) return { kind: 'real', wallet: real.name };
  // Unpacked ("development") installs are checked too: malware that sideloads a fake wallet uses exactly that route,
  // and for a developer's own build the words stay true: it is not the id the maker publishes.
  if (!wallets?.byKey?.size) return null;
  const { keys, signal } = nameKeys(info.name || '');
  const wallet = keys.map(key => wallets.byKey.get(key)).find(Boolean);
  if (!wallet || (wallet.strict && !signal)) return null;
  // Edge Add-ons ids differ from Chrome Web Store ids. Without the maker's Edge id there is nothing to compare.
  if (storeOf(info) === 'edge' && !wallet.edge?.length) return null;
  return { kind: 'not-real', wallet: wallet.name, publisher: wallet.publisher || wallet.name };
}
