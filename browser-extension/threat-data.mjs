// Copyright © 2026 HANS Society Foundation. GPL-3.0-only.
// The threat lists, without the browser: how a listed host is read, what may never be blocked, how a host is matched,
// and when a list update is too different to take. The service worker, the pages, the tests and
// tools/build-data.mjs all use these functions, so protection, the one-link check and the history check agree.

export const DAY = 86400000;
export const CHANGE_LIMIT = 0.1; // a list that shrinks or grows by more than this share is held back
export const SETTLE = 3 * DAY; // ...until it has stayed within that share of itself for this long

const LABEL = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/;
const TOP = /^[a-z][a-z0-9-]{1,62}$/;

// A listed host: lower-case ASCII (punycode), at least two labels, a letter-led top label. Underscores are kept
// because phishing pages live on hosts like `wallet_login.example-sites.com`. Anything with a path, port, scheme,
// wildcard or space is not a host and is dropped, never cut back to its host: `sites.google.com/view/x` must not
// become a block of `sites.google.com`.
export function normalizeHost(value) {
  if (typeof value !== 'string' || value.length > 254) return null;
  const host = value.trim().toLowerCase().replace(/\.$/, '');
  if (host.length > 253) return null;
  const labels = host.split('.');
  if (labels.length < 2 || !TOP.test(labels[labels.length - 1])) return null;
  for (let i = 0; i < labels.length - 1; i++) if (!LABEL.test(labels[i])) return null;
  return host;
}

const parent = name => { const dot = name.indexOf('.'); return dot < 0 ? '' : name.slice(dot + 1); };

// The Public Suffix List as rules (`com`, `github.io`, `*.dweb.link`, `!city.kawasaki.jp`), already in punycode.
export function suffixIndex(rules) {
  const exact = new Set(), wild = new Set(), except = new Set(), covers = new Set();
  for (const raw of rules) {
    if (typeof raw !== 'string' || !raw) continue;
    if (raw.startsWith('!')) { except.add(raw.slice(1)); continue; }
    const rule = raw.startsWith('*.') ? raw.slice(2) : raw;
    (raw === rule ? exact : wild).add(rule);
    if (raw !== rule) covers.add(rule);
    // Blocking any name above a suffix would block every site under it (`amazonaws.com` covers all of S3).
    for (let name = parent(rule); name; name = parent(name)) covers.add(name);
  }
  return { exact, wild, except, covers };
}

export function isPublicSuffix(host, index) {
  if (!host.includes('.')) return true; // the list's default rule: every top-level name is a suffix
  if (index.exact.has(host)) return true;
  return index.wild.has(parent(host)) && !index.except.has(host);
}

// `own`: our hosts with a reason each. Only the host and the names above it are protected, so a listed tenant such
// as `bucket.storage.googleapis.com` stays blockable. `allow`: MetaMask's allowlist, which (as in MetaMask's own
// detector) also covers every name below each entry.
export function safeList(own = [], allow = []) {
  const exact = new Set(), tree = new Set(), above = new Set();
  const add = (set, value) => {
    const host = normalizeHost(typeof value === 'string' ? value : value?.host);
    if (!host) return;
    set.add(host);
    for (let name = parent(host); name; name = parent(name)) above.add(name);
  };
  for (const item of own) add(exact, item);
  for (const item of allow) add(tree, item);
  return { exact, tree, above };
}

// Why a host must never be blocked, or null. Chrome's block rules match a host and every name below it, so a
// host is unsafe when it is shared (a public suffix, or above one) or when blocking it would block a safe host.
export function sharedReason(host, index, safe) {
  if (isPublicSuffix(host, index) || index.covers.has(host)) return 'public suffix';
  if (safe.exact.has(host) || safe.above.has(host)) return 'safe list';
  for (let name = host; name; name = parent(name)) if (safe.tree.has(name)) return 'allowlist';
  return null;
}

// Listed values in, blockable hosts out: valid, unique, sorted, nothing shared.
export function blockable(values, index, safe) {
  const kept = new Set(), dropped = new Map();
  let invalid = 0;
  for (const value of values) {
    const host = normalizeHost(value);
    if (!host) { invalid++; continue; }
    if (kept.has(host) || dropped.has(host)) continue;
    const reason = sharedReason(host, index, safe);
    if (reason) dropped.set(host, reason); else kept.add(host);
  }
  return { hosts: [...kept].sort(), dropped: [...dropped].map(([host, reason]) => ({ host, reason })).sort((a, b) => a.host < b.host ? -1 : 1), invalid };
}

// The one matching rule, the same as Chrome's block rules: the host or any name above it is listed.
// Returns the listed entry that matched, or null.
export function listedHost(host, domains) {
  if (typeof host !== 'string') return null;
  for (let name = host; name.includes('.'); name = parent(name)) if (domains.has(name)) return name;
  return null;
}

// The installed list split into small buckets by a hash of each name, so one host is checked by reading a few
// buckets instead of the whole list (FNV-1a, 32 bit).
export const SHARDS = 256;
export function shardOf(name) {
  let h = 0x811c9dc5;
  for (let i = 0; i < name.length; i++) { h ^= name.charCodeAt(i); h = Math.imul(h, 0x01000193); }
  return (h >>> 0) % SHARDS;
}
export function shard(hosts) {
  const buckets = Array.from({ length: SHARDS }, () => []);
  for (const host of hosts) buckets[shardOf(host)].push(host);
  return buckets;
}
// The names whose listing would cover a host: itself and every name above it with at least two labels.
export function coveringNames(host) {
  const names = [];
  for (let name = host; typeof name === 'string' && name.includes('.'); name = parent(name)) names.push(name);
  return names;
}

// ---- sources ------------------------------------------------------------------------------
// ScamSniffer `blacklist/domains.json`: an array of hosts.
export function readScamSniffer(value) {
  if (!Array.isArray(value)) throw Error('ScamSniffer list is not an array');
  return { block: value, allow: [] };
}
// MetaMask `src/config.json`: version 2 calls them blacklist/whitelist; later versions may say blocklist/allowlist.
export function readMetaMask(value) {
  const block = value?.blocklist ?? value?.blacklist, allow = value?.allowlist ?? value?.whitelist;
  if (!value || typeof value !== 'object' || !Array.isArray(block) || !Array.isArray(allow)) throw Error('MetaMask list has no block and allow lists');
  return { block, allow: allow.filter(x => typeof x === 'string') };
}

export const EXTENSION_ID = /^[a-p]{32}$/;
// chrome-mal-ids `data/current-list.txt`: one id per line, `#` comments, often `id  # name`.
export function readChromeMalIds(text) {
  if (typeof text !== 'string') throw Error('chrome-mal-ids list is not text');
  return text.split('\n').map(line => line.split('#')[0].trim()).filter(x => EXTENSION_ID.test(x));
}
// malicious_extension_sentry `Malicious-Extensions.csv`: ids separated by commas or new lines.
export function readMalExt(text) {
  if (typeof text !== 'string') throw Error('MalExt list is not text');
  return text.split(/[\s,]+/).map(x => x.trim()).filter(x => EXTENSION_ID.test(x));
}

// ---- updates ------------------------------------------------------------------------------
const near = (count, base) => Math.abs(count - base) <= base * CHANGE_LIMIT;
// `accepted`: the size of the last accepted list. `pending`: {count, since} of a held-back update, or null.
// Returns {accept, pending, reason}. An update that is too different is held; once later downloads have
// stayed within the limit of the held one for SETTLE, it is taken, so a real change is never stuck for ever.
export function judgeUpdate(accepted, count, pending, now) {
  if (!Number.isSafeInteger(count) || count < 1) return { accept: false, pending, reason: 'empty' };
  if (!(accepted > 0) || near(count, accepted)) return { accept: true, pending: null, reason: null };
  if (pending && Number.isSafeInteger(pending.since) && pending.since <= now && near(count, pending.count))
    return now - pending.since >= SETTLE ? { accept: true, pending: null, reason: 'settled' } : { accept: false, pending, reason: 'held' };
  return { accept: false, pending: { count, since: now }, reason: 'held' };
}

// Union of the accepted lists, filtered once more, sorted.
export function mergeLists(lists, index, safe) {
  const all = [];
  for (const list of lists) for (const host of list) all.push(host);
  return blockable(all, index, safe).hosts;
}
