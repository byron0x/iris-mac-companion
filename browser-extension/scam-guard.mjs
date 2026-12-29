// Copyright © 2026 HANS Society Foundation. GPL-3.0-only.
// Scam protection (Pro): the bundled lists, their live updates and Chrome's block rules.
// Lists: ScamSniffer (GPL-3.0) and MetaMask eth-phishing-detect (DBAD 1.2) for sites; chrome-mal-ids and
// malicious_extension_sentry (both CC BY 4.0) for extension ids. See data/source.json and THIRD-PARTY-NOTICES.txt.
import { hostname } from './protection.mjs';
import { blockable, suffixIndex, safeList, mergeLists, judgeUpdate, listedHost, shard, shardOf, coveringNames, readScamSniffer, readMetaMask, readChromeMalIds, readMalExt, DAY } from './threat-data.mjs';

export { listedHost };
export const ALARM = 'iris-scam-list-update';
export const HOUR = 3600000;
export const UNAVAILABLE = 'List update unavailable. The last installed snapshot is still protecting this browser.';
export const HELD = 'A list update looked unusual, so IRIS kept the last good list.';
const RAW = 'https://raw.githubusercontent.com/';
// How often each list is fetched, never more than hourly. ScamSniffer's feed changes about once a day, so an
// hourly check usually ends in a bodiless "not modified" answer. MetaMask's file changes almost every hour
// (about a hundred commits on 29 Dec 2026), so every check would download it and rebuild half a million block
// rules: four times a day is enough. The two extension lists change at most daily.
export const SOURCES = {
  scamsniffer: { kind: 'phishing', url: RAW + 'scamsniffer/scam-database/main/blacklist/domains.json', limit: 24e6, every: HOUR },
  metamask: { kind: 'phishing', url: RAW + 'MetaMask/eth-phishing-detect/main/src/config.json', limit: 12e6, every: 6 * HOUR },
  'chrome-mal-ids': { kind: 'extensions', url: RAW + 'The-Privacy-Commons-Institute/chrome-mal-ids/master/data/current-list.txt', limit: 4e6, every: 6 * HOUR },
  malext: { kind: 'extensions', url: RAW + 'toborrm9/malicious_extension_sentry/main/Malicious-Extensions.csv', limit: 4e6, every: 6 * HOUR },
};
const RULE_SIZE = 1000;
const MAX_RULE_ID = 30000; // Chrome's limit on dynamic rules; ids above the list's own are simply not there

export function blockRules(domains) {
  const rules = [];
  for (let i = 0; i < domains.length; i += RULE_SIZE) rules.push({ id: 1 + rules.length, priority: 1, action: { type: 'block' }, condition: { requestDomains: domains.slice(i, i + RULE_SIZE), resourceTypes: ['main_frame'] } });
  return rules;
}
export function recentActivity(rows, now = Date.now()) {
  return (Array.isArray(rows) ? rows : []).filter(x => x && typeof x.host === 'string' && hostname(x.host) === x.host && Number.isSafeInteger(x.at) && x.at > now - 30 * DAY && x.at <= now && ['blocked', 'visited'].includes(x.kind)).slice(-100);
}

// ---- local copies -------------------------------------------------------------------------
// IndexedDB `iris-threat-data`. Store `feed`: `current` is the merged site list ({domains, source}, the 0.4.1
// shape; 0.4.1 wrote a ScamSniffer-only copy without the shared-host filter, recognised by source.version !== 2
// and never used). `extensions` is the merged id list. `list:<source>` and `pending:<source>` hold each
// source's last accepted and held-back download. Store `blocked` (added in version 2): the hosts installed as
// block rules, in buckets 0…255, and `count`; written after each install, so it always matches the rules.
function database() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open('iris-threat-data', 2);
    request.onupgradeneeded = () => { for (const name of ['feed', 'blocked']) if (!request.result.objectStoreNames.contains(name)) request.result.createObjectStore(name); };
    request.onsuccess = () => resolve(request.result); request.onerror = () => reject(request.error);
  });
}
async function stored(key) {
  const db = await database();
  try { return await new Promise((resolve, reject) => { const r = db.transaction('feed').objectStore('feed').get(key); r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error); }); }
  finally { db.close(); }
}
async function store(entries, remove = []) {
  const db = await database();
  try {
    await new Promise((resolve, reject) => {
      const t = db.transaction('feed', 'readwrite'), s = t.objectStore('feed');
      for (const [key, value] of Object.entries(entries)) s.put(value, key);
      for (const key of remove) s.delete(key);
      t.oncomplete = resolve; t.onerror = () => reject(t.error); t.onabort = () => reject(t.error);
    });
  } finally { db.close(); }
}
export const savedFeed = () => stored('current');
const bundled = name => fetch(chrome.runtime.getURL('data/' + name)).then(r => { if (!r.ok) throw Error('Missing ' + name); return r.json(); });
export const bundledSource = () => bundled('source.json');

// The site list in force: the last accepted merge, else the bundled snapshot. Loaded when needed, never kept:
// half a million hosts are tens of megabytes, and the service worker wakes on every navigation.
export async function loadDatabase() {
  const saved = await savedFeed().catch(() => null);
  if (saved?.source?.version === 2 && Array.isArray(saved.domains) && saved.domains.length) return { domains: new Set(saved.domains), source: saved.source };
  const [domains, source] = await Promise.all([bundled('crypto-phishing.json'), bundledSource()]);
  return { domains: new Set(domains), source };
}
export { loadDatabase as currentFeed };

// Known malicious extension ids and the wallets' published ids. Small enough to keep while the worker lives.
let extensionData;
export function extensionThreatData() {
  extensionData ||= (async () => {
    const saved = await stored('extensions').catch(() => null);
    const [ids, wallets] = await Promise.all([Array.isArray(saved?.ids) && saved.ids.length ? saved.ids : bundled('malicious-extensions.json'), bundled('wallets.json')]);
    return { malicious: new Set(ids), wallets: wallets.wallets };
  })().catch(error => { extensionData = undefined; throw error; });
  return extensionData;
}

// What may never be blocked: public suffixes, our shared platforms, MetaMask's allowlist (bundled and latest).
async function filters() {
  const [rules, own, allow, latest] = await Promise.all([bundled('public-suffixes.json'), bundled('safe-hosts.json'), bundled('metamask-allowlist.json'), stored('list:metamask').catch(() => null)]);
  return { index: suffixIndex(rules), safe: safeList(own.hosts, [...allow, ...(latest?.allow || [])]) };
}

async function writeBlocked(fill) {
  const db = await database();
  try {
    await new Promise((resolve, reject) => {
      const t = db.transaction('blocked', 'readwrite'); fill(t.objectStore('blocked'));
      t.oncomplete = resolve; t.onerror = () => reject(t.error); t.onabort = () => reject(t.error);
    });
  } finally { db.close(); }
}
// Reading the installed rules back takes seconds with half a million hosts, so neither step does: every id
// IRIS could have used is removed, and the hosts are kept in buckets for the warning page. The buckets are
// marked missing before the rules change and complete only after, so a warning never trusts a stale copy.
async function installRules(domains) {
  await writeBlocked(s => s.clear());
  await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: Array.from({ length: MAX_RULE_ID }, (_, i) => i + 1), addRules: blockRules(domains) });
  if (domains.length) await writeBlocked(s => { shard(domains).forEach((bucket, i) => s.put(bucket, i)); s.put(domains.length, 'count'); });
}
// The installed entry that blocks this host, or null; undefined when the buckets are missing (then ask Chrome).
export async function blockedBy(host) {
  const db = await database();
  try {
    return await new Promise((resolve, reject) => {
      const s = db.transaction('blocked').objectStore('blocked');
      const count = s.get('count');
      count.onsuccess = () => {
        if (!Number.isSafeInteger(count.result)) return resolve(undefined);
        const names = coveringNames(host);
        if (!names.length) return resolve(null);
        let left = names.length; const hits = [];
        names.forEach((name, i) => { const r = s.get(shardOf(name)); r.onsuccess = () => { if (Array.isArray(r.result) && r.result.includes(name)) hits[i] = name; if (!--left) resolve(hits.find(Boolean) || null); }; r.onerror = () => reject(r.error); });
      };
      count.onerror = () => reject(count.error);
    });
  } finally { db.close(); }
}
function guardSource(source, fetchedAt) {
  return { version: 2, domains: source.domains, updatedAt: source.updatedAt, ...(fetchedAt ? { fetchedAt } : {}) };
}
export async function setGuard(enabled) {
  if (enabled && !await chrome.permissions.contains({ permissions: ['webNavigation'] })) throw Error('Allow navigation warnings to enable scam protection.');
  if (enabled) {
    const { domains, source } = await loadDatabase();
    await installRules([...domains]);
    const { scamGuard } = await chrome.storage.local.get('scamGuard');
    await chrome.storage.local.set({ scamGuard: { enabled: true, source: guardSource(source, source.fetchedAt), updateError: scamGuard?.updateError || null } });
    await chrome.alarms.create(ALARM, { delayInMinutes: 1, periodInMinutes: 60 });
  } else {
    await installRules([]); await chrome.storage.local.set({ scamGuard: { enabled: false } }); await chrome.alarms.clear(ALARM);
  }
}

// After an update from 0.4.x: the old rules came from an unfiltered list and still block shared hosts such as
// sites.google.com, and the old cached list has the same fault. Both are replaced.
// After any update, downloaded copies older than the new bundled snapshot are dropped too, so a release always
// starts from its own snapshot and its own sizes.
export async function migrate() {
  const [saved, bundle] = await Promise.all([savedFeed().catch(() => null), bundledSource()]);
  const old = saved && (saved.source?.version !== 2 || !(saved.source.updatedAt >= bundle.updatedAt));
  const { threatLists } = await chrome.storage.local.get('threatLists');
  const lists = Object.values(threatLists?.sources || {});
  if (old || lists.some(s => !(s.acceptedAt >= bundle.updatedAt))) {
    await store({}, ['current', 'extensions', ...Object.keys(SOURCES).flatMap(id => ['list:' + id, 'pending:' + id])]);
    await chrome.storage.local.remove('threatLists');
    extensionData = undefined;
  }
  const { scamGuard } = await chrome.storage.local.get('scamGuard');
  if (scamGuard?.enabled) await setGuard(true).catch(() => setGuard(false));
}

const refused = reason => Object.assign(Error('List refused: ' + reason), { refused: true });
// GitHub's raw files neither expose their ETag to extensions nor allow an If-None-Match header across origins
// (its preflight answers 403), so the request stays simple and the browser's own cache revalidates it: an
// unchanged file comes back as a "not modified" without a body, and its hash then matches the last one.
async function download(url, limit) {
  const response = await fetch(url, { credentials: 'omit', cache: 'no-cache', signal: AbortSignal.timeout(45000) });
  if (!response.ok) throw Error('Update unavailable');
  const reader = response.body.getReader(); const chunks = []; let size = 0;
  for (;;) {
    const { done, value } = await reader.read(); if (done) break;
    size += value.length; if (size > limit) { await reader.cancel(); throw refused('too large'); }
    chunks.push(value);
  }
  const bytes = new Uint8Array(size); let offset = 0; for (const c of chunks) { bytes.set(c, offset); offset += c.length; }
  const digest = [...new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))].map(b => b.toString(16).padStart(2, '0')).join('');
  return { text: new TextDecoder().decode(bytes), sha256: digest };
}
// A download, read with the same rules as the bundled build. Throws on anything malformed.
function parse(id, text, filter) {
  if (id === 'scamsniffer') return { hosts: blockable(readScamSniffer(JSON.parse(text)).block, filter.index, filter.safe).hosts };
  if (id === 'metamask') { const mm = readMetaMask(JSON.parse(text)); return { hosts: blockable(mm.block, filter.index, filter.safe).hosts, allow: mm.allow }; }
  return { ids: [...new Set(id === 'malext' ? readMalExt(text) : readChromeMalIds(text))].sort() };
}
const size = value => (value.hosts || value.ids).length;

// One pass over the four sources, each at its own pace (SOURCES). A list that downloads, parses and keeps its size
// within 10% of the last accepted one replaces it; any other is held back and noted, and the last good list stays.
export async function refreshLists(now = Date.now()) {
  const { scamGuard, threatLists } = await chrome.storage.local.get(['scamGuard', 'threatLists']);
  if (!scamGuard?.enabled) return;
  if (!await chrome.permissions.contains({ permissions: ['webNavigation'] })) { await setGuard(false); return; }
  const bundle = await bundledSource();
  const baseline = Object.fromEntries([...bundle.phishing, ...bundle.extensions].map(x => [x.id, x.count]));
  const state = { version: 1, sources: { ...(threatLists?.version === 1 ? threatLists.sources : {}) } };
  let filter, unavailable = false, held = false; const changed = new Set();
  for (const [id, source] of Object.entries(SOURCES)) {
    const s = { ...state.sources[id] };
    if (Number.isSafeInteger(s.checkedAt) && s.checkedAt <= now && now - s.checkedAt < source.every - 60000) { held ||= !!s.pending || s.note === 'refused'; unavailable ||= s.note === 'unavailable'; continue; }
    s.checkedAt = now;
    try {
      const got = await download(source.url, source.limit);
      let value, sha = got.sha256;
      if (sha === s.sha256) {
        if (!s.pending) { s.note = null; state.sources[id] = s; continue; }
        value = (await stored('pending:' + id))?.value; sha = s.pending.sha256; // the held list, unchanged since
        if (!value) { s.pending = null; s.note = null; state.sources[id] = s; continue; }
      } else {
        filter ||= await filters();
        try { value = parse(id, got.text, filter); } catch { throw refused('malformed'); }
      }
      const verdict = judgeUpdate(s.count ?? baseline[id], size(value), s.pending && { count: s.pending.count, since: s.pending.since }, now);
      if (verdict.reason === 'empty') throw refused('empty');
      if (!verdict.accept) {
        // Keep the newest held download, so the list taken after the wait is the one the source serves then.
        if (sha !== s.pending?.sha256) await store({ ['pending:' + id]: { value } });
        s.pending = { ...verdict.pending, sha256: sha }; s.note = 'held'; held = true;
      } else {
        await store({ ['list:' + id]: value }, ['pending:' + id]);
        Object.assign(s, { count: size(value), sha256: sha, acceptedAt: now, pending: null, note: null });
        changed.add(source.kind);
      }
    } catch (error) {
      // Malformed or empty is refused like a list that changed too much; a network failure is just unavailable.
      if (error?.refused) { s.note = 'refused'; held = true; }
      else { s.note = 'unavailable'; unavailable = true; }
    }
    state.sources[id] = s;
  }
  if (changed.has('phishing')) {
    filter ||= await filters();
    const lists = await Promise.all(['scamsniffer', 'metamask'].map(id => stored('list:' + id).catch(() => null)));
    // A source not downloaded yet is covered by the bundled snapshot, which already holds both lists.
    const fallback = lists.some(x => !x) ? await bundled('crypto-phishing.json') : [];
    const domains = mergeLists([...lists.map(x => x?.hosts || []), fallback], filter.index, filter.safe);
    const source = { version: 2, domains: domains.length, updatedAt: now, fetchedAt: now, sources: Object.fromEntries(Object.entries(state.sources).map(([id, s]) => [id, s.count ?? baseline[id]])) };
    await store({ current: { domains, source } });
    await installRules(domains);
    scamGuard.source = guardSource(source, now);
  }
  if (changed.has('extensions')) {
    const lists = await Promise.all(['chrome-mal-ids', 'malext'].map(id => stored('list:' + id).catch(() => null)));
    const fallback = lists.some(x => !x) ? await bundled('malicious-extensions.json') : [];
    await store({ extensions: { ids: [...new Set([...lists.flatMap(x => x?.ids || []), ...fallback])].sort(), at: now } });
    extensionData = undefined;
  }
  const latest = (await chrome.storage.local.get('scamGuard')).scamGuard;
  if (!latest?.enabled) return; // turned off while this ran
  await chrome.storage.local.set({ threatLists: state, scamGuard: { ...latest, source: scamGuard.source || latest.source, updateError: unavailable ? UNAVAILABLE : held ? HELD : null } });
}
export { refreshLists as refreshFeed };

if (typeof chrome !== 'undefined' && chrome.storage?.onChanged) chrome.storage.onChanged.addListener(changes => { if (changes.threatLists) extensionData = undefined; });
