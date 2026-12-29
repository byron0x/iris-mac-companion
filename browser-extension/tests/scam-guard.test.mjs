// The update path of scam protection, run against small stand-ins for Chrome, IndexedDB and the network, with
// the real bundled data. Every download is a fixture; nothing leaves this process.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

// ---- stand-ins ------------------------------------------------------------------------------
const later = fn => setTimeout(fn, 0);
function fakeIndexedDB() {
  const dbs = new Map();
  return {
    open(name, version) {
      const req = {};
      later(() => {
        let d = dbs.get(name); const upgrade = !d || d.version < version;
        if (!d) dbs.set(name, d = { version, stores: new Map() });
        req.result = {
          objectStoreNames: { contains: n => d.stores.has(n) },
          createObjectStore: n => d.stores.set(n, new Map()),
          close() {},
          transaction(storeName, mode = 'readonly') {
            const t = {}, store = d.stores.get(storeName); let pending = 0, done = false;
            const finish = () => later(() => { if (!pending && !done) { done = true; t.oncomplete?.(); } });
            const op = fn => { const r = {}; pending++; later(() => { try { r.result = fn(); r.onsuccess?.(); } catch (e) { r.error = e; r.onerror?.(); } pending--; finish(); }); return r; };
            const write = fn => () => { if (mode !== 'readwrite') throw Error('read-only transaction'); return fn(); };
            t.objectStore = () => ({ get: k => op(() => structuredClone(store.get(k))), put: (v, k) => op(write(() => { store.set(k, structuredClone(v)); })), delete: k => op(write(() => { store.delete(k); })), clear: () => op(write(() => { store.clear(); })) });
            finish();
            return t;
          },
        };
        if (upgrade) { d.version = version; req.onupgradeneeded?.(); }
        req.onsuccess?.();
      });
      return req;
    },
  };
}
const local = new Map();
let rules = [];
const served = new Map(); // url → body text, or an Error for a network failure
const fetched = [];
globalThis.indexedDB = fakeIndexedDB();
globalThis.chrome = {
  runtime: { id: 'x', getURL: p => 'bundle:' + p },
  storage: {
    local: {
      get: async keys => Object.fromEntries((Array.isArray(keys) ? keys : [keys]).filter(k => local.has(k)).map(k => [k, structuredClone(local.get(k))])),
      set: async obj => { for (const [k, v] of Object.entries(obj)) local.set(k, structuredClone(v)); },
      remove: async keys => { for (const k of [keys].flat()) local.delete(k); },
    },
    onChanged: { addListener() {} },
  },
  permissions: { contains: async () => true },
  alarms: { create: async () => {}, clear: async () => {} },
  declarativeNetRequest: {
    getDynamicRules: async () => structuredClone(rules),
    updateDynamicRules: async ({ removeRuleIds = [], addRules = [] }) => {
      const gone = new Set(removeRuleIds); const next = rules.filter(r => !gone.has(r.id));
      for (const r of addRules) { if (next.some(x => x.id === r.id)) throw Error('duplicate rule id ' + r.id); next.push(r); }
      if (next.length > 30000) throw Error('too many rules');
      rules = next;
    },
  },
};
globalThis.fetch = async url => {
  if (url.startsWith('bundle:')) return new Response(await readFile(new URL('../' + url.slice(7), import.meta.url)));
  fetched.push(url);
  const body = served.get(url);
  if (body === undefined || body instanceof Error) throw body || TypeError('Failed to fetch');
  return new Response(body);
};
const guard = await import('../scam-guard.mjs');
const { SOURCES, setGuard, refreshLists, migrate, blockedBy, UNAVAILABLE, HOUR } = guard;
const bundle = JSON.parse(await readFile(new URL('../data/crypto-phishing.json', import.meta.url)));
const installed = () => rules.reduce((n, r) => n + r.condition.requestDomains.length, 0);
const sources = () => local.get('threatLists').sources;
const DAY = 24 * HOUR;
const FRESH = 'fresh-fixture-scam.example';
for (const s of Object.values(SOURCES)) served.set(s.url, TypeError('offline'));

test('turning protection on installs the bundled list and the buckets a warning reads', async () => {
  await setGuard(true);
  assert.equal(installed(), bundle.length);
  assert.ok(rules.every(r => r.condition.requestDomains.length <= 1000 && r.condition.resourceTypes.join() === 'main_frame'));
  assert.equal(await blockedBy('login.' + bundle[7]), bundle[7]);
  assert.equal(await blockedBy('sites.google.com'), null);
  assert.equal(local.get('scamGuard').enabled, true);
});

test('an update within 10% is filtered like the build and replaces the rules', async () => {
  const t0 = Date.UTC(2027, 0, 5);
  // The source now names a new site, and wrongly lists whole hosting services.
  served.set(SOURCES.scamsniffer.url, JSON.stringify([...bundle.slice(0, 360000), FRESH, 'sites.google.com', 'r2.dev', 'storage.googleapis.com']));
  await refreshLists(t0);
  assert.equal(sources().scamsniffer.count, 360001);
  assert.equal(sources().scamsniffer.acceptedAt, t0);
  assert.equal(sources().metamask.note, 'unavailable');
  assert.equal(local.get('scamGuard').updateError, UNAVAILABLE);
  assert.equal(local.get('scamGuard').source.domains, bundle.length + 1, 'a source not downloaded yet stays covered by the bundle');
  assert.equal(installed(), bundle.length + 1);
  assert.equal(await blockedBy('app.' + FRESH), FRESH);
  for (const host of ['sites.google.com', 'x.sites.google.com', 'pub-1.r2.dev', 'storage.googleapis.com']) assert.equal(await blockedBy(host), null, host);

  // Each source keeps its own pace: nothing is fetched again within the hour.
  fetched.length = 0;
  await refreshLists(t0 + 30 * 60000);
  assert.deepEqual(fetched, []);
});

test('a list that shrinks by more than 10% is held, then taken once it has been stable for 3 days', async () => {
  const t1 = Date.UTC(2027, 0, 5) + 2 * HOUR;
  const half = JSON.stringify(bundle.slice(0, 180000));
  served.set(SOURCES.scamsniffer.url, half);
  await refreshLists(t1);
  assert.equal(sources().scamsniffer.note, 'held');
  assert.equal(sources().scamsniffer.pending.count, 180000);
  assert.equal(sources().scamsniffer.count, 360001, 'the last good list stays');
  assert.equal(await blockedBy(FRESH), FRESH);

  await refreshLists(t1 + 2 * DAY);
  assert.equal(sources().scamsniffer.note, 'held', 'not yet: 2 days');

  await refreshLists(t1 + 3 * DAY);
  assert.equal(sources().scamsniffer.note, null);
  assert.equal(sources().scamsniffer.count, 180000);
  assert.equal(await blockedBy(FRESH), null, 'the settled list no longer names it');
  assert.equal(installed(), bundle.length);
});

test('an empty or malformed download is refused and the last good list stays', async () => {
  const t2 = Date.UTC(2027, 0, 10);
  for (const [i, body] of ['not json', '[]', '{"blacklist":"x"}'].entries()) {
    served.set(SOURCES.scamsniffer.url, body);
    await refreshLists(t2 + i * 2 * HOUR);
    assert.equal(sources().scamsniffer.note, 'refused', body);
    assert.equal(sources().scamsniffer.count, 180000);
  }
  assert.equal(installed(), bundle.length);
});

test('MetaMask’s list and allowlist are read from its published shape', async () => {
  const t3 = Date.UTC(2027, 0, 12);
  const mm = JSON.parse(await readFile(new URL('../data/source.json', import.meta.url))).phishing.find(x => x.id === 'metamask').count;
  served.set(SOURCES.metamask.url, JSON.stringify({ version: 2, blacklist: [...bundle.slice(-mm + 1), 'mm-fixture-scam.example', 'pages.dev'], whitelist: ['mm-allowed.example'], fuzzylist: [], tolerance: 2 }));
  await refreshLists(t3);
  assert.equal(sources().metamask.count, mm);
  assert.equal(await blockedBy('mm-fixture-scam.example'), 'mm-fixture-scam.example');
  assert.equal(await blockedBy('pages.dev'), null);
});

test('after an update from 0.4.x, the old unfiltered rules and cached list are replaced', async () => {
  // 0.4.1 stored a ScamSniffer-only list with no shared-host filter, and installed it as rules.
  await new Promise((ok, no) => { const r = indexedDB.open('iris-threat-data', 2); r.onsuccess = () => { const t = r.result.transaction('feed', 'readwrite'); t.objectStore('feed').put({ domains: ['sites.google.com', 'old-scam.example'], source: { domains: 2, fetchedAt: 1 } }, 'current'); t.oncomplete = ok; t.onerror = no; }; });
  rules = [{ id: 1, priority: 1, action: { type: 'block' }, condition: { requestDomains: ['sites.google.com', 'old-scam.example'], resourceTypes: ['main_frame'] } }];
  local.delete('threatLists');
  await migrate();
  assert.equal(installed(), bundle.length);
  assert.ok(!rules.some(r => r.condition.requestDomains.includes('sites.google.com')));
  assert.equal(await blockedBy('sites.google.com'), null);
});

test('turning protection off removes every rule and the buckets', async () => {
  await setGuard(false);
  assert.equal(rules.length, 0);
  assert.equal(await blockedBy(bundle[7]), undefined, 'no buckets: a warning asks Chrome, which has nothing');
  assert.equal(local.get('scamGuard').enabled, false);
});
