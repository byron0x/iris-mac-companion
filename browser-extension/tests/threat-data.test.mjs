import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { normalizeHost, suffixIndex, safeList, sharedReason, blockable, listedHost, judgeUpdate, mergeLists, readMetaMask, readScamSniffer, readChromeMalIds, readMalExt, shard, shardOf, coveringNames, SHARDS, DAY, SETTLE } from '../threat-data.mjs';
import { pslRules } from '../tools/build-data.mjs';

const data = name => JSON.parse(readFileSync(new URL('../data/' + name, import.meta.url)));
const index = suffixIndex(data('public-suffixes.json'));
const safe = safeList(data('safe-hosts.json').hosts, data('metamask-allowlist.json'));

test('hosting services and shared platforms are never blocked, their listed tenants are', () => {
  const listed = ['sites.google.com', 'storage.googleapis.com', 'r2.dev', 'cloudflare-ipfs.com', 'cf-ipfs.com', 's3-deprecated.us-east-1.amazonaws.com', 'github.io', 'pages.dev', 'google.com', 'godaddysites.com', 'metamask.io', 'evil.metamask.io', 'pub-1a2b.r2.dev', 'drainer.pages.dev', 'fake-wallet.godaddysites.com', 'claim.example', 'sites.google.com/view/claim', 'bad_host.example-sites.com'];
  const { hosts, dropped, invalid } = blockable(listed, index, safe);
  assert.deepEqual(hosts, ['bad_host.example-sites.com', 'claim.example', 'drainer.pages.dev', 'fake-wallet.godaddysites.com', 'pub-1a2b.r2.dev']);
  assert.equal(invalid, 1, 'a path-only listing is dropped, never cut back to its host');
  const why = Object.fromEntries(dropped.map(x => [x.host, x.reason]));
  for (const host of ['r2.dev', 'cloudflare-ipfs.com', 'cf-ipfs.com', 's3-deprecated.us-east-1.amazonaws.com', 'github.io', 'pages.dev']) assert.equal(why[host], 'public suffix', host);
  for (const host of ['sites.google.com', 'storage.googleapis.com', 'google.com', 'godaddysites.com']) assert.equal(why[host], 'safe list', host);
  assert.ok(why['metamask.io'], 'allowlisted by MetaMask'); assert.equal(why['evil.metamask.io'], 'allowlist', 'MetaMask’s allowlist covers names below it');
});

test('the bundled list obeys its own filter, has no duplicates and blocks none of the named platforms', () => {
  const list = data('crypto-phishing.json');
  assert.ok(list.length > 400000, 'merged list is about half a million hosts');
  assert.deepEqual(blockable(list, index, safe).hosts, list, 'filtered at build time, sorted, unique');
  const set = new Set(list);
  for (const host of ['sites.google.com', 'x.sites.google.com', 'storage.googleapis.com', 'r2.dev', 'pub-123.r2.dev', 'cloudflare-ipfs.com', 'cf-ipfs.com', 's3-deprecated.us-east-1.amazonaws.com', 'docs.google.com', 'github.com'])
    assert.equal(listedHost(host, set), null, host);
  const source = data('source.json');
  assert.equal(source.domains, list.length);
  assert.deepEqual(source.phishing.map(x => x.id), ['scamsniffer', 'metamask']);
  for (const x of [...source.phishing, ...source.extensions]) { assert.match(x.commit, /^[0-9a-f]{40}$/); assert.match(x.sha256, /^[0-9a-f]{64}$/); assert.ok(x.count > 1000); }
  assert.ok(source.neverBlocked.some(x => x.host === 'sites.google.com'));
});

test('matching is the same as Chrome’s block rules: the host or any name above it', () => {
  const set = new Set(['danger.example', 'bad_host.example-sites.com']);
  assert.equal(listedHost('danger.example', set), 'danger.example');
  assert.equal(listedHost('a.b.danger.example', set), 'danger.example');
  assert.equal(listedHost('notdanger.example', set), null);
  assert.equal(listedHost('bad_host.example-sites.com', set), 'bad_host.example-sites.com');
  assert.deepEqual(coveringNames('a.b.example.com'), ['a.b.example.com', 'b.example.com', 'example.com']);
  const buckets = shard([...set]);
  assert.equal(buckets.length, SHARDS);
  assert.ok(buckets[shardOf('danger.example')].includes('danger.example'));
});

test('hosts are read strictly', () => {
  assert.equal(normalizeHost('Danger.Example.'), 'danger.example');
  for (const bad of ['', 'localhost', 'a.b/c', 'a.b:443', 'http://a.b', '*.a.b', '1.2.3.4', 'a..b', '-a.b', 'a b.c', 'x'.repeat(250) + '.com', 7]) assert.equal(normalizeHost(bad), null, String(bad));
  assert.equal(normalizeHost('xn--bcher-kva.example'), 'xn--bcher-kva.example');
});

test('the Public Suffix List is read with wildcards, exceptions and Unicode rules', () => {
  const rules = pslRules('// c\ncom\n*.ck\n!www.ck\n公司.cn\n' + 'x.com\n'.repeat(5000));
  const i = suffixIndex(rules);
  assert.ok(rules.includes('xn--55qx5d.cn'));
  assert.equal(sharedReason('foo.ck', i, safeList()), 'public suffix');
  assert.equal(sharedReason('www.ck', i, safeList()), null);
  assert.equal(sharedReason('ck', i, safeList()), 'public suffix');
  assert.throws(() => pslRules('com\n'), /short/);
});

test('an update that is empty, or shrinks or grows by more than 10%, is held until it has been stable for 3 days', () => {
  const t = 1800000000000;
  assert.deepEqual(judgeUpdate(1000, 1090, null, t), { accept: true, pending: null, reason: null });
  assert.equal(judgeUpdate(1000, 0, null, t).accept, false);
  const first = judgeUpdate(1000, 500, null, t);
  assert.deepEqual(first, { accept: false, pending: { count: 500, since: t }, reason: 'held' });
  assert.equal(judgeUpdate(1000, 1200, null, t).accept, false, 'growth is held too');
  const later = judgeUpdate(1000, 520, first.pending, t + DAY);
  assert.deepEqual(later.pending, first.pending, 'a similar size keeps the waiting time');
  assert.equal(judgeUpdate(1000, 510, first.pending, t + SETTLE - 1).accept, false);
  assert.deepEqual(judgeUpdate(1000, 510, first.pending, t + SETTLE), { accept: true, pending: null, reason: 'settled' });
  assert.deepEqual(judgeUpdate(1000, 200, first.pending, t + SETTLE).pending, { count: 200, since: t + SETTLE }, 'a different size starts again');
  assert.equal(judgeUpdate(undefined, 5, null, t).accept, true, 'nothing to compare with');
});

test('sources are read by their published shapes and refused otherwise', () => {
  assert.deepEqual(readMetaMask({ version: 2, blacklist: ['a.b'], whitelist: ['c.d'] }), { block: ['a.b'], allow: ['c.d'] });
  assert.deepEqual(readMetaMask({ blocklist: ['a.b'], allowlist: ['c.d', 7] }), { block: ['a.b'], allow: ['c.d'] });
  assert.throws(() => readMetaMask({ blacklist: 'a' }));
  assert.throws(() => readScamSniffer({}));
  assert.deepEqual(readChromeMalIds('# header\n' + 'a'.repeat(32) + '  # Name [tag]\nnot-an-id\n'), ['a'.repeat(32)]);
  assert.deepEqual(readMalExt('b'.repeat(32) + ',N/A,' + 'c'.repeat(32) + '\n'), ['b'.repeat(32), 'c'.repeat(32)]);
  assert.deepEqual(mergeLists([['b.example', 'a.example'], ['a.example', 'sites.google.com']], index, safe), ['a.example', 'b.example']);
});
