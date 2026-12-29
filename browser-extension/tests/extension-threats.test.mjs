import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { skeleton, walletIndex, extensionThreat, storeOf } from '../extension-threats.mjs';
import { buildReport } from '../audit.mjs';

const wallets = JSON.parse(readFileSync(new URL('../data/wallets.json', import.meta.url))).wallets;
const index = walletIndex(wallets);
const CWS = 'https://clients2.google.com/service/update2/crx';
const METAMASK = 'nkbihfbeogaeaoehlefnkodbefgpgknn';
const other = 'a'.repeat(32);
const info = (name, id = other, extra = {}) => ({ id, name, type: 'extension', version: '1', installType: 'normal', enabled: true, mayDisable: true, updateUrl: CWS, permissions: [], hostPermissions: [], ...extra });
const check = (name, id, extra) => extensionThreat(info(name, id, extra), new Set(), index);

test('every wallet id was read from its maker’s own site and is a valid id', () => {
  assert.ok(wallets.length >= 15);
  for (const w of wallets) {
    assert.match(w.source, /^https:\/\//, w.name);
    for (const id of [...w.chrome, ...(w.edge || [])]) assert.match(id, /^[a-p]{32}$/, w.name);
  }
});

test('a wallet name with another id is not the real one; the real id says so quietly', () => {
  assert.deepEqual(check('MetaMask', METAMASK), { kind: 'real', wallet: 'MetaMask' });
  assert.deepEqual(check('MetaMask'), { kind: 'not-real', wallet: 'MetaMask', publisher: 'MetaMask' });
  for (const name of ['Meta Mask Wallet', 'MetaMaskWallet', 'MеtaMask' /* Cyrillic е */, 'ΜetaΜask' /* Greek Μ */, 'M3taMask', 'Ｍｅｔａｍａｓｋ', 'Meta\u200bMask', 'Metamask Chrome'])
    assert.equal(check(name)?.kind, 'not-real', name);
  assert.equal(check('Rabbу' /* Cyrillic у */)?.wallet, 'Rabby');
  assert.equal(check('Base (Coinbase Wallet)')?.wallet, 'Coinbase Wallet');
  assert.equal(check('Phantom Evm Wallet')?.wallet, 'Phantom');
});

test('no verdict for other extensions, unknown wallets, or a store whose id we do not have', () => {
  for (const name of ['PhantomBuster', 'Trustpilot', 'Core Web Vitals', 'Rainbow Brackets', 'MetaMask Institutional', 'uBlock Origin', 'Ledger Live', 'Bitwarden Password Manager', 'Base', 'Trust', 'Core'])
    assert.equal(check(name), null, name);
  assert.equal(check('Core Wallet')?.wallet, 'Core', 'a common-word wallet needs a wallet word');
  // Rainbow and Talisman are ordinary words: an unrelated extension with that name is never accused.
  for (const name of ['Rainbow', 'Rainbow CSV', 'Rainbow Tabs', 'Talisman', 'Talisman - Red Hat', 'Lucky Talisman'])
    assert.equal(check(name), null, name);
  assert.equal(check('Rainbow Wallet')?.kind, 'not-real', 'with a wallet word the id is compared');
  assert.equal(check('Talisman Wallet')?.wallet, 'Talisman');
  assert.equal(check('Rainbow', 'opfgelmcmbiajamepnmloijbpoleiama')?.kind, 'real', 'the real Rainbow still says so');
  assert.equal(check('MetaMask', other, { installType: 'development', updateUrl: undefined })?.kind, 'not-real', 'a sideloaded copy is checked too');
  assert.equal(check('MetaMask', 'ejbalbakoplchlghecdalmeeeajnimhm', { updateUrl: 'https://edge.microsoft.com/extensionwebstorebase/v1/crx' }), null);
  assert.equal(check('OKX Wallet', 'b'.repeat(32), { updateUrl: 'https://edge.microsoft.com/extensionwebstorebase/v1/crx' })?.kind, 'not-real', 'OKX publishes an Edge id');
  assert.equal(storeOf({ updateUrl: CWS }), 'chrome');
  assert.equal(skeleton('WaIlet'), skeleton('Wallet'));
});

test('a known malicious id is the top finding, cannot be trusted away, and keeps Turn off and Remove', () => {
  const bad = 'c'.repeat(32), fake = 'd'.repeat(32), broad = 'e'.repeat(32);
  const infos = [info('Helpful Tool', broad, { permissions: ['clipboardRead'] }), info('MetaMask', fake), info('Free VPN', bad, { enabled: false }), info('MetaMask', METAMASK)];
  const choices = Object.fromEntries([bad, fake].map(id => [id, { fingerprint: 'x', at: 1 }]));
  const r = buildReport(infos, 'f'.repeat(32), choices, {}, 1800000000000, { malicious: new Set([bad]), wallets });
  assert.deepEqual(r.extensions.map(x => x.id), [bad, fake, broad, METAMASK]);
  const [m, f, , real] = r.extensions;
  assert.deepEqual(m.reasons[0], { title: 'Known malicious extension', description: 'Its id is on a public list of known malicious extensions.' });
  assert.equal(m.priority, 'review', 'even when turned off'); assert.equal(m.threat, 'malicious'); assert.equal(m.canRemove, true);
  assert.deepEqual(f.reasons[0], { title: 'Not the real MetaMask', description: 'This is not the id MetaMask publishes.' });
  assert.equal(f.reviewed, false); assert.equal(f.canDisable, true);
  assert.equal(real.threat, 'real'); assert.equal(real.wallet, 'MetaMask'); assert.equal(real.priority, 'information');
  assert.equal(buildReport(infos, 'f'.repeat(32), {}, {}, 1800000000000).extensions.every(x => x.threat === null), true, 'no data, no verdicts');
});

test('the bundled malicious list holds valid unique ids and none of the well-known extensions', () => {
  const ids = JSON.parse(readFileSync(new URL('../data/malicious-extensions.json', import.meta.url)));
  assert.ok(ids.length > 5000);
  assert.equal(new Set(ids).size, ids.length);
  assert.ok(ids.every(id => /^[a-p]{32}$/.test(id)));
  for (const id of [METAMASK, 'cjpalhdlnbpafiamejdnhcphjbkeiagm' /* uBlock Origin */, 'kbfnbcaeplbcioakkpcpgfkobkghlhen' /* Grammarly */, 'egjidjbpglichdcondbcbdnbeeppgdph' /* Trust Wallet */]) assert.ok(!ids.includes(id), id);
});
