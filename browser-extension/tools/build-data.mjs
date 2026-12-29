#!/usr/bin/env node
// Copyright © 2026 HANS Society Foundation. GPL-3.0-only.
// Rebuilds the bundled threat data in ../data from the public sources, at their newest commits.
//   node browser-extension/tools/build-data.mjs
// After a change to data/safe-hosts.json alone, rebuild from the same source commits and Public Suffix List as
// data/source.json records, so the diff shows only the effect of that change:
//   node browser-extension/tools/build-data.mjs --pinned
// Everything downloaded is data: it is read as JSON or text and never run. Files land in a fresh temporary
// folder first; nothing in ../data changes unless every source downloads and passes the same checks the
// extension uses for live updates.
import { mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { domainToASCII } from 'node:url';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { blockable, suffixIndex, safeList, mergeLists, readScamSniffer, readMetaMask, readChromeMalIds, readMalExt } from '../threat-data.mjs';

const DATA = join(dirname(fileURLToPath(import.meta.url)), '..', 'data');
const SOURCES = {
  scamsniffer: { repo: 'scamsniffer/scam-database', branch: 'main', file: 'blacklist/domains.json' },
  metamask: { repo: 'MetaMask/eth-phishing-detect', branch: 'main', file: 'src/config.json' },
  'chrome-mal-ids': { repo: 'The-Privacy-Commons-Institute/chrome-mal-ids', branch: 'master', file: 'data/current-list.txt' },
  malext: { repo: 'toborrm9/malicious_extension_sentry', branch: 'main', file: 'Malicious-Extensions.csv' },
};
const PSL = 'https://publicsuffix.org/list/public_suffix_list.dat'; // the list asks to be pulled from here only

async function get(url, accept) {
  const response = await fetch(url, { headers: { 'User-Agent': 'iris-browser-companion-build', ...(accept ? { Accept: accept } : {}) } });
  if (!response.ok) throw Error(`${url}: HTTP ${response.status}`);
  return Buffer.from(await response.arrayBuffer());
}
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

async function download(folder) {
  const out = {};
  for (const [id, s] of Object.entries(SOURCES)) {
    const head = JSON.parse(await get(`https://api.github.com/repos/${s.repo}/commits/${s.branch}`, 'application/vnd.github+json'));
    const url = `https://raw.githubusercontent.com/${s.repo}/${head.sha}/${s.file}`;
    const bytes = await get(url);
    await writeFile(join(folder, id), bytes);
    out[id] = { bytes, commit: head.sha, committedAt: head.commit.committer.date, url };
  }
  const bytes = await get(PSL);
  out.psl = { bytes, url: PSL, fetchedAt: new Date().toISOString() };
  return out;
}

// The files data/source.json records, fetched at their commits and checked against their recorded SHA-256.
async function pinned() {
  const source = JSON.parse(await readFile(join(DATA, 'source.json'), 'utf8'));
  const out = {};
  for (const item of [...source.phishing, ...source.extensions]) {
    const bytes = await get(item.url);
    if (sha256(bytes) !== item.sha256) throw Error(`${item.id}: the file at the recorded commit does not match its recorded SHA-256`);
    out[item.id] = { bytes, commit: item.commit, committedAt: item.committedAt, url: item.url };
  }
  const psl = source.publicSuffixList;
  out.psl = { rules: JSON.parse(await readFile(join(DATA, 'public-suffixes.json'), 'utf8')), url: psl.url, fetchedAt: psl.fetchedAt, sha256: psl.sha256 };
  return out;
}

// Public Suffix List rules in punycode, ICANN and private sections both.
export function pslRules(text) {
  const rules = [];
  for (const line of text.split('\n')) {
    const rule = line.trim().split(/\s/)[0];
    if (!rule || rule.startsWith('//')) continue;
    const bang = rule.startsWith('!') ? '!' : '', star = rule.startsWith('*.') ? '*.' : '';
    const body = rule.slice(bang.length + star.length);
    const ascii = body.split('.').every(l => /^[a-z0-9_-]+$/.test(l)) ? body : domainToASCII(body);
    if (!ascii) throw Error('Public Suffix List rule could not be read: ' + rule);
    rules.push(bang + star + ascii);
  }
  if (rules.length < 5000) throw Error('Public Suffix List is unexpectedly short');
  return [...new Set(rules)].sort();
}

async function main() {
  const folder = await mkdtemp(join(tmpdir(), 'iris-threat-data-'));
  try {
    const raw = process.argv.includes('--pinned') ? await pinned() : await download(folder);
    const rules = raw.psl.rules || pslRules(raw.psl.bytes.toString('utf8'));
    const own = JSON.parse(await readFile(join(DATA, 'safe-hosts.json'), 'utf8')).hosts;
    const mm = readMetaMask(JSON.parse(raw.metamask.bytes));
    const index = suffixIndex(rules), safe = safeList(own, mm.allow);
    const ss = blockable(readScamSniffer(JSON.parse(raw.scamsniffer.bytes)).block, index, safe);
    const mb = blockable(mm.block, index, safe);
    const domains = mergeLists([ss.hosts, mb.hosts], index, safe);
    const malids = readChromeMalIds(raw['chrome-mal-ids'].bytes.toString('utf8'));
    const malext = readMalExt(raw.malext.bytes.toString('utf8'));
    const ids = [...new Set([...malids, ...malext])].sort();
    if (ss.hosts.length < 100000 || mb.hosts.length < 50000 || malids.length < 1000 || malext.length < 1000) throw Error('A source is unexpectedly small; nothing was written.');
    const meta = (id, extra) => ({ id, ...extra, url: raw[id].url, commit: raw[id].commit, committedAt: raw[id].committedAt, sha256: sha256(raw[id].bytes) });
    const dates = ['scamsniffer', 'metamask', 'chrome-mal-ids', 'malext'].map(id => Date.parse(raw[id].committedAt));
    const source = {
      version: 2,
      builtAt: new Date().toISOString(),
      updatedAt: Math.max(...dates.slice(0, 2)),
      domains: domains.length,
      scope: 'Listed hosts and every name below them. Public suffixes, shared platforms and allowlisted sites are never blocked. A snapshot: newer and unlisted scams will be missed.',
      phishing: [
        meta('scamsniffer', { name: 'ScamSniffer', home: 'https://github.com/scamsniffer/scam-database', licence: 'GPL-3.0', licenceFile: 'data/SCAMSNIFFER-LICENSE', delayDays: 7, count: ss.hosts.length, invalid: ss.invalid }),
        meta('metamask', { name: 'MetaMask eth-phishing-detect', home: 'https://github.com/MetaMask/eth-phishing-detect', licence: 'DBAD-1.2', licenceFile: 'data/METAMASK-LICENSE', delayDays: 0, count: mb.hosts.length, allow: mm.allow.length, invalid: mb.invalid }),
      ],
      extensions: [
        meta('chrome-mal-ids', { name: 'chrome-mal-ids, The Privacy Commons Institute', home: 'https://github.com/The-Privacy-Commons-Institute/chrome-mal-ids', licence: 'CC-BY-4.0', count: malids.length }),
        meta('malext', { name: 'malext.io (malicious_extension_sentry)', home: 'https://github.com/toborrm9/malicious_extension_sentry', licence: 'CC-BY-4.0', count: malext.length }),
      ],
      extensionIds: ids.length,
      publicSuffixList: { url: raw.psl.url, fetchedAt: raw.psl.fetchedAt, sha256: raw.psl.sha256 || sha256(raw.psl.bytes), rules: rules.length, licence: 'MPL-2.0', licenceFile: 'data/PUBLIC-SUFFIX-LIST-LICENSE' },
      neverBlocked: [...ss.dropped.map(x => ({ ...x, source: 'scamsniffer' })), ...mb.dropped.map(x => ({ ...x, source: 'metamask' }))],
    };
    await writeFile(join(DATA, 'crypto-phishing.json'), JSON.stringify(domains));
    await writeFile(join(DATA, 'public-suffixes.json'), JSON.stringify(rules));
    await writeFile(join(DATA, 'metamask-allowlist.json'), JSON.stringify([...new Set(mm.allow)].sort()));
    await writeFile(join(DATA, 'malicious-extensions.json'), JSON.stringify(ids));
    await writeFile(join(DATA, 'source.json'), JSON.stringify(source, null, 2) + '\n');
    console.log(JSON.stringify({ domains: domains.length, scamsniffer: ss.hosts.length, metamask: mb.hosts.length, neverBlocked: source.neverBlocked.length, extensionIds: ids.length, rules: rules.length }));
  } finally { await rm(folder, { recursive: true, force: true }); }
}
if (process.argv[1] === fileURLToPath(import.meta.url)) main().catch(error => { console.error(error.message); process.exitCode = 1; });
