#!/usr/bin/env node
// Copyright © 2026 HANS Society Foundation. GPL-3.0-only.
// Finds real crypto services that the bundled scam list would block. It reads DefiLlama's public protocol
// directory (each protocol's site and the value locked in it) and the two scam sources at the commits
// data/source.json records, then lists every blocked protocol site with its value and the source that lists it.
// It exits with an error when a site with $1 million or more is blocked and is not decided in
// tools/real-sites-reviewed.json. A tool for people, run after each data rebuild; never part of the extension.
//   node browser-extension/tools/check-real-sites.mjs [--protocols <a saved copy of the directory>] [--min <dollars>]
// Downloaded files are data: read as JSON and never run.
import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { listedHost, normalizeHost, readScamSniffer, readMetaMask } from '../threat-data.mjs';

const HERE = dirname(fileURLToPath(import.meta.url)), DATA = join(HERE, '..', 'data');
const DIRECTORY = 'https://api.llama.fi/protocols';
const json = async file => JSON.parse(await readFile(file, 'utf8'));
const arg = name => { const i = process.argv.indexOf(name); return i > 0 ? process.argv[i + 1] : undefined; };
const dollars = n => '$' + Math.round(n).toLocaleString('en-US');
const bare = host => host.replace(/^www\./, ''); // a decision about a site covers its www address too

async function get(url) {
  const response = await fetch(url, { headers: { 'User-Agent': 'iris-browser-companion-check' } });
  if (!response.ok) throw Error(`${url}: HTTP ${response.status}`);
  return Buffer.from(await response.arrayBuffer());
}

// Protocol sites, one row per address, with the summed value of every protocol that uses it. A site is checked
// with and without "www.", since people reach both.
export function protocolSites(protocols) {
  const sites = new Map();
  for (const p of Array.isArray(protocols) ? protocols : []) {
    let host;
    try { host = normalizeHost(new URL(p.url).hostname); } catch { continue; }
    if (!host) continue;
    const site = sites.get(host) || { host, value: 0, names: [] };
    site.value += Number.isFinite(p.tvl) ? p.tvl : 0;
    site.names.push(p.name);
    sites.set(host, site);
  }
  return [...sites.values()];
}

// Every protocol site the list blocks: the address that is blocked, the listing that blocks it, and its value.
export function blockedSites(sites, list) {
  const out = [];
  for (const site of sites) {
    const twin = site.host.startsWith('www.') ? site.host.slice(4) : 'www.' + site.host;
    const address = [site.host, twin].find(h => listedHost(h, list));
    if (address) out.push({ ...site, address, listing: listedHost(address, list) });
  }
  return out.sort((a, b) => b.value - a.value);
}

// Blocked sites at or above the threshold that nobody has decided on yet.
export function decisionFor(site, reviewed) {
  const names = new Set([site.host, site.address, site.listing].map(bare));
  return reviewed.find(r => names.has(bare(r.host)));
}
export function undecided(blocked, reviewed, min) {
  return blocked.filter(b => b.value >= min && !decisionFor(b, reviewed));
}

async function main() {
  const min = Number(arg('--min') ?? 1e6);
  const list = new Set(await json(join(DATA, 'crypto-phishing.json')));
  const source = await json(join(DATA, 'source.json'));
  const reviewed = (await json(join(HERE, 'real-sites-reviewed.json'))).sites;
  const protocols = arg('--protocols') ? await json(arg('--protocols')) : JSON.parse(await get(DIRECTORY));
  // Which source names each blocked site: the raw lists at the recorded commits, before IRIS filters them.
  const raw = {};
  for (const item of source.phishing) {
    const bytes = await get(item.url);
    if (createHash('sha256').update(bytes).digest('hex') !== item.sha256) throw Error(`${item.id}: the file at the recorded commit does not match data/source.json`);
    const value = JSON.parse(bytes);
    raw[item.name] = new Set(item.id === 'metamask' ? readMetaMask(value).block : readScamSniffer(value).block);
  }
  const sites = protocolSites(protocols);
  const blocked = blockedSites(sites, list);
  console.log(`${sites.length} protocol sites checked against ${list.size.toLocaleString('en-US')} listed hosts; ${blocked.length} blocked.`);
  for (const b of blocked) {
    const by = Object.entries(raw).filter(([, set]) => listedHost(b.address, set)).map(([name]) => name).join(' + ') || 'unknown source';
    const decision = decisionFor(b, reviewed);
    console.log([b.address.padEnd(34), dollars(b.value).padStart(16), b.names.slice(0, 2).join(', '),
      b.listing !== b.address ? `(via ${b.listing})` : '', `listed by ${by}`, decision ? `reviewed: ${decision.decision}` : ''].filter(Boolean).join('  '));
  }
  for (const r of reviewed) if (!blocked.some(b => decisionFor(b, [r]))) console.log(`note: ${r.host} is in the reviewed list but no longer blocked.`);
  const open = undecided(blocked, reviewed, min);
  if (open.length) {
    console.error(`\n${open.length} blocked site(s) with ${dollars(min)} or more are not decided: ${open.map(b => b.address).join(', ')}.`);
    console.error('Add a real service to data/safe-hosts.json with its reason and rebuild (tools/build-data.mjs --pinned), or record the decision to keep it blocked in tools/real-sites-reviewed.json.');
    process.exitCode = 1;
  }
}
if (process.argv[1] === fileURLToPath(import.meta.url)) main().catch(error => { console.error(error.message); process.exitCode = 1; });
