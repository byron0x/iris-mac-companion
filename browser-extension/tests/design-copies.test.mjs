import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

// Exact copies of the IRIS web app's design files (byron0x/undercoveriris-app, public/…). Never edit them here:
// copy the newer files from the web app, then update the commit and the hashes below together.
const ORIGIN = { repository: 'byron0x/undercoveriris-app', commit: '2b6ef55a914d3a143cdecc6bdf0113ef2eaa39a3' };
const COPIES = {
  'iris-light.css': '9b06666309c95a93aadc51b8f1b9c6e18b01c8df9a78e5edac0d21eebbc5999f',
  'iris-mode.js': '3f617cd39e75cbf0cc0696deffa38206644dc56b6e21a908312007b48ef01faa',
  'iris-stage.js': '17438cad100681966bff50b71614c5208736a5e908727662fd747db54c62af04',
  'iris-motion.js': '7838a924032c66e4fa907c2e98c3e0850f8306eaf2c4816b925ac151b63a85a1',
  'assets/hans-icon.svg': '4f1eaebfba99e53abf96707c00128bb72ab07c1a013bb55cc8cd95590dac0bba',
  'assets/iris-avatar.jpg': '08002777d7b860b2ca55bd1132c5c9068e2b21b143d31483517dc5735ca7d65d',
  'assets/iris-light-portrait.jpg': 'c7ddb4cc82d8a491f8701507bc16661ad01e6caec60acb5132b25bfcac581cc4',
  'assets/iris-light-land.png': '65cb074ce88990f5639dddd688d6e7cc4b71bf8155033c02fae615b92d7a5767',
  'assets/fonts/funnel-display-v3-latin.woff2': '96468ae7727580c804f679aa5d29c75389e605fb2e41ae6a067ad86e5e9a86a9',
  'assets/fonts/funnel-display-v3-latin-ext.woff2': '20bc54b005a2bc3c074c7554090cc7f06495355d1babbcb014d9892d683912f0',
  'assets/fonts/funnel-sans-v3-latin.woff2': 'db04420f79a43edcd72f8222ffc13411933e52d50b08020bd045197a62516092',
  'assets/fonts/funnel-sans-v3-latin-ext.woff2': '5dbcb1758ad3c8c1bf080ea76de59da846b8024e4b4678e4607ce38b660c4c05',
  'assets/fonts/ibm-plex-mono-v23-400-latin.woff2': '52de70091213c9eab340e2a7ac59e7b6b2b94e089bf69ef38479b22cfde4274c',
  'assets/fonts/ibm-plex-mono-v23-400-latin-ext.woff2': 'e2318e4993a9cd4a2aad0eb1798c41d8bddec6ee7850f627e44653c15712a2b6',
  'assets/fonts/ibm-plex-mono-v23-500-latin.woff2': 'f17f51948d10b67d907393ccbac551912f2c2bd2c5af19be3aabe2f456f8fe54',
  'assets/fonts/ibm-plex-mono-v23-500-latin-ext.woff2': 'ded8ac6ac2369f6cdc3b8f55b172e02bfcd3ab6b92744e40b477e2a978db03c2',
  'assets/fonts/OFL-funnel-display.txt': 'a32303f6ea3542927121212a9e4f3fe3548741e6d448d9dc6f29e97cf50102e6',
  'assets/fonts/OFL-funnel-sans.txt': 'a32303f6ea3542927121212a9e4f3fe3548741e6d448d9dc6f29e97cf50102e6',
  'assets/fonts/OFL-ibm-plex-mono.txt': 'd741e57d5f865e294df801f96b7b5161a88b211df65887e4358d271c9fc5fb4f',
};
const read = name => readFileSync(new URL('../' + name, import.meta.url));

test(`design files are unchanged copies from ${ORIGIN.repository} at ${ORIGIN.commit.slice(0, 7)}`, () => {
  for (const [name, sha] of Object.entries(COPIES)) assert.equal(createHash('sha256').update(read(name)).digest('hex'), sha, name);
});

test('the pages load only packaged files: no inline script or style, nothing remote', () => {
  for (const page of ['review.html', 'warning.html']) {
    const html = read(page).toString();
    for (const [, src] of html.matchAll(/<script\b([^>]*)>/g)) assert.match(src, /\ssrc="[a-z-]+\.m?js"/, page + ': every script is a packaged file');
    assert.doesNotMatch(html, /<script\b[^>]*>[^<]+<\/script>/, page + ': no inline script');
    assert.doesNotMatch(html, /\sstyle=|<style|\son[a-z]+=/i, page + ': no inline style or handler');
    for (const [, url] of html.matchAll(/\s(?:src|href)="([^"]+)"/g)) {
      if (/^https:\/\//.test(url)) continue; // links the person can follow, never loaded by the page
      assert.doesNotMatch(url, /^(\/\/|http:|data:|javascript:)/, page + ': ' + url);
      assert.ok(!/^[a-z]+:/.test(url) || /^mailto:/.test(url), page + ': ' + url);
      const file = url.split('#')[0];
      if (file && !/^mailto:/.test(url)) assert.ok(read(file).length > 0, page + ' names a missing file: ' + file);
    }
    for (const [, tag] of html.matchAll(/<(?:link|img|script)\b([^>]*)>/g)) assert.doesNotMatch(tag, /(?:src|href)="https?:/, page + ': nothing remote is loaded');
  }
  const own = read('companion.css').toString();
  assert.doesNotMatch(own, /url\((?!assets\/)/, 'fonts and pictures come from assets/');
  assert.doesNotMatch(own, /@import/);
});

test('the words come first: each page starts the light field from its own script, after its first render', () => {
  for (const [page, script] of [['review.html', 'review.js'], ['warning.html', 'warning.js']]) {
    assert.doesNotMatch(read(page).toString(), /iris-stage\.js/, page + ' does not load the light field before its words');
    assert.match(read(script).toString(), /src: 'iris-stage\.js'/, script + ' starts it');
  }
});

test('0.5.0 keeps the 0.4.1 permissions, page policy and web connection', () => {
  const m = JSON.parse(read('manifest.json'));
  assert.equal(m.version, '0.5.0');
  assert.deepEqual(m.permissions, ['management', 'storage', 'declarativeNetRequest', 'alarms']);
  assert.deepEqual(m.optional_permissions, ['history', 'webNavigation']);
  assert.equal(m.host_permissions, undefined);
  assert.deepEqual(m.externally_connectable, { matches: ['https://app.undercoveriris.io/*'] });
  assert.equal(m.content_security_policy.extension_pages, "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self' https://raw.githubusercontent.com https://app.undercoveriris.io; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'");
  assert.ok(m.description.length <= 132);
  assert.doesNotMatch(m.name + m.description, /\u2014/);
});

test('every list source the extension downloads is one the page policy allows', async () => {
  const { SOURCES } = await import('../scam-guard.mjs');
  for (const s of Object.values(SOURCES)) assert.match(s.url, /^https:\/\/raw\.githubusercontent\.com\//);
});
