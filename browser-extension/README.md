# IRIS Browser Companion

Manifest V3 companion for Chrome, Brave and Edge. Version 0.4.0 is published at https://chromewebstore.google.com/detail/aeamoplfjgalmokafhkcapgpbofinmfg. Version 0.4.1 (the reward receipt described below) was submitted for review on September 7, 2026. Version 0.5.0 in this folder is a release candidate and has not been submitted.

## Browser security in one place

- **Extensions.** One scan lists installed extensions in order of danger. An id on a public list of known malicious extensions is the top finding ("Known malicious extension"). An extension that uses the name of a well-known wallet without the id its maker publishes is "Not the real MetaMask" (or that wallet's name); the real ones say so quietly. Wallets named with an ordinary word (Rainbow, Talisman, Core, Petra, Slush, Trust Wallet) are compared only when the extension's name also says wallet, crypto or similar, so an unrelated "Rainbow" is never accused. Neither can be marked as trusted; both offer Turn off and Remove. Other extensions are reviewed by access: keep the ones you know, turn off or remove the rest. Turning off and trusting can be undone. Keep choices expire after 30 days or a version/permission change. Access is not a malware verdict, and an extension on no list can still be harmful.
- **Recent sites.** The scan compares up to 5,000 history entries from seven days with the scam lists on this computer, only on a click. Only matched hostnames are saved locally, for seven days.
- **Block known scam sites (Pro).** Declarative rules block top-level navigation to listed hostnames and the names below them before the request leaves the browser, then show a warning page with Go back as the main action and next steps. Up to 100 already-open tabs are checked when protection is turned on; those warnings say the site was already open. There is no "continue anyway"; turning protection off is the way past a listing.
- **Watch for extension changes (Pro).** Browser events update a count on the toolbar icon even when the page is closed.
- **Check a link.** Free, local, and the same match as protection: the hostname or a name above it is listed. No match is never a verdict of safe.

## Lists and how they update

| Data | Source | Licence | Bundled file |
| --- | --- | --- | --- |
| Scam sites | ScamSniffer scam-database (7-day public delay) and MetaMask eth-phishing-detect | GPL-3.0; DBAD 1.2 | `data/crypto-phishing.json` (merged) |
| Never blocked | Public Suffix List (private section included), MetaMask's allowlist, `data/safe-hosts.json` | MPL-2.0; DBAD 1.2; own | `data/public-suffixes.json`, `data/metamask-allowlist.json` |
| Malicious extension ids | chrome-mal-ids (The Privacy Commons Institute) and malext.io's malicious_extension_sentry | CC BY 4.0 | `data/malicious-extensions.json` (merged) |
| Wallet ids | Each maker's own download page, linked per wallet | | `data/wallets.json` |

ScamSniffer's list names whole hosting services (Google Sites, Cloudflare R2, IPFS gateways), and a block rule covers every name below a host, so those entries would block every site on the service. A host that is a public suffix, on MetaMask's allowlist (or below an entry there) or on the short own list is therefore never blocked, at build time and again on every update. The own list holds shared platforms and a few real, active businesses that one source listed by mistake (velodrome.finance and coinw.com, which only ScamSniffer's delayed list names), each with its reason. A listing with a path is dropped, never cut back to its host. Listed tenants such as `something.r2.dev` stay blocked. `data/source.json` records each source's commit, SHA-256, counts and every host that was left out with the reason.

With protection on, the lists update from fixed raw.githubusercontent.com addresses: ScamSniffer hourly, MetaMask and the extension lists every 6 hours (MetaMask's file changes about a hundred times a day). Requests are simple GETs revalidated by the browser cache; an unchanged file is recognised by its hash. A download that is malformed, empty, or more than 10% smaller or larger than the last accepted one is held back and the last good list keeps protecting; a held list is taken once its size has stayed within 10% of itself for 3 days. Updates are data, never code. A new release drops downloads older than its own snapshot, and an update from 0.4 replaces the old unfiltered rules.

Rebuild the bundled data from the newest upstream commits (downloads about 30 MB, checks the sizes, writes `data/`). After a change to `data/safe-hosts.json` alone, `--pinned` rebuilds from the commits `data/source.json` records, so the diff shows only that change:

```sh
node browser-extension/tools/build-data.mjs [--pinned]
```

Then check that no real crypto service is blocked. The check reads DefiLlama's public protocol directory (about 3,900 sites with the value locked in each), lists every blocked site with its value and the source that lists it, and fails when a site with $1 million or more is blocked and not decided: a real service goes in `data/safe-hosts.json`, a decision to keep one blocked in `tools/real-sites-reviewed.json`. `tests/real-sites.test.mjs` also holds 371 popular sites that must never be blocked. Neither is part of the package.

```sh
node browser-extension/tools/check-real-sites.mjs
```

With about 474,000 hosts, Chrome holds the list as 474 dynamic rules (limit 30,000 rules). Reading the rules back takes seconds, so each install also stores the hosts in 256 hashed buckets in IndexedDB; the warning page reads two or three buckets. The buckets are cleared before the rules change and written after, so a warning never trusts a stale copy.

## Design

The pages use the IRIS web app's design: `iris-light.css`, `iris-mode.js`, `iris-stage.js`, `iris-motion.js`, the pictures and the fonts in `assets/` are exact copies from `byron0x/undercoveriris-app` at the commit recorded in `tests/design-copies.test.mjs`, which checks their SHA-256. Never edit them here; copy newer files from the web app and update the test. Extension styles live in `companion.css`. The pages start `iris-stage.js` from their own script once their words are on screen, since starting the graphics can take seconds on a busy computer. `companion-start.js` clears the light field's carried-over shape before `iris-stage.js` runs: that script draws a single dot when a page reloads in its own shape (reported to the web app). No inline script or style, no remote fonts or images; the page policy is unchanged.

## Permissions and data

Required: management (extension review and the changes you choose), storage (preferences, undo, consent and bounded reports), declarativeNetRequest (local blocking), alarms (plan check and list updates). Optional: history (on-demand recent review), webNavigation (warning page and the already-open tab check when protection is on). No page-content, clipboard, wallet-secret, native-messaging or host permissions. 0.5.0 adds no permission.

Normal navigation URLs are processed transiently by navigation events and are not saved. Scam warning activity keeps only hostname, time and blocked/already-open status, at most 100 records for 30 days. Recent-history results expire after seven days. Clear controls remove them at once. No browsing URL is sent to a list provider; GitHub sees ordinary request metadata.

An optional 30-day connection lets only top-level https://app.undercoveriris.io show the extension report in this browser profile, including the "Known malicious extension" and "Not the real …" findings. Recent-history sharing is aggregate counts and date only. The report is not uploaded to an IRIS server. Other origins, frames, incognito, extensions and web-requested changes are rejected.

## Build and verification

Use a fresh test profile and load this folder unpacked. Its public development key is separate from the published extension ID; the packager strips it.

```sh
node --test browser-extension/tests/*.test.mjs
python3 browser-extension/package.py
```

The web repository's `tests/browser-companion.e2e.cjs`, `browser-history.e2e.cjs` and `browser-guard.e2e.cjs` drive the real extension (`IRIS_BROWSER_SOURCE=<this folder>`). The guard test's last step serves a 1,001-host ScamSniffer list and expects it to replace the bundled one; 0.5.0 holds such a list back by design, so that step needs a list within 10% of the bundled count. Never use a developer's browsing history or visit live scam sites for tests.

Keep `store/release.json` at the actually published version until Google serves the new package. The install link and extension ID remain unchanged.

Version 0.4 requires one account connection for official scans. Free receives one manual browser scan per UTC calendar month; Pro receives unlimited scans and opt-in extension-change and known-scam monitoring. Cleanup remains available without Pro. Version 0.4.1 reports a minimal authenticated completion receipt after a completed scan so the account can claim its one-time UBAI scan bounty; no history, extension list, findings or file content is included.

Copyright © 2026 HANS Society Foundation. GPL-3.0-only. Third-party data, fonts and design files: `THIRD-PARTY-NOTICES.txt`. None of the list providers endorses IRIS. Support: support@joinhans.io.
