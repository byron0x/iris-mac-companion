// Copyright © 2026 HANS Society Foundation. GPL-3.0-only.
// The review page: one scene that says where things stand, then the extensions and the other checks.
// Every name below comes from the browser or a list, so it is only ever set as text.
import { loadDatabase, checkLink, updateBadge } from './protection.mjs';
import { createService, WEB_ORIGIN, sharingActive } from './service.mjs';
import { fingerprint, ID, REVIEW_AGE } from './audit.mjs';
import { createAccess, currentAccess } from './account-access.mjs';
import { bundledSource } from './scam-guard.mjs';
const accountAccess = createAccess(chrome);
const service = createService(chrome);
const $ = selector => document.querySelector(selector);
const WORDS = ['No', 'One', 'Two', 'Three', 'Four', 'Five', 'Six', 'Seven', 'Eight', 'Nine'];
const count = n => WORDS[n] || n.toLocaleString('en-US');
const plural = (n, one, many) => n === 1 ? one : many;
const num = n => Number(n).toLocaleString('en-US');
const when = at => new Date(at).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
let generation = 0, changing = false, checkingHistory = false, latest = null, lit = false, wasScanning = false, scrolled = false;
let guardWant = null; // the protection switch while a change runs: shown as asked, not as stored

// ---- small builders -------------------------------------------------------------------------
function node(tag, text, className) {
  const el = document.createElement(tag);
  if (text !== undefined) el.textContent = text;
  if (className) el.className = className;
  return el;
}
const PATHS = {
  ext: ['M4 7h3a1.7 1.7 0 1 1 3.2 0H14v3.5a1.7 1.7 0 1 1 0 3.2V17H4z'],
  alert: ['M10 3.2 2.6 16.5h14.8z', 'M10 8.2v3.6', 'M10 14.1v.2'],
  check: ['m5 10.4 3.2 3.1L15 6.6'],
  off: ['M10 2.8v6.4', 'M6 5.2a6.2 6.2 0 1 0 8 0'],
  chevron: ['m5 8 5 5 5-5'],
};
function icon(name) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('class', 'i'); svg.setAttribute('viewBox', '0 0 20 20'); svg.setAttribute('aria-hidden', 'true');
  for (const d of PATHS[name]) { const p = document.createElementNS('http://www.w3.org/2000/svg', 'path'); p.setAttribute('d', d); svg.append(p); }
  return svg;
}
function button(text, className, fn) {
  const el = node('button', text, className);
  el.type = 'button';
  el.addEventListener('click', () => fn(el));
  return el;
}
function link(text, href, className) {
  const el = node('a', text, className);
  el.href = href; el.target = '_blank'; el.rel = 'noopener noreferrer';
  return el;
}
// One line at the top of the sheet: what just changed, with its undo, or what went wrong.
function message(text, { warn = false, undo = null } = {}) {
  $('#message').className = 'note' + (warn ? ' warn' : '');
  $('#message-text').textContent = text;
  $('#message-action').replaceChildren(...(undo ? [button('Undo', 'btn btn-line btn-sm', undo)] : []));
  $('#message').hidden = false;
}
const problem = text => message(text, { warn: true });
const fresh = id => latest?.extensions.find(x => x.id === id);

// ---- changes the person chooses -------------------------------------------------------------
function settings(id) {
  if (ID.test(id)) void chrome.tabs.create({ url: 'chrome://extensions/?id=' + id });
}
function change(item, enabled, el) {
  if (!item || changing || !ID.test(item.id) || item.id === chrome.runtime.id || (enabled ? !item.canRestore : !item.canDisable)) return;
  changing = true;
  if (el) el.disabled = true;
  // Called straight from this extension's own click; the browser may ask for its own confirmation.
  chrome.management.setEnabled(item.id, enabled)
    .then(async () => {
      const { changes = {} } = await chrome.storage.local.get('changes');
      if (enabled) delete changes[item.id];
      else changes[item.id] = { fingerprint: fingerprint(await chrome.management.get(item.id)), at: Date.now() };
      await chrome.storage.local.set({ changes });
      if (enabled) message(`${item.name} is back on.`);
      else message(danger(item) ? `${item.name} is turned off. Remove it next.` : `${item.name} is turned off. You can restore it under “Other extensions”.`, { undo: b => change(fresh(item.id), true, b) });
    })
    .catch(() => problem('The browser could not make that change. It may need confirmation or be managed by your organization. Use its extension settings to continue.'))
    .finally(() => { changing = false; void refresh(); });
}
function remove(item, el) {
  if (changing || !item.canRemove || !ID.test(item.id) || item.id === chrome.runtime.id) return;
  changing = true; el.disabled = true;
  // Chrome shows its own confirmation. Removing may erase the extension's settings; turning it off can be undone.
  chrome.management.uninstall(item.id, { showConfirmDialog: true })
    .then(() => message(`${item.name} was removed. Reinstall it from its trusted publisher if you need it again.`))
    .catch(() => message('The extension was not removed. You can turn it off instead.'))
    .finally(() => { changing = false; void refresh(); });
}
async function keep(item, reset = false) {
  try {
    const info = await chrome.management.get(item.id);
    if (!reset && (item.detailsLimited || item.threat === 'malicious' || item.threat === 'not-real' || fingerprint(info) !== fingerprint(item))) {
      problem('This extension changed. Review its latest access before keeping it.');
      await refresh(); return;
    }
    const { choices = {} } = await chrome.storage.local.get('choices');
    if (reset) delete choices[item.id];
    else choices[item.id] = { fingerprint: fingerprint(info), at: Date.now() };
    await chrome.storage.local.set({ choices });
    if (reset) message('This extension is back in your review.');
    else message(`IRIS will remember that you chose to keep ${item.name} for 30 days, unless its version or permissions change.`, { undo: () => keep(fresh(item.id) || item, true) });
    await refresh();
  } catch {
    problem('IRIS could not save that choice. Refresh your review and try again.');
  }
}

// ---- one extension --------------------------------------------------------------------------
const danger = item => item.threat === 'malicious' || item.threat === 'not-real';
function row(item) {
  const bad = danger(item), review = item.priority === 'review' && item.enabled && !bad;
  const box = node('article', undefined, 'ext' + (bad ? ' bad' : review ? ' warn' : ''));
  box.id = item.id;
  const mark = node('span', undefined, 'ico' + (bad ? ' bad' : review ? ' warn' : !item.enabled ? '' : item.threat === 'real' ? ' ok' : ''));
  mark.append(icon(bad ? 'alert' : !item.enabled ? 'off' : item.threat === 'real' ? 'check' : 'ext'));
  const name = node('div', undefined, 'ext-name');
  name.append(node('b', item.name));
  const first = item.reasons[0];
  name.append(node('small', first ? first.title + '.' : item.enabled ? 'No broad access highlighted.' : 'Turned off.'));
  const act = node('div', undefined, 'ext-act');
  if (item.threat === 'real') act.append(node('span', `Real ${item.wallet}`, 'tag ok'));
  if (item.reviewed) act.append(node('span', 'Trusted by you', 'tag quiet'));
  if (!item.enabled) act.append(node('span', 'Turned off', 'tag quiet'));
  if (item.canDisable) act.append(button('Turn off', 'btn btn-sm ' + (bad || review ? 'btn-solid' : 'btn-line'), b => change(item, false, b)));
  if (bad && item.canRemove) act.append(button('Remove extension…', 'btn btn-sm ' + (item.enabled ? 'btn-line' : 'btn-solid'), b => remove(item, b)));
  if (item.canRestore) act.append(button('Restore extension', 'btn btn-line btn-sm', b => change(item, true, b)));
  if (item.enabled && !item.reviewed && !item.detailsLimited && !bad && item.priority === 'review') act.append(button('I trust this extension', 'btn btn-line btn-sm', () => keep(item)));
  if (item.reviewed) act.append(button('Review again', 'btn btn-line btn-sm', () => keep(item, true)));
  box.append(mark, name, act);

  const more = node('details', undefined, 'ext-more');
  const summary = node('summary', 'Details'); summary.append(icon('chevron'));
  const why = node('div', undefined, 'ext-why');
  if (item.reasons.length) {
    const list = node('ul');
    for (const r of item.reasons) { const li = node('li'); li.append(node('b', r.title + '. '), document.createTextNode(r.description)); list.append(li); }
    why.append(list);
  } else why.append(node('p', 'No broad access was highlighted in this review. That does not make the extension safe.'));
  if (item.managed) why.append(node('p', 'Your organization or browser manages this extension. IRIS cannot turn it off.'));
  if (!item.enabled && !item.canRestore) why.append(node('p', 'Use browser settings to decide whether this extension should be on.'));
  if (item.detailsLimited) why.append(node('p', 'This extension has more permissions than fit in this summary. Check its browser settings for the full list.'));
  const facts = node('dl');
  for (const [k, v] of [['Version', item.version], ['Permissions', item.permissions.join(', ') || 'None reported'], ['Sites', item.hostPermissions.join(', ') || 'None reported']]) facts.append(node('dt', k), node('dd', v));
  why.append(facts);
  const tools = node('div', undefined, 'row');
  tools.append(button('Browser settings', 'link', () => settings(item.id)));
  if (!bad && item.canRemove) tools.append(button('Remove extension…', 'link', b => remove(item, b)));
  why.append(tools);
  if (!bad && item.canRemove) why.append(node('p', 'Removing may erase this extension’s settings. Turning it off lets you restore it.'));
  more.append(summary, why);
  box.append(more);
  return box;
}
function renderExtensions(report) {
  const todo = report.extensions.filter(x => x.priority === 'review');
  const other = report.extensions.filter(x => x.priority !== 'review');
  const on = report.extensions.filter(x => x.enabled).length;
  $('#summary').textContent = report.extensions.length
    ? `${todo.length} ${plural(todo.length, 'extension', 'extensions')} to review · ${on} enabled · ${report.extensions.length - on} turned off${report.partial ? ' · Partial list' : ''}`
    : 'Your extensions show up here after a scan.';
  const wasOpen = $('#findings .other')?.open;
  const focus = location.hash.slice(1);
  const list = document.createDocumentFragment();
  if (report.extensions.length && !todo.length) {
    const clear = node('p', undefined, 'ext-clear'); clear.append(icon('check'), node('span', 'No extension is waiting for a review.'));
    list.append(clear);
  }
  todo.forEach(x => list.append(row(x)));
  if (other.length) {
    const fold = node('details', undefined, 'other');
    fold.open = !!wasOpen || other.some(x => x.id === focus);
    const summary = node('summary', `Other extensions (${other.length})`); summary.append(icon('chevron'));
    fold.append(summary, ...other.map(row));
    list.append(fold);
  }
  $('#findings').replaceChildren(list);
  return todo;
}

// ---- the scene: what is true now, and the one next step -------------------------------------
function headline(report, todo) {
  const scan = report.security.scan, found = report.security.history?.matchCount || 0;
  const scanning = scan?.status === 'scanning' || checkingHistory;
  const top = todo[0];
  let words;
  if (scanning) words = ['Checking your browser.', 'Your results show up here when it’s done.'];
  else if (todo.length) words = [`${count(todo.length)} ${plural(todo.length, 'extension needs', 'extensions need')} you.`,
    top.threat === 'malicious' ? 'Start at the top. It is on a public list of malicious extensions.'
      : top.threat === 'not-real' ? `Start at the top. It is not the real ${top.wallet}.`
        : 'Turn off what you don’t use, or mark it as trusted.'];
  else if (found) words = [`${count(found)} recent ${plural(found, 'site is', 'sites are')} on a scam list.`, 'A visit alone does not prove harm. What to do is below.'];
  else if (scan && scan.status !== 'complete') words = ['Your scan has a gap.', scan.message || 'Some checks did not finish.'];
  else if (scan) words = ['Nothing left to review.', 'Your extensions and recent sites are checked. That covers what IRIS can see, not every risk.'];
  else words = ['Find what’s hiding in your browser.', 'One scan checks your extensions and the last 7 days of sites, on this computer.'];
  if ($('#headline').textContent !== words[0]) $('#headline').textContent = words[0];
  if ($('#lead').textContent !== words[1]) $('#lead').textContent = words[1];
  const main = $('#scan-browser');
  main.disabled = scanning;
  main.textContent = scanning ? 'Scanning your browser…' : scan ? 'Scan browser again' : 'Scan my browser';
  main.className = 'btn btn-big ' + (scan && !scanning ? 'btn-line' : 'btn-white');
  $('#scan').dataset.state = scanning ? 'scanning' : scan ? 'done' : 'ready';
  $('#scan-visor').hidden = !scanning;
  $('#scan-status').textContent = scan?.message || '';
  $('#scan-date').textContent = scan?.checkedAt && !scanning ? `Last scan: ${when(scan.checkedAt)}` : '';
  // The light sweeps while the scan runs, and beats once when it is done.
  if (scanning !== lit) { lit = scanning; if (scanning) window.IRISStage?.scan(Infinity); else window.IRISStage?.stopScan(); }
  if (wasScanning && !scanning) window.IRISStage?.pulse();
  wasScanning = scanning;
}

// ---- the other checks ---------------------------------------------------------------------
function renderHistory(value, scan) {
  const root = $('#history-result'); root.replaceChildren();
  // The main scan reads history too; this is only for a scan that could not, or ran out of entries.
  $('#history-clear').hidden = !(value || scan);
  $('#history-check').hidden = !(value ? value.partial : scan && scan.status !== 'scanning');
  if (!value || value.checkedAt < Date.now() - 7 * 86400000) {
    $('#history-status').textContent = scan?.historyStatus === 'permissionNeeded' ? 'Not checked. The browser did not allow history access.'
      : scan?.historyStatus === 'unavailable' ? 'Could not be checked this time.' : 'Checked as part of a scan.';
    return;
  }
  $('#history-status').textContent = `${num(value.checkedCount)} history ${plural(value.checkedCount, 'entry', 'entries')} checked · ${num(value.matchCount)} flagged ${plural(value.matchCount, 'site', 'sites')} · ${when(value.checkedAt)}`;
  if (value.partial) root.append(node('small', 'History limit reached. Some entries from the last 7 days were not checked.'));
  if (!value.matchCount) { root.append(node('small', 'No matches in the checked history. Private windows and other profiles are not included.')); return; }
  const box = node('div', undefined, 'history-found');
  box.append(node('p', 'A visit does not prove your wallet or device was compromised. If you entered a recovery phrase, signed something or downloaded a file there, start here.'));
  const hosts = node('ul');
  for (const item of value.matches.slice(0, 100)) hosts.append(node('li', item.host));
  box.append(hosts);
  if (value.matchCount > 100) box.append(node('p', 'Showing the first 100 flagged sites.'));
  const next = node('div', undefined, 'row');
  next.append(link('Review wallet approvals', WEB_ORIGIN + '/wallet', 'btn btn-solid btn-sm'), link('Check my Mac', WEB_ORIGIN + '/device#device-content', 'btn btn-line btn-sm'));
  box.append(next, node('p', 'Clearing browser history does not undo wallet signatures or remove downloaded files.'));
  root.append(box);
}
function renderProtection(report, paid) {
  const guard = report.security.scamGuard, sw = $('#scam-guard');
  if (guardWant === null) { sw.checked = guard?.enabled === true; sw.disabled = !paid && guard?.enabled !== true; }
  else sw.checked = guardWant;
  const source = guard?.source;
  $('#scam-guard-status').textContent = guardWant === true ? 'Turning on. This takes a few seconds.' : guardWant === false ? 'Turning off…'
    : guard?.enabled ? `On · ${source?.domains ? `${num(source.domains)} ${plural(source.domains, 'site', 'sites')}` : 'Known scam sites'} · ${source?.fetchedAt ? 'updated ' + when(source.fetchedAt) : 'packaged list'}${guard.updateError ? ' · ' + guard.updateError : ''}`
      : paid ? 'Off.' : 'Included with IRIS Pro.';
  const events = report.security.activity;
  $('#activity').hidden = !events.length;
  $('#activity-title').textContent = `Recent warnings (${events.length})`;
  $('#scam-activity').replaceChildren(...events.slice(-5).reverse().map(event => {
    const li = node('li'); li.append(node('b', event.host), node('span', `${event.kind === 'blocked' ? 'Blocked' : 'Found open'} · ${when(event.at)}`)); return li;
  }));
}
function renderWatch(on, paid) {
  $('#watch').checked = on;
  $('#watch').disabled = !paid && !on;
  $('#watch-status').textContent = on ? 'On. A count on the IRIS icon shows what needs you.' : paid ? 'Off.' : 'Included with IRIS Pro.';
}
function renderPlan(account, access) {
  $('#plan-status').textContent = !account ? 'Connect your IRIS account once to scan.' : !currentAccess(access) ? 'Checking your account plan…' : access.unlimited ? 'IRIS Pro · Unlimited scans + live browser protection' : access?.remaining === 0 ? 'IRIS Free · Monthly scan used. Saved cleanup stays available.' : 'IRIS Free · One browser scan per calendar month';
  const plan = $('#plan-link');
  plan.textContent = !account ? 'Connect account' : currentAccess(access) && access.unlimited ? 'Open IRIS' : 'Get Pro';
  plan.href = !account ? WEB_ORIGIN + '/device?companion=browser#browser-companion' : currentAccess(access) && access.unlimited ? WEB_ORIGIN + '/device' : WEB_ORIGIN + '/upgrade';
  plan.onclick = account ? null : event => { event.preventDefault(); $('#connect').click(); };
}
function renderConnection(connected) {
  $('#connect').textContent = connected ? 'Open IRIS dashboard' : 'Connect to IRIS';
  $('#disconnect').hidden = !connected;
  $('#connection-title').textContent = connected ? 'Connected to IRIS' : 'Show this in IRIS';
  $('#connection-copy').textContent = connected ? 'Your IRIS dashboard in this browser can see this review. Disconnect whenever you want.' : 'Your dashboard sees extension names, access and counts for 30 days.';
}

async function refresh() {
  const g = ++generation;
  try {
    const [report, state] = await Promise.all([service.report(), chrome.storage.local.get(['sharing', 'extensionWatch', 'historyReview', 'companionAccount', 'companionAccess'])]);
    if (g !== generation) return;
    latest = report;
    const connected = sharingActive(state.sharing);
    const access = state.companionAccess, paid = !!(currentAccess(access) && access.monitoring);
    renderPlan(state.companionAccount, access);
    const todo = renderExtensions(report);
    headline(report, todo);
    renderProtection(report, paid);
    renderWatch(state.extensionWatch === true, paid);
    renderHistory(state.historyReview, report.security.scan);
    renderConnection(connected);
    $('#mac-followup').hidden = !(todo.length || report.security.history?.matchCount || report.security.activity.length);
    void sourceLine(report.security.scamGuard);
    await updateBadge(chrome, report);
    const focus = location.hash.slice(1);
    if (ID.test(focus) && !scrolled) { scrolled = true; document.getElementById(focus)?.scrollIntoView({ block: 'start' }); }
  } catch {
    if (g === generation) problem('Your browser could not provide the extension list. Try refreshing; no extensions have been changed.');
  }
}

// The list line reads the small source file, never the half-million hosts.
let sourceText = '', bundle = null;
async function sourceLine(guard) {
  try {
    bundle ||= await bundledSource();
    const live = guard?.enabled && guard.source?.fetchedAt ? guard.source : null;
    const delay = bundle.phishing?.find(x => x.id === 'scamsniffer')?.delayDays ?? 7;
    const text = `Scam lists: ${num((live || bundle).domains)} known scam sites from ScamSniffer and MetaMask, ${live ? 'updated ' + when(live.fetchedAt) : 'packaged ' + new Date(bundle.updatedAt).toLocaleDateString()}. ScamSniffer’s public list runs ${delay} days behind. A listing covers the addresses below it; shared services such as Google Sites are never blocked as a whole.`;
    if (text !== sourceText) $('#phishing-source').textContent = sourceText = text;
  } catch { $('#phishing-source').textContent = 'The packaged scam list is unavailable.'; }
}

// ---- scan ---------------------------------------------------------------------------------
async function scanBrowser() {
  if (checkingHistory) return;
  checkingHistory = true; $('#history-check').disabled = true; $('#scan-browser').disabled = true;
  try {
    const { companionAccount } = await chrome.storage.local.get('companionAccount');
    if (!companionAccount) { $('#connect').click(); message('Connect your account in the dashboard, then start your scan here.'); return; }
    // Asked from this click, never from the website or the background worker.
    await chrome.permissions.request({ permissions: ['history'] });
    void refresh();
    const response = await chrome.runtime.sendMessage({ action: 'scanBrowser' });
    if (!response?.ok) throw Error(response?.error || 'Scan interrupted');
    $('#message').hidden = true;
  } catch (e) { problem(e.message || 'The browser scan could not finish. No browsing entries or extensions were changed.'); }
  finally { checkingHistory = false; $('#history-check').disabled = false; await refresh(); }
}
$('#scan-browser').addEventListener('click', scanBrowser);
$('#history-check').addEventListener('click', scanBrowser);
$('#history-clear').addEventListener('click', async () => {
  try {
    const response = await chrome.runtime.sendMessage({ action: 'clearBrowserScan' }); if (!response?.ok) throw Error();
    message('The saved scan and history permission were removed. Your browser history was not changed.');
    await refresh();
  } catch { problem('Could not remove the saved check. Please try again.'); }
});

// ---- link check: the same match as protection ------------------------------------------------
let list = null, dropList = 0;
function siteList() {
  clearTimeout(dropList);
  list ||= loadDatabase().catch(error => { list = null; throw error; });
  dropList = setTimeout(() => { list = null; }, 120000); // half a million hosts: let go when not in use
  return list;
}
$('#link-form').addEventListener('submit', async event => {
  event.preventDefault();
  const out = $('#link-result'); out.hidden = false; out.className = 'item-more link-result mute';
  out.textContent = 'Checking the local list…';
  try {
    const result = checkLink($('#link').value, (await siteList()).domains);
    out.className = 'item-more link-result' + (result.match ? ' bad' : !result.host ? '' : ' mute');
    out.textContent = !result.host ? 'Enter a valid http or https website link.'
      : result.match ? `${result.host} is on the known crypto-phishing list${result.listed !== result.host ? `, as part of ${result.listed}` : ''}. Do not connect your wallet or sign anything there.`
        : `${result.host}: no exact match in this snapshot. This does not establish that the site is safe.`;
  } catch { out.textContent = 'The local list could not load. The link has not been checked.'; }
});

// ---- switches -------------------------------------------------------------------------------
$('#scam-guard').addEventListener('change', async event => {
  const control = event.target, enabled = control.checked;
  control.disabled = true;
  try {
    if (enabled && !await chrome.permissions.request({ permissions: ['webNavigation'] })) { control.checked = false; problem('Navigation permission was not granted. Link and extension checks still work.'); return; }
    guardWant = enabled; $('#protection').toggleAttribute('data-busy', true); $('#scam-guard-status').textContent = enabled ? 'Turning on. This takes a few seconds.' : 'Turning off…';
    const result = await chrome.runtime.sendMessage({ action: 'setScamGuard', enabled });
    if (!result?.ok) throw Error(result?.error || 'Protection could not be changed.');
    message(enabled ? 'Known-scam protection is on. IRIS will show a warning and next steps for listed sites.' : 'Known-scam protection is off.');
  } catch (e) { problem(e.message); }
  finally { guardWant = null; $('#protection').removeAttribute('data-busy'); control.disabled = false; await refresh(); }
});
$('#watch').addEventListener('change', async event => {
  try { const result = await chrome.runtime.sendMessage({ action: 'setExtensionWatch', enabled: event.target.checked }); if (!result?.ok) throw Error(result?.error || 'Monitoring could not be changed.'); }
  catch (e) { problem(e.message); }
  finally { await refresh(); }
});
$('#activity-clear').addEventListener('click', async () => { await chrome.storage.local.remove('scamActivity'); await refresh(); });

// ---- connection -----------------------------------------------------------------------------
$('#connect').addEventListener('click', async () => {
  try {
    const { sharing } = await chrome.storage.local.get('sharing');
    if (!sharingActive(sharing)) await chrome.storage.local.set({ sharing: { origin: WEB_ORIGIN, expiresAt: Date.now() + REVIEW_AGE } });
    await chrome.tabs.create({ url: WEB_ORIGIN + '/device?companion=browser#browser-companion' });
    await refresh();
  } catch { problem('IRIS could not save the connection. Your local review remains available.'); }
});
$('#disconnect').addEventListener('click', async () => {
  try {
    await chrome.storage.local.remove('sharing');
    await accountAccess.disconnect();
    message('Disconnected from the IRIS website. Your local review remains available.');
    await refresh();
  } catch { problem('IRIS could not disconnect. Try again.'); }
});
$('#clear').addEventListener('click', async () => {
  try {
    await chrome.storage.local.remove('choices');
    message('Saved Keep choices were removed. Extensions turned off by IRIS can still be restored.');
    await refresh();
  } catch { problem('IRIS could not clear your saved choices. Try again.'); }
});
$('#refresh').addEventListener('click', refresh);

chrome.storage.onChanged.addListener(() => void refresh());
for (const event of [chrome.management.onInstalled, chrome.management.onUninstalled, chrome.management.onEnabled, chrome.management.onDisabled]) event.addListener(() => void refresh());
window.addEventListener('focus', () => void refresh());
if (location.hash === '#scan') $('#scan-browser').focus({ preventScroll: true });
// The light field is decoration. It starts once the first results are on screen: starting the graphics can take
// seconds on a busy computer, and the page must not wait for it. It then joins a scan that is already running.
void refresh().finally(() => {
  const stage = Object.assign(document.createElement('script'), { src: 'iris-stage.js' });
  stage.onload = () => { if (lit) window.IRISStage?.scan(Infinity); };
  document.head.append(stage);
});
