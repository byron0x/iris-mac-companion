// Copyright © 2026 HANS Society Foundation. GPL-3.0-only.
// The page a blocked or already-open scam site is replaced with. The host is set as text only.
const $ = selector => document.querySelector(selector);
const tab = await chrome.tabs.getCurrent();
const key = 'warning:' + tab.id;
const value = (await chrome.storage.session.get(key))[key];
if (value && value.at > Date.now() - 86400000) {
  $('#heading').textContent = value.kind === 'blocked' ? 'IRIS stopped this page.' : 'This open site is on a scam list.';
  $('#host').textContent = value.host;
  $('#explanation').textContent = value.kind === 'blocked'
    ? 'It is on a list of known crypto scam sites, so it never loaded. If you did not use it before, you don’t need to do anything else.'
    : 'It was already open when protection checked it. Don’t enter anything or sign anything there.';
} else {
  $('#heading').textContent = 'No recent warning for this tab.';
  $('#explanation').textContent = 'Your recent warnings are in IRIS, under Block known scam sites.';
}
// The light field is decoration. It starts once the words are on screen: starting the graphics can take seconds
// on a busy computer, and the words must not wait for it.
document.head.append(Object.assign(document.createElement('script'), { src: 'iris-stage.js' }));
// Going back one step would only reach the listed address again, which is blocked again. So this goes back past
// it; with nothing before it, to a new tab.
$('#back').addEventListener('click', () => {
  const away = () => void chrome.tabs.update(tab.id, { url: 'chrome://newtab/' });
  if (history.length < 3) return away();
  const timer = setTimeout(away, 3000);
  addEventListener('pagehide', () => clearTimeout(timer), { once: true });
  history.go(-2);
});
$('#back').focus({ preventScroll: true, focusVisible: false }); // Enter goes back; the ring comes with the keyboard
