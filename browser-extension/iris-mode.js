/* Light or dark. Loaded in the head before the style sheets, so a page never flashes the wrong one.
 * IRIS starts light; the switch in the footer changes it and this browser remembers. Colors live in iris-light.css.
 * undercoveriris.io and app.undercoveriris.io share the choice: one cookie that holds "light" or "dark" and nothing else,
 * so the last press wins on both. The file is the same in both repositories. */
(() => {
  'use strict';
  const root = document.documentElement, KEY = 'iris-mode';
  const ours = /(^|\.)undercoveriris\.io$/.test(location.hostname);
  function choice() {
    try { const shared = ours && document.cookie.match(/(?:^|; )iris-mode=(dark|light)(?:;|$)/); if (shared) return shared[1]; } catch { /* cookies are off */ }
    try { const own = localStorage.getItem(KEY); return own === 'dark' || own === 'light' ? own : null; } catch { return null; }
  }
  const saved = () => choice() || 'light';
  // The cookie goes first: writing the storage wakes the other open tabs, and they read the cookie.
  function keep(mode) {
    try { if (ours) document.cookie = `${KEY}=${mode}; Domain=undercoveriris.io; Path=/; Max-Age=31536000; SameSite=Lax; Secure`; } catch { /* cookies are off */ }
    try { if (localStorage.getItem(KEY) !== mode) localStorage.setItem(KEY, mode); } catch { /* private window: the choice lasts for this page */ }
  }
  const switches = new Set();
  function apply(mode) {
    root.dataset.theme = mode;
    for (const button of switches) button.setAttribute('aria-checked', String(mode === 'dark'));
    const bar = document.querySelector('meta[name="theme-color"]');
    if (bar) bar.content = getComputedStyle(root).getPropertyValue('--chrome').trim() || bar.content;
  }
  function turn(button) {
    const mode = root.dataset.theme === 'dark' ? 'light' : 'dark';
    keep(mode);
    if (!document.startViewTransition || matchMedia('(prefers-reduced-motion: reduce)').matches) return apply(mode);
    // The new light spreads from the switch.
    const box = button.getBoundingClientRect(), x = box.left + box.width / 2, y = box.top + box.height / 2;
    const reach = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
    root.classList.add('mode-turn');
    const change = document.startViewTransition(() => apply(mode));
    change.ready.then(() => root.animate({ clipPath: [`circle(0 at ${x}px ${y}px)`, `circle(${reach}px at ${x}px ${y}px)`] }, { duration: 700, easing: 'cubic-bezier(.3,.6,.2,1)', pseudoElement: '::view-transition-new(root)' })).catch(() => {});
    change.finished.catch(() => {}).then(() => root.classList.remove('mode-turn'));
  }
  apply(saved());
  if (choice()) keep(choice()); // Some browsers drop such a cookie after a week without a visit, so each visit renews it.
  // Leaving again while one page still fades into the next: Chromium reports the skipped fade as an error, also on a
  // page with no script at all. Only that report is dropped.
  addEventListener('unhandledrejection', event => { if (event.reason?.name === 'AbortError' && event.reason.message === 'Transition was skipped') event.preventDefault(); });
  addEventListener('storage', event => { if (event.key === KEY || event.key === null) apply(saved()); });
  addEventListener('pageshow', event => { if (event.persisted) apply(saved()); });
  // Back in this tab after a change on the other site.
  document.addEventListener('visibilitychange', () => { if (!document.hidden && saved() !== root.dataset.theme && choice()) apply(saved()); });
  document.addEventListener('DOMContentLoaded', () => {
    for (const footer of document.querySelectorAll('.portal-footer')) {
      const button = Object.assign(document.createElement('button'), { type: 'button', className: 'mode-switch' });
      button.setAttribute('role', 'switch');
      button.setAttribute('aria-label', 'Dark mode');
      button.innerHTML = '<span aria-hidden="true"><svg class="i" viewBox="0 0 20 20"><circle cx="10" cy="10" r="3.4"/><path d="M10 2.4v1.8M10 15.8v1.8M2.4 10h1.8M15.8 10h1.8M4.6 4.6l1.3 1.3M14.1 14.1l1.3 1.3M4.6 15.4l1.3-1.3M14.1 5.9l1.3-1.3"/></svg><svg class="i" viewBox="0 0 20 20"><path d="M16.4 12.1A7 7 0 0 1 7.9 3.6a7 7 0 1 0 8.5 8.5Z"/></svg></span>';
      button.addEventListener('click', () => turn(button));
      switches.add(button);
      footer.append(button);
    }
    apply(root.dataset.theme);
  });
})();
