/* IRIS Ultraviolet: presentation-only behaviour shared by every page.
 * - cursor spotlight on glass tiles (--mx / --my, one rAF per frame);
 * - (i) tooltips for [data-tip] triggers: hover (mouse), keyboard focus or tap; portalled and clamped to the viewport;
 * - status labels (CHECKING → COMPLETE) get a data-iris-state for colour and cross-fade through a blur when they change.
 * Nothing here changes data, routes or requests. Motion is skipped under prefers-reduced-motion. */
(() => {
  'use strict';
  if (window.IRISMotion) return;
  const reduced = matchMedia('(prefers-reduced-motion: reduce)');
  const GLOW = '#tools .tool-card, .iris-glow';
  const STATUS = '#network-badge, #signal-state, #map-status, #tools .tool-card > em, .card-kicker > span:last-child';

  /* Spotlight */
  let frame = 0;
  document.addEventListener('pointermove', event => {
    if (event.pointerType !== 'mouse') return;
    const tile = event.target instanceof Element ? event.target.closest(GLOW) : null;
    if (!tile) return;
    const { clientX, clientY } = event;
    cancelAnimationFrame(frame);
    frame = requestAnimationFrame(() => {
      const box = tile.getBoundingClientRect();
      tile.style.setProperty('--mx', `${clientX - box.left}px`);
      tile.style.setProperty('--my', `${clientY - box.top}px`);
    });
  }, { passive: true });

  /* Tooltips */
  const GAP = 8, EDGE = 12;
  let open = null; // { trigger, tip }
  let pointerType = '';
  let sequence = 0;
  function place(trigger, tip) {
    const b = trigger.getBoundingClientRect();
    const t = tip.getBoundingClientRect();
    const below = b.bottom + GAP + t.height + EDGE <= innerHeight || b.top - GAP - t.height < EDGE;
    const left = Math.min(Math.max(b.left + b.width / 2 - t.width / 2, EDGE), innerWidth - t.width - EDGE);
    tip.style.top = `${below ? b.bottom + GAP : b.top - GAP - t.height}px`;
    tip.style.left = `${left}px`;
    tip.dataset.below = String(below);
    tip.style.visibility = '';
  }
  function hide() {
    if (!open) return;
    open.trigger.removeAttribute('aria-describedby');
    open.trigger.setAttribute('aria-expanded', 'false');
    open.tip.remove();
    open = null;
  }
  function show(trigger) {
    if (open?.trigger === trigger) return;
    hide();
    const text = trigger.getAttribute('data-tip');
    if (!text) return;
    const tip = document.createElement('span');
    tip.className = 'iris-tooltip';
    tip.setAttribute('role', 'tooltip');
    tip.id = `iris-tip-${++sequence}`;
    tip.textContent = text;
    tip.style.visibility = 'hidden';
    tip.style.top = '0px';
    tip.style.left = '0px';
    document.body.append(tip);
    trigger.setAttribute('aria-describedby', tip.id);
    trigger.setAttribute('aria-expanded', 'true');
    open = { trigger, tip };
    requestAnimationFrame(() => open?.tip === tip && place(trigger, tip));
  }
  const tipTrigger = target => (target instanceof Element ? target.closest('[data-tip]') : null);
  document.addEventListener('pointerover', event => {
    if (event.pointerType !== 'mouse') return;
    const trigger = tipTrigger(event.target);
    if (trigger) show(trigger);
  });
  document.addEventListener('pointerout', event => {
    if (event.pointerType !== 'mouse' || !open) return;
    const next = event.relatedTarget instanceof Element ? event.relatedTarget.closest('[data-tip]') : null;
    if (tipTrigger(event.target) === open.trigger && next !== open.trigger) hide();
  });
  document.addEventListener('pointerdown', event => {
    pointerType = event.pointerType;
    if (open && !open.trigger.contains(event.target)) hide();
  }, true);
  document.addEventListener('click', event => {
    const trigger = tipTrigger(event.target);
    if (!trigger) return;
    // A tip trigger never submits or navigates; it only explains.
    event.preventDefault();
    event.stopPropagation();
    if (pointerType === 'mouse') show(trigger);
    else if (open?.trigger === trigger) hide();
    else show(trigger);
  }, true);
  document.addEventListener('focusin', event => {
    const trigger = tipTrigger(event.target);
    if (trigger && trigger.matches(':focus-visible')) show(trigger);
  });
  document.addEventListener('focusout', event => {
    if (open && tipTrigger(event.target) === open.trigger) hide();
  });
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && open) { event.stopPropagation(); hide(); }
  }, true);
  addEventListener('scroll', () => open && place(open.trigger, open.tip), true);
  addEventListener('resize', () => open && place(open.trigger, open.tip));

  /* Status labels */
  const normal = text => String(text || '').trim().toLowerCase().replace(/[^a-z]+/g, '-').replace(/^-|-$/g, '');
  function mark(element, animate) {
    const state = normal(element.textContent);
    if (element.dataset.irisState === state) return;
    element.dataset.irisState = state;
    if (!animate || reduced.matches) return;
    element.classList.remove('iris-swap');
    void element.offsetWidth; // restart the animation
    element.classList.add('iris-swap');
  }
  const watched = new WeakSet();
  const textObserver = new MutationObserver(records => {
    for (const record of records) {
      const element = record.target.nodeType === Node.ELEMENT_NODE ? record.target : record.target.parentElement;
      const status = element?.closest(STATUS);
      if (status) mark(status, true);
    }
  });
  function watch(root = document) {
    for (const element of root.querySelectorAll(STATUS)) {
      if (watched.has(element)) continue;
      watched.add(element);
      mark(element, false);
      textObserver.observe(element, { childList: true, characterData: true, subtree: true });
    }
  }
  let pending = 0;
  const tree = new MutationObserver(() => {
    if (pending) return;
    pending = requestAnimationFrame(() => { pending = 0; watch(); });
  });
  function start() {
    watch();
    tree.observe(document.body, { childList: true, subtree: true });
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start, { once: true });
  else start();

  window.IRISMotion = Object.freeze({ hideTip: hide });
})();
