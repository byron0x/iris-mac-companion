import { recentActivity, extensionThreatData } from './scam-guard.mjs';
import { currentScan } from './browser-scan.mjs';
import { createAccess, currentAccess } from './account-access.mjs';
// Copyright © 2026 HANS Society Foundation. GPL-3.0-only.
import { buildReport, ID, REVIEW_AGE } from "./audit.mjs";
export const WEB_ORIGIN = "https://app.undercoveriris.io";
export function trustedWeb(sender) {
  try {
    return (
      !sender.id &&
      sender.frameId === 0 &&
      !sender.tab?.incognito &&
      new URL(sender.url).origin === WEB_ORIGIN &&
      (!sender.origin || sender.origin === WEB_ORIGIN)
    );
  } catch {
    return false;
  }
}
export function sharingActive(value, now = Date.now()) {
  return (
    value?.origin === WEB_ORIGIN &&
    Number.isSafeInteger(value.expiresAt) &&
    value.expiresAt > now &&
    value.expiresAt <= now + REVIEW_AGE
  );
}
export function createService(browser, now = Date.now, loadThreats = extensionThreatData) {
  const access=createAccess(browser,fetch,now);
  let lastOpened = 0;
  async function report() {
    const [infos, state, threats] = await Promise.all([
      browser.management.getAll(),
      browser.storage.local.get(["choices", "changes", "extensionWatch", "historyReview", "scamGuard", "scamActivity", "browserScan", "scanExtensionIds", "companionAccess"]),
      loadThreats().catch(() => null),
    ]);
    const result = buildReport(
      currentAccess(state.companionAccess,now()) && state.companionAccess.monitoring && state.extensionWatch ? infos : infos.filter(x=>(state.scanExtensionIds || []).includes(x.id)),
      browser.runtime.id,
      state.choices,
      state.changes,
      now(),
      threats,
    );
    let history = state.historyReview;
    if (history && (!Number.isSafeInteger(history.checkedAt) || history.checkedAt <= now() - 7 * 86400000 || history.checkedAt > now())) {
      await browser.storage.local.remove('historyReview'); history = null;
    }
    const activity = recentActivity(state.scamActivity, now());
    if (Array.isArray(state.scamActivity) && activity.length !== state.scamActivity.length) await browser.storage.local.set({scamActivity:activity});
    result.security = { scamGuard: state.scamGuard || {enabled:false}, activity, extensionWatch: state.extensionWatch === true, history: history && history.checkedAt > now() - 7 * 86400000 ? { checkedAt: history.checkedAt, checkedCount: history.checkedCount, matchCount: history.matchCount, partial: history.partial } : null };
    result.security.scan = currentScan(state.browserScan, now());
    result.security.access=currentAccess(state.companionAccess,now())?state.companionAccess:null;
    return result;
  }
  async function external(message, sender) {
    if (
      !trustedWeb(sender) ||
      !message ||
      message.version !== 1 ||
      Object.keys(message).some(
        (x) => !["version", "action", "focusId", "section", "ticket"].includes(x),
      )
    )
      throw Error("This connection is not allowed.");
    if (
      !["status", "report", "openReview", "disconnect", "linkAccount"].includes(message.action)
    )
      throw Error("Unsupported browser request.");
    const state = await browser.storage.local.get("sharing");
    if (message.action === "status")
      return { version: 1, connected: sharingActive(state.sharing, now()), accountRef:(await browser.storage.local.get('companionAccount')).companionAccount?.accountRef || null, capabilities:['browserScan','reviewSections','accountScans'] };
    if(message.action==='linkAccount') {
      if(!sharingActive(state.sharing,now()))throw Error('Allow the dashboard connection in your companion first.');
      await access.claim(message.ticket);
      const latest=await browser.storage.local.get('sharing');
      if(!sharingActive(latest.sharing,now())||latest.sharing.expiresAt!==state.sharing.expiresAt){await access.disconnect();throw Error('Dashboard sharing changed. Connect again when ready.');}
      return {version:1,connected:true,accountConnected:true};
    }
    if (message.action === "disconnect") {
      await browser.storage.local.remove("sharing");
      await access.disconnect();
      return { version: 1, connected: false };
    }
    if (message.action === "openReview") {
      if (message.section !== undefined && !['scan','connect','protection'].includes(message.section)) throw Error('Invalid section.');
      if (message.focusId !== undefined && !ID.test(message.focusId))
        throw Error("Invalid extension selection.");
      if (now() - lastOpened < 2000)
        throw Error("The IRIS extension review is already opening.");
      lastOpened = now();
      await browser.tabs.create({
        url:
          browser.runtime.getURL("review.html") +
          (message.focusId ? "#" + message.focusId : message.section ? '#' + message.section : ''),
      });
      return { version: 1, opened: true };
    }
    if (!sharingActive(state.sharing, now()))
      return { version: 1, connected: false };
    const value = await report();
    // Revalidate after the asynchronous audit so revocation cannot race disclosure.
    const current = await browser.storage.local.get("sharing");
    if (!sharingActive(current.sharing, now()))
      return { version: 1, connected: false };
    return { version: 1, connected: true, report: value };
  }
  return { report, external };
}
