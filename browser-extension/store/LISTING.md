# IRIS Browser Companion 0.5.0 store update

The existing item aeamoplfjgalmokafhkcapgpbofinmfg has published version 0.4.0, and 0.4.1 was submitted for review on September 7, 2026. This document describes the 0.5.0 release candidate, not the currently distributed package.

## Name
IRIS Browser Companion

(0.4 was listed as “IRIS — Your browser guardian companion”.)

## Summary (128 characters at most)
Find known malicious and fake wallet extensions, review extension access, and block known crypto scam sites. Checks run locally.

## Description
IRIS checks your browser for malicious extensions, fake wallets and known crypto scam sites. It is made by HANS Society Foundation.

• Find known malicious extensions. Installed extensions are compared with two public lists of extension ids reported as malicious. A match is shown first, with Turn off and Remove.
• Spot fake wallets. An extension that uses the name of a well-known wallet but not the id its maker publishes is marked “Not the real MetaMask” (or that wallet’s name). Wallets IRIS has not verified get no verdict.
• Review extension access. Keep the tools you recognise, turn off the ones you no longer use, and undo the change if you need it back.
• Check recent sites. On request, IRIS compares up to 5,000 history entries from the last seven days with known crypto scam lists, on this computer.
• Check a link before you connect a wallet or sign.
• With Pro, block known crypto scam sites before they load, with a calm warning and next steps if you used the site before. Pro can also badge the toolbar icon when an extension is added or changed.
• Connect to your IRIS dashboard to see the browser review next to your Mac companion.

The scam site lists are ScamSniffer’s public database (published with a seven-day delay) and MetaMask’s phishing list. With protection on, ScamSniffer is checked hourly and the other lists every six hours. Hosting services that many people share, such as Google Sites, are never blocked as a whole, and real services that a list named by mistake stay open once found. The lists can miss new scams and can be wrong. No match is not a verdict of safe. A warning is not proof that a device or wallet was compromised, and revoking wallet approvals cannot reverse transfers or every signature.

IRIS does not read page contents, clipboard text, passwords or wallet secrets. History permission is optional and used only when you start that check. Matched sites from history stay on this computer and expire after seven days. Scam warnings keep the site’s name and time only; normal browsing is not saved. An optional 30-day connection shares extension reports, protection state and warning activity directly with app.undercoveriris.io in this browser, plus recent-history counts. No scan data is uploaded to an IRIS server. Disconnect at any time.

Connect a Google or wallet account to start scans. Free includes one browser scan per calendar month (UTC). IRIS Pro ($10 a month or $90 a year, bought on the IRIS website) includes unlimited scans, scam site blocking and extension-change alerts. Saved reviews, turn off, restore and remove, and link checks stay available on Free. Billing details are shown before checkout.

Account checks send only the linked credential and scan allowance request to IRIS, never browser history or extension lists. Monthly usage identifiers expire after 40 days. Connection credentials expire after 30 days or are removed on disconnect.

Open-source GPLv3 software. Scam lists by ScamSniffer (GPL-3.0) and MetaMask. Malicious extension ids from chrome-mal-ids by The Privacy Commons Institute and malext.io, CC BY 4.0. None of them endorses IRIS. Support: support@joinhans.io.
Privacy: https://app.undercoveriris.io/device-privacy
Source: https://github.com/byron0x/iris-mac-companion/tree/main/browser-extension

## Single purpose
Help users reduce browser security risks from malicious or fake extensions, extension access and known crypto-phishing sites, with understandable, locally performed checks and cleanup guidance.

## Permission justifications
No permission changed since 0.4.0.
- management: Read the name, id, version, permissions and install type of installed extensions. IRIS compares them with public lists of known malicious extensions and with the ids that well-known wallet makers publish, so the user can find malicious extensions and fake wallets. In the extension’s own page, the user can turn an extension off, turn it back on or remove it. With Pro, the toolbar icon can show how many extensions need attention. Websites cannot change other extensions.
- storage: Store the user’s choices to keep an extension for 30 days, undo records, preferences and the latest scan results. Scam warnings keep the site name, time and status for up to 30 days. Results of the optional history check expire after seven days. Also store dashboard sharing consent and a random account connection credential for up to 30 days, and a short-lived plan status that enforces scan allowances. No synchronized storage is used. Reports are not uploaded to an IRIS server.
- declarativeNetRequest: Block visits to listed crypto scam sites and their subdomains after the user turns on protection. The block happens on this computer, before the request reaches the site. Only block rules for top-level pages are installed. No request bodies or page contents are read. The ScamSniffer and MetaMask lists contain data only; all executable code is packaged.
- alarms: Refresh the plan status every three minutes, so Pro protection stops when the plan ends. While protection is on, an hourly alarm updates the public lists: ScamSniffer every hour, MetaMask and the two malicious extension lists every six hours. Plan checks send only a random connection id and credential to the IRIS API, never browsing history or extension lists.
- OPTIONAL webNavigation: This permission is optional and requested when the user turns on scam site protection. It lets IRIS see that a listed site was blocked and show its warning page, and check up to 100 open tabs when protection is turned on. Only the site name, time and status of a match are saved. Normal browsing is not saved.
- OPTIONAL history: This permission is optional and requested when the user starts a browser scan. IRIS compares up to 5,000 history entries from the past seven days with the known scam lists on this computer. There is no background collection. Full web addresses are not stored or uploaded. Matched site names stay on this computer and expire after seven days.

## Data and remote-code disclosures
Declare personally identifiable account identifiers, authentication credentials, and browsing-history/navigation handling and its limited local use plus explicit dashboard disclosure; do not claim the app never handles browsing data. Extension metadata is also disclosed. No advertising, sale, credit decisions or staff access. All executable code is packaged. The only downloads are four fixed public data files on raw.githubusercontent.com (two scam site lists, two malicious extension id lists). Each is size-bounded and validated, and a list that changes size by more than 10% is held back. No remote scripts, styles, fonts or expressions. GitHub receives ordinary request metadata only.

## Screenshots
Five 1280x800 screenshots in this folder, taken in a temporary Chromium profile with example extensions and a local test server: never real scam navigation, real extensions of a person, or personal browsing history. The “Quick Coupons Finder” extension in them is example data added to the local malicious list for the picture, and the scam site shown, airdrop-claim.example, is made up; it takes the place of one listed host, so the count shown is the real one.
1. `01-scan.png`: the start screen.
2. `02-results.png`: results with a known malicious extension and a fake MetaMask at the top.
3. `03-undo.png`: a fake wallet turned off, with Undo.
4. `04-protection.png`: recent sites, scam site blocking and the link check.
5. `05-warning.png`: the warning page for a blocked scam site.
