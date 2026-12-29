# Third-party credits

IRIS Mac Companion is copyright © 2026 HANS Society Foundation and is released under GNU GPL version 3 only. See LICENSE. It is an independent project; inclusion does not imply endorsement.

## KnockKnock 4.1.0

Created by Patrick Wardle and Objective-See; maintained by the Objective-See Foundation. GNU GPL version 3. All original notices, branding, resources and signatures are retained in the original app downloaded directly from its official release. IRIS invokes its documented command-line interface with `-whosthere -skipVT` and translates its local JSON inventory into a guided review. No VirusTotal calls or uploads are requested.

- Project: https://objective-see.org/products/knockknock.html
- Source: https://github.com/objective-see/KnockKnock/tree/914f2c0c2d3f058f40b6d98ed303e8a1a6715eb3
- License: https://github.com/objective-see/KnockKnock/blob/914f2c0c2d3f058f40b6d98ed303e8a1a6715eb3/LICENSE
- Original release: https://github.com/objective-see/KnockKnock/releases/download/v4.1.0/KnockKnock_4.1.0.zip
- SHA-256: `98eae6cda5a7e122e6c7e68622617c00d6533a909f505f002c93dd90941a3f9e`
- Apple signing team: `VBG97UB4TA`

## ReiKey keyboard event-tap enumeration

Copyright © 2018 Objective-See / Patrick Wardle. GNU GPL version 3. IRIS adapts the enumeration and enabled-keyboard-tap filtering in ReiKey's `shared/EventTaps.m` into Swift. The adaptation adds bounded allocation, failure/partial coverage, verified Apple running-code attribution, grouping by application, encrypted reporting and guided macOS permission review. It does not bundle ReiKey's app, installer, login item, private notification observer, update checker or crash reporter. The complete adapted source is in `KeyboardScanner.swift` and `KeyboardReview.swift`; the full GPLv3 license accompanies IRIS.

- Project: https://objective-see.org/products/reikey.html
- Exact source: https://github.com/objective-see/ReiKey/blob/83ceb8fca9e08dbc4e92a43ddf6ecd39c36bb37f/shared/EventTaps.m
- License: https://github.com/objective-see/ReiKey/blob/83ceb8fca9e08dbc4e92a43ddf6ecd39c36bb37f/LICENSE.md
- Adaptation copyright © 2026 HANS Society Foundation. This feature is an on-demand CoreGraphics snapshot; it does not claim to detect all keyloggers or provide continuous ReiKey monitoring.

## ClamAV 1.5.5

Copyright Cisco Systems, Inc. and contributors. GNU GPL version 2, with the exceptions, component licenses and notices supplied by the upstream project. ClamAV remains a separate executable; IRIS does not link libclamav into its binary. The release build downloads and verifies the original universal macOS package, then unpacks it without running its installer. IRIS modifies only the Mach-O library search paths so the separate executables and libraries work inside the IRIS app, and signs those files with the IRIS release identity. This is a modified ClamAV distribution, with no changes to the scanner source code. The exact upstream corresponding source archive is supplied alongside every binary release; the complete path-adjustment and packaging scripts are in this repository. Upstream documentation and its component notices are retained in the bundled runtime.

- Project: https://www.clamav.net/
- Source and licenses: https://github.com/Cisco-Talos/clamav/tree/clamav-1.5.5
- Corresponding source archive: https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.5.5/clamav-1.5.5.tar.gz
- Original package: https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.5.5/clamav-1.5.5.macos.universal.pkg
- Package SHA-256: `b69eecbfc4eba394d7ee44b07abe9d0215801c14819465876b6e5c739205fb51`
- Source archive SHA-256: `90284644e5568732c15fc4f4312fd0f09ac14c14e5b29fba3909d4da4e281b1e`
- Apple signing team: `DE8Y96K9QP`

The app fetches ClamAV definitions with the upstream `freshclam` updater. A signature match can be a false positive. Neither these scanners nor IRIS guarantee a device is free of malware.

## Recovery-phrase word lists and test vectors

The recovery-phrase check compares words with the BIP-39 English word list and the SLIP-39 word list. Both lists are built into IRIS unchanged, and the check confirms their published SHA-256 at every use.

- BIP-39 English word list: https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt (BIP-39 is BSD-2-Clause licensed; the list is shared by the reference implementation, python-mnemonic, MIT License, Copyright (c) 2013 Pavol Rusnak)
- SLIP-39 word list: https://github.com/satoshilabs/slips/blob/master/slip-0039/wordlist.txt (SatoshiLabs; also in python-shamir-mnemonic, MIT License, Copyright (c) 2018 Andrew R. Kozlik, Pavol Rusnak, Ondřej Vejpustek)
- The test runner `IRISCoreChecks` uses the public test vectors from python-mnemonic (`vectors.json`) and python-shamir-mnemonic (`vectors.json`), MIT License. They are published examples, not anyone's wallet.

MIT License: Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions: The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

## Distribution policy

Publish the complete corresponding IRIS source for each binary release, including build and installation scripts and this file. Also upload `dist/clamav-1.5.5.tar.gz` alongside the binary in the same release, preserving its full upstream source/build instructions and licenses. If future releases modify or bundle an upstream scanner, first include that scanner's required notices and complete corresponding source for the exact distributed binary. Do not substitute attribution for the applicable license obligations. Do not include VirusTotal API credentials without an agreement permitting the intended IRIS use.

## Browser threat data — ScamSniffer

Browser companion 0.2 includes the GPLv3 ScamSniffer Web3 Scam Database, initially pinned to commit `1bc0b0354537dc7c3511f3d26ca03d2e7504b67e`. Attribution, source hash and the unmodified license are included in `browser-extension/data`. Optional protection refreshes domain data from the same project's fixed public GitHub feed; its seven-day delay is disclosed. IRIS does not claim endorsement or real-time coverage. Source: https://github.com/scamsniffer/scam-database

## Sparkle 2.9.6

IRIS uses the Sparkle project's MIT-licensed update framework. The official universal binary artifact is pinned in Package.swift to the SHA-256 published by Sparkle. Its complete copyright, license and bundled component notices are included in Resources/Licenses/Sparkle.txt and in the app. IRIS signs the embedded framework and its helpers with its Developer ID for hardened-runtime compatibility; Sparkle source code is unchanged.

- Project and documentation: https://sparkle-project.org/
- Exact source: https://github.com/sparkle-project/Sparkle/tree/2.9.6
- Binary artifact SHA-256: `8d5fb41d960b43f4a68aa14126bf62b098544ec8d191cdcc73eb14e63a8e7606`
- App updates and their feed require Ed25519 signatures. The private update key remains in the publisher's Keychain; only its public key ships with IRIS.

## Fonts: Funnel Display, Funnel Sans and IRIS Mono

The Mac app's screens use static builds of Funnel Display and Funnel Sans, Copyright 2024 The Funnel Project Authors, and IRIS Mono, a modified build of IBM Plex Mono, Copyright © 2017 IBM Corp. with Reserved Font Name "Plex". Because the Plex build is modified, it carries another name, as its licence asks. All three are under the SIL Open Font License, Version 1.1, and are bundled with the app, not sold on their own. The complete licences are in Resources/Licenses (OFL-Funnel-Display.txt, OFL-Funnel-Sans.txt, OFL-IBM-Plex-Mono.txt) and in the app.

- Funnel: https://github.com/Dicotype/Funnel
- IBM Plex: https://github.com/IBM/plex
