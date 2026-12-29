#!/usr/bin/env python3
"""Create a store submission archive from an explicit runtime allowlist."""
from pathlib import Path
import hashlib,json,zipfile
root=Path(__file__).resolve().parent
manifest=json.loads((root/'manifest.json').read_text())
# Chrome assigns a publisher-controlled store identity on first upload. This key is for local testing.
manifest.pop('key',None)
out=root.parent/'dist';out.mkdir(exist_ok=True)
archive=out/f"IRIS-Browser-Companion-{manifest['version']}.zip"
files=['audit.mjs','service.mjs','worker.js','review.js','review.html','LICENSE','THIRD-PARTY-NOTICES.txt','protection.mjs','scam-guard.mjs','threat-data.mjs','extension-threats.mjs','warning.html','warning.js','browser-scan.mjs','account-access.mjs']
# The web app's design files, exact copies (tests/design-copies.test.mjs), and the extension's own sheet.
files += ['iris-light.css','iris-mode.js','iris-stage.js','iris-motion.js','companion.css','companion-start.js']
files += ['data/'+name for name in ['crypto-phishing.json','source.json','public-suffixes.json','safe-hosts.json','metamask-allowlist.json','malicious-extensions.json','wallets.json','SCAMSNIFFER-LICENSE','METAMASK-LICENSE','PUBLIC-SUFFIX-LIST-LICENSE']]
files += ['assets/'+p.name for p in sorted((root/'assets').iterdir()) if p.is_file()]
files += ['assets/fonts/'+p.name for p in sorted((root/'assets/fonts').iterdir()) if p.is_file()]
with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED) as z:
 z.writestr('manifest.json',json.dumps(manifest,indent=2,ensure_ascii=False)+'\n')
 for file in files:z.write(root/file,file)
digest=hashlib.sha256(archive.read_bytes()).hexdigest()
(Path(str(archive)+'.sha256')).write_text(digest+'  '+archive.name+'\n')
print(str(archive))
print('SHA-256: '+digest)
