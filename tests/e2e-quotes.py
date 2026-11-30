#!/usr/bin/env python3
"""Quotation marks follow the page language (EN “…”, DE „…“) and EN mode shows no German typography.
The API answer is intercepted with a synthetic report (tests/make-demo-report.mjs); nothing is fetched."""
import json, subprocess, sys, re
from pathlib import Path
from playwright.sync_api import sync_playwright
B = sys.argv[1] if len(sys.argv) > 1 else 'http://127.0.0.1:18810'
rep = json.loads(subprocess.check_output(['node', str(Path(__file__).parent / 'make-demo-report.mjs')]).decode())
# add a brand look-alike match so the quoted brand name is rendered too
for c in rep['categories']:
    for i in c['items']:
        if i['id'] == 'signs.lookalike': i['status'] = 'warn'; i['data']['matches'] = [{'kind': 'contains', 'brand': 'kallubi', 'official': 'kallubi-bsv-explorer.de'}]
REP = json.dumps(rep)
ok = True; n = 0
def rec(name, c, info=''):
    global ok, n; ok &= bool(c); n += 1; print(('PASS ' if c else 'FAIL ') + name + (' · ' + str(info)[:160] if info else ''), flush=True)
with sync_playwright() as pw:
    br = pw.chromium.launch(headless=True, channel='chrome')
    for lang in ('en', 'de'):
        p = br.new_page(); errs = []; p.on('pageerror', lambda e: errs.append(str(e)))
        p.route('**/api/check', lambda r: r.fulfill(status=200, content_type='application/json', body=REP))
        p.goto(B + '/?lang=' + lang, wait_until='networkidle'); p.fill('#scUrl', 'kallubi-wallet-restore.com'); p.click('#scGo')
        p.wait_for_selector('#scResult:not(.hidden)')
        title = p.inner_text('#scResult .sc-ptitle'); res = p.inner_text('#scResult')
        if lang == 'en':
            rec('EN: page title in “…”', title.startswith('\u201c') and title.endswith('\u201d'), title)
            rec('EN: brand name in “…”', '\u201ckallubi\u201d' in res)
            rec('EN: no German low quote „ in report', '\u201e' not in res)
            rec('EN: no umlauts/ß in report', not re.search('[äöüÄÖÜß]', res), re.findall('.{20}[äöüÄÖÜß].{20}', res)[:2])
        else:
            rec('DE: page title in „…“', title.startswith('\u201e') and title.endswith('\u201c'), title)
            rec('DE: brand name in „…“', '\u201ekallubi\u201c' in res)
        rec(lang + ': no JS errors', not errs, errs[:1])
        p.close()
    br.close()
print(f'{n} checks, {"all passed" if ok else "FAILURES"}'); sys.exit(0 if ok else 1)
