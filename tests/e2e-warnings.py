#!/usr/bin/env python3
"""Render a synthetic phishing report (tests/make-demo-report.mjs) through the real page; the API call is intercepted, nothing is fetched."""
import os
import json, subprocess, sys
from pathlib import Path
from playwright.sync_api import sync_playwright
B = sys.argv[1] if len(sys.argv) > 1 else 'http://127.0.0.1:18810'
OUT = Path(os.environ.get('SC_SHOTS', 'screenshots'))
rep = subprocess.check_output(['node', str(Path(__file__).parent / 'make-demo-report.mjs')]).decode()
ok = True
with sync_playwright() as pw:
    br = pw.chromium.launch(headless=True, channel='chrome')
    for mobile, lang in ((False, 'de'), (True, 'en')):
        c = br.new_context(viewport={'width': 390, 'height': 844} if mobile else {'width': 1440, 'height': 900}, device_scale_factor=2 if mobile else 1, is_mobile=mobile)
        p = c.new_page(); p.route('**/api/check', lambda r: r.fulfill(status=200, content_type='application/json', body=rep))
        p.goto(B + '/?lang=' + lang, wait_until='networkidle'); p.fill('#scUrl', 'kallubi-wallet-restore.com'); p.click('#scGo')
        p.wait_for_selector('#scResult:not(.hidden)'); p.wait_for_timeout(1200)
        p.screenshot(path=str(OUT / ('13a-warnzeichen-demo-desktop-de-ansicht.png' if not mobile else '14-warnzeichen-demo-mobil-en.png')))
        p.evaluate('window.scrollTo(0,0)'); p.wait_for_timeout(300)
        txt = p.inner_text('#scResult')
        want = ['Warnzeichen gefunden', 'nummerierte Wortfelder', 'jQuery 1.12.4', 'Erst vor 4 Tagen', 'mutmaßlich betrügerische Seite', 'Advisory provided by Google', 'www.antiphishing.org'] if lang == 'de' else ['Warning signs found', 'numbered word fields', 'jQuery 1.12.4', 'only 4 days ago', 'Deceptive site ahead', 'Advisory provided by Google', 'www.antiphishing.org']
        for w in want:
            good = w in txt; ok &= good; print(('PASS ' if good else 'FAIL ') + lang + ': ' + w)
        adv = p.get_attribute('.sc-gsb-adv a', 'href'); good = adv == 'https://developers.google.com/safe-browsing/v4/advisory' and p.get_attribute('.sc-gsb-adv a', 'rel') == 'noopener noreferrer'; ok &= good; print(('PASS ' if good else 'FAIL ') + lang + ': advisory link ' + str(adv))
        p.screenshot(path=str(OUT / ('13-warnzeichen-demo-desktop-de-ganz.png' if not mobile else '14b-warnzeichen-demo-mobil-en-ganz.png')), full_page=True)
        c.close()
    br.close()
sys.exit(0 if ok else 1)
