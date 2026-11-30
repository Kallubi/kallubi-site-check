#!/usr/bin/env python3
"""Default production mode: no GOOGLE_SAFE_BROWSING_KEY -> no Google line, no Google note, no Google sentence (EN/DE, desktop/mobile).
Usage: e2e-nogsb.py <base-without-key> [<base-with-key>]"""
import sys, os, json, urllib.request
from playwright.sync_api import sync_playwright
B = sys.argv[1] if len(sys.argv) > 1 else 'http://127.0.0.1:18811'
K = sys.argv[2] if len(sys.argv) > 2 else None
OUT = os.environ.get('SC_SHOTS', 'screenshots') + '/'
ok = True; n = 0
def rec(name, c, i=''):
    global ok, n; ok &= bool(c); n += 1; print(('PASS ' if c else 'FAIL ') + name + (' · ' + str(i)[:200] if i else ''), flush=True)
st = json.load(urllib.request.urlopen(B + '/api/status'))
rec('status: safe_browsing false', st.get('safe_browsing') is False, st)
with sync_playwright() as pw:
    br = pw.chromium.launch(headless=True, channel='chrome')
    for lang in ('de', 'en'):
        for mobile in (False, True):
            tag = lang + (' mobil' if mobile else '')
            c = br.new_context(viewport={'width': 390, 'height': 844} if mobile else {'width': 1440, 'height': 900}, device_scale_factor=2 if mobile else 1, is_mobile=mobile, has_touch=mobile)
            p = c.new_page(); errs = []; p.on('pageerror', lambda e: errs.append(str(e)))
            p.goto(B + '/?lang=' + lang, wait_until='networkidle')
            rec(f'{tag}: Google note hidden', p.locator('.sc-gsb-note').is_hidden())
            body = p.inner_text('body')
            rec(f'{tag}: no Safe Browsing text on page', 'Safe Browsing' not in body, [l for l in body.split('\n') if 'Safe Browsing' in l][:2])
            p.fill('#scUrl', 'wikipedia.org'); p.click('#scGo')
            p.wait_for_selector('#scResult:not(.hidden), #scErr:not(.hidden)', timeout=60000)
            rec(f'{tag}: report shown', not p.locator('#scResult').is_hidden())
            res = p.inner_text('#scResult')
            rec(f'{tag}: no Google Safe Browsing line in report', 'Safe Browsing' not in res)
            rec(f'{tag}: no JS errors', not errs, errs[:2])
            if lang == 'de':
                p.screenshot(path=OUT + f'17-ohne-google-{"mobil-" if mobile else ""}de.png', full_page=True)
            c.close()
    if K:
        c = br.new_context(); p = c.new_page(); p.goto(K + '/?lang=de', wait_until='networkidle'); p.wait_for_timeout(500)
        rec('with key: Google note visible (code path ready)', p.locator('.sc-gsb-note').is_visible()); rec('with key: feature text names Google Safe Browsing', 'Google Safe Browsing' in p.inner_text('[data-i=f1pG]')); c.close()
    br.close()
print(f'{n} checks, {"all passed" if ok else "FAILURES"}')
sys.exit(0 if ok else 1)
