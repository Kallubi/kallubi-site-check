#!/usr/bin/env python3
"""CERT Polska item in the browser. Needs: certpl-mock.py on :18860 and a dev server with
--var CERTPL_TEST_URL:http://127.0.0.1:18860/list.txt (default :18812, example.com is 'listed' there)."""
import sys, os
from playwright.sync_api import sync_playwright
B = sys.argv[1] if len(sys.argv) > 1 else 'http://127.0.0.1:18812'
OUT = os.environ.get('SC_SHOTS', 'screenshots') + '/'
ok = True; n = 0
def rec(name, c, i=''):
    global ok, n; ok &= bool(c); n += 1; print(('PASS ' if c else 'FAIL ') + name + (' · ' + str(i)[:200] if i else ''), flush=True)
def item_text(p):
    return p.evaluate("""(()=>{const el=[...document.querySelectorAll('#scResult .sc-it')].find(x=>/CERT Polska/.test(x.querySelector('h4,b,strong,.sc-it-t')?.textContent||x.textContent));return el?el.innerText:''})()""")
with sync_playwright() as pw:
    br = pw.chromium.launch(headless=True, channel='chrome')
    for lang, mobile in (('de', False), ('en', False), ('de', True), ('en', True)):
        tag = lang + (' mobil' if mobile else '')
        c = br.new_context(viewport={'width': 390, 'height': 844} if mobile else {'width': 1280, 'height': 900}, device_scale_factor=2 if mobile else 1, is_mobile=mobile, has_touch=mobile)
        p = c.new_page(); errs = []; p.on('pageerror', lambda e: errs.append(str(e)))
        csp = []; p.on('console', lambda m: csp.append(m.text) if 'Content Security Policy' in m.text else None)
        p.goto(B + '/?lang=' + lang, wait_until='networkidle')
        rec(f'{tag}: feature text names CERT Polska', 'CERT Polska' in p.inner_text('[data-i=f1p]'))
        p.fill('#scUrl', 'www.example.com'); p.click('#scGo')
        p.wait_for_selector('#scResult:not(.hidden), #scErr:not(.hidden)', timeout=60000)
        rec(f'{tag}: report shown', not p.locator('#scResult').is_hidden())
        res = p.inner_text('#scResult')
        rec(f'{tag}: verdict is a warning', ('Warnzeichen gefunden' in res or 'Warnung' in res) if lang == 'de' else ('warning sign' in res.lower() or 'Warning' in res), res[:80])
        want = 'Gemeldet bei CERT Polska' if lang == 'de' else 'Reported to CERT Polska'
        rec(f'{tag}: cautious wording "{want}"', want in res)
        rec(f'{tag}: parent entry explained', ('gilt auch für' in res) if lang == 'de' else ('also covers' in res))
        rec(f'{tag}: report, not proof', ('kein Beweis' in res) if lang == 'de' else ('not proof' in res))
        links = p.evaluate("[...document.querySelectorAll('#scResult a')].filter(a=>a.href.startsWith('https://cert.pl/')).map(a=>[a.href,a.rel,a.target])")
        rec(f'{tag}: source link to cert.pl (noopener, new tab)', links and all('noopener' in l[1] and l[2] == '_blank' for l in links), links[:1])
        rec(f'{tag}: no horizontal overflow', not p.evaluate('document.documentElement.scrollWidth > innerWidth'))
        rec(f'{tag}: no JS errors / CSP violations', not errs and not csp, (errs + csp)[:2])
        p.locator('#scResult').evaluate("el=>{const x=[...el.querySelectorAll('*')].find(e=>/CERT Polska/.test(e.textContent)&&e.children.length<8&&e.getBoundingClientRect().height<400); if(x) x.scrollIntoView({block:'center'})}")
        p.wait_for_timeout(300)
        p.screenshot(path=OUT + f'60-certpl-treffer-{lang}{"-mobil" if mobile else ""}.png')
        c.close()
    br.close()
print(f'{n} checks, {"all passed" if ok else "FAILURES"}')
sys.exit(0 if ok else 1)
