#!/usr/bin/env python3
"""Kallubi Site Check e2e (local wrangler dev only). Desktop 1440 + mobile 390, EN/DE, CSP, results, errors."""
import os
import json, sys, time
from pathlib import Path
from playwright.sync_api import sync_playwright

B = sys.argv[1] if len(sys.argv) > 1 else 'http://127.0.0.1:18810'
OUT = Path(sys.argv[2] if len(sys.argv) > 2 else os.environ.get('SC_SHOTS', 'screenshots')); OUT.mkdir(parents=True, exist_ok=True)
INIT = "window.__csp=[];document.addEventListener('securitypolicyviolation',function(e){window.__csp.push(e.violatedDirective+' '+(e.blockedURI||'inline'))});"
res, bad = [], []
def rec(name, ok, info=''):
    res.append({'test': name, 'ok': bool(ok), 'info': str(info)[:300]}); print(('PASS ' if ok else 'FAIL ') + name + (' · ' + str(info)[:200] if info else ''), flush=True)
    if not ok: bad.append(name)

def page(br, mobile=False):
    c = br.new_context(viewport={'width': 390, 'height': 844} if mobile else {'width': 1440, 'height': 900}, device_scale_factor=2 if mobile else 1, is_mobile=mobile, has_touch=mobile, locale='en-US')
    p = c.new_page(); p.add_init_script(INIT); errs = []
    p.on('console', lambda m: errs.append(m.text) if m.type == 'error' else None); p.on('pageerror', lambda e: errs.append(str(e)))
    return c, p, errs

def check(p, url, wait=40000):
    p.fill('#scUrl', url); p.click('#scGo')
    p.wait_for_function("() => !document.getElementById('scResult').classList.contains('hidden') || !document.getElementById('scErr').classList.contains('hidden')", timeout=wait)

with sync_playwright() as pw:
    br = pw.chromium.launch(headless=True, channel='chrome')
    # 1 desktop EN landing
    c, p, errs = page(br); r = p.goto(B + '/?lang=en', wait_until='networkidle')
    h = r.headers
    rec('html CSP header with nonce', "nonce-" in h.get('content-security-policy', '') and "frame-ancestors 'none'" in h.get('content-security-policy', ''), h.get('content-security-policy'))
    rec('HSTS + nosniff + XFO', h.get('strict-transport-security') and h.get('x-content-type-options') == 'nosniff' and h.get('x-frame-options') == 'DENY')
    rec('logo is the official K mark', p.locator('.sc-logo').get_attribute('src') == '/media/kallubi-mark.svg' and p.eval_on_selector('.sc-logo', 'e => e.naturalWidth > 0'))
    rec('EN hero text', 'before you trust it' in p.inner_text('h1'))
    p.screenshot(path=str(OUT / '01-start-desktop-en.png'), full_page=True)
    # 2 language switch
    p.click('.sc-lang-btn[data-lang=de]'); rec('DE switch', 'bevor du ihr vertraust' in p.inner_text('h1') and p.evaluate('document.documentElement.lang') == 'de')
    rec('DE nav links carry lang=de', 'lang=de' in p.get_attribute('.sc-nav a[href*="live"]', 'href'))
    p.screenshot(path=str(OUT / '02-start-desktop-de.png'), full_page=False)
    # 3 empty + invalid input
    p.click('#scGo'); rec('empty input error (DE)', 'Bitte gib eine Website-Adresse ein' in p.inner_text('#scErr'))
    check(p, '127.0.0.1'); rec('IP rejected (DE)', 'keine IP-Adresse' in p.inner_text('#scErr'))
    check(p, 'localtest.me'); rec('private DNS rejected (DE)', 'privates oder internes Netz' in p.inner_text('#scErr'))
    p.screenshot(path=str(OUT / '03-fehler-private-adresse-de.png'), full_page=False)
    # 4 real check: kallubi explorer (DE)
    t0 = time.time(); check(p, 'kallubi-bsv-explorer.de'); dt = time.time() - t0
    ok = not p.locator('#scResult').is_hidden()
    rec('kallubi-bsv-explorer.de report shown', ok, f'{dt:.1f}s')
    if ok:
        rec('verdict "Keine Warnzeichen gefunden"', 'Keine Warnzeichen gefunden' in p.inner_text('.sc-verdict'))
        rec('official brand recognised', 'offizielle Adresse von Kallubi' in p.inner_text('#scResult'))
        rec('grade A', p.inner_text('.sc-grade-l').strip() == 'A', p.inner_text('.sc-grade-l'))
        rec('grade ring painted via CSSOM (no inline style blocked)', p.eval_on_selector('.sc-grade', "e => getComputedStyle(e).getPropertyValue('--p').trim()") not in ('', '0'))
        rec('7 categories', p.locator('.sc-cat').count() == 7, p.locator('.sc-cat').count())
        p.wait_for_timeout(1000); p.screenshot(path=str(OUT / '04a-ergebnis-kallubi-explorer-de-ansicht.png')); p.evaluate('window.scrollTo(0,0)'); p.wait_for_timeout(200)
        p.screenshot(path=str(OUT / '04-ergebnis-kallubi-explorer-de.png'), full_page=True)
        p.locator('.sc-it-x summary').first.click()
        p.click('.sc-lang-btn[data-lang=en]'); rec('report re-renders in EN', 'No warning signs found' in p.inner_text('.sc-verdict'))
        p.evaluate('window.scrollTo(0,0)'); p.wait_for_timeout(200); p.screenshot(path=str(OUT / '05-ergebnis-kallubi-explorer-en.png'), full_page=True)
    # 5 site with many findings
    check(p, 'wikipedia.org'); rec('wikipedia.org report', not p.locator('#scResult').is_hidden(), p.inner_text('.sc-grade-l') if not p.locator('#scResult').is_hidden() else p.inner_text('#scErr'))
    p.wait_for_timeout(900); p.screenshot(path=str(OUT / '06-ergebnis-wikipedia-en.png'))
    check(p, 'bsvblockchain.org'); rec('redirect to other domain shown', 'bsvblockchain.com' in p.inner_text('#scResult'))
    p.wait_for_timeout(900); p.screenshot(path=str(OUT / '07-ergebnis-bsvblockchain-umleitung-en.png'), full_page=False)
    csp = p.evaluate('window.__csp'); rec('no CSP violations (desktop)', not csp, csp)
    rec('no console errors (desktop)', not [e for e in errs if 'favicon' not in e and 'status of 4' not in e], errs[:3])
    c.close()
    # 6 mobile DE
    c, p, errs = page(br, mobile=True); p.goto(B + '/?lang=de', wait_until='networkidle')
    p.screenshot(path=str(OUT / '08-start-mobil-de.png'), full_page=False)
    rec('mobile: no horizontal scroll', p.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1'), p.evaluate('[document.documentElement.scrollWidth, window.innerWidth]'))
    check(p, 'kallubi-bsv-explorer.de')
    rec('mobile: report shown', not p.locator('#scResult').is_hidden())
    rec('mobile: no horizontal scroll with report', p.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1'), p.evaluate('[document.documentElement.scrollWidth, window.innerWidth]'))
    p.wait_for_timeout(1000); p.screenshot(path=str(OUT / '09-ergebnis-mobil-de.png'), full_page=False)
    p.evaluate('window.scrollTo(0,0)'); p.wait_for_timeout(200); p.screenshot(path=str(OUT / '10-ergebnis-mobil-de-ganz.png'), full_page=True)
    rec('mobile: tap targets >= 34px (lang/chips/button)', p.evaluate("[...document.querySelectorAll('.sc-lang-btn,.sc-chip,#scGo')].every(e=>e.getBoundingClientRect().height>=34)"))
    csp = p.evaluate('window.__csp'); rec('no CSP violations (mobile)', not csp, csp)
    c.close()
    # 7 loading state screenshot
    c, p, errs = page(br); p.goto(B + '/?lang=de', wait_until='networkidle'); p.fill('#scUrl', 'heise.de'); p.click('#scGo'); p.wait_for_timeout(600)
    p.screenshot(path=str(OUT / '11-laden-de.png'), full_page=False); p.wait_for_selector('#scResult:not(.hidden), #scErr:not(.hidden)', timeout=40000); c.close()
    br.close()
(OUT.parent / 'e2e-results.json').write_text(json.dumps(res, indent=1, ensure_ascii=False))
print(f"\n{len(res) - len(bad)}/{len(res)} passed"); sys.exit(1 if bad else 0)
