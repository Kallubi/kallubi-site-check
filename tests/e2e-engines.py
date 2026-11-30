#!/usr/bin/env python3
"""Kallubi Site Check 1.1 · cross-browser e2e: Chromium (Chrome/Brave/Edge engine), Firefox (Gecko), WebKit (Safari engine).
Desktop 1440 + mobile 390, EN/DE. Local wrangler dev with the Safe Browsing mock (tests/gsb-mock.py). Nothing is deployed."""
import os
import json, sys
from pathlib import Path
from playwright.sync_api import sync_playwright

B = sys.argv[1] if len(sys.argv) > 1 else 'http://127.0.0.1:18810'
OUT = Path(os.environ.get('SC_SHOTS', 'screenshots')) / 'engines'; OUT.mkdir(parents=True, exist_ok=True)
INIT = "window.__csp=[];document.addEventListener('securitypolicyviolation',function(e){window.__csp.push(e.violatedDirective+' '+(e.blockedURI||'inline'))});window.__xss=0;"
HOSTILE = {'ok': True, 'version': 1, 'target': {'input': 'https://x.example/', 'final': 'https://x.example/"><img src=x onerror="window.__xss=1">', 'host': 'x.example<img src=x onerror="window.__xss=2">',
  'unicode': None, 'status': '200<img src=x onerror="window.__xss=3">', 'title': '</p><script>window.__xss=4</script><img src=x onerror="window.__xss=5">', 'hops': [{'url': '<svg onload="window.__xss=6">', 'status': 301}]},
  'checked_at': '2026-11-30T16:00:00Z', 'took_ms': '1<img src=x onerror="window.__xss=7">', 'verdict': 'warn" onmouseover="window.__xss=8', 'grade': 'A<img src=x onerror="window.__xss=9">', 'score': '50"><img src=x onerror="window.__xss=10">',
  'categories': [{'id': 'signs', 'items': [
    {'id': 'signs.age', 'status': 'warn', 'data': {'days': '<img src=x onerror="window.__xss=11">', 'date': '2026-11-01<img src=x onerror="window.__xss=12">'}},
    {'id': 'signs.seed', 'status': 'fail"><img src=x onerror="window.__xss=13">', 'data': {'numbered': '<img src=x onerror="window.__xss=14">', 'level': 'fields'}},
    {'id': 'signs.gsb', 'status': 'fail', 'data': {'types': ['SOCIAL_ENGINEERING'], 'expires': '2099-01-01T00:00:00Z'}},
    {'id': 'signs.lookalike', 'status': 'fail', 'data': {'matches': [{'brand': '<img src=x onerror="window.__xss=15">', 'kind': 'typo', 'official': '<b>x</b>'}]}}]},
    {'id': 'perf', 'items': [{'id': 'perf.ttfb', 'status': 'pass', 'data': {'ms': '<img src=x onerror="window.__xss=16">'}}, {'id': 'perf.compression', 'status': 'pass', 'data': {'encoding': '<img src=x onerror="window.__xss=17">'}}]},
    {'id': 'content', 'items': [{'id': 'cnt.libs', 'status': 'fail', 'data': {'libs': [{'name': '<img src=x onerror="window.__xss=18">', 'version': '1', 'status': 'fail', 'why': 'xss', 'fixed': '<i>2</i>'}]}}]},
    {'id': '<img src=x onerror="window.__xss=19">', 'items': [{'id': 'x', 'status': 'pass', 'data': {}}]}], 'cached': False, 'remaining': 3}

res, bad = [], []
def rec(eng, name, ok, info=''):
    res.append({'engine': eng, 'test': name, 'ok': bool(ok), 'info': str(info)[:300]}); print(('PASS ' if ok else 'FAIL ') + eng + ' · ' + name + (' · ' + str(info)[:160] if info else ''), flush=True)
    if not ok: bad.append(eng + ' ' + name)

def ctx(br, eng, mobile):
    o = {'viewport': {'width': 390, 'height': 844} if mobile else {'width': 1440, 'height': 900}, 'locale': 'en-US'}
    if mobile: o['device_scale_factor'] = 2
    if mobile and eng != 'firefox': o.update(is_mobile=True, has_touch=True)
    c = br.new_context(**o); p = c.new_page(); p.add_init_script(INIT); errs = []
    p.on('console', lambda m: errs.append(m.text) if m.type == 'error' else None); p.on('pageerror', lambda e: errs.append('PAGEERROR ' + str(e)))
    p.on('dialog', lambda d: (errs.append('DIALOG ' + d.message), d.dismiss()))
    return c, p, errs

def check(p, url, wait=45000):
    p.fill('#scUrl', url); p.click('#scGo')
    p.wait_for_function("() => !document.getElementById('scResult').classList.contains('hidden') || !document.getElementById('scErr').classList.contains('hidden')", timeout=wait)
    p.wait_for_timeout(900)

def shot(p, path, full=False):
    # Playwright's WebKit screenshot injects an inline <style> that our CSP blocks: drop only the entries the screenshot caused
    n = p.evaluate('window.__csp.length'); p.screenshot(caret='initial', path=path, full_page=full); p.wait_for_timeout(150)
    p.evaluate('n => { window.__csp.length = n }', n); return n

def real_errs(errs): return [e for e in errs if 'favicon' not in e and 'status of 4' not in e and 'Failed to load resource' not in e and not e.startswith('Refused to apply a stylesheet')]

with sync_playwright() as pw:
    for eng in ('chromium', 'firefox', 'webkit'):
        bt = getattr(pw, eng); br = bt.launch(headless=True, channel='chrome') if eng == 'chromium' else bt.launch(headless=True)
        ver = br.version; rec(eng, 'engine version', True, ver)
        # desktop EN
        c, p, errs = ctx(br, eng, False); r = p.goto(B + '/?lang=en', wait_until='networkidle')
        rec(eng, 'CSP + security headers', 'nonce-' in r.headers.get('content-security-policy', '') and r.headers.get('x-frame-options') == 'DENY')
        rec(eng, 'Google notice visible before checking', p.is_visible('.sc-gsb-note') and 'some safe sites may be identified in error' in p.inner_text('.sc-gsb-note'))
        rec(eng, 'privacy paragraph (EN)', 'we do not store your IP address' in p.inner_text('.sc-fair'))
        shot(p, str(OUT / f'{eng}-01-start-desktop-en.png'), True)
        check(p, 'kallubi-bsv-explorer.de')
        txt = p.inner_text('#scResult') if p.is_visible('#scResult') else p.inner_text('#scErr')
        rec(eng, 'real report kallubi-bsv-explorer.de', 'No warning signs found' in txt and p.inner_text('.sc-grade-l').strip() == 'A', txt[:80])
        rec(eng, 'Safe Browsing pass line', 'Google Safe Browsing does not list this address' in txt)
        p.evaluate('window.scrollTo(0,0)'); p.wait_for_timeout(200); shot(p, str(OUT / f'{eng}-02-report-desktop-en.png'), False)
        # Safe Browsing warning (real page, mocked Google answer)
        check(p, 'testsafebrowsing.appspot.com/s/phishing.html')
        txt = p.inner_text('#scResult') if p.is_visible('#scResult') else p.inner_text('#scErr')
        rec(eng, 'Safe Browsing warning shown', 'Warning signs found' in txt and 'Deceptive site ahead' in txt, txt[:120])
        rec(eng, 'advisory line + link', p.get_attribute('.sc-gsb-adv a', 'href') == 'https://developers.google.com/safe-browsing/v4/advisory' if p.locator('.sc-gsb-adv a').count() else False)
        shot(p, str(OUT / f'{eng}-03-safe-browsing-warning-en.png'), False)
        p.click('.sc-lang-btn[data-lang=de]'); p.wait_for_timeout(300); txt = p.inner_text('#scResult')
        rec(eng, 'warning re-rendered in DE', 'mutmaßlich betrügerische Seite' in txt and 'Warnzeichen gefunden' in txt)
        shot(p, str(OUT / f'{eng}-04-safe-browsing-warning-de.png'), False)
        rec(eng, 'no CSP violations', not p.evaluate('window.__csp'), p.evaluate('window.__csp'))
        rec(eng, 'no JS errors', not real_errs(errs), real_errs(errs)[:3])
        c.close()
        # hostile report (XSS)
        c, p, errs = ctx(br, eng, False)
        p.route('**/api/check', lambda rt: rt.fulfill(status=200, content_type='application/json', body=json.dumps(HOSTILE)))
        p.goto(B + '/?lang=en', wait_until='networkidle'); check(p, 'x.example')
        p.mouse.move(300, 300); p.wait_for_timeout(800)
        n_img = p.evaluate("document.querySelectorAll('#scResult img, #scResult script, #scResult svg[onload], #scResult [onerror], #scResult [onmouseover]').length")
        rec(eng, 'XSS: hostile report renders as text only', p.evaluate('window.__xss') == 0 and n_img == 0 and not [e for e in errs if 'DIALOG' in e], f"xss={p.evaluate('window.__xss')} nodes={n_img}")
        p.click('#scCopy') if eng == 'chromium' else None
        p.wait_for_timeout(300); rec(eng, 'XSS: copy-to-text stays inert', p.evaluate('window.__xss') == 0)
        shot(p, str(OUT / f'{eng}-05-hostile-report-as-text.png'), False)
        c.close()
        # mobile DE
        c, p, errs = ctx(br, eng, True); p.goto(B + '/?lang=de', wait_until='networkidle')
        rec(eng, 'mobile: privacy paragraph (DE)', 'Wir speichern weder deine IP-Adresse' in p.inner_text('.sc-fair'))
        rec(eng, 'mobile: no horizontal scroll (start)', p.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1'))
        shot(p, str(OUT / f'{eng}-06-start-mobile-de.png'), False)
        check(p, 'testsafebrowsing.appspot.com/s/phishing.html')
        rec(eng, 'mobile: warning shown (DE)', 'mutmaßlich betrügerische Seite' in p.inner_text('#scResult'))
        rec(eng, 'mobile: no horizontal scroll (report)', p.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1'), p.evaluate('[document.documentElement.scrollWidth, window.innerWidth]'))
        shot(p, str(OUT / f'{eng}-07-warning-mobile-de.png'), False)
        check(p, 'kallubi-bsv-explorer.de'); rec(eng, 'mobile: report (DE)', 'Keine Warnzeichen gefunden' in p.inner_text('#scResult'))
        shot(p, str(OUT / f'{eng}-08-report-mobile-de.png'), False)
        rec(eng, 'mobile: tap targets >= 34px', p.evaluate("[...document.querySelectorAll('.sc-lang-btn,.sc-chip,#scGo')].every(e=>e.getBoundingClientRect().height>=34)"))
        rec(eng, 'mobile: no CSP violations / JS errors', not p.evaluate('window.__csp') and not real_errs(errs), (p.evaluate('window.__csp'), real_errs(errs)[:2]))
        c.close(); br.close()
(OUT.parent.parent / 'e2e-engines-results.json').write_text(json.dumps(res, indent=1, ensure_ascii=False))
print(f"\n{len(res) - len(bad)}/{len(res)} passed"); sys.exit(1 if bad else 0)
