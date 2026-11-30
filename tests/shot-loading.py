# Screenshot of the loading state: the page's own fetch to /api/check is delayed by 4 s in the browser.
import os
from playwright.sync_api import sync_playwright
DELAY = "const of=window.fetch;window.fetch=function(u,o){if(String(u).includes('/api/check'))return new Promise(r=>setTimeout(()=>r(of(u,o)),4000));return of(u,o)};"
with sync_playwright() as pw:
    br = pw.chromium.launch(headless=True, channel='chrome'); p = br.new_page(viewport={'width':1440,'height':900}); p.add_init_script(DELAY)
    p.goto('http://127.0.0.1:18810/?lang=de', wait_until='networkidle'); p.fill('#scUrl', 'handcash.io'); p.click('#scGo'); p.wait_for_timeout(2400)
    p.screenshot(path=os.path.join(os.environ.get('SC_SHOTS', 'screenshots'), '11-laden-de.png')); p.wait_for_selector('#scResult:not(.hidden)', timeout=40000); br.close()
