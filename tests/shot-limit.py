# Screenshot of "daily limit reached" (API answer simulated in the browser, nothing counted)
import os
from playwright.sync_api import sync_playwright
with sync_playwright() as pw:
    br = pw.chromium.launch(headless=True, channel='chrome'); p = br.new_page(viewport={'width': 1440, 'height': 900})
    p.route('**/api/check', lambda r: r.fulfill(status=429, content_type='application/json', body='{"ok":false,"error":"limit_visitor"}'))
    p.goto('http://127.0.0.1:18810/?lang=de', wait_until='networkidle'); p.fill('#scUrl', 'heise.de'); p.click('#scGo'); p.wait_for_selector('#scErr:not(.hidden)')
    print(p.inner_text('#scErr')); p.screenshot(path=os.path.join(os.environ.get('SC_SHOTS', 'screenshots'), '12-limit-erreicht-de.png')); br.close()
