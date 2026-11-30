#!/usr/bin/env python3
"""Local Google Safe Browsing mock (127.0.0.1:18820) for wrangler dev tests. Never used in production
(the Worker only accepts a test endpoint on 127.0.0.1). Lists Google's own test pages as threats."""
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        q = parse_qs(urlparse(self.path).query); urls = q.get('urls', [])
        ok_key = self.headers.get('X-Goog-Api-Key') == 'local-test-key' and q.get('alt') == ['json'] and 'key' not in q
        if not ok_key: self.send_response(400); self.end_headers(); self.wfile.write(b'{"error":"bad key/alt"}'); return
        th = []
        for u in urls:
            if 'testsafebrowsing.appspot.com/s/phishing' in u: th.append({'url': u, 'threatTypes': ['SOCIAL_ENGINEERING']})
            if 'testsafebrowsing.appspot.com/s/malware' in u: th.append({'url': u, 'threatTypes': ['MALWARE']})
        body = json.dumps({'threats': th, 'cacheDuration': '300s'} if th else {'cacheDuration': '300s'}).encode()
        self.send_response(200); self.send_header('Content-Type', 'application/json'); self.end_headers(); self.wfile.write(body)
HTTPServer(('127.0.0.1', int(sys.argv[1]) if len(sys.argv) > 1 else 18820), H).serve_forever()
