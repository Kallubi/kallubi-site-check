#!/usr/bin/env python3
"""Local CERT Polska list mock on 127.0.0.1:18860 (tests only). /list.txt lists example.com (+ filler), /down -> 503."""
import http.server, sys
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 18860
LIST = '\n'.join(sorted(['example.com', 'phish.example.net'] + [f'filler-{i:03d}.invalid' for i in range(150)])) + '\n'
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/list.txt':
            b = LIST.encode(); self.send_response(200); self.send_header('Content-Type', 'text/plain'); self.send_header('ETag', '"mock1"')
            self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
        else: self.send_response(503); self.end_headers()
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(('127.0.0.1', PORT), H).serve_forever()
