"""
FortressID Local Dev Server
Serves static files + proxies external threat intelligence APIs
to bypass browser CORS restrictions.

Routes:
  /api/hibp/range/:prefix → api.pwnedpasswords.com/range/:prefix  (k-Anonymity)
  /api/hibp/breaches       → haveibeenpwned.com/api/v3/breaches
  /api/cisa/kev            → cisa.gov KEV catalog
  /api/nvd/cves            → NVD API 2.0
  /*                       → static files from current dir
"""

import http.server
import urllib.request
import urllib.error
import json
import ssl
import os
import sys
import re

PORT = 8000

# Static proxy routes (exact match)
PROXY_ROUTES = {
    '/api/hibp/breaches': {
        'url': 'https://haveibeenpwned.com/api/v3/breaches',
        'headers': {
            'User-Agent': 'FortressID-ThreatIntel/1.0',
            'Accept': 'application/json'
        }
    },
    '/api/cisa/kev': {
        'url': 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
        'headers': {
            'User-Agent': 'FortressID-ThreatIntel/1.0',
            'Accept': 'application/json'
        }
    },
    '/api/nvd/cves': {
        'url': 'https://services.nvd.nist.gov/rest/json/cves/2.0',
        'headers': {
            'User-Agent': 'FortressID-ThreatIntel/1.0',
            'Accept': 'application/json'
        }
    },
}

# Pattern routes (prefix match)
HIBP_RANGE_PREFIX = '/api/hibp/range/'

# Simple in-memory cache (TTL: 5 min for HIBP/NVD, 30 min for CISA)
_cache = {}

def get_cached(key, ttl_seconds):
    import time
    entry = _cache.get(key)
    if entry and (time.time() - entry['ts']) < ttl_seconds:
        return entry['data']
    return None

def set_cached(key, data):
    import time
    _cache[key] = {'data': data, 'ts': time.time()}


class FortressHandler(http.server.SimpleHTTPRequestHandler):

    def do_GET(self):
        # Strip query string for route matching
        path = self.path.split('?')[0]
        query = self.path.split('?')[1] if '?' in self.path else ''

        # HIBP k-Anonymity range proxy: /api/hibp/range/<5-char-prefix>
        if path.startswith(HIBP_RANGE_PREFIX):
            self.proxy_hibp_range(path, query)
        elif path in PROXY_ROUTES:
            self.proxy_request(path, query)
        else:
            # Serve static files
            super().do_GET()

    def proxy_hibp_range(self, path, query=''):
        """Proxy the HIBP k-Anonymity password range API."""
        # Extract the hash prefix from the URL path
        prefix = path[len(HIBP_RANGE_PREFIX):].strip().upper()

        # Validate: must be exactly 5 hex chars
        if not re.match(r'^[0-9A-F]{5}$', prefix):
            self.send_response(400)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            self.wfile.write(json.dumps({'error': 'Invalid prefix — must be 5 hex chars'}).encode())
            return

        upstream_url = f'https://api.pwnedpasswords.com/range/{prefix}'

        # Check cache (HIBP range responses are safe to cache for 5 min)
        cache_key = f'hibp_range_{prefix}'
        cached = get_cached(cache_key, 300)
        if cached:
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.send_header('X-Cache', 'HIT')
            self.end_headers()
            self.wfile.write(cached)
            return

        try:
            ctx = ssl.create_default_context()
            req = urllib.request.Request(upstream_url)
            req.add_header('User-Agent', 'FortressID/1.0')
            req.add_header('Add-Padding', 'true')

            with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
                data = resp.read()

            set_cached(cache_key, data)

            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.send_header('X-Cache', 'MISS')
            self.end_headers()
            self.wfile.write(data)

            print(f'  [HIBP] /range/{prefix} → {len(data)} bytes')

        except Exception as e:
            self.send_response(502)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            self.wfile.write(json.dumps({'error': str(e)}).encode())
            print(f'  [HIBP ERROR] /range/{prefix}: {e}')

    def proxy_request(self, path, query=''):
        route = PROXY_ROUTES[path]
        url = route['url']
        if query:
            url += '?' + query

        # Check cache
        cache_key = url
        ttl = 1800 if 'cisa' in path else 300  # 30min CISA, 5min others
        cached = get_cached(cache_key, ttl)
        if cached:
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.send_header('X-Cache', 'HIT')
            self.end_headers()
            self.wfile.write(cached)
            return

        # Fetch from upstream
        try:
            ctx = ssl.create_default_context()
            req = urllib.request.Request(url)
            for hdr, val in route['headers'].items():
                req.add_header(hdr, val)

            with urllib.request.urlopen(req, context=ctx, timeout=15) as resp:
                data = resp.read()

            # Cache result
            set_cached(cache_key, data)

            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.send_header('X-Cache', 'MISS')
            self.end_headers()
            self.wfile.write(data)

            size_kb = len(data) / 1024
            print(f'  [PROXY] {path} → {url[:60]}... ({size_kb:.1f} KB)')

        except Exception as e:
            self.send_response(502)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            error_json = json.dumps({'error': str(e), 'source': url})
            self.wfile.write(error_json.encode())
            print(f'  [PROXY ERROR] {path}: {e}')

    def do_OPTIONS(self):
        # Handle CORS preflight
        self.send_response(204)
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type, Add-Padding')
        self.end_headers()

    def log_message(self, format, *args):
        # Quieter logging — only show API and errors
        msg = format % args
        if '/api/' in msg or 'PROXY' in msg or 'HIBP' in msg or '404' in msg:
            print(f'  {msg}')


if __name__ == '__main__':
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    with http.server.HTTPServer(('', PORT), FortressHandler) as server:
        print("""
+==================================================+
|  FortressID Dev Server                           |
|  http://localhost:{}                           |
|--------------------------------------------------|
|  API Proxy Routes:                               |
|    /api/hibp/range/:prefix -> HIBP k-Anonymity  |
|    /api/hibp/breaches  --> HIBP breach list      |
|    /api/cisa/kev       --> CISA KEV catalog      |
|    /api/nvd/cves       --> NVD CVE feed          |
+==================================================+
        """.format(PORT))
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print('\n  Server stopped.')
