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

# Ensure project root is on sys.path for auth/crypto imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

PORT = 8000

# Dev user ID (used for all 2FA operations in dev mode)
DEV_USER_ID = 'dev-user-001'
DEV_USER_EMAIL = 'dev@fortress.local'

# SEC-007 FIX: Restrict CORS to allowed origins (use --production for strict mode)
ALLOWED_ORIGINS = ['http://localhost:8000', 'http://127.0.0.1:8000']
PRODUCTION_MODE = '--production' in sys.argv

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

# SEC-008 FIX: LRU cache with max 500 entries (prevents memory exhaustion)
from collections import OrderedDict
import time as _time

MAX_CACHE_SIZE = 500
_cache = OrderedDict()

def get_cached(key, ttl_seconds):
    entry = _cache.get(key)
    if entry and (_time.time() - entry['ts']) < ttl_seconds:
        _cache.move_to_end(key)  # Mark as recently used
        return entry['data']
    if entry:
        del _cache[key]  # Expired — evict
    return None

def set_cached(key, data):
    if key in _cache:
        _cache.move_to_end(key)
    _cache[key] = {'data': data, 'ts': _time.time()}
    # Evict oldest if over limit
    while len(_cache) > MAX_CACHE_SIZE:
        _cache.popitem(last=False)


class FortressHandler(http.server.SimpleHTTPRequestHandler):

    def do_GET(self):
        # Strip query string for route matching
        path = self.path.split('?')[0]
        query = self.path.split('?')[1] if '?' in self.path else ''

        # 2FA API GET routes
        if path == '/api/2fa/totp/status':
            self.handle_2fa_get('totp_status')
        elif path == '/api/2fa/backup/status':
            self.handle_2fa_get('backup_status')
        elif path == '/api/2fa/recovery/status':
            self.handle_2fa_get('recovery_status')
        elif path == '/api/2fa/audit':
            self.handle_2fa_get('audit', query)
        elif path == '/api/2fa/audit/suspicious':
            self.handle_2fa_get('suspicious')
        # HIBP k-Anonymity range proxy
        elif path.startswith(HIBP_RANGE_PREFIX):
            self.proxy_hibp_range(path, query)
        elif path in PROXY_ROUTES:
            self.proxy_request(path, query)
        else:
            super().do_GET()

    def proxy_hibp_range(self, path, query=''):
        """Proxy the HIBP k-Anonymity password range API."""
        # Extract the hash prefix from the URL path
        prefix = path[len(HIBP_RANGE_PREFIX):].strip().upper()

        # Validate: must be exactly 5 hex chars
        if not re.match(r'^[0-9A-F]{5}$', prefix):
            self.send_response(400)
            self.send_header('Content-Type', 'application/json')
            self._set_cors()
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
            self._set_cors()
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
            self._set_cors()
            self.send_header('X-Cache', 'MISS')
            self.end_headers()
            self.wfile.write(data)

            print(f'  [HIBP] /range/{prefix} → {len(data)} bytes')

        except Exception as e:
            self.send_response(502)
            self.send_header('Content-Type', 'application/json')
            self._set_cors()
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
            self._set_cors()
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
            self._set_cors()
            self.send_header('X-Cache', 'MISS')
            self.end_headers()
            self.wfile.write(data)

            size_kb = len(data) / 1024
            print(f'  [PROXY] {path} → {url[:60]}... ({size_kb:.1f} KB)')

        except Exception as e:
            self.send_response(502)
            self.send_header('Content-Type', 'application/json')
            self._set_cors()
            self.end_headers()
            error_json = json.dumps({'error': str(e), 'source': url})
            self.wfile.write(error_json.encode())
            print(f'  [PROXY ERROR] {path}: {e}')

    def _set_cors(self):
        """SEC-007 FIX: Set CORS header based on allowed origins."""
        origin = self.headers.get('Origin', '')
        if PRODUCTION_MODE:
            if origin in ALLOWED_ORIGINS:
                self.send_header('Access-Control-Allow-Origin', origin)
            # else: omit header entirely — browser will block
        else:
            # Dev mode: allow all (but log a warning on non-local origins)
            self.send_header('Access-Control-Allow-Origin', origin if origin else '*')

    def do_POST(self):
        """Handle POST requests for 2FA API endpoints."""
        path = self.path.split('?')[0]
        content_len = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(content_len) if content_len > 0 else b'{}'
        try:
            data = json.loads(body)
        except json.JSONDecodeError:
            data = {}

        ctx = {
            'ip_address': self.client_address[0],
            'user_agent': self.headers.get('User-Agent', 'unknown'),
        }

        tfa_post_routes = {
            '/api/2fa/totp/generate': self._handle_totp_generate,
            '/api/2fa/totp/enable': self._handle_totp_enable,
            '/api/2fa/totp/verify': self._handle_totp_verify,
            '/api/2fa/totp/disable': self._handle_totp_disable,
            '/api/2fa/backup/generate': self._handle_backup_generate,
            '/api/2fa/backup/verify': self._handle_backup_verify,
            '/api/2fa/recovery/generate-key': self._handle_recovery_gen_key,
            '/api/2fa/recovery/initiate': self._handle_recovery_initiate,
            '/api/2fa/recovery/complete': self._handle_recovery_complete,
        }

        handler = tfa_post_routes.get(path)
        if handler:
            try:
                result = handler(data, ctx)
                self._json_response(200, {'success': True, 'data': result, 'error': None})
            except Exception as e:
                print(f'  [2FA ERROR] {path}: {e}')
                self._json_response(500, {'success': False, 'data': None, 'error': str(e)})
        else:
            self._json_response(404, {'success': False, 'data': None, 'error': 'Not found'})

    # ── 2FA POST handlers ──────────────────────────────────
    def _handle_totp_generate(self, data, ctx):
        from auth.totp_manager import generate_totp_secret
        return generate_totp_secret(DEV_USER_ID, DEV_USER_EMAIL, ctx)

    def _handle_totp_enable(self, data, ctx):
        from auth.totp_manager import enable_totp
        otp = data.get('otp_code', '')
        ok = enable_totp(DEV_USER_ID, otp, ctx)
        if not ok:
            raise ValueError('Invalid OTP code')
        return {'enabled': True}

    def _handle_totp_verify(self, data, ctx):
        from auth.totp_manager import verify_totp
        otp = data.get('otp_code', '')
        ok = verify_totp(DEV_USER_ID, otp, ctx)
        if not ok:
            raise ValueError('Invalid OTP code')
        return {'valid': True}

    def _handle_totp_disable(self, data, ctx):
        from auth.totp_manager import disable_totp
        otp = data.get('otp_code', '')
        ok = disable_totp(DEV_USER_ID, otp, ctx)
        if not ok:
            raise ValueError('Invalid OTP code')
        return {'disabled': True}

    def _handle_backup_generate(self, data, ctx):
        from auth.backup_codes import generate_backup_codes
        codes = generate_backup_codes(DEV_USER_ID, request_context=ctx)
        return {'codes': codes}

    def _handle_backup_verify(self, data, ctx):
        from auth.backup_codes import verify_backup_code
        code = data.get('code', '')
        ok = verify_backup_code(DEV_USER_ID, code, ctx)
        if not ok:
            raise ValueError('Invalid backup code')
        return {'valid': True}

    def _handle_recovery_gen_key(self, data, ctx):
        from auth.recovery import generate_recovery_key
        key = generate_recovery_key(DEV_USER_ID, ctx)
        return {'recovery_key': key}

    def _handle_recovery_initiate(self, data, ctx):
        from auth.recovery import initiate_recovery
        email = data.get('email', '')
        token = initiate_recovery(email, ctx)
        if not token:
            raise ValueError('Email not found')
        return {'token': token}

    def _handle_recovery_complete(self, data, ctx):
        from auth.recovery import complete_recovery
        ok = complete_recovery(
            data.get('token', ''),
            data.get('recovery_key', ''),
            data.get('new_password', ''),
            ctx,
        )
        if not ok:
            raise ValueError('Recovery failed')
        return {'completed': True}

    # ── 2FA GET handlers ───────────────────────────────────
    def handle_2fa_get(self, route, query=''):
        try:
            if route == 'totp_status':
                from auth.totp_manager import get_totp_status
                data = get_totp_status(DEV_USER_ID)
            elif route == 'backup_status':
                from auth.backup_codes import get_backup_code_status
                data = get_backup_code_status(DEV_USER_ID)
            elif route == 'recovery_status':
                from auth.recovery import get_recovery_status
                data = get_recovery_status(DEV_USER_ID)
            elif route == 'audit':
                from auth.audit_log import get_audit_log, get_audit_count
                params = dict(p.split('=') for p in query.split('&') if '=' in p) if query else {}
                limit = int(params.get('limit', '20'))
                offset = int(params.get('offset', '0'))
                entries = get_audit_log(DEV_USER_ID, limit, offset)
                total = get_audit_count(DEV_USER_ID)
                data = {'entries': entries, 'total': total}
            elif route == 'suspicious':
                from auth.audit_log import get_suspicious_events
                data = get_suspicious_events(DEV_USER_ID)
            else:
                data = None
            self._json_response(200, {'success': True, 'data': data, 'error': None})
        except Exception as e:
            print(f'  [2FA ERROR] GET {route}: {e}')
            self._json_response(500, {'success': False, 'data': None, 'error': str(e)})

    def _json_response(self, code, payload):
        """Send a JSON response with CORS headers."""
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self._set_cors()
        self.end_headers()
        self.wfile.write(json.dumps(payload).encode())

    def do_OPTIONS(self):
        # Handle CORS preflight
        self.send_response(204)
        self._set_cors()
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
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
|  Proxy Routes:                                   |
|    /api/hibp/range/:prefix -> HIBP k-Anonymity  |
|    /api/hibp/breaches  --> HIBP breach list      |
|    /api/cisa/kev       --> CISA KEV catalog      |
|    /api/nvd/cves       --> NVD CVE feed          |
|--------------------------------------------------|
|  2FA API:                                        |
|    POST /api/2fa/totp/generate,enable,verify     |
|    POST /api/2fa/backup/generate,verify          |
|    POST /api/2fa/recovery/generate-key,complete  |
|    GET  /api/2fa/audit, /audit/suspicious        |
+==================================================+
        """.format(PORT))
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print('\n  Server stopped.')
