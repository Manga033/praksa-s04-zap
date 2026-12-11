#!/usr/bin/env python3
"""Mali nastavni cilj; nijedan zahtjev ne izvršava SQL, shell ili vanjski HTTP."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import secrets
import threading
from urllib.parse import urlsplit


class LabServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, profile, token):
        self.profile = profile
        self.token = token
        self.audit_lock = threading.Lock()
        super().__init__(address, Handler)


class Handler(BaseHTTPRequestHandler):
    server_version = 'Praksa04'
    sys_version = ''

    def log_message(self, *_): pass

    def do_GET(self):
        path = urlsplit(self.path).path
        known = path in ['/', '/health', '/api/public', '/api/private', '/robots.txt', '/sitemap.xml']
        audit_path = path if known else '/other'
        auth = secrets.compare_digest(self.headers.get('Authorization', '').encode(),
                                       ('Bearer ' + self.server.token).encode())
        status, content_type = 200, 'application/json; charset=utf-8'
        if path == '/':
            content_type = 'text/html; charset=utf-8'
            body = b'<!doctype html><html><head><title>Praksa04</title></head><body><h1>Praksa 04</h1><a href="/api/public">Javni API</a></body></html>'
        elif path == '/health': body = b'{"ok":true}'
        elif path == '/api/public': body = b'{"public":"izmisljeni podaci"}'
        elif path == '/api/private':
            status = 200 if auth else 401
            body = b'{"private":"LAB04-ODOBRENO"}' if auth else b'{"error":"unauthorized"}'
        elif path == '/robots.txt':
            content_type, body = 'text/plain; charset=utf-8', b'User-agent: *\nDisallow:\n'
        elif path == '/sitemap.xml':
            content_type, body = 'application/xml', b'<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>http://app:8080/</loc></url></urlset>'
        else: status, body = 404, b'{"error":"not_found"}'
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        with self.server.audit_lock:
            print(json.dumps({'path': audit_path, 'status': status, 'authorized': auth}), flush=True)

    def end_headers(self):
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        if self.server.profile == 'poslije':
            self.send_header('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        super().end_headers()

    def do_POST(self):
        self.send_error(405)

    do_PUT = do_POST
    do_DELETE = do_POST
    do_PATCH = do_POST


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bind', default='127.0.0.1', choices=['127.0.0.1', '0.0.0.0'])
    p.add_argument('--port', type=int, default=18088)
    p.add_argument('--profile', choices=['prije', 'poslije'], default='prije')
    args = p.parse_args()
    token = os.environ.get('LAB04_TOKEN') or secrets.token_urlsafe(24)
    srv = LabServer((args.bind, args.port), args.profile, token)
    print('Praksa04 spremna. Token nije ispisan.', flush=True)
    try: srv.serve_forever()
    except KeyboardInterrupt: pass
    finally: srv.server_close()


if __name__ == '__main__': main()
