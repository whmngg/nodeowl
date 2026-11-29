#!/usr/bin/env python3
"""Loopback-only NodeOwl controller with a read-only SSH collector."""

import argparse
import base64
import concurrent.futures
import hmac
import ipaddress
import json
import math
import os
import re
import sqlite3
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
POLL = 30
STALE = 90
WINDOW = 600
THRESHOLD = 5


def load_nodes(path):
    nodes = json.loads(path.read_text())
    if not isinstance(nodes, list) or not nodes or len(nodes) > 32:
        raise ValueError('Configure 1–32 nodes')
    seen = set()
    for node in nodes:
        for key in ('id', 'ssh'):
            if not isinstance(node.get(key), str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', node[key]):
                raise ValueError(f'Invalid node {key}; use an SSH config alias for ssh')
        if node['id'] in seen or not isinstance(node.get('name'), str) or not node['name'].strip():
            raise ValueError('Node IDs must be unique and each node needs a name')
        seen.add(node['id'])
        loc = node.get('location')
        if loc is not None and not (isinstance(loc, dict)
                and all(isinstance(loc.get(k), str) and loc[k].strip() for k in ('city', 'country'))
                and all(type(loc.get(k)) in (int, float) and -limit <= loc[k] <= limit
                        for k, limit in (('lat', 90), ('lon', 180)))):
            raise ValueError('Location needs city, country, lat and lon')
    return nodes


def scan_candidates(observations, now):
    by_source = {}
    for item in observations[:1000]:
        try:
            stamp, raw_ip, port = item
            address = ipaddress.ip_address(raw_ip)
            if not address.is_global or address.is_multicast or type(port) is not int or not 1 <= port <= 65535:
                continue
            if type(stamp) not in (float, int) or not now - WINDOW <= stamp <= now:
                continue
        except (ValueError, TypeError):
            continue
        source = str(address)
        ports = by_source.setdefault(source, {})
        ports[port] = max(stamp, ports.get(port, stamp))
    for source, ports in by_source.items():
        if len(ports) >= THRESHOLD:
            yield source, sorted(ports), max(ports.values())


def record_events(db, node_id, observations, now):
    for source, ports, latest in scan_candidates(observations, now):
        previous = db.execute('SELECT max(observed) FROM events WHERE node_id=? AND source=?',
                              (node_id, source)).fetchone()[0]
        if previous is None or latest >= previous + WINDOW:
            db.execute('INSERT INTO events(node_id,source,ports,observed) VALUES(?,?,?,?)',
                       (node_id, source, json.dumps(ports), latest))
    db.execute('DELETE FROM events WHERE observed < ?', (now - 7 * 86400,))
    db.commit()


def pull(node, sampler):
    result = subprocess.run(['ssh', '-T', '-oBatchMode=yes', '-oStrictHostKeyChecking=yes',
                             '-oConnectTimeout=5', '-oClearAllForwardings=yes',
                             '-oForwardAgent=no', '-oForwardX11=no', node['ssh'], 'python3 -'],
                            input=sampler, capture_output=True, timeout=26, check=True)
    if len(result.stdout) > 256_000:
        raise ValueError('Sampler output too large')
    data = json.loads(result.stdout)
    metrics = {}
    for key, limit in (('cpu_percent', 100), ('memory_percent', 100), ('disk_percent', 100),
                       ('uptime_seconds', math.inf)):
        value = data['metrics'].get(key)
        metrics[key] = value if type(value) in (int, float) and math.isfinite(value) and 0 <= value <= limit else None
    firewall, status, observations = data['firewall'], data['log_status'], data['observations']
    if not isinstance(firewall, str) or status not in ('readable', 'unavailable') or not isinstance(observations, list):
        raise ValueError('Invalid sampler output')
    return metrics, firewall[:100], status, observations


class Controller:
    def __init__(self, nodes, state):
        self.lock = threading.Lock()
        self.nodes = nodes
        self.samples = {}
        self.db = sqlite3.connect(state, check_same_thread=False)
        self.db.execute('CREATE TABLE IF NOT EXISTS events('
                        'id INTEGER PRIMARY KEY, node_id TEXT, source TEXT, ports TEXT, observed REAL)')
        self.db.execute('CREATE INDEX IF NOT EXISTS event_source ON events(node_id,source,observed)')
        self.db.commit()
        self.stop = threading.Event()
        self.sampler = (ROOT / 'collect_linux.py').read_bytes()

    def poll(self, node):
        try:
            metrics, firewall, log_status, observations = pull(node, self.sampler)
            now = time.time()
            with self.lock:
                record_events(self.db, node['id'], observations, now)
                self.samples[node['id']] = dict(metrics=metrics, firewall=firewall, log_status=log_status,
                                                last_seen=now, poll_failed=False)
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, AttributeError, TypeError, OverflowError) as error:
            with self.lock:
                self.samples.setdefault(node['id'], {})['poll_failed'] = True
            print(f"Poll for {node['id']} failed: {type(error).__name__}", flush=True)

    def run(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            while not self.stop.is_set():
                start = time.monotonic()
                list(pool.map(self.poll, self.nodes))
                self.stop.wait(max(1, POLL - (time.monotonic() - start)))

    def snapshot(self):
        now = time.time()
        with self.lock:
            nodes = []
            for config in self.nodes:
                sample = self.samples.get(config['id'], {})
                last = sample.get('last_seen')
                nodes.append(dict(id=config['id'], name=config['name'], location=config.get('location'),
                                  status=('never_seen' if last is None else 'stale' if now - last > STALE else 'online'),
                                  **sample))
            names = {node['id']: node['name'] for node in nodes}
            rows = self.db.execute('SELECT node_id,source,ports,observed FROM events WHERE observed >= ? '
                                   'ORDER BY observed DESC LIMIT 100', (now - 7 * 86400,)).fetchall()
        return dict(nodes=nodes, events=[dict(node=names.get(node, node), source=source,
                                             ports=json.loads(ports), observed=observed)
                                        for node, source, ports, observed in rows])


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def respond(self, status, body, content_type='text/plain; charset=utf-8', authenticate=False):
        self.send_response(status)
        if authenticate:
            self.send_header('WWW-Authenticate', 'Basic realm="NodeOwl", charset="UTF-8"')
        self.send_header('Content-Type', content_type)
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'none'; img-src 'self'; connect-src 'self'; "
                         "style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not re.fullmatch(r'(?:localhost|127\.0\.0\.1)(?::[0-9]{1,5})?', self.headers.get('Host', '')):
            self.respond(403, b'Use localhost')
            return
        supplied = self.headers.get('Authorization', '').encode('utf-8')
        if not hmac.compare_digest(supplied, self.server.authorization):
            self.respond(401, b'Use the NodeOwl dashboard password', authenticate=True)
        elif self.path == '/':
            self.respond(200, self.server.page, 'text/html; charset=utf-8')
        elif self.path == '/api/status':
            body = json.dumps(self.server.controller.snapshot(), allow_nan=False).encode()
            self.respond(200, body, 'application/json; charset=utf-8')
        elif self.path in self.server.assets:
            self.respond(200, self.server.assets[self.path], 'image/svg+xml')
        else:
            self.respond(404, b'Not found')

    def log_message(self, *_args):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--nodes', type=Path, required=True)
    parser.add_argument('--state', type=Path, required=True)
    parser.add_argument('--password-file', type=Path, required=True)
    parser.add_argument('--port', type=int, default=8787)
    args = parser.parse_args()
    os.umask(0o077)
    password = args.password_file.read_bytes().strip()
    if len(password) < 24 or args.password_file.stat().st_mode & 0o077:
        parser.error('Use a random password of at least 24 characters and restrict its file to mode 0600')
    page = (ROOT / 'dashboard.html').read_text().replace('<!--MAP-->', (ROOT / 'map.html').read_text())
    with ThreadingHTTPServer(('127.0.0.1', args.port), Handler) as server:
        server.authorization = b'Basic ' + base64.b64encode(b'admin:' + password)
        server.page = page.encode()
        server.assets = {'/world.svg': (ROOT / 'world.svg').read_bytes()} if (ROOT / 'world.svg').is_file() else {}
        server.controller = controller = Controller(load_nodes(args.nodes), args.state)
        worker = threading.Thread(target=controller.run)
        worker.start()
        print(f'NodeOwl listening on http://127.0.0.1:{server.server_port}', flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            controller.stop.set()
            worker.join()
            controller.db.close()


if __name__ == '__main__':
    main()
