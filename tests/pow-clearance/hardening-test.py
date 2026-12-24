#!/usr/bin/env python3
"""Wire-level regressions from the 2026-12 security review, against an isolated nginx.

    python3 tests/pow-clearance/hardening-test.py <nginx> <module.so>

Raw sockets throughout: most of these cases are about what is, or is not, left on
a connection, which HTTP clients hide.
"""
import base64, json, os, re, shutil, signal, socket, subprocess, sys, tempfile, time
from pathlib import Path

nginx, module = (str(Path(p).resolve()) for p in sys.argv[1:3])

CONFIG = '''load_module {root}/module.so;
pid {root}/nginx.pid; error_log {root}/error.log info;
worker_processes 1; events {{ worker_connections 512; }}
http {{
 log_format l '$request_method $uri $status $pow_gate_result $pow_gate_reason'; access_log {root}/access.log l;
 client_body_temp_path {root}/body; client_body_buffer_size 1k;
 set_real_ip_from 127.0.0.1; real_ip_header X-Test-IP;
 pow_gate_hmac_key_file {root}/key; pow_gate_cookie_secure off; pow_gate_difficulty 2;
 pow_gate_client_redemptions 5;
 map $http_user_agent $decision {{ default challenge; ~*denied deny; ~*nojs challenge:nojs:1; }}
 map $http_x_signal $w_light {{ default 0; }}
 map $http_x_signal $w_strict {{ default 0; bad 50; }}
 map $pow_gate_score $scored {{ default allow; ~^[1-9] deny; }}
 server {{
  listen 127.0.0.1:{port}; root {root}/www;
  location / {{ pow_gate on; pow_gate_decision $decision; try_files /index.html =404; }}
  location /auto/ {{ pow_gate on; pow_gate_confirm_cross_site off; try_files /index.html =404; }}
  location /light/ {{ pow_gate on; pow_gate_weights $w_light; pow_gate_decision $scored; try_files $uri /strict/index.html; }}
  location /strict/ {{ pow_gate on; pow_gate_weights $w_strict; pow_gate_decision $scored; }}
  location = /counters {{ pow_gate_status; }}
 }}
 # A small send buffer: otherwise the kernel takes a whole page on loopback and
 # nginx holds nothing for a client that does not read.
 server {{ listen 127.0.0.1:{slow_port} sndbuf=16k; root {root}/www; location / {{ pow_gate on; }} }}
}}'''


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def parse_head(head):
    lines = head.decode('latin-1').split('\r\n')
    return int(lines[0].split()[1]), {k.lower(): v.strip() for k, v in (line.split(':', 1) for line in lines[1:])}


def responses(data):
    """Split a keep-alive byte stream into (status, headers, body) by framing."""
    found = []
    while data:
        head, separator, rest = data.partition(b'\r\n\r\n')
        assert separator and head.startswith(b'HTTP/1.1 '), f'not a response: {data[:80]!r}'
        status, headers = parse_head(head)
        length = int(headers.get('content-length', 0))
        found.append((status, headers, rest[:length]))
        data = rest[length:]
    return found


def injected(page, name):
    # The page's own comments mention the replay tag; the injected one is the last.
    tags = re.findall(rb'<script id="' + name + rb'" type="application/json">(\{.*?\})</script>', page)
    return json.loads(tags[-1]) if tags else None


def replay_payload(page):
    return injected(page, b'pow-replay')


def marker(page):
    return injected(page, b'pow-cross-site')


class Site:
    def __init__(self, root):
        self.root, self.port, self.slow_port = root, free_port(), free_port()
        for name in ('logs', 'body', 'www/strict'):
            (root / name).mkdir(parents=True)
        (root / 'key').write_text('isolated-hardening-suite-secret-key-32-bytes')
        (root / 'www/index.html').write_text('upstream-content')
        (root / 'www/strict/index.html').write_text('strict-content')
        shutil.copyfile(module, root / 'module.so')
        (root / 'nginx.conf').write_text(CONFIG.format(root=root, port=self.port, slow_port=self.slow_port))
        subprocess.run([nginx, '-p', f'{root}/', '-c', str(root / 'nginx.conf')], check=True)

    def stop(self):
        os.kill(int((self.root / 'nginx.pid').read_text()), signal.SIGQUIT)
        time.sleep(.3)

    def log(self, name):
        # Rejected requests are logged verbatim, whatever their bytes.
        return (self.root / name).read_text(errors='replace')

    def raw(self, *chunks, wait=.25):
        with socket.create_connection(('127.0.0.1', self.port), timeout=5) as sock:
            for index, chunk in enumerate(chunks):
                if index:
                    time.sleep(.05)
                sock.sendall(chunk)
            sock.settimeout(wait)
            data = b''
            try:
                while block := sock.recv(65536):
                    data += block
            except TimeoutError:
                pass
            return data

    def ask(self, method, path, headers=None, body=b''):
        fields = {'Host': 'site.example', 'User-Agent': 'hardening', 'Connection': 'close', **(headers or {})}
        if body:
            fields['Content-Length'] = len(body)
        lines = [f'{method} {path} HTTP/1.1'] + [f'{k}: {v}' for k, v in fields.items() if v is not None]
        with socket.create_connection(('127.0.0.1', self.port), timeout=5) as sock:
            sock.sendall('\r\n'.join(lines).encode('latin-1') + b'\r\n\r\n' + body)
            data = b''
            while block := sock.recv(65536):
                data += block
        head, _, rest = data.partition(b'\r\n\r\n')
        return (*parse_head(head), rest)


def check_paths(site):
    # A byte above 0x7f right behind the prefix used to panic and end the worker.
    for path in ('/.pow/%80', '/.pow/%BF', '/.pow/%C0%80', '/.pow/%F0', '/%80', '/x%FF?%80'):
        status, _, body = site.ask('GET', path)
        assert status == (404 if path.startswith('/.pow/') else 200), (path, status)
        assert b'upstream-content' not in body
    for agent in ('hardening', 'denied'):
        for path in ('/.pow/', '/.pow/x', '/.pow/x?a=1', '/.pow/..;/index.html', '/.pow/verify/', '/.pow//none'):
            status, _, body = site.ask('GET', path, {'User-Agent': agent})
            expected = 403 if agent == 'denied' else 404
            assert (status, b'upstream-content' in body) == (expected, False), f'{path} was not refused: {status}'
    # A Host that is not text must be refused, by nginx or by the module.
    for host in ('\xc0.', '\xf0', 'a\xe2'):
        status = site.ask('GET', '/.pow/pass', {'Host': host, 'User-Agent': 'nojs'})[0]
        assert status in (400, 503), status
    assert 'exited on signal' not in site.log('error.log'), 'a worker crashed'
    print('ok: undecodable paths and hosts are refused; unknown endpoint paths are 404, never the upstream')


def check_framing(site):
    inner = b'GET /smuggled HTTP/1.1\r\nHost: site.example\r\n\r\n'

    def request(method, path, extra=b''):
        return (method + b' ' + path + b' HTTP/1.1\r\nHost: site.example\r\nContent-Length: %d\r\n' % len(inner)
                + extra + b'\r\n')

    cases = [(b'GET', b'/', b''), (b'GET', b'/.pow/status', b''), (b'GET', b'/.pow/solver.js', b''),
             (b'GET', b'/.pow/trap', b''), (b'GET', b'/.pow/unknown', b''), (b'GET', b'/.pow/challenge', b''),
             (b'GET', b'/', b'User-Agent: nojs\r\n'), (b'GET', b'/.pow/pass?t=x', b'User-Agent: nojs\r\n'),
             (b'GET', b'/', b'User-Agent: denied\r\n'), (b'HEAD', b'/', b''),
             (b'POST', b'/', b'Sec-Fetch-Dest: empty\r\n'), (b'POST', b'/', b'Origin: https://evil.example\r\n')]
    for method, path, extra in cases:
        head = request(method, path, extra)
        for chunks in ([head + inner], [head, inner]):
            site.raw(*chunks, wait=.1)
    # A body in chunks, which has no declared length either.
    chunked = b'%x\r\n' % len(inner) + inner + b'\r\n0\r\n\r\n'
    site.raw(b'POST / HTTP/1.1\r\nHost: site.example\r\nTransfer-Encoding: chunked\r\n\r\n' + chunked)
    time.sleep(.1)
    assert '/smuggled' not in site.log('access.log'), 'an unread body was parsed as a request'
    # The connection stays usable, and in step, once the body is out of the way.
    follow = b'GET /.pow/status HTTP/1.1\r\nHost: site.example\r\n\r\n'
    answers = responses(site.raw(request(b'GET', b'/') + inner + follow))
    assert [status for status, _, _ in answers] == [200, 409], [a[0] for a in answers]
    print('ok: unread request bodies are discarded before every gate response')

    for path in (b'/', b'/.pow/solver.js', b'/counters'):
        data = site.raw(b'HEAD ' + path + b' HTTP/1.1\r\nHost: site.example\r\n\r\n')
        head, _, rest = data.partition(b'\r\n\r\n')
        assert head.startswith(b'HTTP/1.1 200') and rest == b'', f'HEAD {path} carried {len(rest)} body bytes'
    answers = responses(site.raw(follow * 3))
    assert [status for status, _, _ in answers] == [409] * 3, 'pipelined requests must all be answered'
    print('ok: HEAD responses have no body; pipelined requests are all answered')

    # nginx cannot spool the body: the rest of it must not become a request.
    os.chmod(site.root / 'body', 0)
    try:
        body = b'a' * 3000 + inner.replace(b'smuggled', b'spooled')
        data = site.raw(b'POST / HTTP/1.1\r\nHost: site.example\r\nOrigin: http://site.example\r\n'
                        b'Content-Length: %d\r\n\r\n' % len(body) + body)
    finally:
        os.chmod(site.root / 'body', 0o700)
    assert data.startswith(b'HTTP/1.1 500 ') and b'Connection: close' in data, data[:200]
    time.sleep(.1)
    assert '/spooled' not in site.log('access.log')
    print('ok: a body that cannot be read ends the connection')


def check_capture(site):
    own, foreign = 'http://site.example', 'https://evil.example'

    def post(fetch_site, origin, path='/order'):
        headers = {'Sec-Fetch-Site': fetch_site, 'Origin': origin, 'Sec-Fetch-Dest': 'document',
                   'Content-Type': 'application/x-www-form-urlencoded'}
        status, _, page = site.ask('POST', path, headers, b'qty=2')
        assert status == 200
        return replay_payload(page), marker(page)

    for fetch_site, origin in (('same-origin', own), ('same-origin', 'null'), ('none', None), (None, own)):
        payload, mark = post(fetch_site, origin)
        assert payload and payload['url'] == '/order' and payload['body'] == 'cXR5PTI', (fetch_site, origin)
        assert mark is None
    for fetch_site, origin in (('cross-site', foreign), ('cross-site', None), ('same-site', 'http://a.site.example'),
                               ('none', foreign), (None, foreign), (None, 'null'), (None, None)):
        payload, mark = post(fetch_site, origin)
        assert payload is None, f'captured a foreign request: {fetch_site}, {origin}'
        assert mark and mark['method'] == 'POST' and mark['cookies'] == ''
        assert 'cookies' not in post(fetch_site, origin, '/auto/')[1]
    print("ok: only the site's own requests are captured; foreign ones are marked")

    def visit(path='/', **headers):
        return site.ask('GET', path, {'Sec-Fetch-Site': 'cross-site', **headers})[2]

    mark = marker(visit(Cookie='lax=1; other=2'))
    assert mark['method'] == 'GET' and len(mark['cookies'].split(',')) == 2
    assert marker(visit('/auto/')) is None
    for value in ('same-origin', 'same-site', 'none'):
        assert marker(visit(**{'Sec-Fetch-Site': value})) is None
    for cookies, withheld in (('other=2; lax=1', None), ('lax=1; other=2; strict=3', '1')):
        headers = site.ask('GET', '/.pow/status', {'X-Pow-Seen': mark['cookies'], 'Cookie': cookies})[1]
        assert headers.get('x-pow-withheld') == withheld, cookies
    assert 'x-pow-withheld' not in site.ask('GET', '/.pow/status', {'Cookie': 'strict=3'})[1]
    print('ok: withheld cookies are noticed after a cross-site navigation')


def check_trap(site):
    def hit(**headers):
        before = site.log('error.log').count('honeypot hit')
        assert site.ask('GET', '/.pow/trap', {k.replace('_', '-'): v for k, v in headers.items()})[0] == 404
        return site.log('error.log').count('honeypot hit') - before

    assert hit() == 1
    assert hit(Sec_Fetch_Site='same-origin', Sec_Fetch_Dest='document') == 1
    for headers in ({'Sec_Fetch_Site': 'cross-site', 'Sec_Fetch_Dest': 'image'},
                    {'Sec_Fetch_Site': 'cross-site', 'Sec_Fetch_Dest': 'document'},
                    {'Sec_Fetch_Site': 'same-origin', 'Sec_Fetch_Dest': 'image'},
                    {'Sec_Fetch_Site': 'none', 'Sec_Fetch_Dest': 'document'}):
        assert hit(**headers) == 0, f'embedding the trap URL reports the visitor: {headers}'
    print('ok: embedding the trap URL elsewhere does not report its visitors')


def check_nojs(site):
    def grant(ip, path='/'):
        page = site.ask('GET', path, {'User-Agent': 'nojs', 'X-Test-IP': ip})[2].decode()
        return re.search(r'(/\.pow/pass\?t=[^"\s<>]+)', page).group(1)

    def redeem(ip, url):
        return site.ask('GET', url, {'User-Agent': 'nojs', 'X-Test-IP': ip})

    # Redeemed together after one wait: 7 from one client, 5 of them allowed.
    greedy = [grant('192.0.2.1') for _ in range(7)]
    subnet = [grant(f'2001:db8:1:2::{i:x}') for i in range(1, 8)]
    others = [(ip, grant(ip)) for ip in ('192.0.2.2', '2001:db8:1:3::1')]
    path = grant('192.0.2.3', '/&sol;evil.example/')
    time.sleep(1.1)

    codes = [redeem('192.0.2.1', url)[0] for url in greedy]
    assert codes == [302] * 5 + [429] * 2, codes
    assert redeem('192.0.2.1', greedy[0])[0] == 409, 'a replay stays a replay'
    codes = [redeem(f'2001:db8:1:2::{i:x}', url)[0] for i, url in enumerate(subnet, 1)]
    assert codes == [302] * 5 + [429] * 2, f'one /64 is one client: {codes}'
    assert [redeem(ip, url)[0] for ip, url in others] == [302, 302]
    assert 'rejected client_limit' in site.log('access.log')
    print('ok: one client network cannot redeem more than its share')

    status, headers, body = redeem('192.0.2.3', path)
    assert status == 302 and headers['location'].endswith('/&sol;evil.example/'), (status, headers)
    assert b'href="/&amp;sol;evil.example/"' in body, body
    print('ok: the return path is escaped in the redirect body')


def check_decision(site):
    # try_files goes from /light/ (scores 0, allowed) to /strict/ (scores 50, denied).
    assert site.ask('GET', '/strict/index.html', {'X-Signal': 'bad'})[0] == 403
    assert site.ask('GET', '/light/x')[2] == b'strict-content'
    assert site.ask('GET', '/light/x', {'X-Signal': 'bad'})[0] == 403, "the first location's verdict was reused"
    print("ok: an internal redirect is judged by the target location's weights")


def check_budget(site):
    # 48 clients submit 1 MB each and do not read the answer.
    body = b'a=' + b'x' * 1_000_000
    head = (b'POST / HTTP/1.1\r\nHost: site.example\r\nSec-Fetch-Site: same-origin\r\n'
            b'Content-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n' % len(body))
    master = (site.root / 'nginx.pid').read_text().strip()
    worker = Path(f'/proc/{master}/task/{master}/children').read_text().split()[0]

    def resident():
        return int(re.search(r'VmRSS:\s+(\d+)', Path(f'/proc/{worker}/status').read_text()).group(1)) // 1024

    before, sockets = resident(), []
    try:
        for _ in range(48):
            sock = socket.socket()
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            sock.settimeout(5)
            sock.connect(('127.0.0.1', site.slow_port))
            sock.sendall(head + body)
            sockets.append(sock)
        for sock in sockets:
            assert sock.recv(12) == b'HTTP/1.1 200'
        held = resident() - before
        # A used-up budget costs the capture, never the challenge.
        status, _, page = site.ask('POST', '/', {'Sec-Fetch-Site': 'same-origin'}, body)
        assert status == 200 and replay_payload(page) is None, 'the budget was not used up'
    finally:
        for sock in sockets:
            sock.close()
    assert held < 40, f'{held} MB held by clients that never solved a challenge'
    time.sleep(.3)
    page = site.ask('POST', '/', {'Sec-Fetch-Site': 'same-origin'}, body)[2]
    payload = replay_payload(page)
    assert payload, 'the budget was not released'
    assert base64.urlsafe_b64decode(payload['body'] + '=' * (-len(payload['body']) % 4)) == body
    print(f'ok: 48 unread 1 MB captures hold {held} MB, and the budget is released')


def check_configuration(tmp):
    root = Path(tmp) / 'config'
    (root / 'logs').mkdir(parents=True)
    (root / 'key').write_text('isolated-hardening-suite-secret-key-32-bytes')

    def accepts(directives, main=''):
        (root / 'nginx.conf').write_text(
            f'load_module {module}; pid {root}/pid; error_log stderr; events {{}}\n'
            f'http {{ access_log off; pow_gate_hmac_key_file {root}/key; {main}\n'
            f' server {{ listen 127.0.0.1:{free_port()}; location / {{ pow_gate on; {directives} }} }} }}')
        result = subprocess.run([nginx, '-t', '-p', f'{root}/', '-c', str(root / 'nginx.conf')],
                                capture_output=True, text=True)
        accepts.output = result.stderr
        return result.returncode == 0

    assert accepts(''), accepts.output
    assert accepts('pow_gate_endpoint /search/.pow/;'), accepts.output
    for endpoint in ('/', '//', '/pow', 'pow/', '.pow/'):
        assert not accepts(f'pow_gate_endpoint {endpoint};'), endpoint
    assert accepts('', 'pow_gate_client_redemptions 0;')
    assert not accepts('', 'pow_gate_client_redemptions many;')
    # Values from `set`, and literals, still work as a decision.
    assert accepts('set $d allow; pow_gate_decision $d;') and accepts('pow_gate_decision deny;')
    print('ok: an endpoint prefix that would swallow other paths is a configuration error')


with tempfile.TemporaryDirectory(prefix='pow-hardening-') as tmp:
    check_configuration(tmp)
    site = Site(Path(tmp) / 'site')
    try:
        for check in (check_paths, check_framing, check_capture, check_trap, check_nojs, check_decision, check_budget):
            check(site)
        assert 'exited on signal' not in site.log('error.log'), 'a worker crashed'
    except BaseException:
        print(site.log('error.log')[-3000:], file=sys.stderr)
        raise
    finally:
        site.stop()
print('PASS: security-review regressions')
