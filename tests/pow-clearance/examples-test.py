#!/usr/bin/env python3
"""The example includes and bundled rules, exercised in an isolated nginx.

    python3 tests/pow-clearance/examples-test.py <nginx> <module.so>

`nginx -t` proves that they parse. This checks what they promise: whom a limit
counts as one client, which limits stay on, and which decision wins.
"""
import http.client, os, shutil, signal, socket, subprocess, sys, tempfile, time
from pathlib import Path

nginx, module = (str(Path(p).resolve()) for p in sys.argv[1:3])
repo = Path(__file__).resolve().parents[2]

# examples/asn-policy.conf needs a GeoIP module; take the ASN from a header instead.
asn_policy = (repo / 'examples/asn-policy.conf').read_text()
begin, end = asn_policy.index('geoip2 '), asn_policy.index('# Replace these documentation-only')
asn_policy = asn_policy[:begin] + 'map $http_x_asn $pow_client_asn { default 0; "~^(?<asn>[0-9]+)$" $asn; }\n' + asn_policy[end:]

with socket.socket() as sock:
    sock.bind(('127.0.0.1', 0))
    port = sock.getsockname()[1]

with tempfile.TemporaryDirectory(prefix='pow-examples-') as tmp:
    root = Path(tmp)
    (root / 'logs').mkdir()
    (root / 'key').write_text('isolated-examples-suite-secret-key-32-bytes')
    (root / 'index.html').write_text('upstream-content')
    (root / 'asn.conf').write_text(asn_policy)
    shutil.copyfile(module, root / 'module.so')
    # The site-wide limits enforced (as after tuning), and in their shipped dry run.
    limits = (repo / 'examples/regular-traffic-limits.conf').read_text()
    (root / 'limits.conf').write_text(limits.replace('_dry_run on;', '_dry_run off;'))
    config = f'''load_module {root}/module.so;
pid {root}/nginx.pid; error_log {root}/error.log info; worker_processes 1; events {{ worker_connections 256; }}
http {{
 access_log off; set_real_ip_from 127.0.0.1; real_ip_header X-Test-IP;
 pow_gate_hmac_key_file {root}/key;
 pow_gate_verifier search_engines {{ fcrdns_suffix .invalid; }}
 map $http_user_agent $pow_decision {{ default challenge; }}
 include {root}/asn.conf;
 include {repo}/examples/link-previews.conf;
 include LIMITS;
 server {{
  listen 127.0.0.1:{port}; root {root}; add_header X-Difficulty $pow_gate_difficulty always;
  location / {{ pow_gate off; try_files /index.html =404; }}
  location /asn/ {{ pow_gate on; pow_gate_decision $pow_asn_decision; try_files /index.html =404; }}
  location /gated/ {{
   pow_gate on; pow_gate_decision $pow_decision_with_previews; try_files /index.html =404;
   limit_req zone=pow_previews burst=6 nodelay;
   limit_req zone=pow_previews_unverified burst=30 nodelay;
   limit_req_dry_run off;
  }}
 }}
}}'''

    def ask(path, ip='192.0.2.1', agent='browser', **headers):
        connection = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
        connection.request('GET', path, headers={'User-Agent': agent, 'X-Test-IP': ip, **headers})
        response = connection.getresponse()
        body = response.read()
        connection.close()
        return response.status, b'upstream-content' in body, response.headers.get('X-Difficulty')

    def run(limits_file, check):
        (root / 'nginx.conf').write_text(config.replace('LIMITS', str(limits_file)))
        subprocess.run([nginx, '-p', f'{root}/', '-c', str(root / 'nginx.conf')], check=True)
        try:
            check()
        finally:
            os.kill(int((root / 'nginx.pid').read_text()), signal.SIGQUIT)
            time.sleep(.4)

    def admitted(count, path, **request):
        return sum(ask(path, **request)[1] for _ in range(count))

    def enforced():
        # Burst 20 plus the first, and what 5 r/s refill while the loop runs.
        many = 60
        assert 20 <= admitted(many, '/', ip='192.0.2.1') < 35
        one_subnet = sum(ask('/', ip=f'2001:db8:1:1::{i:x}')[1] for i in range(1, many))
        assert 20 <= one_subnet < 35, f'one IPv6 /64 got {one_subnet} requests through'
        # Many networks together are not held to a total in front of the gate.
        assert all(ask('/', ip=f'2001:db8:2:{i:x}::1')[1] for i in range(400)), 'clients share a budget'
        print('ok: regular limits count an IPv6 /64 as one client, and nobody shares a total')

    def dry_run():
        assert admitted(60, '/', ip='192.0.2.9') == 60, 'the shipped file must only measure'
        bot = {'agent': 'Discordbot/2.0'}
        assert admitted(20, '/gated/', ip='192.0.2.10', **bot) in (7, 8)
        subnet = sum(ask('/gated/', ip=f'2001:db8:3:3::{i:x}', **bot)[1] for i in range(1, 21))
        assert subnet in (7, 8), f'one /64 got {subnet} previews'
        # 31 more fit the cap on the whole unverified tier, less what was used above.
        total = sum(ask('/gated/', ip=f'2001:db8:4:{i:x}::1', **bot)[1] for i in range(60))
        assert total < 30, f'{total} unverified previews from as many networks'
        # A verified fetcher is not held to that cap.
        assert ask('/gated/', ip='192.0.2.20', agent='facebookexternalhit/1.1', **{'X-Asn': '32934'})[1]
        assert ask('/gated/', ip='192.0.2.21')[0] == 200, 'visitors are not counted as previews'
        print('ok: preview limits stay on during a site-wide dry run, per /64 and in total')

        def difficulty(agent, asn):
            return ask('/asn/', ip='192.0.2.30', agent=agent, **{'X-Asn': asn})[::2]
        crawler = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'
        assert difficulty('browser', '64496') == (200, '200000')
        for agent in ('googlebot', crawler):
            assert difficulty(agent, '64496') == (200, '200000'), f'{agent} pays less from an elevated network'
            assert difficulty(agent, '1') == (200, '50000')
        assert difficulty('Mozilla/5.0; compatible; GPTBot/1.1', '64496')[0] == 403
        print('ok: a claimed crawler name does not lower an elevated network\'s price')

    try:
        run(root / 'limits.conf', enforced)
        run(repo / 'examples/regular-traffic-limits.conf', dry_run)
    except BaseException:
        print((root / 'error.log').read_text(errors='replace')[-2500:], file=sys.stderr)
        raise
print('PASS: example includes')
