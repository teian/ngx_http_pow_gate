#!/usr/bin/env node
// Settings that work together, or against each other: nginx's own access rules,
// inherited and explicitly empty values, names browsers interpret, and proofs for
// paths that nginx rewrites. Runs an isolated nginx; start it from the repository root.
//
//   POW_NGINX=… POW_MODULE=… node tests/pow-clearance/configuration-test.mjs
import { request } from 'node:http';
import { connect, createServer } from 'node:net';
import { createHash } from 'node:crypto';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, copyFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';

const nginx = resolve(process.env.POW_NGINX || '.nginx/nginx-1.31.7/objs/nginx');
const root = mkdtempSync(join(tmpdir(), 'pow-config-'));
for (const name of ['logs', 'www/target']) mkdirSync(join(root, name), { recursive: true });
copyFileSync(resolve(process.env.POW_MODULE || 'target/debug/libngx_http_pow_gate.so'), join(root, 'module.so'));
writeFileSync(join(root, 'key'), 'isolated-configuration-test-key-32-bytes');
writeFileSync(join(root, 'www/index.html'), 'upstream-content');
writeFileSync(join(root, 'www/target/index.html'), 'upstream-content');
writeFileSync(join(root, 'page.html'), '<p id="custom">custom page</p>');
const port = await new Promise(done => { const s = createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => done(p)); }); });

const conf = (http, name = 'nginx.conf') => {
 writeFileSync(join(root, name), `load_module ${root}/module.so;
pid ${root}/nginx.pid; error_log ${root}/error.log info; worker_processes 1; events { worker_connections 128; }
http { log_format l '$uri $status $pow_gate_result $pow_gate_reason'; access_log ${root}/access.log l;
 pow_gate_hmac_key_file ${root}/key; pow_gate_difficulty 500; pow_gate_cookie_secure off;
 ${http}
}`);
 return ['-p', root + '/', '-c', join(root, name)];
};
const run = (...args) => spawnSync(nginx, args, { encoding: 'utf8' });
const accepts = http => run('-t', ...conf(http, 'candidate.conf'));

function send(method, path, { body, ...headers } = {}) {
 return new Promise((done, failed) => {
  const req = request({ host: '127.0.0.1', port, method, path, agent: false, headers: { Host: 'www.example.test', 'User-Agent': 'configuration', ...(body ? { 'Content-Length': Buffer.byteLength(body) } : {}), ...headers } }, res => {
   const chunks = []; res.on('data', c => chunks.push(c));
   res.on('end', () => done({ status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString() }));
  });
  req.setTimeout(5000, () => req.destroy(new Error('request stalled'))); req.on('error', failed); req.end(body);
 });
}
const b64 = bytes => Buffer.from(bytes).toString('base64url');
const algorithm = { name: 'ECDSA', hash: 'SHA-256' };
const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
const pubkey = b64(await crypto.subtle.exportKey('raw', pair.publicKey));
const sign = async text => b64(await crypto.subtle.sign(algorithm, pair.privateKey, new TextEncoder().encode(text)));
/** Solve on `endpoint` as `headers` say, and return the Set-Cookie header. */
async function solve(headers = {}, endpoint = '/.pow/') {
 const response = await send('GET', endpoint + 'challenge', { 'X-Pow-Key': pubkey, ...headers });
 assert.equal(response.status, 200, `challenge: ${response.status}`);
 const ch = JSON.parse(response.text), target = (1n << 256n) / BigInt(ch.difficulty);
 let nonce = 0; while (BigInt('0x' + createHash('sha256').update(ch.salt + nonce).digest('hex')) >= target) nonce++;
 const verified = await send('POST', endpoint + 'verify', { ...headers, body: JSON.stringify({ ...ch, nonce, pubkey, signature: await sign('pow-gate-redeem-v2 ' + ch.token) }) });
 assert.equal(verified.status, 204, `verify: ${verified.status}`);
 return verified.headers['set-cookie'][0];
}
const pair_of = cookie => cookie.split(';')[0];
const proof = async (path, method = 'GET') => { const ts = Math.floor(Date.now() / 1000); return `${await sign(`${method} ${path} ${ts}`)}.${ts}`; };
const admitted = response => response.text === 'upstream-content';

// Sections run in turn, and all of them, so one failure does not hide the next.
const failures = [];
async function section(title, check) {
 try { await check(); console.log('ok: ' + title); }
 catch (error) { failures.push(title); console.error(`FAIL: ${title}\n  ${String(error.message).split('\n').slice(0, 4).join('\n  ')}`); }
}

const args = conf(`
 map $http_user_agent $decision { default challenge; ~*denied deny; ~*unauthorized deny:401; ~*nojs challenge:nojs:1; }
 map $http_x_trusted $trusted { default 0; yes 1; }
 pow_gate_cookie_domain .example.test; pow_gate_page ${root}/page.html;
 server { listen 127.0.0.1:${port}; server_name www.example.test; root ${root}/www;
  pow_gate on; pow_gate_decision $decision; pow_gate_trusted $trusted;
  location / { try_files /index.html =404; }
  location /any/ { satisfy any; allow 127.0.0.1; deny all; try_files /index.html =404; }
  location /forbidden/ { allow 192.0.2.1; deny all; try_files /index.html =404; }
  location /strict/ { pow_gate_require_proof on; try_files /index.html =404; }
  location /pretty/ { pow_gate_require_proof on; try_files $uri /target/index.html; }
  location /target/ { pow_gate_require_proof on; }
  location /builtin/ { pow_gate_page ""; try_files /index.html =404; }
 }
 server { listen 127.0.0.1:${port}; server_name alone.example.test; root ${root}/www;
  pow_gate on; pow_gate_cookie_domain ""; location / { try_files /index.html =404; } }`);

let started = false;
try {
 const start = run(...args); assert.equal(start.status, 0, start.stderr); started = true;
 for (let i = 0; i < 100; i++) { try { if ((await send('GET', '/')).status) break; } catch { await new Promise(r => setTimeout(r, 20)); } }

 await section('deny is final, also under "satisfy any"', async () => {
  for (const path of ['/', '/any/']) {
   assert.equal((await send('GET', path, { 'User-Agent': 'denied' })).status, 403, path);
   assert.equal((await send('GET', path, { 'User-Agent': 'unauthorized' })).status, 401, path);
  }
  // A client the gate does not deny still needs either rule, not both.
  assert(!admitted(await send('GET', '/any/')));
 });
 await section('a denied client cannot use the endpoints either; trust still wins', async () => {
  for (const path of ['challenge', 'status', 'solver.js', 'trap', 'pass', 'unknown'])
   assert.equal((await send('GET', '/.pow/' + path, { 'User-Agent': 'denied', 'X-Pow-Key': pubkey })).status, 403, path);
  assert.equal((await send('POST', '/.pow/verify', { 'User-Agent': 'denied', body: '{}' })).status, 403);
  assert.equal((await send('GET', '/.pow/challenge', { 'User-Agent': 'denied', 'X-Trusted': 'yes', 'X-Pow-Key': pubkey })).status, 200);
  assert(admitted(await send('GET', '/', { 'User-Agent': 'denied', 'X-Trusted': 'yes' })));
 });
 await section("nginx's own access rules protect the content, and run after the gate", async () => {
  const Cookie = pair_of(await solve());
  assert.equal((await send('GET', '/forbidden/', { Cookie })).status, 403);
  // Documented: such a client still sees the challenge page first.
  assert.match((await send('GET', '/forbidden/')).text, /custom page/);
 });
 await section('an explicitly empty value ends inheritance', async () => {
  const shared = await solve();
  assert.match(shared, /; Domain=\.example\.test/);
  const own = await solve({ Host: 'alone.example.test' });
  assert.doesNotMatch(own, /Domain=/i);
  const visit = (Host, cookie) => send('GET', '/', { Host, Cookie: pair_of(cookie) });
  assert(admitted(await visit('www.example.test', shared)));
  assert(admitted(await visit('alone.example.test', own)));
  assert(!admitted(await visit('alone.example.test', shared)), 'a clearance shared by the domain opened a host-only server');
  assert.match((await send('GET', '/')).text, /custom page/);
  assert.match((await send('GET', '/builtin/')).text, /pow-progress/);
 });
 await section('a proof holds for the path as sent, decoded, and across an internal redirect', async () => {
  const Cookie = pair_of(await solve());
  const fetched = async (path, signed, method) => admitted(await send('GET', path, { Cookie, 'Sec-Fetch-Dest': 'empty', ...(signed ? { 'X-Pow-Proof': await proof(signed, method) } : {}) }));
  assert(await fetched('/strict/x?q=1', '/strict/x'));
  assert(await fetched('/strict/h%C3%B6he%20x?q=1', '/strict/h%C3%B6he%20x'), 'signed as sent');
  assert(await fetched('/strict/h%C3%B6he%20x?q=1', '/strict/höhe x'), 'signed as documented, decoded');
  assert(await fetched('/pretty/page', '/pretty/page'), 'redirected internally');
  assert(!await fetched('/strict/x'), 'no proof');
  for (const [path, signed, method] of [['/strict/x', '/strict/y'], ['/strict/x?q=1', '/strict/x?q=1'], ['/strict/x', '/strict/x', 'POST'], ['/strict/h%C3%B6he', '/strict/h%C3%B6h'], ['/pretty/page', '/pretty/other']])
   assert(!await fetched(path, signed, method), `${signed} must not open ${path}`);
 });
 await section('a submission that cannot succeed is refused before its body is read', async () => {
  const head = agent => `POST /.pow/verify HTTP/1.1\r\nHost: www.example.test\r\nUser-Agent: ${agent}\r\nContent-Length: 100\r\n\r\n`;
  const answer = agent => new Promise(done => {
   const socket = connect(port, '127.0.0.1', () => socket.write(head(agent)));
   socket.setTimeout(700, () => { socket.destroy(); done('waits for the body'); });
   socket.once('data', data => { socket.destroy(); done(data.toString().split('\r\n')[0]); });
  });
  assert.equal(await answer('nojs'), 'HTTP/1.1 400 Bad Request');
  assert.equal(await answer('configuration'), 'waits for the body');
 });
 await section('the solver URL does not reveal the module version', async () => {
  const { text } = await send('GET', '/builtin/');
  assert.match(text, /solver\.js\?v=[\w-]{43}"/);
  assert(!text.includes(readFileSync('src/ngx-http-pow-gate/Cargo.toml', 'utf8').match(/^version = "(.+)"/m)[1]));
 });
 await section('a verifier name may be defined only once', async () => {
  const block = name => `pow_gate_verifier ${name} { fcrdns_suffix .invalid; }`;
  assert.equal(accepts(block('a') + block('b')).status, 0);
  const twice = accepts(block('a') + block('b') + block('a'));
  assert.notEqual(twice.status, 0); assert.match(twice.stderr, /"a".*(already|twice)/i);
 });
 await section('a cookie name prefix that browsers would reject is a configuration error', async () => {
  const gate = settings => accepts(`server { listen 127.0.0.1:${port}; location / { pow_gate on; ${settings} } }`.replace('listen 127.0.0.1:' + port, 'listen unix:' + root + '/s.sock')).status === 0;
  const secure = 'pow_gate_cookie_secure on;';
  assert(gate(''));
  for (const good of [`pow_gate_cookie_name __Host-pow; ${secure}`, 'pow_gate_cookie_name __Host-pow; pow_gate_cookie_samesite None;', 'pow_gate_cookie_name __Secure-pow; pow_gate_cookie_partitioned on;', `pow_gate_cookie_name __Secure-pow; ${secure} pow_gate_cookie_domain .example.test;`])
   assert(gate(good), good);
  for (const bad of ['pow_gate_cookie_name __Host-pow;', `pow_gate_cookie_name __Host-pow; ${secure} pow_gate_cookie_domain .example.test;`, `pow_gate_cookie_name __host-pow; ${secure} pow_gate_cookie_path /app/;`, 'pow_gate_cookie_name __Secure-pow;'])
   assert(!gate(bad), bad);
 });
 assert(!readFileSync(join(root, 'error.log'), 'utf8').includes('exited on signal'), 'a worker crashed');
 assert.equal(failures.length, 0, `${failures.length} section(s) failed`);
 console.log('PASS: configuration interactions');
} finally {
 if (started) run(...args, '-s', 'quit');
 await new Promise(done => setTimeout(done, 300));
 rmSync(root, { recursive: true, force: true });
}
