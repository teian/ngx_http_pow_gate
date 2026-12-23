// What a challenge may and may not do with requests another website started, and
// how the site's own submissions come back. Real browsers, isolated nginx.
//
// The protected site is 127.0.0.1, the other website localhost: different sites,
// both trustworthy enough for fetch metadata without TLS.
import { chromium, firefox } from 'playwright';
import { mkdtempSync, writeFileSync, readFileSync, rmSync, mkdirSync, copyFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { createServer } from 'node:http';
import assert from 'node:assert/strict';

const nginx = resolve(process.env.POW_NGINX || '.nginx/nginx-1.31.7/objs/nginx');
const sourceModule = resolve(process.env.POW_MODULE || 'target/debug/libngx_http_pow_gate.so');
const root = mkdtempSync(join(tmpdir(), 'pow-cross-site-'));
mkdirSync(join(root, 'logs'));
copyFileSync(sourceModule, join(root, 'module.so'));
writeFileSync(join(root, 'key'), 'isolated-browser-test-secret-32-bytes');

const listen = handler => new Promise(done => {
 const server = createServer(handler);
 server.listen(0, () => done(server));
});
const html = (res, body, headers = {}) => { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', ...headers }); res.end(body); };

// The application behind the gate records what reaches it.
let seen = [];
const app = await listen((req, res) => {
 const chunks = [];
 req.on('data', chunk => chunks.push(chunk));
 req.on('end', () => {
  const path = req.url.split('?')[0];
  if (path === '/favicon.ico') return res.writeHead(404).end();
  if (path === '/login') return html(res, '<h1 id="in">in</h1>', { 'Set-Cookie': ['session=strict; SameSite=Strict; HttpOnly; Path=/', 'theme=lax; SameSite=Lax; Path=/'] });
  if (path === '/visit') return html(res, '<h1 id="in">in</h1>', { 'Set-Cookie': 'theme=lax; SameSite=Lax; Path=/' });
  if (path === '/forms') return html(res, `
   <form id="plain" method="post" action="/app/plain"><input name="note" value="a&amp;b=ü"><input name="submit" value="x"></form>
   <form id="upload" method="post" action="/app/upload" enctype="multipart/form-data"><textarea name="text">one\ntwo</textarea>
    <input type="file" name="file" id="file"><input type="file" name="none"></form>
   <form id="text" method="post" action="/app/text" enctype="text/plain"><input name="q" value="1=2 &amp; 3"><input name="r" value="4"></form>
   <form id="contained" method="post" action="/app/contained" enctype="multipart/form-data"><input name="a" value="b"></form>`);
  seen.push({ method: req.method, url: req.url, type: req.headers['content-type'] || '', cookie: req.headers.cookie || '', body: Buffer.concat(chunks).toString() });
  // Harmless only because of its header: scripts must not run on this origin.
  if (path === '/app/contained') return html(res, '<h1 id="upstream">upstream</h1><script>document.cookie = "escaped=1; path=/"</script>', { 'Content-Security-Policy': 'sandbox' });
  html(res, '<h1 id="upstream">upstream</h1>');
 });
});
const appPort = app.address().port;

const base = await new Promise(done => { const s = createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => done(`http://127.0.0.1:${p}`)); }); });
const evil = await listen((_req, res) => html(res, `
 <a id="link" href="${base}/app/unlink?id=5&amp;x=%3Cb%3E">look</a>
 <a id="auto" href="${base}/auto/unlink?id=5">look</a>
 <form id="form" method="post" action="${base}/app/email"><input name="email" value="evil@example"></form>
 <form id="multipart" method="post" action="${base}/app/email" enctype="multipart/form-data"><input name="email" value="evil@example"></form>`));
const evilBase = `http://localhost:${evil.address().port}`;

writeFileSync(join(root, 'nginx.conf'), `load_module ${root}/module.so;
pid ${root}/nginx.pid; error_log ${root}/error.log info;
worker_processes 2; events { worker_connections 128; }
http {
 access_log off; client_body_temp_path ${root}/body;
 pow_gate_hmac_key_file ${root}/key; pow_gate_difficulty 500; pow_gate_cookie_secure off;
 server { listen ${base.slice(7)};
  location / { proxy_pass http://127.0.0.1:${appPort}; }
  location /.pow/ { pow_gate on; }
  location /app/ { pow_gate on; proxy_pass http://127.0.0.1:${appPort}; }
  location /auto/ { pow_gate on; pow_gate_confirm_cross_site off; proxy_pass http://127.0.0.1:${appPort}; }
 }
}`);
execFileSync(nginx, ['-p', root + '/', '-c', join(root, 'nginx.conf')]);

async function suite(name) {
 const kind = name === 'firefox' ? firefox : chromium;
 const executablePath = name === 'firefox' ? process.env.POW_FIREFOX : process.env.POW_CHROMIUM;
 const browser = await kind.launch({ headless: true, ...(executablePath ? { executablePath } : {}) });
 try {
  async function scenario(title, run) {
   const context = await browser.newContext();
   seen = [];
   try {
    await run(await context.newPage(), context);
    console.log(`ok ${name}: ${title}`);
   } finally { await context.close(); }
  }
  const upstream = page => page.locator('#upstream').waitFor({ timeout: 25000 });
  const submit = (page, id) => page.evaluate(id => HTMLFormElement.prototype.submit.call(document.getElementById(id)), id);

  await scenario("another website's link is not opened with withheld cookies unasked", async page => {
   await page.goto(base + '/login');
   await page.goto(evilBase);
   await page.click('#link');
   const button = page.locator('#pow-confirm button');
   await button.waitFor({ timeout: 25000 });
   assert.match(await page.locator('#pow-confirm').innerText(), /\/app\/unlink\?id=5&x=%3Cb%3E/);
   assert(await button.isDisabled(), 'the button must not take a click meant for another page');
   assert.deepEqual(seen, [], 'nothing may reach the application before the visitor agrees');
   await button.click();
   await upstream(page);
   assert.equal(seen.length, 1);
   // Chromium counts the page's own reload as same-site and sends the cookie,
   // which is why it asks first. Firefox goes on withholding it.
   if (name === 'chromium') assert.match(seen[0].cookie, /session=strict/);
  });
  await scenario('without withheld cookies a cross-site visit continues by itself', async page => {
   await page.goto(base + '/visit');
   await page.goto(evilBase);
   await page.click('#link');
   await upstream(page);
   assert.deepEqual(seen.map(r => r.url), ['/app/unlink?id=5&x=%3Cb%3E']);
  });
  await scenario('pow_gate_confirm_cross_site off never asks', async page => {
   await page.goto(base + '/login');
   await page.goto(evilBase);
   await page.click('#auto');
   await upstream(page);
  });
  await scenario("another website's form is never submitted from the protected origin", async page => {
   for (const form of ['form', 'multipart']) {
    await page.goto(base + '/login');
    await page.goto(evilBase);
    await submit(page, form);
    await page.locator('#pow-confirm button').waitFor({ timeout: 25000 });
    await page.locator('#pow-confirm button').click();
    await upstream(page);
   }
   assert(seen.length === 2 && seen.every(r => r.method === 'GET' && r.body === ''), JSON.stringify(seen));
  });
  await scenario("the site's own form submission survives the challenge", async page => {
   await page.goto(base + '/forms');
   await submit(page, 'plain');
   await upstream(page);
   assert.deepEqual(seen.map(r => [r.method, r.url, r.body]), [['POST', '/app/plain', 'note=a%26b%3D%C3%BC&submit=x']]);
  });
  await scenario('an upload survives with its file', async page => {
   await page.goto(base + '/forms');
   await page.setInputFiles('#file', { name: 'höhe "1".txt', mimeType: 'text/plain', buffer: Buffer.from('file\r\ncontent\0') });
   await submit(page, 'upload');
   await upstream(page);
   assert.equal(seen.length, 1);
   const boundary = seen[0].type.match(/^multipart\/form-data; boundary=(.+)$/)[1];
   const parts = seen[0].body.split(`--${boundary}`).slice(1, -1).map(part => part.slice(2, -2));
   assert.equal(parts.length, 3);
   assert.equal(parts[0], 'Content-Disposition: form-data; name="text"\r\n\r\none\r\ntwo');
   assert.match(parts[1], /name="file"; filename="höhe %221%22.txt"\r\nContent-Type: text\/plain\r\n\r\nfile\r\ncontent\0$/);
   assert.match(parts[2], /name="none"; filename=""\r\nContent-Type: application\/octet-stream\r\n\r\n$/);
  });
  await scenario('a text/plain form survives byte for byte', async page => {
   await page.goto(base + '/forms');
   await submit(page, 'text');
   await upstream(page);
   assert.deepEqual(seen.map(r => [r.type, r.body]), [['text/plain', 'q=1=2 & 3\r\nr=4\r\n']]);
  });
  await scenario("the application's response headers keep containing the answer", async (page, context) => {
   await page.goto(base + '/forms');
   await submit(page, 'contained');
   await upstream(page);
   assert(!(await context.cookies()).some(c => c.name === 'escaped'), 'a sandboxed response ran script on the origin');
  });
 } finally { await browser.close(); }
}

try {
 // One browser after the other: they share the application's request list.
 for (const name of (process.env.POW_BROWSERS || 'chromium,firefox').split(',')) await suite(name);
} catch (error) {
 console.error(readFileSync(join(root, 'error.log'), 'utf8').slice(-3000));
 throw error;
} finally {
 execFileSync(nginx, ['-p', root + '/', '-c', join(root, 'nginx.conf'), '-s', 'quit']);
 app.close(); evil.close();
 app.closeAllConnections(); evil.closeAllConnections();
 await new Promise(done => setTimeout(done, 200));
 rmSync(root, { recursive: true, force: true });
}
