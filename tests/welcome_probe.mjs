// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
// #157 step 4 (R13, R14): draws a lab's real Welcome page and sign-in screen (as the Platform built them, dumped by
// tests/unit/test_welcome_157.py) in a local headless browser at a desktop and a phone width, and writes what it drew as JSON on its
// last line. No network, no database. The dump folder holds page.html, signin.html, notfound.html and files/<id>.
//   node tests/welcome_probe.mjs <playwright index.mjs> <dump folder> <shots folder>
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';

const [PW, DUMP, SHOTS] = process.argv.slice(2);
const { chromium } = await import(PW);
fs.mkdirSync(SHOTS, { recursive: true });
const meta = JSON.parse(fs.readFileSync(path.join(DUMP, 'meta.json'), 'utf8'));
const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  const send = (code, type, body) => { res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store' }); res.end(body); };
  if (u.pathname === '/' + meta.web) return send(200, 'text/html; charset=utf-8', fs.readFileSync(path.join(DUMP, 'page.html')));
  if (u.pathname === '/' + meta.web + '/sign-in') return send(200, 'text/html; charset=utf-8', fs.readFileSync(path.join(DUMP, 'signin.html')));
  if (u.pathname === '/nothing-here') return send(404, 'text/html; charset=utf-8', fs.readFileSync(path.join(DUMP, 'notfound.html')));
  const m = /^\/[a-z0-9-]+\/file\/(\d+)$/.exec(u.pathname);
  if (m && fs.existsSync(path.join(DUMP, 'files', m[1]))) return send(200, meta.types[m[1]] || 'application/octet-stream', fs.readFileSync(path.join(DUMP, 'files', m[1])));
  return send(404, 'text/plain', 'none');
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const ORIGIN = 'http://127.0.0.1:' + server.address().port;
const browser = await chromium.launch({ executablePath: process.env.LABLYNX_BROWSER || undefined });
const out = { errors: [], views: {} };
async function view(name, width, height, url, shot) {
  const ctx = await browser.newContext({ viewport: { width, height }, javaScriptEnabled: false });
  const page = await ctx.newPage();
  page.on('pageerror', (e) => out.errors.push(name + ': ' + String(e).slice(0, 200)));
  const resp = await page.goto(ORIGIN + url, { waitUntil: 'load' });
  await page.waitForTimeout(300);
  const info = await page.evaluate(() => {
    const css = (e, p) => (e ? getComputedStyle(e)[p] : null);
    const bar = document.querySelector('.bar'), h1 = document.querySelector('h1'), big = document.querySelector('a.big'), signin = document.querySelector('a.signin');
    const imgs = [...document.querySelectorAll('img')].map((i) => ({ w: i.naturalWidth, shown: i.getBoundingClientRect().width, alt: i.alt, src: i.getAttribute('src').slice(0, 30) }));
    const links = [...document.querySelectorAll('a')].map((a) => ({ text: a.textContent.trim(), href: a.getAttribute('href') }));
    return { title: document.title, h1: h1 && h1.textContent, barBg: css(bar, 'backgroundColor'), bigBg: css(big, 'backgroundColor'), signinShown: !!signin && signin.getBoundingClientRect().width > 0,
      scrollX: document.documentElement.scrollWidth > window.innerWidth + 1, imgs, links, scripts: document.querySelectorAll('script').length, text: document.body.innerText.slice(0, 600),
      width: window.innerWidth };
  });
  info.status = resp.status();
  await page.screenshot({ path: path.join(SHOTS, shot), fullPage: true });
  await ctx.close();
  out.views[name] = info;
}
await view('desktop', 1280, 900, '/' + meta.web, 'welcome-desktop.png');
await view('phone', 390, 800, '/' + meta.web, 'welcome-phone.png');
await view('signin', 1100, 700, '/' + meta.web + '/sign-in', 'signin-desktop.png');
await view('signinPhone', 390, 700, '/' + meta.web + '/sign-in', 'signin-phone.png');
await view('notfound', 1100, 500, '/nothing-here', 'not-found.png');
await browser.close();
server.close();
console.log(JSON.stringify(out));
