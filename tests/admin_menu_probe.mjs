// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
// #157 D.5792 (R5): draws the real administration program (admin/) in a local headless browser against a stand-in platform and
// writes what it drew as JSON on its last line, for tests/unit/test_admin_top_menu_157.py to judge. No network, no database.
//   node tests/admin_menu_probe.mjs <playwright index.mjs> <admin folder> <shots folder>
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';

const [PW, ADMIN, SHOTS] = process.argv.slice(2);
const { chromium } = await import(PW);
fs.mkdirSync(SHOTS, { recursive: true });
const TYPES = { '.html': 'text/html', '.js': 'application/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.json': 'application/json' };
const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  const send = (code, type, body) => { res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store' }); res.end(body); };
  if (u.pathname.startsWith('/platform/admin/')) {
    let f = path.join(ADMIN, u.pathname.slice('/platform/admin/'.length) || 'index.html');
    if (!fs.existsSync(f) || fs.statSync(f).isDirectory()) f = path.join(ADMIN, 'index.html');
    return send(200, TYPES[path.extname(f)] || 'application/octet-stream', fs.readFileSync(f));
  }
  if (u.pathname === '/platform/api/v2/oap/session') return send(200, 'application/json', JSON.stringify({ userid: 1, team: 1, fullname: 'Site Administrator', is_sysadmin: 1, teams: [], via: 'session', csrf_token: 'x', read_only: 0, can_write: 1, apps: null, limits: {} }));
  if (u.pathname.endsWith('/notices')) return send(200, 'application/json', '{"notices":[]}');
  return send(200, 'application/json', req.method === 'GET' ? '[]' : '{}');
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const ORIGIN = 'http://127.0.0.1:' + server.address().port;
const browser = await chromium.launch({ executablePath: process.env.LABLYNX_BROWSER || undefined });
const out = { errors: [], views: {} };
async function view(name, width, height) {
  const ctx = await browser.newContext({ viewport: { width, height } });
  const page = await ctx.newPage();
  page.on('pageerror', (e) => out.errors.push(name + ': ' + String(e).slice(0, 200)));
  await page.goto(ORIGIN + '/platform/admin/#teams', { waitUntil: 'load' });
  await page.waitForSelector('nav.topnav', { state: 'attached' });
  await page.waitForTimeout(600);
  const measure = () => page.evaluate(() => {
    const box = (e) => { if (!e) return null; const r = e.getBoundingClientRect(); return { x: Math.round(r.x), y: Math.round(r.y), w: Math.round(r.width), h: Math.round(r.height) }; };
    const nav = document.querySelector('nav.topnav'), main = document.getElementById('screen'), more = document.querySelector('.topnav .more');
    const vis = (e) => !!e && !e.hidden && getComputedStyle(e).display !== 'none' && e.getBoundingClientRect().width > 0;
    const rowItems = Array.from(document.querySelectorAll('.topnav .row > li')).filter(vis).map((l) => l.textContent.trim());
    return { nav: box(nav), navShown: vis(nav), main: box(main), top: box(document.querySelector('header.top')), rowItems,
      moreShown: vis(more), overflowItems: Array.from(document.querySelectorAll('.topnav .overflow > li')).map((l) => l.textContent.trim()),
      menuButton: vis(document.querySelector('button.menu')), leftMenus: document.querySelectorAll('.side, nav.side').length,
      current: (document.querySelector('.topnav a[aria-current=page]') || {}).textContent || null,
      scrollX: document.documentElement.scrollWidth > document.documentElement.clientWidth + 1,
      total: document.querySelectorAll('.topnav a[data-screen]').length };
  });
  const r = { open: await measure() };
  await page.screenshot({ path: path.join(SHOTS, 'admin-' + name + '.png') });
  if (r.open.moreShown) {
    await page.click('.topnav .more summary');
    await page.waitForTimeout(150);
    r.moreOpen = await page.evaluate(() => Array.from(document.querySelectorAll('.topnav .overflow li')).filter((l) => l.getBoundingClientRect().height > 0).length);
    await page.screenshot({ path: path.join(SHOTS, 'admin-' + name + '-more.png') });
    await page.click('.topnav .overflow a');
    await page.waitForTimeout(500);
    r.afterMore = await page.evaluate(() => ({ hash: location.hash, openDetails: document.querySelector('.topnav .more details').open }));
  }
  if (r.open.menuButton) {
    await page.click('button.menu');
    await page.waitForTimeout(150);
    r.menuOpen = await measure();
    await page.screenshot({ path: path.join(SHOTS, 'admin-' + name + '-menu.png') });
  }
  out.views[name] = r;
  await ctx.close();
}
await view('wide', 1920, 800);
await view('medium', 900, 800);
await view('narrow', 1280, 800);
await view('phone', 390, 800);
await browser.close();
server.close();
console.log(JSON.stringify(out));
