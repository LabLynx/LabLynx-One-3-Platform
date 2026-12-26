// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
// #157 A16 (T30): draws the real administration program's Name reviews screen in a local headless browser against a stand-in
// platform, approves one held web name and refuses another, and writes what happened as JSON on its last line.
//   node tests/admin_reviews_probe.mjs <playwright index.mjs> <admin folder> <shots folder>
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';

const [PW, ADMIN, SHOTS] = process.argv.slice(2);
const { chromium } = await import(PW);
fs.mkdirSync(SHOTS, { recursive: true });
const TYPES = { '.html': 'text/html', '.js': 'application/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.json': 'application/json' };
let waiting = [
  { lab: 11, name: 'Quest Labs East', web_name: 'quest-diagnostics', close_to: 'questdiagnostics', asked_at: '2026-12-25T15:04:00+00:00' },
  { lab: 12, name: 'Euro Fins Testing', web_name: 'eurofins', close_to: 'eurofins', asked_at: '2026-12-25T16:20:00+00:00' },
];
const posts = [];
const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  const send = (code, type, body) => { res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store' }); res.end(body); };
  if (u.pathname.startsWith('/platform/admin/')) {
    let f = path.join(ADMIN, u.pathname.slice('/platform/admin/'.length) || 'index.html');
    if (!fs.existsSync(f) || fs.statSync(f).isDirectory()) f = path.join(ADMIN, 'index.html');
    return send(200, TYPES[path.extname(f)] || 'application/octet-stream', fs.readFileSync(f));
  }
  const json = (o) => send(200, 'application/json', JSON.stringify(o));
  if (u.pathname === '/platform/api/v2/oap/session') return json({ userid: 1, team: 1, fullname: 'Site Administrator', is_sysadmin: 1, teams: [], via: 'session', csrf_token: 'x', read_only: 0, can_write: 1, apps: null, limits: {} });
  if (u.pathname.endsWith('/oap/notices')) return json({ notices: waiting.length ? [{ id: 'welcome_review', kind: 'welcome_review', count: waiting.length, message: `${waiting.length} lab web names close to a well-known laboratory's are waiting for your review (Name reviews).` }] : [] });
  if (u.pathname.endsWith('/oap/welcome-reviews')) return json(waiting);
  const m = u.pathname.match(/\/oap\/labs\/(\d+)\/welcome\/(approve|refuse)$/);
  if (m && req.method === 'POST') {
    posts.push([Number(m[1]), m[2]]);
    waiting = waiting.filter((r) => r.lab !== Number(m[1]));
    return json({ lab: Number(m[1]), review: m[2] === 'approve' ? 'approved' : 'refused' });
  }
  return send(200, 'application/json', req.method === 'GET' ? '[]' : '{}');
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const ORIGIN = 'http://127.0.0.1:' + server.address().port;
const browser = await chromium.launch({ executablePath: process.env.LABLYNX_BROWSER || undefined });
const out = { errors: [] };
const page = await (await browser.newContext({ viewport: { width: 1920, height: 760 } })).newPage();
page.on('pageerror', (e) => out.errors.push(String(e).slice(0, 200)));
await page.goto(ORIGIN + '/platform/admin/#reviews', { waitUntil: 'load' });
await page.waitForSelector('table');
await page.waitForTimeout(500);
out.badge = await page.evaluate(() => { const b = document.querySelector('.topnav a[data-screen=reviews] .count'); return b && !b.hidden ? b.textContent : null; });
out.notice = await page.evaluate(() => (document.querySelector('.notice') || {}).textContent || '');
out.rowsBefore = await page.locator('tbody tr').count();
await page.screenshot({ path: path.join(SHOTS, 'reviews-list.png') });
await page.click('button:has-text("Approve")');
await page.waitForSelector('dialog[open]');
await page.screenshot({ path: path.join(SHOTS, 'reviews-confirm.png') });
await page.click('dialog button[type=submit]');
await page.waitForFunction(() => document.querySelectorAll('tbody tr').length === 1);
await page.click('button:has-text("Refuse")');
await page.waitForSelector('dialog[open]');
await page.click('dialog button[type=submit]');
await page.waitForSelector('p.empty');
await page.waitForTimeout(300);
out.badgeAfter = await page.evaluate(() => { const b = document.querySelector('.topnav a[data-screen=reviews] .count'); return b && !b.hidden ? b.textContent : null; });
out.empty = await page.evaluate(() => document.querySelector('p.empty').textContent);
out.posts = posts;
await page.screenshot({ path: path.join(SHOTS, 'reviews-empty.png') });
await browser.close();
server.close();
console.log(JSON.stringify(out));
