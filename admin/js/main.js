// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
// The frame: sign-in, the refusal for anyone who is not a site administrator, and the screens.
import { ApiError, call, loadSession, signInAddress, signOut, watchActivity } from './api.js';
import { attempt, button, h, holdWrites, icon, plain, quiet, say, useNotice } from './ui.js';
import { overview } from './overview.js';
import { mail, other, security, settings, storage } from './settings.js';
import { keys } from './keys.js';
import { people } from './people.js';
import { teams } from './teams.js';
import { providers } from './providers.js';
import { audit } from './audit.js';
import { jobs } from './jobs.js';
import { reviews } from './reviews.js';
let watching = false;     // the activity signal is armed once (#103 R42)
import { applications } from './applications.js';

const SCREENS = [
  ['overview', 'Overview', overview],
  ['settings', 'Site settings', settings],
  ['mail', 'Mail', mail],
  ['keys', 'API keys', keys],
  ['people', 'People', people],
  ['teams', 'Teams', teams],
  ['providers', 'Sign-in providers', providers],
  ['security', 'Security', security],
  ['storage', 'File storage', storage],
  ['jobs', 'Background jobs', jobs],
  ['other', 'Other server settings', other],
  ['applications', 'Applications', applications],
  ['audit', 'Audit log', audit],
  ['reviews', 'Reviews', reviews],
];
const app = document.getElementById('app');
const ctx = { session: null };

function gate(title, words, ...actions) {
  document.title = 'LabLynx OAP Admin';
  app.replaceChildren(h('main', { class: 'gate', id: 'screen', tabindex: '-1' }, h('p', { class: 'lead' }, 'LabLynx OAP Admin'), h('h1', null, title), words.map((w) => h('p', null, w)), actions));
}

function signInScreen(words) {
  gate('Sign in', [words],
    h('a', { class: 'button primary', href: signInAddress(), onclick: (e) => { e.currentTarget.href = signInAddress(); } }, icon('signin'), 'Sign in'));
}

async function leave() {
  await attempt(async () => {
    const away = await signOut();
    if (away) location.assign(away);
    else signInScreen('You are signed out.');
  });
}

// #110 R29, #103 R115 (7) (D.4810): each site administrator's one write-lock notice for each lock time, at their next
// sign-in in its last 48 hours. The platform decides whether there is one, gives it once and audits it; this only shows it.
// Its words are the platform's, which name no application.
export function lockNoticeText(list) {
  const n = (list || []).find((x) => x && x.kind === 'write_lock');
  return n ? n.message : null;
}

// #157 A16: held lab web names waiting for a site administrator (a count, shown until the list is empty).
export function reviewNoticeText(list) {
  const n = (list || []).find((x) => x && x.kind === 'welcome_review');
  return n ? n.message : null;
}

function reviewBadge(n) {
  for (const b of document.querySelectorAll('.topnav a[data-screen=reviews] .count')) {
    b.textContent = n ? String(n) : '';
    b.hidden = !n;
  }
}

async function lockNotice() {
  try {
    const got = await call('GET', '/oap/notices');
    const text = lockNoticeText(got && got.notices);
    const held = (got && got.notices || []).find((x) => x && x.kind === 'welcome_review');
    if (held) reviewBadge(held.count);
    const words = [text, reviewNoticeText(got && got.notices)].filter(Boolean).join(' ');
    if (words) say(words, false);
  } catch (e) { /* no notice shown; Overview's tile and warning still say it */ }
}

// #157 D.5792 (R5): the administration's own menu runs across the top, never down the left. Items that do not fit one row
// go under a More item; on a phone the whole menu opens from the Menu button, one under another.
function frame() {
  const items = SCREENS.map(([id, label]) => h('li', null, h('a', { href: `#${id}`, 'data-screen': id }, icon(id === 'reviews' ? 'security' : id), label, h('span', { class: 'count', hidden: true }))));
  const row = h('ul', { class: 'row' }, items);
  const more = h('div', { class: 'more', hidden: true },
    h('details', null, h('summary', null, 'More'), h('ul', { class: 'overflow' })));
  const nav = h('nav', { class: 'topnav', id: 'topnav', 'aria-label': 'Main' }, row, more);
  const menu = h('button', { type: 'button', class: 'menu', 'aria-controls': 'topnav', 'aria-expanded': 'false',
    onclick: () => setMenu(!nav.classList.contains('open')) }, icon('menu'), 'Menu');
  function setMenu(open) {
    nav.classList.toggle('open', open);
    menu.setAttribute('aria-expanded', String(open));
  }
  // Fit: every item back in the row, then move the last ones into More until the row is one line.
  function fit() {
    const spill = more.querySelector('.overflow');
    for (const li of [...spill.children]) row.append(li);
    more.hidden = true;
    more.querySelector('details').open = false;
    if (nav.classList.contains('open') || getComputedStyle(nav).display === 'none') return;
    let guard = items.length;
    while (guard-- > 0 && row.scrollWidth > row.clientWidth + 1 && row.children.length > 1) {
      more.hidden = false;
      spill.prepend(row.lastElementChild);
    }
  }
  nav.addEventListener('click', (e) => { if (e.target.closest('a')) { setMenu(false); more.querySelector('details').open = false; } });
  window.addEventListener('resize', fit);
  document.addEventListener('reviews-count', (e) => reviewBadge(e.detail));
  const banner = h('p', { class: 'banner', hidden: true });
  const notice = h('div', { class: 'notice' });
  const screen = h('div');
  useNotice(notice);
  app.replaceChildren(
    h('header', { class: 'top' }, h('span', { class: 'brand' }, 'LabLynx OAP Admin'),
      h('span', { class: 'who' }, ctx.session.fullname), menu,
      h('button', { type: 'button', onclick: leave }, icon('signout'), h('span', { class: 'word' }, 'Sign out'))),
    nav, h('div', { class: 'frame' }, h('main', { id: 'screen', tabindex: '-1' }, banner, notice, screen)));
  fit();

  const hold = () => holdWrites(screen, !ctx.session.can_write);
  new MutationObserver(hold).observe(screen, { childList: true, subtree: true });

  let showing = 0;
  async function show() {
    const id = location.hash.slice(1);
    const [name, label, draw] = SCREENS.find((s) => s[0] === id) || SCREENS[0];
    const mine = (showing += 1);
    quiet();
    for (const a of nav.querySelectorAll('a')) {
      if (a.dataset.screen === name) a.setAttribute('aria-current', 'page');
      else a.removeAttribute('aria-current');
    }
    document.title = `${label} - LabLynx OAP Admin`;
    const el = h('div');
    screen.replaceChildren(h('p', { class: 'hint' }, 'Loading.'));
    try {
      ctx.session = await loadSession();
      if (!watching) {
        watching = true;
        watchActivity((e) => say(e && e.status === 401 ? 'Your session has ended. Copy anything unsaved, then sign in again.'
          : 'Your activity could not reach the platform: the session may end while you work. Save your work.', false));
        lockNotice();
      }
      if (mine !== showing) return;
      banner.hidden = Boolean(ctx.session.can_write);
      banner.textContent = 'This installation is read-only. Nothing can be changed until read-only is turned off through the API.';
      await draw(el, ctx);
    } catch (err) {
      if (mine !== showing) return;
      if (err instanceof ApiError && err.status === 401) { signInScreen('Your session has ended. Sign in again.'); return; }
      screen.replaceChildren();
      say(plain(err), false);
      return;
    }
    if (mine !== showing) return;
    screen.replaceChildren(el);
    hold();
    const title = el.querySelector('h1');
    if (title && document.activeElement !== document.body) title.focus();
  }
  window.addEventListener('hashchange', show);
  window.addEventListener('signedout', () => signInScreen('Your session has ended. Sign in again.'));
  return show();
}

async function start() {
  try {
    ctx.session = await loadSession();
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) signInScreen('Sign in with this installation\'s identity provider.');
    else gate('The platform did not answer', [plain(err)], button('Try again', () => location.reload(), { class: 'primary' }));
    return;
  }
  if (!ctx.session.is_sysadmin) {
    gate('Not a site administrator', ['You are not a site administrator, so this program is closed to you. Sign in with another account, or ask a site administrator.'],
      button('Sign out', leave, { class: 'primary' }));
    return;
  }
  await frame();
}

// The skip link moves focus; the address after the # names a screen, so it stays as it is.
document.querySelector('.skip').addEventListener('click', (e) => {
  e.preventDefault();
  document.getElementById('screen')?.focus();
});

start();
