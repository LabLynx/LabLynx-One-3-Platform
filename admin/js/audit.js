// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
import { call } from './api.js';
import { attempt, button, field, h, say, table } from './ui.js';

const PAGE = 100;
const CATEGORIES = ['apikey.create', 'apikey.delete', 'auth.emergency_issued', 'auth.emergency_refused', 'auth.emergency_signin', 'auth.signin', 'auth.signout', 'config.update', 'mail.queue',
  'membership.add', 'membership.remove', 'membership.update', 'team.archive', 'team.create', 'team.delete',
  'team.restore', 'team.update', 'user.create', 'user.delete', 'user.update'];
const shortText = (v) => { const s = v === null || v === undefined ? '' : String(v); return s.length > 120 ? `${s.slice(0, 120)}...` : s; };

export async function audit(el) {
  const list = h('div');
  const category = h('input', { type: 'text', list: 'audit-categories', autocomplete: 'off' });
  const since = h('input', { type: 'date' });
  const until = h('input', { type: 'date' });
  const more = button('Show more', () => attempt(() => load(true)), { hidden: true });
  let rows = [];
  let cursor = null;

  async function load(next = false) {
    const parts = [`limit=${PAGE}`];
    if (category.value.trim()) parts.push(`category=${encodeURIComponent(category.value.trim())}`);
    if (since.value) parts.push(`since=${since.value}`);
    if (until.value) parts.push(`until=${until.value}`);
    if (next && cursor) parts.push(`cursor=${cursor}`);
    const query = parts.join('&');
    const got = await call('GET', `/oap/audit?${query}`);
    rows = next ? rows.concat(got.events) : got.events;
    cursor = got.next;
    more.hidden = !cursor;
    const columns = [
      { title: 'Entry', cell: (e) => String(e.id) },
      { title: 'When', cell: (e) => e.at },
      { title: 'Who', cell: (e) => e.fullname || e.actor_kind },
      { title: 'Category', cell: (e) => e.category },
      { title: 'What', cell: (e) => e.target },
      { title: 'Before', cell: (e) => shortText(e.old_value) },
      { title: 'After', cell: (e) => shortText(e.new_value) },
    ];
    list.replaceChildren(rows.length ? table('Audit log, newest first', columns, rows) : h('p', { class: 'empty' }, 'Nothing matches.'));
  }

  // #103 R89: PASS, FAIL or INCOMPLETE. Only PASS says the log was not altered; INCOMPLETE is never shown as either.
  const verify = () => attempt(async () => {
    const r = await call('GET', '/oap/audit/verify');
    const restores = (r.outside_copy && r.outside_copy.restore_records) || [];
    const restoreText = restores.length ? ` ${restores.length} restore record(s) set aside ${restores.reduce((n, x) => n + x.set_aside, 0)} copies: the history has a recorded break.` : '';
    if (r.result === 'PASS') say(`Passed: the log matches its outside copy. ${r.checked} entries checked. ${r.anchor_note || ''}${restoreText}`.trim());
    else if (r.result === 'FAIL') say(`Failed: the log or its outside copy was altered or is missing. ${r.reason || ''}${restoreText}`.trim(), false);
    else say(`Incomplete: a comparison couldn't be made, so nothing is proved either way. ${r.reason || ''}${restoreText}`.trim(), false);
  });

  await load();
  el.append(h('h1', { tabindex: '-1' }, 'Audit log'),
    h('p', { class: 'lead' }, 'Every change, newest first. A category is a whole name, or its first part, such as team.'),
    h('p', { class: 'lead' }, 'Nothing is left out, because every change the platform records is here.'),
    h('form', { role: 'search', class: 'bar', onsubmit: (e) => { e.preventDefault(); attempt(() => load()); } },
      h('div', { class: 'grow' }, field('Category', category)),
      field('From', since), field('To', until),
      h('datalist', { id: 'audit-categories' }, CATEGORIES.map((c) => h('option', { value: c }))),
      h('button', { type: 'submit' }, 'Filter')),
    h('div', { class: 'bar' }, h('button', { type: 'button', class: 'primary', onclick: verify }, 'Verify the log')),
    list, more);
}
