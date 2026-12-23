// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
import { call } from './api.js';
import { attempt, button, field, h, say, table } from './ui.js';

const PAGE = 100;
const CATEGORIES = ['apikey.create', 'apikey.delete', 'auth.emergency_issued', 'auth.emergency_refused', 'auth.emergency_signin', 'auth.signin', 'auth.signout', 'config.update', 'mail.queue',
  'membership.add', 'membership.remove', 'membership.update', 'team.archive', 'team.create', 'team.delete',
  'team.restore', 'team.update', 'user.create', 'user.delete', 'user.update'];
const shortText = (v) => { const s = v === null || v === undefined ? '' : String(v); return s.length > 120 ? `${s.slice(0, 120)}...` : s; };

const KINDS = [['entries', 'Entry'], ['items', 'Item'], ['entries_templates', 'Entry template'], ['items_types', 'Item type']];
const CSV_NAME = 'access-report.csv';

// The report's request: a record (kind and number) or a person, and the dates. Returns null when neither is named.
export function reportQuery({ kind, number, person, since, until }, extra = {}) {
  const parts = [];
  const n = String(number || '').trim();
  if (n) parts.push(`record=${encodeURIComponent(`${kind}:${n}`)}`);
  if (person) parts.push(`person=${encodeURIComponent(person)}`);
  if (!parts.length) return null;
  if (since) parts.push(`since=${encodeURIComponent(since)}`);
  if (until) parts.push(`until=${encodeURIComponent(until)}`);
  for (const [k, v] of Object.entries(extra)) parts.push(`${k}=${encodeURIComponent(v)}`);
  return parts.join('&');
}

// H-24: who saw a record, or what a person saw, with a CSV file of the same rows. Each search and each file is recorded
// by the platform as an entry of its own.
function accessReport() {
  const kind = h('select', null, KINDS.map(([v, label]) => h('option', { value: v }, label)));
  const number = h('input', { type: 'number', min: '1', step: '1', inputmode: 'numeric', autocomplete: 'off' });
  const person = h('select', null, h('option', { value: '' }, 'Nobody chosen'));
  const since = h('input', { type: 'date' });
  const until = h('input', { type: 'date' });
  const out = h('div');
  const more = button('Show more', () => attempt(() => run(true)), { hidden: true });
  let rows = [];
  let cursor = null;
  let loaded = false;

  const values = () => ({ kind: kind.value, number: number.value, person: person.value, since: since.value, until: until.value });

  async function people() {
    if (loaded) return;
    loaded = true;
    const got = await call('GET', '/users?limit=500');
    person.append(...got.map((u) => h('option', { value: String(u.userid) }, u.fullname || u.email)));
  }

  async function run(next = false) {
    const query = reportQuery(values(), { limit: PAGE, ...(next && cursor ? { cursor } : {}) });
    if (!query) { say('Choose a person, or give a record number.', false); return; }
    const got = await call('GET', `/oap/audit/access-report?${query}`);
    rows = next ? rows.concat(got.rows) : got.rows;
    cursor = got.next;
    more.hidden = !cursor;
    const columns = [
      { title: 'When', cell: (r) => r.at },
      { title: 'Person', cell: (r) => r.person },
      { title: 'Access', cell: (r) => r.access },
      { title: 'Record', cell: (r) => `${r.kind} ${r.record_id}` },
      { title: 'Application', cell: (r) => r.application },
      { title: 'Entry', cell: (r) => String(r.event_id) },
    ];
    out.replaceChildren(rows.length ? table('Access report, newest first', columns, rows) : h('p', { class: 'empty' }, 'Nobody saw it in that time.'));
  }

  const download = () => attempt(async () => {
    const query = reportQuery(values(), { format: 'csv' });
    if (!query) { say('Choose a person, or give a record number.', false); return; }
    const text = await call('GET', `/oap/audit/access-report?${query}`);
    const url = URL.createObjectURL(new Blob([text], { type: 'text/csv;charset=utf-8' }));
    const link = h('a', { href: url, download: CSV_NAME });
    document.body.append(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    say(`Saved ${CSV_NAME}. The export is recorded in the audit log.`);
  });

  attempt(people);
  return h('section', { class: 'panel' }, h('h2', null, 'Access report'),
    h('p', { class: 'lead' }, 'Who saw a record, or which records a person saw. Name a record, a person, or both. Each search and each file is recorded in the audit log.'),
    h('form', { role: 'search', class: 'bar', onsubmit: (e) => { e.preventDefault(); attempt(() => run()); } },
      field('Record kind', kind), field('Record number', number), field('Person', person),
      field('From', since), field('To', until),
      h('button', { type: 'submit', class: 'primary' }, 'Show access'),
      h('button', { type: 'button', onclick: download }, 'Save as CSV')),
    out, more);
}

export async function audit(el) {
  const list = h('div');
  const category = h('input', { type: 'text', list: 'audit-categories', autocomplete: 'off' });
  const since = h('input', { type: 'date' });
  const until = h('input', { type: 'date' });
  const more = button('Show more', () => attempt(() => load(true)), { hidden: true });
  const report = accessReport();
  let rows = [];
  let cursor = null;

  // searched: the person pressed Filter, so the platform records the search (H-03); opening the screen and Show more are not searches
  async function load(next = false, searched = false) {
    const parts = [`limit=${PAGE}`];
    if (searched) parts.push('search=1');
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
    h('form', { role: 'search', class: 'bar', onsubmit: (e) => { e.preventDefault(); attempt(() => load(false, true)); } },
      h('div', { class: 'grow' }, field('Category', category)),
      field('From', since), field('To', until),
      h('datalist', { id: 'audit-categories' }, CATEGORIES.map((c) => h('option', { value: c }))),
      h('button', { type: 'submit' }, 'Filter')),
    h('div', { class: 'bar' }, h('button', { type: 'button', class: 'primary', onclick: verify }, 'Verify the log')),
    list, more, report);
}
