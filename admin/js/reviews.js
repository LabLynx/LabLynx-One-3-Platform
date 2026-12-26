// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
// #157 A16: lab web names that are close to a well-known laboratory's wait here for a site administrator, who approves or refuses
// each one. Both go through the platform's own routes, which write the audit entry.
import { at, call } from './api.js';
import { attempt, confirm, rowButton, h, say, table } from './ui.js';

export const reviewCountText = (n) => (n ? `${n} web name${n === 1 ? '' : 's'} waiting for review` : 'No web names are waiting for review');

export async function reviews(el) {
  const list = h('div');
  async function load() {
    const rows = await call('GET', '/oap/welcome-reviews');
    const columns = [
      { title: 'Lab', cell: (r) => r.name },
      { title: 'Web name', cell: (r) => r.web_name },
      { title: 'Close to', cell: (r) => r.close_to },
      { title: 'Asked', cell: (r) => String(r.asked_at || '').slice(0, 16).replace('T', ' ') },
      { title: '', cell: (r) => h('div', { class: 'actions' },
        rowButton('Approve', r.web_name, () => decide(r, 'approve'), { class: 'primary', write: true }),
        rowButton('Refuse', r.web_name, () => decide(r, 'refuse'), { class: 'danger', write: true })) },
    ];
    list.replaceChildren(h('p', { class: 'lead' }, reviewCountText(rows.length) + '.'),
      rows.length ? table('Web names waiting for review', columns, rows) : h('p', { class: 'empty' }, 'Nothing to review.'));
    document.dispatchEvent(new CustomEvent('reviews-count', { detail: rows.length }));
  }
  async function decide(r, what) {
    const yes = await confirm(what === 'approve'
      ? { title: 'Approve this web name?', text: `${r.name} may use the web name ${r.web_name}, although it is close to ${r.close_to}. Its Welcome page can then go live.`, action: 'Approve', danger: false }
      : { title: 'Refuse this web name?', text: `${r.name}'s Welcome page for ${r.web_name} is taken down and stays dark until the lab chooses another web name.`, action: 'Refuse' });
    if (!yes) return;
    await attempt(async () => {
      await call('POST', at`/oap/labs/${r.lab}/welcome/${what}`);
      say(`${r.web_name} is ${what === 'approve' ? 'approved' : 'refused'}.`);
      await load();
    });
  }
  el.append(h('h1', { tabindex: '-1' }, 'Web name reviews'),
    h('p', { class: 'lead' }, 'A lab web name close to a well-known laboratory\'s is held until a site administrator approves or refuses it.'), list);
  await load();
}
