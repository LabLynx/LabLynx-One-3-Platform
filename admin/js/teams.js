// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
import { at, call } from './api.js';
import { attempt, button, confirm, rowButton, field, formArea, h, save, say, table } from './ui.js';

// #110 R32 (Home 1380 q733): a team's organization ID is a reference only; sign-in does not match teams by it.
export const TEAM_ORGID_HINT = 'A reference for your own records, such as the group\'s ID in your organization\'s directory. The platform does not use it for sign-in, team membership or access.';

const stateOf = (t) => (t.archived ? 'Archived' : t.visible ? 'Active' : 'Hidden');

export async function teams(el) {
  const list = h('div');
  const add = button('Add team', () => openAdd(), { class: 'primary', write: true });
  const area = formArea(add);
  const box = h('input', { type: 'search', autocomplete: 'off' });
  let rows = [];

  function draw() {
    const q = box.value.trim().toLowerCase();
    const shown = rows.filter((t) => t.name.toLowerCase().includes(q));
    const columns = [
      { title: 'Name', cell: (t) => t.name },
      { title: 'People', cell: (t) => String(t.members) },
      { title: 'Status', cell: (t) => h('span', { class: 'pill' }, stateOf(t)) },
      { title: 'Created', cell: (t) => String(t.created_at || '').slice(0, 10) },
      { title: '', cell: (t) => h('div', { class: 'actions' },
        rowButton('Edit', t.name, () => openEdit(t), { write: true }),
        t.archived
          ? rowButton('Restore', t.name, () => archive(t, 'restore'), { write: true })
          : rowButton('Archive', t.name, () => archive(t, 'archive'), { write: true }),
        rowButton('Delete', t.name, () => remove(t), { class: 'danger', write: true })) },
    ];
    list.replaceChildren(shown.length ? table('Teams on this installation', columns, shown)
      : h('p', { class: 'empty' }, 'No team matches.'));
  }

  async function load() {
    rows = await call('GET', '/oap/teams');
    draw();
  }

  async function archive(t, action) {
    const on = action === 'archive';
    const yes = await confirm({
      title: on ? 'Archive this team?' : 'Restore this team?',
      text: on ? `${t.name}, its people and its entries and items are archived and the team is hidden. Nothing is deleted.`
        : `${t.name}, its people and its entries and items come back as they were.`,
      action: on ? 'Archive' : 'Restore', typed: t.name, danger: on,
    });
    if (!yes) return;
    await attempt(async () => {
      await call('POST', at`/oap/teams/${t.id}/archive`, { action, confirm: t.name });
      say(`${t.name} is ${on ? 'archived' : 'restored'}.`);
      await load();
    });
  }

  async function remove(t) {
    const yes = await confirm({ title: 'Delete this team?', text: `${t.name} is deleted for good. A team that is not empty cannot be deleted.`, action: 'Delete', typed: t.name });
    if (!yes) return;
    await attempt(async () => {
      await call('DELETE', at`/teams/${t.id}`);
      say(`${t.name} is deleted.`);
      await load();
    });
  }

  function openAdd() {
    const name = h('input', { type: 'text', required: true, autocomplete: 'off' });
    area.open(h('form', { onsubmit: (e) => {
      e.preventDefault();
      attempt(async () => {
        await call('POST', '/teams', { name: name.value.trim() });
        area.close();
        say(`${name.value.trim()} is added.`);
        await load();
      });
    } }, h('h2', null, 'Add a team'), field('Team name', name),
    h('div', { class: 'actions' }, save('Save'), button('Cancel', () => area.close()))));
  }

  function openEdit(t) {
    const name = h('input', { type: 'text', required: true, autocomplete: 'off', value: t.name });
    const seen = h('input', { type: 'checkbox', checked: Boolean(t.visible) });
    const org = h('input', { type: 'text', autocomplete: 'off', name: 'orgid', value: t.orgid || '' });
    area.open(h('form', { onsubmit: (e) => {
      e.preventDefault();
      attempt(async () => {
        const send = {};
        if (name.value.trim() !== t.name) send.name = name.value.trim();
        if (seen.checked !== Boolean(t.visible)) send.visible = seen.checked ? 1 : 0;
        if (org.value.trim() !== (t.orgid || '')) send.orgid = org.value.trim();
        if (Object.keys(send).length) await call('PATCH', at`/teams/${t.id}`, send);
        area.close();
        say('Saved.');
        await load();
      });
    } }, h('h2', null, `Edit ${t.name}`), field('Team name', name), field('Visible to people outside the team', seen),
    field('Organization ID', org, TEAM_ORGID_HINT),
    h('div', { class: 'actions' }, save('Save'), button('Cancel', () => area.close()))));
  }

  await load();
  el.append(h('h1', { tabindex: '-1' }, 'Teams'),
    h('p', { class: 'lead' }, 'Purging a team for good, with everything in it, is left out, because it cannot be undone and is not an everyday task; it stays reachable through the API.'),
    h('form', { role: 'search', class: 'bar', onsubmit: (e) => { e.preventDefault(); draw(); } },
      h('div', { class: 'grow' }, field('Find a team', box)), button('Find', draw)),
    h('div', { class: 'bar' }, add), area.host, list);
}
