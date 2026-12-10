// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
import { at, call } from './api.js';
import { attempt, button, confirm, rowButton, dateText, field, formArea, h, save, say, table } from './ui.js';

export async function keys(el, ctx) {
  const list = h('div');
  const shown = h('div');
  const add = button('Add key', () => openForm(), { class: 'primary', write: true });
  const area = formArea(add);

  async function load() {
    const rows = await call('GET', '/oap/apikeys');
    const columns = [
      { title: 'Name', cell: (k) => k.name },
      { title: 'Owner', cell: (k) => k.fullname },
      { title: 'Team', cell: (k) => k.team_name },
      { title: 'Created', cell: (k) => dateText(k.created_at) },
      { title: 'Last used', cell: (k) => dateText(k.last_used_at) },
      { title: 'Ends', cell: (k) => (k.valid_until ? dateText(k.valid_until) : 'No end date') },
      { title: 'Access', cell: (k) => (k.can_write ? 'Read and write' : 'Read only') + (k.site_scope ? ', whole site' : '') },
      { title: '', cell: (k) => rowButton('Revoke', k.name, () => revoke(k), { class: 'danger', write: true }) },
    ];
    list.replaceChildren(rows.length ? table('Every API key on this installation', columns, rows)
      : h('p', { class: 'empty' }, 'No API keys.'));
  }

  async function revoke(k) {
    const yes = await confirm({ title: 'Revoke this key?', text: `${k.name}, owned by ${k.fullname}, stops working at once. This cannot be undone.`, action: 'Revoke' });
    if (!yes) return;
    await attempt(async () => {
      await call('DELETE', at`/apikeys/${k.id}`);
      say(`${k.name} is revoked.`);
      await load();
    });
  }

  function openForm() {
    shown.replaceChildren();
    const name = h('input', { type: 'text', required: true, autocomplete: 'off' });
    const team = h('select', null, ctx.session.teams.map((t) => h('option', { value: t.id, selected: t.id === ctx.session.team || undefined }, t.name)));
    const write = h('input', { type: 'checkbox' });
    const site = h('input', { type: 'checkbox' });
    const form = h('form', { onsubmit: (e) => {
      e.preventDefault();
      attempt(async () => {
        const made = await call('POST', '/apikeys', { name: name.value.trim(), canwrite: write.checked ? 1 : 0, site_scope: site.checked ? 1 : 0, team: Number(team.value) });
        area.close();
        showOnce(name.value.trim(), made.key);
        await load();
      });
    } }, h('h2', null, 'Add a key'), field('Key name', name), field('Team', team, 'The key acts as you, in this team.'),
    field('Can make changes', write), field('Reads across the whole site', site),
    h('div', { class: 'actions' }, save('Create key'), button('Cancel', () => area.close())));
    area.open(form);
  }

  function showOnce(name, key) {
    const code = h('code', { class: 'secret' }, key);
    const panel = h('section', { class: 'panel', 'aria-label': 'New key' }, h('h2', null, `${name}: copy it now`),
      h('p', null, 'This key is shown once and never again.'), code,
      h('div', { class: 'actions' },
        button('Copy', () => navigator.clipboard.writeText(key).then(() => say('Copied.'), () => say('Your browser refused to copy. Select the key and copy it by hand.', false))),
        button('Close', () => shown.replaceChildren())));
    shown.replaceChildren(panel);
  }

  await load();
  el.append(h('h1', { tabindex: '-1' }, 'API keys'),
    h('p', { class: 'lead' }, 'Every live key on this installation, whoever owns it.'),
    h('p', { class: 'lead' }, 'A key\'s text is left out, because the platform keeps only a hash of it, so a new key is shown once.'),
    h('div', { class: 'bar' }, add), area.host, shown, list);
}
