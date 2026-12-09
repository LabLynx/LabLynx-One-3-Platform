// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
import { call } from './api.js';
import { attempt, button, confirm, rowButton, dateText, field, formArea, h, save, say, table } from './ui.js';
import { joinable, shown } from './teampick.js';

const PAGE = 100;

export async function people(el) {
  const list = h('div');
  const panel = h('div');
  const more = button('Show more', () => attempt(() => load(true)), { hidden: true });
  const add = button('Add person', () => openAdd(), { class: 'primary', write: true });
  const area = formArea(add);
  const box = h('input', { type: 'search', autocomplete: 'off' });
  let rows = [];
  let teams = [];

  async function load(next = false) {
    const offset = next ? rows.length : 0;
    const q = box.value.trim();
    const query = q ? `&q=${encodeURIComponent(q)}` : '';
    const got = await call('GET', `/users?limit=${PAGE}&offset=${offset}${query}`);
    rows = next ? rows.concat(got) : got;
    more.hidden = got.length < PAGE;
    if (!next) panel.replaceChildren();
    draw();
  }

  function draw() {
    const columns = [
      { title: 'Name', cell: (u) => u.fullname || u.email },
      { title: 'Email', cell: (u) => u.email },
      { title: 'Role', cell: (u) => (u.is_sysadmin ? 'Site administrator' : 'Person') },
      { title: 'Status', cell: (u) => h('span', { class: 'pill' }, u.archived ? 'Archived' : 'Active') },
      { title: 'Last sign-in', cell: (u) => dateText(u.last_login) },
      { title: '', cell: (u) => h('div', { class: 'actions' },
        rowButton('Edit', u.fullname, () => openEdit(u), { write: true }),
        rowButton('Show teams', `of ${u.fullname}`, () => openTeams(u)),
        u.archived
          ? rowButton('Restore', u.fullname, () => setArchived(u, false), { write: true })
          : rowButton('Archive', u.fullname, () => setArchived(u, true), { class: 'danger', write: true })) },
    ];
    list.replaceChildren(rows.length ? table('People on this installation', columns, rows)
      : h('p', { class: 'empty' }, 'Nobody matches.'));
  }

  async function setArchived(u, on) {
    const yes = await confirm({
      title: on ? 'Archive this person?' : 'Restore this person?',
      text: on ? `${u.fullname} can no longer sign in. Nothing is deleted.` : `${u.fullname} can sign in again.`,
      action: on ? 'Archive' : 'Restore',
      danger: on,
    });
    if (!yes) return;
    await attempt(async () => {
      await call('PATCH', `/users/${u.userid}`, { action: on ? 'archive' : 'unarchive' });
      say(`${u.fullname} is ${on ? 'archived' : 'restored'}.`);
      await load();
    });
  }

  function openAdd() {
    panel.replaceChildren();
    const first = h('input', { type: 'text', required: true, autocomplete: 'off' });
    const last = h('input', { type: 'text', required: true, autocomplete: 'off' });
    const email = h('input', { type: 'email', required: true, autocomplete: 'off' });
    const team = h('select', null, joinable(teams).map((t) => h('option', { value: t.id }, t.name)));
    const lead = h('input', { type: 'checkbox' });
    area.open(h('form', { onsubmit: (e) => {
      e.preventDefault();
      attempt(async () => {
        await call('POST', '/users', { firstname: first.value.trim(), lastname: last.value.trim(), email: email.value.trim(), team: Number(team.value), usergroup: lead.checked ? 2 : 4 });
        area.close();
        say(`${first.value.trim()} ${last.value.trim()} is added.`);
        await load();
      });
    } }, h('h2', null, 'Add a person'), field('First name', first), field('Last name', last), field('Email', email),
    field('Team', team), field('Team administrator', lead),
    h('div', { class: 'actions' }, save('Save'), button('Cancel', () => area.close()))));
  }

  function openEdit(u) {
    panel.replaceChildren();
    const first = h('input', { type: 'text', required: true, autocomplete: 'off', value: u.firstname });
    const last = h('input', { type: 'text', required: true, autocomplete: 'off', value: u.lastname });
    const email = h('input', { type: 'email', required: true, autocomplete: 'off', value: u.email });
    const sys = h('input', { type: 'checkbox', checked: Boolean(u.is_sysadmin) });
    area.open(h('form', { onsubmit: (e) => {
      e.preventDefault();
      attempt(async () => {
        const send = {};
        if (first.value.trim() !== u.firstname) send.firstname = first.value.trim();
        if (last.value.trim() !== u.lastname) send.lastname = last.value.trim();
        if (email.value.trim() !== u.email) send.email = email.value.trim();
        if (sys.checked !== Boolean(u.is_sysadmin)) send.is_sysadmin = sys.checked ? 1 : 0;
        if (Object.keys(send).length) await call('PATCH', `/users/${u.userid}`, send);
        area.close();
        say('Saved.');
        await load();
      });
    } }, h('h2', null, `Edit ${u.fullname}`), field('First name', first), field('Last name', last), field('Email', email),
    field('Site administrator', sys, 'A site administrator can use this program.'),
    h('div', { class: 'actions' }, save('Save'), button('Cancel', () => area.close()))));
  }

  // Memberships, below the list, so the list stays in view above them.
  async function openTeams(u) {
    area.close();
    const person = await call('GET', `/users/${u.userid}`);
    const change = (body, done) => attempt(async () => {
      await call('PATCH', `/users/${u.userid}`, { ...body });
      say(done);
      await openTeams(u);
    });
    const remove = async (t) => {
      const yes = await confirm({ title: 'Remove from this team?', text: `${u.fullname} leaves ${t.name}.`, action: 'Remove' });
      if (yes) await change({ action: 'unreference', team: t.id }, `${u.fullname} left ${t.name}.`);
    };
    const flag = (t, target, content, done) => change({ action: 'patchuser2team', team: t.id, target, content }, done);
    const columns = [
      { title: 'Team', cell: (t) => t.name },
      { title: 'Role', cell: (t) => (t.is_admin ? 'Team administrator' : 'Member') },
      { title: 'Status', cell: (t) => (t.is_archived ? 'Archived' : 'Active') },
      { title: '', cell: (t) => h('div', { class: 'actions' },
        rowButton(t.is_admin ? 'Make member' : 'Make administrator', `of ${t.name}`, () => flag(t, 'is_admin', t.is_admin ? 0 : 1, 'Role changed.'), { write: true }),
        t.is_archived
          ? rowButton('Restore', `in ${t.name}`, () => flag(t, 'is_archived', 0, 'Membership restored.'), { write: true })
          : rowButton('Archive', `in ${t.name}`, () => flag(t, 'is_archived', 1, 'Membership archived.'), { write: true }),
        rowButton('Remove', `from ${t.name}`, () => remove(t), { class: 'danger', write: true })) },
    ];
    const free = shown(teams).filter((t) => !person.teams.some((m) => m.id === t.id));
    const pick = h('select', null, free.map((t) => h('option', { value: t.id }, t.name)));
    const form = h('form', { onsubmit: (e) => {
      e.preventDefault();
      change({ action: 'add', team: Number(pick.value) }, 'Added to the team.');
    } }, field('Team', pick), h('div', { class: 'actions' }, save('Add to team')));
    const heading = h('h2', { tabindex: '-1' }, `Teams of ${u.fullname}`);
    panel.replaceChildren(h('section', { class: 'panel' }, heading,
      person.teams.length ? table(`Teams of ${u.fullname}`, columns, person.teams) : h('p', { class: 'empty' }, 'In no team.'),
      free.length ? form : h('p', { class: 'hint' }, 'This person is in every team.'),
      h('div', { class: 'actions' }, button('Close', () => panel.replaceChildren()))));
    heading.focus();
  }

  teams = await call('GET', '/oap/teams');
  await load();
  el.append(h('h1', { tabindex: '-1' }, 'People'),
    h('p', { class: 'lead' }, 'Letting admins import people, and marking account end dates as managed elsewhere, are left out because the platform never reads either setting.'),
    h('form', { role: 'search', class: 'bar', onsubmit: (e) => { e.preventDefault(); attempt(() => load()); } },
      h('div', { class: 'grow' }, field('Find a person', box)), button('Find', () => attempt(() => load()))),
    h('div', { class: 'bar' }, add), area.host, list, more, panel);
}
