// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
import { at, call } from './api.js';
import { attempt, button, confirm, rowButton, dateText, field, formArea, h, save, say, table } from './ui.js';
import { joinable, shown } from './teampick.js';

const PAGE = 100;

// #110 R25 (2), #103 R113 (3): an end date is the end of that day in the installation's time zone (UTC while none is
// set), and the screen says which zone.
export function endDateText(validUntil, zone) {
  if (!validUntil) return 'No end date';
  return `End of ${String(validUntil).slice(0, 10)} (${zone || 'UTC'})`;
}

// #110 R25 (1): an account waits for approval until a site administrator approves it.
export function statusText(u) {
  if (u.archived) return 'Archived';
  if (!u.validated) return 'Waiting for approval';
  return 'Active';
}

// #110 R25 (1), (2): nobody approves, refuses or sets an end date for their own account, so their own row offers none.
export const ownAccount = (u, session) => Boolean(session) && u.userid === session.userid;

// #110 R30 (C45), R33 (Home 1380 q731, q732): the rights a site administrator gives or removes on a person. Each of the
// first two goes with its Security setting, says so and links there; the names on screen are generic words, and each
// control carries the published name in code.
export const RIGHTS = [
  { name: 'can_manage_inventory_locations', label: 'Location records', what: 'right to change location records', setting: 'inventory_require_edit_rights',
    hint: 'The right to change location records. It matters only while the Location records setting on Security is on; then only people with this right can change them. It gives no other access.' },
  { name: 'can_manage_compounds', label: 'Catalog records', what: 'right to change catalog records', setting: 'compounds_require_edit_rights',
    hint: 'The right to change catalog records. It matters only while the Catalog records setting on Security is on; then only people with this right can change them. It gives no other access.' },
  { name: 'can_manage_users2teams', label: 'Team memberships', what: 'right to manage team memberships', setting: null,
    hint: 'Lets a team administrator add people to the teams they administer and remove people from them. Without it, only a site administrator can. It does nothing for a person who administers no team, and gives no other access.' },
];

// #110 R30 (6): 'active' is not archived, deleted (never listed), waiting for approval or past its end date.
export function isActive(u, today) {
  if (u.archived || !u.validated) return false;
  return !u.valid_until || String(u.valid_until).slice(0, 10) >= today;
}

// How many active people other than `except` hold the right; null when the list could not be read (unknown).
export function otherHolders(users, right, except, today) {
  if (!Array.isArray(users)) return null;
  return users.filter((u) => u.userid !== except && u[right] && isActive(u, today)).length;
}

// #110 R30 (6): the warning before the last active holder's right is removed while its setting is on. null: no warning.
export function lastHolderWarning(right, settingOn, others) {
  if (!right.setting || !settingOn) return null;
  if (others === null) return `Nobody may be left with the ${right.what}: the number of people who hold it could not be read. While its Security setting is on, nobody can change those records until a site administrator gives someone the right here.`;
  if (others > 0) return null;
  return `This is the last active person with the ${right.what}. While its Security setting is on, nobody will be able to change those records until a site administrator gives someone the right here.`;
}

// #110 R32 (Home 1380 q733, q734): what the organization ID and the team owner flag do on this platform.
export const ORGID_HINT = 'A reference for your own records, such as the ID in your organization\'s directory. The platform does not use it for sign-in or access. For a person, the sign-in identifier check on Sign-in providers lists anyone whose identifier differs from it.';
export const OWNER_HINT = 'Team owner is a label only: it records who owns the team and gives no rights.';
export const ownerText = (t) => (t.is_owner ? 'Owner' : '');

// #110 R34 (Home 1380 q740): the site-wide usage report, one row per person and team.
export const REPORT_NAME = 'usage-report.csv';
export const REPORT_PATH = '/reports?format=csv&scope=instance';

export async function people(el, ctx = {}) {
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
      { title: 'Status', cell: (u) => h('span', { class: 'pill' }, statusText(u)) },
      { title: 'End date', cell: (u) => endDateText(u.valid_until, zone) },
      { title: 'Last sign-in', cell: (u) => dateText(u.last_login) },
      { title: '', cell: (u) => h('div', { class: 'actions' },
        rowButton('Edit', u.fullname, () => openEdit(u), { write: true }),
        !ownAccount(u, ctx.session) && !u.validated && !u.archived
          ? rowButton('Approve', u.fullname, () => approve(u), { write: true }) : null,
        !ownAccount(u, ctx.session) && u.validated && !u.archived
          ? rowButton('Refuse', u.fullname, () => refuse(u), { class: 'danger', write: true }) : null,
        rowButton('Sessions', `of ${u.fullname}`, () => openSessions(u)),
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
      await call('PATCH', at`/users/${u.userid}`, { action: on ? 'archive' : 'unarchive' });
      say(`${u.fullname} is ${on ? 'archived' : 'restored'}.`);
      await load();
    });
  }

  // #103 R113 (1): approving is USR-04's action validate; refusing is X-62, with an optional reason for the audit log.
  async function approve(u) {
    const yes = await confirm({ title: 'Approve this account?', text: `${u.fullname} can sign in from now on.`, action: 'Approve', danger: false });
    if (!yes) return;
    await attempt(async () => {
      await call('PATCH', at`/users/${u.userid}`, { action: 'validate' });
      say(`${u.fullname} is approved.`);
      await load();
    });
  }

  async function refuse(u) {
    const yes = await confirm({ title: 'Refuse this account?',
      text: `${u.fullname} can no longer sign in, and their open sessions end. They are told only that they can't sign in. Approving the account again undoes this.`,
      action: 'Refuse', reason: 'Reason' });
    if (!yes) return;
    await attempt(async () => {
      await call('POST', at`/oap/users/${u.userid}/refuse`, yes.reason ? { reason: yes.reason } : {});
      say(`${u.fullname} is refused.`);
      await load();
    });
  }

  // #110 R25 (6), #103 R96 (1): a person's live sessions; ending one takes effect at its next request, needs no new
  // sign-in and works on a read-only installation, so these buttons are never held. The reason goes to the audit log.
  async function openSessions(u) {
    area.close();
    const list = await call('GET', at`/oap/users/${u.userid}/sessions`);
    const endOne = async (s) => {
      const yes = await confirm({ title: 'End this session?', text: `The session ends at its next request.`, action: 'End session', reason: 'Reason' });
      if (!yes) return;
      await attempt(async () => {
        await call('DELETE', at`/oap/users/${u.userid}/sessions/${s.handle}`, yes.reason ? { reason: yes.reason } : undefined);
        say('The session is ended.');
        await openSessions(u);
      });
    };
    const endAll = async () => {
      const yes = await confirm({ title: `End every session of ${u.fullname}?`, text: 'Each one ends at its next request.', action: 'End all sessions', reason: 'Reason' });
      if (!yes) return;
      await attempt(async () => {
        const got = await call('DELETE', at`/oap/users/${u.userid}/sessions`, yes.reason ? { reason: yes.reason } : undefined);
        say(`${got.ended} session${got.ended === 1 ? '' : 's'} ended.`);
        await openSessions(u);
      });
    };
    const columns = [
      { title: 'Signed in', cell: (s) => dateText(s.created_at) },
      { title: 'Last activity', cell: (s) => dateText(s.last_seen_at) },
      { title: 'Ends', cell: (s) => dateText(s.expires_at) },
      { title: 'Browser', cell: (s) => s.user_agent || 'Not recorded' },
      { title: '', cell: (s) => rowButton('End', `session of ${u.fullname}`, () => endOne(s), { class: 'danger' }) },
    ];
    const heading = h('h2', { tabindex: '-1' }, `Sessions of ${u.fullname}`);
    panel.replaceChildren(h('section', { class: 'panel' }, heading,
      list.length ? table(`Sessions of ${u.fullname}`, columns, list) : h('p', { class: 'empty' }, 'No open sessions.'),
      h('div', { class: 'actions' }, list.length ? button('End all sessions', endAll, { class: 'danger' }) : null,
        button('Close', () => panel.replaceChildren()))));
    heading.focus();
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
    const own = ownAccount(u, ctx.session);
    const was = u.valid_until ? String(u.valid_until).slice(0, 10) : '';
    const ends = own ? null : h('input', { type: 'date', value: was });
    const org = h('input', { type: 'text', autocomplete: 'off', name: 'orgid', value: u.orgid || '' });
    const boxes = RIGHTS.map((r) => h('input', { type: 'checkbox', name: r.name, checked: Boolean(u[r.name]) }));
    area.open(h('form', { onsubmit: (e) => {
      e.preventDefault();
      attempt(async () => {
        const send = {};
        if (first.value.trim() !== u.firstname) send.firstname = first.value.trim();
        if (last.value.trim() !== u.lastname) send.lastname = last.value.trim();
        if (email.value.trim() !== u.email) send.email = email.value.trim();
        if (sys.checked !== Boolean(u.is_sysadmin)) send.is_sysadmin = sys.checked ? 1 : 0;
        if (ends && ends.value !== was) send.valid_until = ends.value;
        if (org.value.trim() !== (u.orgid || '')) send.orgid = org.value.trim();
        RIGHTS.forEach((r, i) => { if (boxes[i].checked !== Boolean(u[r.name])) send[r.name] = boxes[i].checked ? 1 : 0; });
        const removed = RIGHTS.filter((r) => send[r.name] === 0 && r.setting);
        if (removed.length && !(await removeRightsAgreed(u, removed))) { say('Nothing has changed.'); return; }
        if (!Object.keys(send).length) { area.close(); say('Nothing has changed.'); return; }
        // #110 R30 (4): the screen shows the value it reads back, which is the final saved value
        const back = await call('PATCH', at`/users/${u.userid}`, send);
        area.close();
        say(RIGHTS.some((r) => r.name in send)
          ? `Saved. ${RIGHTS.map((r) => `The ${r.what}: ${back[r.name] ? 'given' : 'not given'}`).join('. ')}.` : 'Saved.');
        await load();
      });
    } }, h('h2', null, `Edit ${u.fullname}`), field('First name', first), field('Last name', last), field('Email', email),
    field('Organization ID', org, ORGID_HINT),
    field('Site administrator', sys, 'A site administrator can use this program.'),
    ends && field('End date', ends, `The account works through the end of this day in ${zone}, and can't sign in from the next day. Empty means no end date. The person is warned 30 and 7 days before, and the accounts warned are listed on Overview.`),
    own ? h('p', { class: 'hint' }, 'Nobody can approve, refuse or set an end date for their own account.') : null,
    h('fieldset', null, h('legend', null, 'Rights'),
      RIGHTS.map((r, i) => field(r.label, boxes[i], r.hint)),
      h('p', { class: 'hint' }, 'Location records and Catalog records go with the settings of the same names on ', h('a', { href: '#security' }, 'Security'), '.')),
    h('div', { class: 'actions' }, save('Save'), button('Cancel', () => area.close()))));
  }

  // #110 R30 (6): before the last active holder's right is removed while its setting is on, a warning and a second
  // confirmation. The number is read now; if it can't be read, it is unknown and the warning is given anyway.
  async function removeRightsAgreed(u, removed) {
    let conf = null;
    let everyone = null;
    try { [conf, everyone] = await Promise.all([call('GET', '/config'), call('GET', '/users?limit=-1')]); } catch { /* unknown */ }
    const today = new Date().toISOString().slice(0, 10);
    for (const r of removed) {
      const on = conf ? ['1', 'true', 'yes', 'on'].includes(String(conf[r.setting]).toLowerCase()) : true;
      const words = lastHolderWarning(r, on, conf ? otherHolders(everyone, r.name, u.userid, today) : null);
      if (words && !(await confirm({ title: `Remove the ${r.what}?`, text: words, action: 'Remove the right' }))) return false;
    }
    return true;
  }

  async function saveReport() {
    await attempt(async () => {
      const text = await call('GET', REPORT_PATH);
      const url = URL.createObjectURL(new Blob([text], { type: 'text/csv;charset=utf-8' }));
      const link = h('a', { href: url, download: REPORT_NAME });
      document.body.append(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      say(`Saved ${REPORT_NAME}.`);
    });
  }

  // Memberships, below the list, so the list stays in view above them.
  async function openTeams(u) {
    area.close();
    const person = await call('GET', at`/users/${u.userid}`);
    const change = (body, done) => attempt(async () => {
      await call('PATCH', at`/users/${u.userid}`, { ...body });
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
      { title: 'Team owner', cell: (t) => ownerText(t) },
      { title: '', cell: (t) => h('div', { class: 'actions' },
        rowButton(t.is_admin ? 'Make member' : 'Make administrator', `of ${t.name}`, () => flag(t, 'is_admin', t.is_admin ? 0 : 1, 'Role changed.'), { write: true }),
        rowButton(t.is_owner ? 'Not owner' : 'Make owner', `of ${t.name}`, () => flag(t, 'is_owner', t.is_owner ? 0 : 1, t.is_owner ? 'No longer marked as team owner.' : 'Marked as team owner.'), { write: true }),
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
      h('p', { class: 'hint' }, OWNER_HINT),
      free.length ? form : h('p', { class: 'hint' }, 'This person is in every team.'),
      h('div', { class: 'actions' }, button('Close', () => panel.replaceChildren()))));
    heading.focus();
  }

  const info = await call('GET', '/info');
  const zone = info.timezone || 'UTC';
  teams = await call('GET', '/oap/teams');
  await load();
  el.append(h('h1', { tabindex: '-1' }, 'People'),
    h('p', { class: 'lead' }, 'Letting admins import people, and marking account end dates as managed elsewhere, are left out because the platform never reads either setting.'),
    h('form', { role: 'search', class: 'bar', onsubmit: (e) => { e.preventDefault(); attempt(() => load()); } },
      h('div', { class: 'grow' }, field('Find a person', box)), button('Find', () => attempt(() => load()))),
    h('div', { class: 'bar' }, add, button('Save usage report', () => saveReport())),
    h('p', { class: 'hint' }, `The usage report is a spreadsheet (${REPORT_NAME}) of every person in every team, with their entries, items, templates and files.`),
    area.host, list, more, panel);
}
