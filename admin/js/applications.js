// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
// Applications: upload a package, see and approve what it asks for, install, update, remove, and update
// LabLynx OAP. This screen only writes the record. LabLynx OAP Host reads the record, does the work and
// reports back, so the screen watches for that report and shows it without a reload.
import { call } from './api.js';
import { attempt, button, confirm, field, h, rowButton, say, table } from './ui.js';

const WATCH_MS = 2000;
const PLATFORM = 'lablynx-oap';
const HOST = 'oap-host';
const RESULT = { refused: 'Refused', failed: 'Failed', rolled_back: 'Rolled back' };

const numbers = (v) => String(v).split('.').map(Number);

function newer(a, b) {
  const x = numbers(a);
  const y = numbers(b);
  for (let i = 0; i < Math.max(x.length, y.length); i += 1) {
    if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0);
  }
  return false;
}

// Oldest first within an application, so the newest package of each is the last row.
const inOrder = (a, b) => a.name.localeCompare(b.name) || (a.version === b.version ? 0 : newer(a.version, b.version) ? 1 : -1);

function byApp(rows, key) {
  return Object.fromEntries(rows.map((r) => [r[key], r]));
}

export async function applications(el) {
  const file = h('input', { type: 'file', accept: '.oappkg', 'aria-label': 'Package file' });
  const list = h('div');
  const past = h('div');
  let last = '';

  async function fetchAll() {
    const [packages, wanted, reported, addresses] = await Promise.all([call('GET', '/oap/packages'), call('GET', '/oap/wanted'), call('GET', '/oap/reported'), call('GET', '/oap/addresses')]);
    return { packages, wanted, reported, addresses };
  }

  function approvedFor(packages) {
    const out = {};
    for (const p of packages) {
      if (p.approval) out[p.name] = new Set([...(out[p.name] || []), ...p.permissions]);
    }
    return out;
  }

  function stateOf(p, want, report) {
    const here = report && report.sha256 === p.sha256;
    if (report && report.running === p.version) return 'running';
    if (want && want.package_id === p.id && !(here && RESULT[report.result])) {
      return want.action === 'remove' ? 'Being removed by LabLynx OAP Host.' : 'Waiting for LabLynx OAP Host.';
    }
    if (here && RESULT[report.result]) return `${RESULT[report.result]}: ${report.reason || 'no reason was given'}`;
    return p.approval ? 'Approved, not installed.' : 'Not approved.';
  }

  async function act(fn, words) {
    await attempt(async () => {
      await fn();
      say(words);
      await refresh();
    });
  }

  async function approve(p) {
    const asks = p.permissions.length ? `It asks for: ${p.permissions.join(', ')}.` : 'It asks for no permissions.';
    const yes = await confirm({ title: `Approve ${p.name} ${p.version}?`, text: `${asks} Published by ${p.publisher}. Its key will be able to do this and nothing more.`, action: 'Approve', danger: false });
    if (yes) await act(() => call('POST', `/oap/packages/${p.id}/approve`, { permissions: p.permissions }), `${p.name} ${p.version} is approved.`);
  }

  async function updatePlatform(p) {
    const yes = await confirm({ title: `Update LabLynx OAP to ${p.version}?`, text: 'LabLynx OAP goes read-only, the database is backed up, and the new version starts. If it fails its health check the previous version and the backup come back by themselves. Once writes reopen, going back is a choice made on the server.', action: 'Update LabLynx OAP', danger: false });
    if (yes) await act(() => call('PUT', `/oap/wanted/${PLATFORM}`, { package_id: p.id }), 'LabLynx OAP Host will start the update.');
  }

  async function remove(p) {
    const yes = await confirm({ title: `Remove ${p.name}?`, text: 'LabLynx OAP Host closes its address and stops it. Its data folder on the server is left in place and named in the report.', action: 'Remove' });
    if (yes) await act(() => call('DELETE', `/oap/wanted/${p.name}`, { approve: true }), `LabLynx OAP Host will remove ${p.name}.`);
  }

  function addressOf(p, addressBy) {
    const row = addressBy[p.name];
    if (!row || !row.host) return 'None';
    return row.own_host ? `${row.host}: the platform's own address, so it can do whatever the person opening it can` : row.host;
  }

  function actions(p, data, approved) {
    const report = data.reportedBy[p.name];
    const running = report ? report.running : null;
    const label = `${p.name} ${p.version}`;
    const out = [];
    if (p.kind === 'host') return h('span', { class: 'hint' }, 'LabLynx OAP Host updates itself with a command on the server.');
    if (running === p.version) {
      return p.kind === 'application' ? rowButton('Remove', label, () => remove(p), { class: 'danger', write: true }) : null;
    }
    if (running && newer(running, p.version)) {
      return h('span', { class: 'hint' }, `Going back from ${running} to ${p.version} is a rollback, done on the server by a person who sees both versions.`);
    }
    const covered = p.permissions.every((x) => (approved[p.name] || new Set()).has(x));
    if (!p.approval) out.push(rowButton('Approve', label, () => approve(p), { class: covered ? '' : 'primary', write: true }));
    if (covered && p.kind === 'platform') out.push(rowButton('Update LabLynx OAP', label, () => updatePlatform(p), { class: 'primary', write: true }));
    if (covered && p.kind === 'application') {
      const go = () => act(() => call('PUT', `/oap/wanted/${p.name}`, { package_id: p.id }), `LabLynx OAP Host will put ${label} in place.`);
      out.push(rowButton(running ? 'Update' : 'Install', label, go, { class: 'primary', write: true }));
    }
    return h('div', { class: 'actions' }, out);
  }

  function draw(data) {
    data.reportedBy = byApp(data.reported, 'app');
    const wantedBy = byApp(data.wanted, 'app');
    const approved = approvedFor(data.packages);
    const addressBy = byApp(data.addresses, 'app');
    const columns = [
      { title: 'Application', cell: (p) => p.name },
      { title: 'Version', cell: (p) => p.version },
      { title: 'Publisher', cell: (p) => p.publisher },
      { title: 'Asks for', cell: (p) => p.permissions.join(', ') || 'Nothing' },
      { title: 'Address', cell: (p) => addressOf(p, addressBy) },
      { title: 'State', cell: (p) => stateOf(p, wantedBy[p.name], data.reportedBy[p.name]) },
      { title: '', cell: (p) => actions(p, data, approved) },
    ];
    const rows = [...data.packages].sort(inOrder);
    list.replaceChildren(rows.length ? table('Every package on this installation', columns, rows) : h('p', { class: 'empty' }, 'No packages yet.'));
    const history = [
      { title: 'Application', cell: (r) => r.app },
      { title: 'Version', cell: (r) => r.version },
      { title: 'Action', cell: (r) => r.action },
      { title: 'Result', cell: (r) => (RESULT[r.result] || 'Done') },
      { title: 'What happened', cell: (r) => r.reason || 'Nothing to add.' },
      { title: 'Left behind', cell: (r) => r.left_behind.join(', ') || 'Nothing' },
      { title: 'Approved by', cell: (r) => r.approved_by || 'No approval on record' },
    ];
    past.replaceChildren(data.reported.length ? table('The last report for each application', history, data.reported) : h('p', { class: 'empty' }, 'LabLynx OAP Host has not reported yet.'));
  }

  async function refresh() {
    const data = await fetchAll();
    const now = JSON.stringify(data);
    if (now !== last) {
      last = now;
      draw(data);
    }
  }

  async function send(e) {
    e.preventDefault();
    if (!file.files.length) { say('Choose a package file first.', false); return; }
    const form = new FormData();
    form.append('file', file.files[0]);
    await attempt(async () => {
      const made = await call('POST', '/oap/packages', form);
      file.value = '';
      say(`${made.name} ${made.version} is uploaded. Read what it asks for, then approve it.`);
      await refresh();
    });
  }

  await refresh();
  el.append(h('h1', { tabindex: '-1' }, 'Applications'),
    h('p', { class: 'lead' }, 'What runs on this server. Upload a sealed package, approve what it asks for, and LabLynx OAP Host puts it in place and reports back here.'),
    h('form', { class: 'bar', onsubmit: send }, h('div', { class: 'grow' }, field('Package file', file)), h('button', { type: 'submit', class: 'primary', write: true }, 'Upload')),
    list,
    h('h2', null, 'What LabLynx OAP Host last did'), past,
    h('p', { class: 'hint' }, 'Going back to an older version, of an application or of LabLynx OAP, is done on the server. An API key alone can never do it. The Admin guide gives the commands.'));

  // The watch ends when this screen does; a report missed while the connection blinks comes with the next one.
  const timer = setInterval(() => { refresh().catch(() => {}); }, WATCH_MS);
  window.addEventListener('hashchange', () => clearInterval(timer), { once: true });
}
