// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
// Applications: upload a package, see and approve what it asks for, install, update, remove, and update
// LabLynx OAP. This screen only writes the record. LabLynx OAP Host reads the record, does the work and
// reports back, so the screen watches for that report and shows it without a reload.
//
// Outside addresses: the one place an administrator of the installation approves or withdraws an
// address an application may reach through the relay. An address the package names, or one under a purpose it declares,
// and nothing else; every change is recorded with who made it and when, and is in the audit log. On an installation
// marked validated a change needs an approval on record, which the check box here records. An address is approved for
// one caller: the application's own service, or one of its units. A unit's address is offered only where the package's
// entry, by its name or its purpose, may be approved for that unit's kind, and the row says which unit and kind it opens for.
//
// Units: each application's unit kinds with the ceiling approved for each and the memory it takes at most, the units it
// has asked for, per team, with what LabLynx OAP Host last reported of each, and the site administrator's two changes:
// a kind's ceiling, held to the installation's total for units, and a unit's sharing between teams. Each change shows who
// made it and when, and is in the audit log. On an installation marked validated the Host keeps to the last ceiling
// approved on record, which the check box here records. The application starts and stops its units itself; this screen
// does not. A unit the Host holds stopped because its folder could not be put back shows the Host's reason, the
// backup it tried and the command to run on the server, the command set apart so it can be read and typed exactly. An
// application held stopped because its own data folder could not be put back shows the same, in its state and its last report.
//
// LabLynx's package store: the versions LabLynx's private package store offers this installation, as LabLynx OAP
// Host last read them with its own key, each with its release date and size where the store says, what this server runs,
// and whether its seal verifies on this server. The administrator picks one; the Host fetches it, checks it again and hands
// in exactly those bytes, which arrive as a package in the list below to approve and install like an uploaded one. This
// screen only asks: the platform never reaches the store. Uploading a package file stays, for a package from anywhere else.
//
// Sent by LabLynx (#111 R74): a version LabLynx sent to this installation alone is shown first, above the store's list, with
// who sent it and when, what this server runs and what the package asks for. The Host fetched and checked it already, and it
// is not approved. Approve and install (Approve and update when the application runs here) is one action: it approves exactly
// what the package asks for and makes it the wanted version. Decline removes the fetched copy and changes nothing that runs.
// A sent version whose seal or fetch failed shows Refused and its reason, and offers no approval.
//
// Installed files: the Host checks every installed version's files against its sealed package at its start,
// every hour and when asked here. A version that fails is stopped, and its state and last report name each changed,
// missing or added file. Check installed files asks the Host for the check now; the result arrives as its report.
import { at, call } from './api.js';
import { attempt, button, confirm, dateText, field, h, rowButton, say, table } from './ui.js';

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

// The brand name people see, with the permanent ID beside it; the ID alone where the package gives no brand.
const appName = (p) => (p.brand ? `${p.brand} (${p.name})` : p.name);
// Oldest first within an application, so the newest package of each is the last row.
const inOrder = (a, b) => a.name.localeCompare(b.name) || (a.version === b.version ? 0 : newer(a.version, b.version) ? 1 : -1);

function byApp(rows, key) {
  return Object.fromEntries(rows.map((r) => [r[key], r]));
}

export async function applications(el) {
  const file = h('input', { type: 'file', accept: '.oappkg', 'aria-label': 'Package file' });
  const list = h('div');
  const past = h('div');
  const outsideEl = h('div');
  const unitsEl = h('div');
  const storeEl = h('div');
  let last = '';
  let lastStore = '';
  let lastOutside = '';
  let lastUnits = '';

  async function fetchAll() {
    const [packages, wanted, reported, addresses, outside, ceilings, units, teams] = await Promise.all([call('GET', '/oap/packages'),
      call('GET', '/oap/wanted'), call('GET', '/oap/reported'), call('GET', '/oap/addresses'), call('GET', '/oap/outside-addresses'),
      call('GET', '/oap/unit-ceilings'), call('GET', '/oap/units'), call('GET', '/oap/teams')]);
    // An installation whose platform predates the store's routes still draws everything else.
    const store = await call('GET', '/oap/store').catch(() => null);
    return { packages, wanted, reported, addresses, outside, ceilings, units, teams, store };
  }

  // Its permissions and what else it asks for (a site-wide key, act-for, a runtime, limits, a data change): one list to approve.
  function askedFor(p) {
    return [...p.permissions, ...(p.asks || [])];
  }

  function approvedFor(packages) {
    const out = {};
    for (const p of packages) {
      if (p.approval) out[p.name] = new Set([...(out[p.name] || []), ...askedFor(p)]);
    }
    return out;
  }

  // The command the Host names for a unit or an application it holds stopped after a failed restore, set apart as code.
  const RELEASE_COMMAND = /python -m oap_host release-(?:unit \S+ \S+|app \S+) --preview/;

  function heldCommand(text) {
    const command = (text || '').match(RELEASE_COMMAND);
    return command ? command[0] : null;
  }

  function withCommand(text) {
    const command = heldCommand(text);
    if (!command) return text;
    const at = text.indexOf(command);
    return h('span', { class: 'held' }, text.slice(0, at), h('code', { class: 'command' }, command), text.slice(at + command.length));
  }

  function stateOf(p, want, report) {
    const here = report && report.sha256 === p.sha256;
    if (report && report.step === 'files' && report.result === 'failed' && here) return `${RESULT.failed}: ${report.reason}`;
    if (report && report.result === 'failed' && heldCommand(report.reason) && (here || report.running === p.version)) {
      return withCommand(`${RESULT.failed}: ${report.reason}`);
    }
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

  // Each unit kind: its runtime and limits per unit, the ceiling this approval approves, and the memory that
  // ceiling takes at most. A kind with a ceiling already keeps it; a new kind is approved at the ceiling its package suggests.
  function unitKinds(p) {
    return (p.unit_kinds || []).map((k) => {
      const ceiling = k.ceiling === null || k.ceiling === undefined ? k.suggested : k.ceiling;
      const acts = k.key && k.key.act_for === 'team' ? ', each able to act for a person in its own team' : '';
      return ` Units of kind ${k.kind}: ${k.runtime.language}, ${k.runtime.memory_mb} MB and ${k.runtime.tasks} tasks each${acts}, `
        + `at most ${ceiling} of them, ${k.memory_mb_at_most} MB of memory in all.`;
    }).join('');
  }

  async function approve(p) {
    const asks = (askedFor(p).length ? `It asks for: ${askedFor(p).join(', ')}.` : 'It asks for no permissions.') + unitKinds(p);
    const yes = await confirm({ title: `Approve ${p.name} ${p.version}?`, text: `${asks} Published by ${p.publisher}. Its key will be able to do this and nothing more.`, action: 'Approve', danger: false });
    if (!yes) return;
    await attempt(async () => {
      const done = await call('POST', at`/oap/packages/${p.id}/approve`, { permissions: p.permissions, asks: p.asks || [] });
      // A named address that leads to this server itself is not opened: say which, and why.
      const left = (done && done.outside_left_out) || [];
      say(`${p.name} ${p.version} is approved.` + left.map((x) => ` ${x.address} was not opened: ${x.why}.`).join(''));
      await refresh();
    });
  }

  async function updatePlatform(p) {
    const yes = await confirm({ title: `Update LabLynx OAP to ${p.version}?`, text: 'LabLynx OAP goes read-only, the database is backed up, and the new version starts. If it fails its health check the previous version and the backup come back by themselves. Once writes reopen, going back is a choice made on the server.', action: 'Update LabLynx OAP', danger: false });
    if (yes) await act(() => call('PUT', at`/oap/wanted/${PLATFORM}`, { package_id: p.id }), 'LabLynx OAP Host will start the update.');
  }

  async function remove(p) {
    const yes = await confirm({ title: `Remove ${p.name}?`, text: 'LabLynx OAP Host closes its address and stops it. Its data folder on the server is left in place and named in the report.', action: 'Remove' });
    if (yes) await act(() => call('DELETE', at`/oap/wanted/${p.name}`, { approve: true }), `LabLynx OAP Host will remove ${p.name}.`);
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
    const covered = askedFor(p).every((x) => (approved[p.name] || new Set()).has(x));
    if (!p.approval) out.push(rowButton('Approve', label, () => approve(p), { class: covered ? '' : 'primary', write: true }));
    if (covered && p.kind === 'platform') out.push(rowButton('Update LabLynx OAP', label, () => updatePlatform(p), { class: 'primary', write: true }));
    if (covered && p.kind === 'application') {
      const go = () => act(() => call('PUT', at`/oap/wanted/${p.name}`, { package_id: p.id }), `LabLynx OAP Host will put ${label} in place.`);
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
      { title: 'Application', cell: (p) => appName(p) },
      { title: 'Version', cell: (p) => p.version },
      { title: 'Publisher', cell: (p) => p.publisher },
      { title: 'Asks for', cell: (p) => askedFor(p).join(', ') || 'Nothing' },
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
      { title: 'What happened', cell: (r) => (r.reason ? withCommand(r.reason) : 'Nothing to add.') },
      { title: 'Left behind', cell: (r) => r.left_behind.join(', ') || 'Nothing' },
      { title: 'Approved by', cell: (r) => r.approved_by || 'No approval on record' },
    ];
    past.replaceChildren(data.reported.length ? table('The last report for each application', history, data.reported) : h('p', { class: 'empty' }, 'LabLynx OAP Host has not reported yet.'));
  }

  // ------------------------------------------------------------------------------------ LabLynx's package store
  function sizeText(bytes) {
    if (bytes === null || bytes === undefined) return 'Not stated';
    if (bytes < 1024) return `${bytes} bytes`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }

  function sealText(row) {
    if (row.seal === 'verified') return 'Verifies on this server';
    if (row.seal === 'refused') return `Refused: ${row.seal_reason || 'no reason was given'}`;
    return 'Not checked yet. It is checked when you fetch it.';
  }

  function storeAction(row, data) {
    const label = `${row.name} ${row.version}`;
    const here = data.packages.find((p) => p.name === row.name && p.version === row.version);
    if (here) return h('span', { class: 'hint' }, here.approval ? 'On this installation, approved.' : 'Fetched. Read what it asks for and approve it below.');
    const fetches = (data.store.fetches || []).filter((f) => f.name === row.name && f.version === row.version);
    const latest = fetches[0];
    if (latest && latest.state === 'waiting') return h('span', { class: 'hint' }, 'Waiting for LabLynx OAP Host to fetch and check it.');
    if (row.seal === 'refused') return h('span', { class: 'hint' }, 'Not offered: its seal did not verify.');
    const go = rowButton('Fetch', label, () => act(() => call('POST', '/oap/store/requests', { kind: 'fetch', name: row.name, version: row.version }),
      `LabLynx OAP Host will fetch ${label} and check its seal.`), { class: 'primary', write: true });
    if (latest && latest.state === 'refused') return h('div', { class: 'actions' }, h('span', { class: 'hint' }, `Refused: ${latest.reason}`), go);
    return go;
  }

  // ------------------------------------------------------------------------------------ sent by LabLynx (#111 R74)
  async function approveSent(row) {
    const p = row.package;
    const verb = row.running ? 'Approve and update' : 'Approve and install';
    const asks = (askedFor(p).length ? `It asks for: ${askedFor(p).join(', ')}.` : 'It asks for no permissions.') + unitKinds(p);
    const yes = await confirm({ title: `${verb} ${row.name} ${row.version}?`,
      text: `${asks} Published by ${p.publisher}. Sent by ${row.sent_by} on ${dateText(row.sent_at)}. Approving it is your choice: being sent by LabLynx doesn't approve it. Its key will be able to do this and nothing more, and LabLynx OAP Host ${row.running ? `updates ${row.running} to ${row.version}` : 'installs it'} on its next pass.`,
      action: verb, danger: false });
    if (!yes) return;
    await act(() => call('POST', at`/oap/store/sent/${row.id}/approve`, { permissions: p.permissions, asks: p.asks || [] }),
      `${row.name} ${row.version} is approved. LabLynx OAP Host will ${row.running ? 'update to it' : 'install it'} and report back here.`);
  }

  async function declineSent(row) {
    const yes = await confirm({ title: `Decline ${row.name} ${row.version}?`, text: 'The fetched copy is removed and nothing that runs changes. LabLynx is not told. It is offered again only if LabLynx sends it again.', action: 'Decline' });
    if (yes) await act(() => call('POST', at`/oap/store/sent/${row.id}/decline`), `${row.name} ${row.version} is declined. Nothing that runs changed.`);
  }

  function sentAction(row) {
    const label = `${row.name} ${row.version}`;
    if (row.state === 'refused') return h('span', { class: 'hint' }, `Refused: ${row.reason || 'no reason was given'}`);
    const no = rowButton('Decline', label, () => declineSent(row), { write: true });
    if (!row.package) return h('div', { class: 'actions' }, h('span', { class: 'hint' }, 'Waiting for LabLynx OAP Host to fetch and check it.'), no);
    const yes = rowButton(row.running ? 'Approve and update' : 'Approve and install', label, () => approveSent(row), { class: 'primary', write: true });
    return h('div', { class: 'actions' }, yes, no);
  }

  function drawSent(sent) {
    const columns = [
      { title: 'Application', cell: (r) => h('span', null, h('span', { class: 'badge sent' }, 'Sent by LabLynx'), ' ', appName(r)) },
      { title: 'Version', cell: (r) => r.version },
      { title: 'Sent', cell: (r) => `Sent by ${r.sent_by} on ${dateText(r.sent_at)}` },
      { title: 'This server runs', cell: (r) => (r.running ? `${r.running}, so this is an update` : 'Not installed') },
      { title: 'Asks for', cell: (r) => (r.package ? (askedFor(r.package).join(', ') || 'Nothing') : 'Known once it is fetched') },
      { title: '', cell: (r) => sentAction(r) },
    ];
    return h('section', { class: 'sent-part', 'aria-labelledby': 'sent-title' },
      h('h3', { id: 'sent-title' }, 'Sent by LabLynx'),
      h('p', { class: 'hint' }, 'LabLynx sent these versions to this installation. Sent by LabLynx doesn\'t mean approved or licensed. Approving one is your choice. LabLynx OAP Host has already fetched each one and checked its seal on this server.'),
      table('Versions LabLynx sent to this installation', columns, sent));
  }

  function drawStore(data) {
    const s = data.store;
    if (!s) {
      storeEl.replaceChildren(h('p', { class: 'empty' }, 'This installation cannot reach a package store. Upload a package file instead.'));
      return;
    }
    const sent = s.sent || [];
    const sentHere = new Set(sent.map((r) => `${r.name} ${r.version}`));
    const asked = s.list_request;
    let status;
    if (asked && asked.state === 'waiting') status = 'Waiting for LabLynx OAP Host to read the store.';
    else if (asked && asked.state === 'refused') status = `LabLynx OAP Host could not read the store: ${asked.reason}`;
    else if (s.read_at) status = `LabLynx OAP Host read the store at ${dateText(s.read_at)}.`;
    else status = 'Nobody has asked LabLynx OAP Host to read the store yet.';
    const check = button('Check the store', () => act(() => call('POST', '/oap/store/requests', { kind: 'list' }),
      'LabLynx OAP Host will read the store and check each seal.'), { write: true });
    const columns = [
      { title: 'Application', cell: (r) => r.name },
      { title: 'Version', cell: (r) => r.version },
      { title: 'Released', cell: (r) => r.released || 'Not stated' },
      { title: 'Size', cell: (r) => sizeText(r.size) },
      { title: 'Seal', cell: (r) => sealText(r) },
      { title: 'This server runs', cell: (r) => (r.installed ? `${r.installed}${r.newer ? ', so this is an update' : ''}` : 'Not installed') },
      { title: '', cell: (r) => storeAction(r, data) },
    ];
    // A version shown as sent by LabLynx is not listed a second time below it.
    const rows = s.packages.filter((r) => !sentHere.has(`${r.name} ${r.version}`))
      .sort((a, b) => a.name.localeCompare(b.name) || (a.version === b.version ? 0 : newer(a.version, b.version) ? -1 : 1));
    storeEl.replaceChildren(...(sent.length ? [drawSent(sent)] : []), h('div', { class: 'bar' }, h('p', { class: 'hint grow', role: 'status' }, status), check),
      rows.length ? table("What LabLynx's package store offers", columns, rows)
        : h('p', { class: 'empty' }, s.read_at ? 'The store offers nothing for this installation.' : 'Check the store to see what it offers.'));
  }

  // ------------------------------------------------------------------------------------ outside addresses
  async function approveAddress(app, address, purpose, onRecord, unit) {
    const body = { address, approve: onRecord };
    if (purpose) body.purpose = purpose;
    if (unit) body.unit = unit;
    const who = unit ? `the unit ${unit} of ${app}` : app;
    await act(() => call('PUT', at`/oap/outside-addresses/${app}`, body), `${address} is approved for ${who}. LabLynx OAP Host opens it on the relay at its next pass.`);
  }

  async function withdrawAddress(app, row) {
    const who = row.unit ? `the unit ${row.unit} of ${app}` : app;
    const yes = await confirm({ title: `Withdraw ${row.address} from ${who}?`, text: 'The relay closes it at once: the next connection to it is refused. The change is recorded and is in the audit log.', action: 'Withdraw' });
    const body = row.unit ? { address: row.address, unit: row.unit } : { address: row.address };
    if (yes) await act(() => call('DELETE', at`/oap/outside-addresses/${app}`, body), `${row.address} is withdrawn from ${who}.`);
  }

  // A package entry's for: the unit kinds it may be approved for. An entry without one opens for the application's own
  // service only.
  const forKind = (entry, kind) => (entry.for || []).includes(kind);

  // The part for units: what is approved for each unit, shown with its kind, and a form that offers, for the unit picked,
  // only the addresses and purposes the package's entries allow for that unit's kind.
  function outsideForUnits(app, pkg, rows, units, onRecord) {
    const named = pkg.outside || [];
    const purposes = pkg.outside_purposes || [];
    const kindOf = Object.fromEntries(units.map((u) => [u.name, u.kind]));
    const columns = [
      { title: 'Opens for', cell: (r) => (kindOf[r.unit] ? `The ${kindOf[r.unit]} unit ${r.unit}` : `The unit ${r.unit}, which is no longer asked for`) },
      { title: 'Address', cell: (r) => r.address },
      { title: 'Approved as', cell: (r) => (r.purpose ? `For the purpose ${r.purpose}` : 'Named by the package') },
      { title: 'Reason', cell: (r) => r.reason || 'The package no longer gives one' },
      { title: 'Approval on record', cell: (r) => (r.approval ? `${r.approval.by}, ${dateText(r.approval.at)}` : 'None') },
      { title: 'Changed by', cell: (r) => `${r.made_by || 'Unknown'}, ${dateText(r.made_at)}` },
      { title: '', cell: (r) => rowButton('Withdraw', `${r.address} from the unit ${r.unit} of ${app}`, () => withdrawAddress(app, r), { class: 'danger', write: true }) },
    ];
    const kinds = new Set([...named, ...purposes].flatMap((e) => e.for || []));
    const open = units.filter((u) => u.state !== 'removed' && kinds.has(u.kind));
    const parts = [h('h4', null, `For one unit of ${app}`),
      rows.length ? table(`Outside addresses approved for units of ${app}`, columns, rows)
        : h('p', { class: 'empty' }, `No outside address is approved for a unit of ${app}.`)];
    if (!open.length) {
      parts.push(h('p', { class: 'hint' }, units.length
        ? `None of the units ${app} has asked for is of a kind its package's addresses may be approved for.`
        : `${app} has asked for no unit yet. An address is approved for a unit once the application has asked for it.`));
      return parts;
    }
    const unitPick = h('select', null, open.map((u) => h('option', { value: u.name }, `${u.name}, of kind ${u.kind}`)));
    const addressPick = h('select');
    const purposePick = h('select');
    const typed = h('input', { type: 'text', placeholder: 'balance.site.example:9000', autocomplete: 'off', spellcheck: false });
    const namedForm = h('form', { class: 'bar', 'aria-label': `Approve an address the package names for a unit of ${app}`, onsubmit: (e) => {
      e.preventDefault();
      if (!addressPick.value) { say('The package names no other address this unit\'s kind may have.', false); return; }
      approveAddress(app, addressPick.value, null, onRecord.checked, unitPick.value);
    } },
    h('div', { class: 'grow' }, field('Address the package names for this kind', addressPick)),
    h('button', { type: 'submit', class: 'primary', write: true }, 'Approve for the unit'));
    const purposeForm = h('form', { class: 'bar', 'aria-label': `Approve an address under a purpose for a unit of ${app}`, onsubmit: (e) => {
      e.preventDefault();
      if (!purposePick.value) { say('The package declares no purpose this unit\'s kind may have.', false); return; }
      if (!typed.value.trim()) { say('Type this installation\'s address for the purpose: a host and a port.', false); return; }
      approveAddress(app, typed.value.trim(), purposePick.value, onRecord.checked, unitPick.value);
    } },
    field('Purpose for this kind', purposePick),
    h('div', { class: 'grow' }, field('This installation\'s address for it', typed, 'A host and a port. It may be on this site\'s own network, never this server.')),
    h('button', { type: 'submit', class: 'primary', write: true }, 'Approve for the unit'));
    const none = h('p', { class: 'hint' });
    function offer() {
      const kind = kindOf[unitPick.value];
      const have = new Set(rows.filter((r) => r.unit === unitPick.value).map((r) => r.address));
      const addresses = named.filter((e) => forKind(e, kind) && !have.has(e.address));
      const allowed = purposes.filter((e) => forKind(e, kind));
      addressPick.replaceChildren(...addresses.map((e) => h('option', { value: e.address }, `${e.address}: ${e.reason}`)));
      purposePick.replaceChildren(...allowed.map((e) => h('option', { value: e.purpose }, `${e.purpose}: ${e.reason}`)));
      namedForm.hidden = !addresses.length;
      purposeForm.hidden = !allowed.length;
      none.textContent = addresses.length || allowed.length ? ''
        : `Every address the package names for ${kind} units is approved for ${unitPick.value}, and it declares no purpose for that kind.`;
      none.hidden = !none.textContent;
    }
    unitPick.addEventListener('change', offer);
    parts.push(h('div', { class: 'bar' }, field('Unit', unitPick, 'An address approved here opens for this unit alone: not for the application\'s own service, and not for any other unit of the same team or another.')),
      namedForm, purposeForm, none);
    offer();
    return parts;
  }

  function outsideFor(app, pkg, all, units) {
    const rows = all.filter((r) => !r.unit);
    const named = pkg.outside || [];
    const purposes = pkg.outside_purposes || [];
    const approvedHere = new Set(rows.map((r) => r.address));
    const columns = [
      { title: 'Address', cell: (r) => r.address },
      { title: 'Approved as', cell: (r) => (r.purpose ? `For the purpose ${r.purpose}` : 'Named by the package') },
      { title: 'Reason', cell: (r) => r.reason || 'The package no longer gives one' },
      { title: 'Approval on record', cell: (r) => (r.approval ? `${r.approval.by}, ${dateText(r.approval.at)}` : 'None') },
      { title: 'Changed by', cell: (r) => `${r.made_by || 'Unknown'}, ${dateText(r.made_at)}` },
      { title: '', cell: (r) => rowButton('Withdraw', `${r.address} from ${app}`, () => withdrawAddress(app, r), { class: 'danger', write: true }) },
    ];
    const onRecord = h('input', { type: 'checkbox', checked: true });
    const parts = [h('h3', null, app),
      rows.length ? table(`Outside addresses approved for ${app}`, columns, rows) : h('p', { class: 'empty' }, `No outside address is approved for ${app}.`)];
    const waiting = named.filter((e) => !approvedHere.has(e.address));
    if (waiting.length) {
      const pick = h('select', null, waiting.map((e) => h('option', { value: e.address }, `${e.address}: ${e.reason}`)));
      parts.push(h('form', { class: 'bar', onsubmit: (e) => { e.preventDefault(); approveAddress(app, pick.value, null, onRecord.checked); } },
        h('div', { class: 'grow' }, field('Address the package names', pick)), h('button', { type: 'submit', class: 'primary', write: true }, 'Approve address')));
    }
    if (purposes.length) {
      const purpose = h('select', null, purposes.map((e) => h('option', { value: e.purpose }, `${e.purpose}: ${e.reason}`)));
      const address = h('input', { type: 'text', placeholder: 'balance.site.example:9000', autocomplete: 'off', spellcheck: false });
      parts.push(h('form', { class: 'bar', onsubmit: (e) => { e.preventDefault(); approveAddress(app, address.value.trim(), purpose.value, onRecord.checked); } },
        field('Purpose', purpose), h('div', { class: 'grow' }, field('This installation\'s address for it', address, 'A host and a port. It may be on this site\'s own network, never this server.')),
        h('button', { type: 'submit', class: 'primary', write: true }, 'Approve address')));
    }
    const forUnits = [...named, ...purposes].some((e) => (e.for || []).length);
    if (forUnits) parts.push(...outsideForUnits(app, pkg, all.filter((r) => r.unit), units, onRecord));
    if (waiting.length || purposes.length || forUnits) {
      parts.push(field('Record my approval with the change (an installation marked validated needs one)', onRecord));
    }
    return h('section', { class: 'outside', 'aria-label': `Outside addresses for ${app}` }, parts);
  }

  function drawOutside(data) {
    const byId = Object.fromEntries(data.packages.map((p) => [p.id, p]));
    const asking = data.wanted.filter((w) => w.action !== 'remove' && byId[w.package_id]
      && ((byId[w.package_id].outside || []).length || (byId[w.package_id].outside_purposes || []).length));
    const sections = asking.map((w) => outsideFor(w.app, byId[w.package_id], data.outside.filter((r) => r.app === w.app),
      data.units.filter((u) => u.app === w.app)));
    outsideEl.replaceChildren(...(sections.length ? sections : [h('p', { class: 'empty' }, 'No application on the record asks for an outside address.')]));
  }

  // ---------------------------------------------------------------------------------------------- units
  const WANTED_STATE = { running: 'Running', stopped: 'Stopped', removed: 'Removed: its folder is left behind on the server' };
  const REPORTED_STATE = { running: 'Running', stopped: 'Stopped', removed: 'Removed', failed: 'Failed' };

  function teamNames(ids, teamBy) {
    return ids.map((t) => (teamBy[t] ? `${teamBy[t].name} (${t})` : `Team ${t}`)).join(', ');
  }

  function reportedText(u) {
    const r = u.reported;
    if (!r) return 'LabLynx OAP Host has not reported it yet.';
    const said = [REPORTED_STATE[r.state] || r.state, r.version ? `version ${r.version}` : null, dateText(r.at)].filter(Boolean).join(', ');
    return withCommand(r.reason ? `${said}: ${r.reason}` : said);
  }

  async function setCeiling(app, kind, ceiling, onRecord) {
    await act(() => call('PUT', at`/oap/unit-ceilings/${app}`, { kind, ceiling, approve: onRecord }),
      `The ceiling of ${kind} units for ${app} is ${ceiling}${onRecord ? ', with your approval on record' : ', with no approval on record'}.`);
  }

  async function approveSharing(app, unit, teams) {
    await act(() => call('PUT', at`/oap/unit-sharing/${app}`, { unit, teams }),
      `${unit} of ${app} may serve teams ${teams.join(', ')}. The application asks for it with exactly those teams.`);
  }

  async function withdrawSharing(app, row, teamBy) {
    const yes = await confirm({ title: `Withdraw sharing of ${row.unit}?`, text: `${app} can then no longer ask for ${row.unit} to serve ${teamNames(row.teams, teamBy)} together. A unit already running keeps running until the application asks again. The change is in the audit log.`, action: 'Withdraw sharing' });
    if (yes) await act(() => call('DELETE', at`/oap/unit-sharing/${app}`, { unit: row.unit }), `Sharing of ${row.unit} is withdrawn from ${app}.`);
  }

  function unitsFor(app, kinds, units, sharing, data) {
    const teamBy = Object.fromEntries(data.teams.map((t) => [t.id, t]));
    const kindColumns = [
      { title: 'Kind', cell: (k) => k.kind },
      { title: 'Each unit', cell: (k) => `${k.runtime.language}, ${k.runtime.memory_mb} MB, ${k.runtime.tasks} tasks${k.act_for ? '; acts for a person in its own team' : ''}` },
      { title: 'Ceiling', cell: (k) => `${k.ceiling} (the package suggests ${k.suggested}); ${k.units} asked for` },
      { title: 'Memory at most', cell: (k) => `${k.memory_mb_at_most} MB` },
      { title: 'Approval on record', cell: (k) => (k.approval ? `${k.approval.by}, ${dateText(k.approval.at)}` : 'None: a validated installation keeps to the last ceiling approved on record') },
      { title: 'Changed by', cell: (k) => (k.made_by ? `${k.made_by}, ${dateText(k.made_at)}` : 'Nobody yet') },
    ];
    const unitColumns = [
      { title: 'Unit', cell: (u) => u.name },
      { title: 'Kind', cell: (u) => u.kind },
      { title: 'Teams', cell: (u) => teamNames(u.teams, teamBy) },
      { title: 'Asked for', cell: (u) => `${WANTED_STATE[u.state] || u.state}, ${dateText(u.requested_at)}` },
      { title: 'Last reported', cell: (u) => reportedText(u) },
    ];
    const sharingColumns = [
      { title: 'Unit', cell: (r) => r.unit },
      { title: 'Teams that share it', cell: (r) => teamNames(r.teams, teamBy) },
      { title: 'Approved by', cell: (r) => (r.approval ? `${r.approval.by}, ${dateText(r.approval.at)}` : 'Unknown') },
      { title: '', cell: (r) => rowButton('Withdraw sharing', `of ${r.unit} for ${app}`, () => withdrawSharing(app, r, teamBy), { class: 'danger', write: true }) },
    ];

    const kindPick = h('select', null, kinds.map((k) => h('option', { value: k.kind }, `${k.kind}: now ${k.ceiling}, ${k.runtime.memory_mb} MB each`)));
    const ceiling = h('input', { type: 'number', min: '0', step: '1', inputmode: 'numeric', value: String(kinds[0].ceiling) });
    kindPick.addEventListener('change', () => { ceiling.value = String(kinds.find((k) => k.kind === kindPick.value).ceiling); });
    const onRecord = h('input', { type: 'checkbox', checked: true });
    const ceilingForm = h('form', { 'aria-label': `Change a ceiling for ${app}`, onsubmit: (e) => {
      e.preventDefault();
      const n = Number(ceiling.value);
      if (ceiling.value.trim() === '' || !Number.isInteger(n) || n < 0) { say('A ceiling is a whole number, 0 or more.', false); return; }
      setCeiling(app, kindPick.value, n, onRecord.checked);
    } },
    h('div', { class: 'bar' }, field('Unit kind', kindPick), field('New ceiling', ceiling), h('button', { type: 'submit', class: 'primary', write: true }, 'Change ceiling')),
    field('Record my approval with the change (an installation marked validated needs one)', onRecord),
    h('p', { class: 'hint' }, `Every application's ceilings together stay within this installation's ${data.ceilings.units_memory_mb} MB for units, so a ceiling past that is refused.`));

    const unitName = h('input', { type: 'text', autocomplete: 'off', spellcheck: false, placeholder: 'shared-run', list: `units-of-${app}` });
    const names = h('datalist', { id: `units-of-${app}` }, units.filter((u) => u.state !== 'removed').map((u) => h('option', { value: u.name })));
    const teamBoxes = data.teams.filter((t) => !t.archived).map((t) => ({ id: t.id, box: h('input', { type: 'checkbox', value: String(t.id) }), name: t.name }));
    const sharingForm = h('form', { 'aria-label': `Approve sharing for ${app}`, onsubmit: (e) => {
      e.preventDefault();
      const picked = teamBoxes.filter((t) => t.box.checked).map((t) => t.id);
      if (!unitName.value.trim()) { say('Name the unit that will serve these teams.', false); return; }
      if (picked.length < 2) { say('Sharing is for two teams or more. Pick at least two.', false); return; }
      approveSharing(app, unitName.value.trim(), picked);
    } },
    field('Unit that serves more than one team', unitName, 'A unit the application has asked for, or the name it will ask for.'), names,
    h('fieldset', null, h('legend', null, 'Teams that share it'), h('ul', { class: 'checks' }, teamBoxes.map((t) => h('li', null, field(`${t.name} (${t.id})`, t.box))))),
    h('button', { type: 'submit', class: 'primary', write: true }, 'Approve sharing'));

    return h('section', { class: 'units', 'aria-label': `Units for ${app}` },
      h('h3', null, app),
      table(`Unit kinds of ${app}`, kindColumns, kinds),
      h('h4', null, 'Change a ceiling'),
      ceilingForm,
      h('h4', null, 'Units the application has asked for'),
      units.length ? table(`Units of ${app}`, unitColumns, units) : h('p', { class: 'empty' }, `${app} has asked for no unit yet.`),
      h('h4', null, 'Sharing between teams'),
      sharing.length ? table(`Sharing approved for ${app}`, sharingColumns, sharing) : h('p', { class: 'empty' }, `No unit of ${app} is approved to serve more than one team.`),
      sharingForm);
  }

  function drawUnits(data) {
    const c = data.ceilings;
    const apps = [...new Set(c.kinds.map((k) => k.app))];
    const total = h('p', { class: 'hint' }, `This installation allows ${c.units_memory_mb} MB of memory for every application's units together. The ceilings approved now take at most ${c.memory_mb_at_most} MB.`);
    const sections = apps.map((app) => unitsFor(app, c.kinds.filter((k) => k.app === app), data.units.filter((u) => u.app === app),
      (c.sharing || []).filter((r) => r.app === app), data));
    unitsEl.replaceChildren(total, ...(sections.length ? sections : [h('p', { class: 'empty' }, 'No application on the record declares unit kinds.')]));
  }

  async function refresh() {
    const data = await fetchAll();
    // The store's list is drawn again only when it, or which of its versions are on this installation, changes.
    const storeNow = JSON.stringify([data.store, data.packages.map((p) => [p.name, p.version, Boolean(p.approval)])]);
    if (storeNow !== lastStore) {
      lastStore = storeNow;
      drawStore(data);
    }
    const now = JSON.stringify(data);
    if (now !== last) {
      last = now;
      draw(data);
    }
    // Drawn again only when what it shows changes, so a report arriving does not empty an address being typed.
    const outsideNow = JSON.stringify([data.outside, data.wanted.map((w) => [w.app, w.package_id, w.action]), data.packages.map((p) => [p.id, p.outside, p.outside_purposes]),
      data.units.map((u) => [u.app, u.name, u.kind, u.state === 'removed'])]);
    if (outsideNow !== lastOutside) {
      lastOutside = outsideNow;
      drawOutside(data);
    }
    // The same for units: a report about a unit redraws it, and a ceiling being typed is not emptied by anything else.
    const unitsNow = JSON.stringify([data.ceilings, data.units, data.teams]);
    if (unitsNow !== lastUnits) {
      lastUnits = unitsNow;
      drawUnits(data);
    }
  }

  async function checkFiles() {
    await act(() => call('POST', '/oap/files-check', {}), 'The Host checks every installed version\'s files on its next pass and reports each result here.');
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
    h('p', { class: 'lead' }, 'What runs on this server. Pick a version from LabLynx\'s package store or upload a sealed package, approve what it asks for, and LabLynx OAP Host puts it in place and reports back here.'),
    h('h2', null, 'From LabLynx\'s package store'),
    h('p', { class: 'hint' }, 'LabLynx OAP Host reads the store with this server\'s own key and checks each version\'s seal here. Fetch a version and the Host downloads it, checks it again and adds it to the packages below, where you read what it asks for and approve it before anything is installed.'),
    storeEl,
    h('h2', null, 'Or upload a package file'),
    h('form', { class: 'bar', onsubmit: send }, h('div', { class: 'grow' }, field('Package file', file)), h('button', { type: 'submit', class: 'primary', write: true }, 'Upload')),
    h('h2', null, 'Packages on this installation'),
    list,
    h('h2', null, 'What LabLynx OAP Host last did'), past,
    h('div', { class: 'actions' }, button('Check installed files', checkFiles, { write: true }),
      h('span', { class: 'hint' }, 'The Host checks each installed version\'s files against its sealed package when it starts, every hour, and when asked here. A version that fails is stopped and named here with each changed, missing or added file.')),
    h('h2', null, 'Outside addresses'),
    h('p', { class: 'hint' }, 'An application reaches an address outside this server only through the relay LabLynx OAP Host runs, and only once it is approved here. Approving a package opens the addresses its approval showed; an address an update adds, or one under a purpose, is approved here on its own. An address for one of an application\'s units is approved here for that unit alone, and only where the package allows it for the unit\'s kind. Withdrawing closes it at once.'),
    outsideEl,
    h('h2', null, 'Units'),
    h('p', { class: 'hint' }, 'A unit is a service an application asks LabLynx OAP Host to start, one per team, or one for teams approved here to share it. Each runs under its own account with its own folder, limits, key and secret. Approving a package approves each kind and its ceiling, the most units of that kind; a ceiling is changed here.'),
    unitsEl,
    h('p', { class: 'hint' }, 'Going back to an older version, of an application or of LabLynx OAP, is done on the server. An API key alone can never do it. The Admin guide gives the commands.'));

  // The watch ends when this screen does; a report missed while the connection blinks comes with the next one.
  const timer = setInterval(() => { refresh().catch(() => {}); }, WATCH_MS);
  window.addEventListener('hashchange', () => clearInterval(timer), { once: true });
}
