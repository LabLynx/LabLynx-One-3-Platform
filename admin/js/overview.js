// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
import { call } from './api.js';
import { h, tile } from './ui.js';
import { setupPanel, setupTile } from './setupstatus.js';

const CHECKS = { database: 'Database', migrations: 'Migrations', file_store: 'File store', api_key_pepper: 'API key check',
  secret_sealing_key: 'Secret-sealing key' };

// #103 R72, R88 (5): the outside copy's state. Only a PASS is good; it never changes Health.
function auditTile(a) {
  if (!a) return tile('Audit log', 'Unknown', 'bad');
  if (a.update_hold) return tile('Audit log', 'Held for an update', 'bad');
  if (a.last_result === 'PASS' && !a.uncopied_checkpoints) return tile('Audit log', 'Protected', 'good');
  if (a.last_result === 'FAIL') return tile('Audit log', 'Verification failed', 'bad');
  return tile('Audit log', 'Not proved', 'bad');
}

// #103 R115 (7): the installation write lock. A display of the time only: no license, credential or note.
const WARN_HOURS = 48;
// #110 R29 (D.4810): shown apart from read_only, with the time writes end or ended, or that no time is set. A missing,
// unreadable or old value is Unknown, never Allowed; a lock on for any other reason says only that it's on.
export function lockTileText(w, zone) {
  if (!w || !w.time || w.time === 'unreadable') return ['Unknown', 'bad'];
  if (w.time === 'not set') return ['Locked (no time set)', 'bad'];
  if (w.time === 'ended') return [`Locked since ${lockTimeText(w.writes_until, zone)}`, 'bad'];
  if (!w.locked && w.time === 'ends' && w.writes_until) return [`Allowed until ${lockTimeText(w.writes_until, zone)}`, 'good'];
  return ['Locked', 'bad'];
}

function lockTile(w, zone) {
  const [text, cls] = lockTileText(w, zone);
  return tile('Changes', text, cls);
}

// The time as the installation's own zone shows it, with the zone named ('2027-01-31 17:00:00 (America/Chicago)').
export function lockTimeText(iso, zone) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  try {
    const p = Object.fromEntries(new Intl.DateTimeFormat('en-CA', { timeZone: zone || 'UTC', hourCycle: 'h23', year: 'numeric',
      month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' }).formatToParts(d).map((x) => [x.type, x.value]));
    return `${p.year}-${p.month}-${p.day} ${p.hour}:${p.minute}:${p.second} (${zone || 'UTC'})`;
  } catch (e) {
    return `${d.toISOString()} (UTC)`;
  }
}

// The words of the warning, or null: from 48 hours before the time, while changes are still allowed. It says when changes
// end and that the time hasn't been renewed (a renewal sets a later time, which takes the warning away).
export function lockWarningText(w, zone, now) {
  if (!w || w.locked || !w.writes_until) return null;
  const hours = (Date.parse(w.writes_until) - (now === undefined ? Date.now() : now)) / 3600000;
  if (!(hours <= WARN_HOURS)) return null;
  return `Changes to records end on ${lockTimeText(w.writes_until, zone)}, and the time hasn't been renewed. After that, records can still be viewed and exported, but not changed.`;
}

function lockWarning(w, zone) {
  const text = lockWarningText(w, zone);
  if (!text) return null;
  return h('section', { class: 'panel', role: 'status' }, h('h2', null, 'Changes end soon'), h('p', null, text));
}

// #103 R92 (2): the site administrators. Fewer than two active, or none without an end date, is said here; it never changes Health.
function adminTile(a) {
  if (!a) return tile('Site administrators', 'Unknown', 'bad');
  return tile('Site administrators', a.ok ? `${a.active} active` : `${a.active} active (needs attention)`, a.ok ? 'good' : 'bad');
}

function adminWarning(a) {
  if (!a || a.ok) return null;
  return h('section', { class: 'panel', role: 'status' }, h('h2', null, 'Site administrators'), h('p', null, a.words));
}

// #103 R113 (4), #110 R25 (2): the accounts warned of an end date (30 and 7 days before), soonest first, each as the
// end of that day in the installation's zone.
export function endingLines(list) {
  return (list || []).map((a) => `${a.email}: ends at the end of ${a.valid_until} (${a.zone || 'UTC'}), `
    + `${a.days_left === 1 ? '1 day' : `${a.days_left} days`} left`);
}

function endingPanel(list) {
  const lines = endingLines(list);
  if (!lines.length) return null;
  return h('section', { class: 'panel', role: 'status' }, h('h2', null, 'Accounts ending soon'),
    h('ul', { class: 'checks' }, lines.map((line) => h('li', null, line))),
    h('p', { class: 'hint' }, 'Change or clear an end date on People.'));
}

export async function overview(el) {
  const [info, health] = await Promise.all([call('GET', '/info'), call('GET', '/oap/health')]);
  el.append(
    h('h1', { tabindex: '-1' }, 'Overview'),
    h('dl', { class: 'tiles' },
      tile('Version', info.oap_version),
      tile('Health', health.ok ? 'Healthy' : 'Not healthy', health.ok ? 'good' : 'bad'),
      tile('Read-only', info.read_only ? 'On' : 'Off'),
      tile('People', info.all_users_count),
      tile('Teams', info.teams_count),
      auditTile(health.audit_copy),
      lockTile(health.write_lock, info.timezone),
      setupTile(health.setup),
      adminTile(health.administrators)),
    ...[lockWarning(health.write_lock, info.timezone), setupPanel(health.setup), adminWarning(health.administrators), endingPanel(health.accounts_ending)].filter(Boolean),
    h('section', { class: 'panel' }, h('h2', null, 'Health checks'),
      h('ul', { class: 'checks' }, Object.keys(CHECKS).filter((k) => k in health.checks).map((k) => h('li', null, `${CHECKS[k]}: ${health.checks[k]}`)))),
    h('p', { class: 'lead' }, `API revision ${info.oap_api_revision}. Server time ${info.server_time} (${info.timezone}).`),
  );
  const a = health.audit_copy;
  if (a && (a.last_result !== 'PASS' || a.uncopied_checkpoints || a.update_hold || a.restore_records)) {
    el.append(h('section', { class: 'panel' }, h('h2', null, 'Audit log protection'), h('ul', { class: 'checks' },
      h('li', null, `Last whole-chain verification: ${a.last_result || 'none yet'}${a.last_result_at ? ` (${a.last_result_at})` : ''}`),
      a.reason ? h('li', null, a.reason) : null,
      a.anchor_note ? h('li', null, a.anchor_note) : null,
      h('li', null, `Checkpoints with no outside copy: ${a.uncopied_checkpoints}`),
      h('li', null, `Newest outside copy: ${a.newest_copy_at || 'none'}`),
      a.update_hold ? h('li', null, 'An update is in progress: no checkpoint is saved or copied until it ends.') : null,
      a.restore_records ? h('li', null, `Restore records: ${a.restore_records}. The history has a recorded break.`) : null)));
  }
  if (info.oap_source_url) el.append(h('p', null, h('a', { href: info.oap_source_url }, 'Source code')));
}
