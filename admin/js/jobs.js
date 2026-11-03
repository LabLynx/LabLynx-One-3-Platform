// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
// Background jobs reads and changes nothing: the installation's facts and the export queue.
import { call } from './api.js';
import { dateText, h, table, tile } from './ui.js';

const NEWEST = 50;
const STATE = { 1: 'Waiting', 2: 'Working', 3: 'Finished', 4: 'Failed' };

const FACTS = [
  ['Version', (i) => i.oap_version],
  ['API revision', (i) => i.oap_api_revision],
  ['Server time', (i) => i.server_time],
  ['Time zone', (i) => i.timezone],
  ['Read-only', (i) => (i.read_only ? 'On' : 'Off')],
  ['People', (i) => i.all_users_count],
  ['Active people', (i) => i.active_users_count],
  ['Teams', (i) => i.teams_count],
  ['Items', (i) => i.items_count],
  // oap-vocabulary: begin compatibility-api - the platform's facts answer this count under its Compatibility API field name
  ['Entries', (i) => i.experiments_count],
  // oap-vocabulary: end
  ['Records timestamped in the last 30 days', (i) => i.entities_timestamped_count_last_30_days],
];

const COLUMNS = [
  { title: 'Format', cell: (x) => x.format },
  { title: 'State', cell: (x) => STATE[x.state] || `State ${x.state}` },
  { title: 'Date', cell: (x) => dateText(x.created_at) },
  { title: 'File name', cell: (x) => x.real_name },
  { title: 'Size', cell: (x) => (x.filesize === null || x.filesize === undefined ? '' : `${Number(x.filesize).toLocaleString('en-US')} bytes`) },
  { title: 'Error', cell: (x) => x.error },
];

function queue(rows) {
  if (!rows.length) return h('p', { class: 'empty' }, 'No exports are in the queue.');
  const shown = rows.slice(0, NEWEST);
  return [h('p', { class: 'lead' }, rows.length > NEWEST
    ? `Showing the newest ${shown.length} of ${rows.length} exports.`
    : `${rows.length} export${rows.length === 1 ? '' : 's'} in the queue, newest first.`),
  table('Export queue', COLUMNS, shown)];
}

export async function jobs(el) {
  const [info, rows] = await Promise.all([call('GET', '/info'), call('GET', '/exports')]);
  el.append(h('h1', { tabindex: '-1' }, 'Background jobs'),
    h('p', { class: 'lead' }, 'Scheduled work runs on the server\'s own schedule and is not shown.'),
    h('h2', null, 'This installation'),
    h('dl', { class: 'tiles' }, FACTS.map(([name, value]) => tile(name, value(info)))),
    h('h2', null, 'Export queue'), h('div', null, queue(rows)));
}
