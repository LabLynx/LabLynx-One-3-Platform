// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
import { call } from './api.js';
import { h, tile } from './ui.js';

const CHECKS = { database: 'Database', migrations: 'Migrations', file_store: 'File store', api_key_pepper: 'API key check',
  secret_sealing_key: 'Secret-sealing key' };

export async function overview(el) {
  const [info, health] = await Promise.all([call('GET', '/info'), call('GET', '/oap/health')]);
  el.append(
    h('h1', { tabindex: '-1' }, 'Overview'),
    h('dl', { class: 'tiles' },
      tile('Version', info.oap_version),
      tile('Health', health.ok ? 'Healthy' : 'Not healthy', health.ok ? 'good' : 'bad'),
      tile('Read-only', info.read_only ? 'On' : 'Off'),
      tile('People', info.all_users_count),
      tile('Teams', info.teams_count)),
    h('section', { class: 'panel' }, h('h2', null, 'Health checks'),
      h('ul', { class: 'checks' }, Object.keys(CHECKS).filter((k) => k in health.checks).map((k) => h('li', null, `${CHECKS[k]}: ${health.checks[k]}`)))),
    h('p', { class: 'lead' }, `API revision ${info.oap_api_revision}. Server time ${info.server_time} (${info.timezone}).`),
  );
  if (info.oap_source_url) el.append(h('p', null, h('a', { href: info.oap_source_url }, 'Source code')));
}
