// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
// #110 R26 (D.4810): whether this installation's own sign-in setup is complete, from the administrators' health answer
// (health.setup). Shown on Overview and on Sign-in providers. A display only: nothing here can skip, approve or change the
// setup record, and dismissing or reloading changes nothing. No secret is ever in the answer.
import { h, tile } from './ui.js';

const STATE_WORDS = { complete: 'Complete', incomplete: 'Not complete', none: 'No setup record', unreadable: 'Record unreadable',
  unknown: 'Unknown' };

export function setupTile(s) {
  if (!s) return tile('Setup', 'Unknown', 'bad');
  if (s.builtin) return tile('Setup', 'Built-in default', 'bad');
  return tile('Setup', STATE_WORDS[s.state] || 'Unknown', s.complete ? 'good' : 'bad');
}

// The lines a panel shows: who checked the record and when, then each missing check in the platform's own words.
export function setupLines(s) {
  if (!s) return ['The setup state can\'t be read.'];
  const lines = [];
  if (s.builtin) lines.push(s.builtin_words);
  if (s.checked_at) lines.push(`Checked by ${s.checked_by || 'someone not named'} at ${s.checked_at}.`);
  for (const m of s.missing || []) lines.push(m);
  return lines.filter(Boolean);
}

export function setupPanel(s) {
  if (s && s.complete && !s.builtin) {
    return h('section', { class: 'panel' }, h('h2', null, 'Setup'), h('p', null,
      `This installation's own sign-in provider and first administrator were set on purpose and checked${s.checked_at ? ` (${s.checked_at})` : ''}.`));
  }
  return h('section', { class: 'panel', role: 'status' }, h('h2', null, s && s.builtin ? 'Built-in default in use' : 'Setup not complete'),
    h('ul', { class: 'checks' }, setupLines(s).map((line) => h('li', null, line))));
}
