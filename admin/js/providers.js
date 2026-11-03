// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
import { call } from './api.js';
import { attempt, button, confirm, rowButton, field, formArea, h, save, say, table } from './ui.js';
import { configForm } from './settings.js';

const ATTRIBUTES = [['email_attr', 'Email attribute'], ['fname_attr', 'First name attribute'], ['lname_attr', 'Last name attribute'], ['team_attr', 'Team attribute']];

// What happens when someone with no account signs in. The team list offers every team, and a stored value
// naming no team is shown as it is, so opening and saving the form never changes it unasked.
async function newPeople() {
  const [conf, teams] = await Promise.all([call('GET', '/config'), call('GET', '/oap/teams')]);
  const current = conf.saml_team_default === null || conf.saml_team_default === undefined ? '' : String(conf.saml_team_default);
  const choices = teams.map((t) => [String(t.id), `${t.name} (team ${t.id}${t.archived ? ', archived: nobody joins it' : ''})`]);
  if (!choices.some(([v]) => v === current)) choices.unshift([current, current ? `${current}: no such team` : 'No team chosen']);
  const groups = [['New people', [
    { name: 'saml_user_default', label: 'Make an account for a person who signs in without one', kind: 'check',
      hint: 'Off, a person with no account is refused.' },
    { name: 'saml_team_default', label: 'Team a new account joins', kind: 'choice', choices,
      hint: 'If this names no team, a person with no account is refused and the message names this setting.' },
  ]]];
  return h('section', null, h('h2', null, 'New people'),
    h('p', { class: 'lead' }, 'A new account is minimal: one team, no admin, no site rights, and no key. The address of an archived or deleted account is always refused.'),
    configForm(conf, groups, 'Save sign-up settings', () => 'Sign-up settings saved.'));
}

export async function providers(el) {
  const list = h('div');
  const add = button('Add provider', () => open(null), { class: 'primary', write: true });
  const area = formArea(add);

  async function load() {
    const rows = await call('GET', '/idps');
    const columns = [
      { title: 'Name', cell: (p) => p.name },
      { title: 'Entity ID', cell: (p) => p.entityid },
      { title: 'Status', cell: (p) => h('span', { class: 'pill' }, p.enabled ? 'Enabled' : 'Disabled') },
      { title: '', cell: (p) => h('div', { class: 'actions' },
        rowButton('Edit', p.name, () => open(p), { write: true }),
        rowButton('Remove', p.name, () => remove(p), { class: 'danger', write: true })) },
    ];
    list.replaceChildren(rows.length ? table('Sign-in providers', columns, rows) : h('p', { class: 'empty' }, 'No providers.'));
  }

  async function remove(p) {
    const yes = await confirm({ title: 'Remove this provider?', text: `Nobody can sign in through ${p.name} afterwards.`, action: 'Remove' });
    if (!yes) return;
    await attempt(async () => {
      await call('DELETE', `/idps/${p.id}`);
      say(`${p.name} is removed.`);
      await load();
    });
  }

  function open(p) {
    const name = h('input', { type: 'text', required: true, autocomplete: 'off', value: p ? p.name : '' });
    const entity = h('input', { type: 'text', required: true, autocomplete: 'off', value: p ? p.entityid : '' });
    const address = h('input', { type: 'url', required: !p, autocomplete: 'off' });
    const cert = h('textarea', { required: !p, spellcheck: 'false' });
    const enabled = h('input', { type: 'checkbox', checked: p ? Boolean(p.enabled) : true });
    const attrs = Object.fromEntries(ATTRIBUTES.map(([k]) => [k, h('input', { type: 'text', autocomplete: 'off', value: (p && p[k]) || '' })]));
    const keep = p ? 'Leave empty to keep the current one.' : undefined;
    area.open(h('form', { onsubmit: (e) => {
      e.preventDefault();
      attempt(async () => {
        const send = {};
        const put = (key, value) => { if (!p || value !== (p[key] ?? '')) send[key] = value; };
        put('name', name.value.trim());
        put('entityid', entity.value.trim());
        for (const [k, input] of Object.entries(attrs)) if (p || input.value.trim()) put(k, input.value.trim());
        if (address.value.trim()) send.endpoints = [{ location: address.value.trim(), binding: 'HTTP-Redirect', is_slo: false }];
        if (cert.value.trim()) send.certs = [{ x509: cert.value.trim(), purpose: 0 }];
        if (!p || enabled.checked !== Boolean(p.enabled)) send.enabled = enabled.checked ? 1 : 0;
        if (p && !Object.keys(send).length) { area.close(); return; }
        if (p) await call('PATCH', `/idps/${p.id}`, send);
        else await call('POST', '/idps', send);
        area.close();
        say(p ? 'Saved.' : `${name.value.trim()} is added.`);
        await load();
      });
    } }, h('h2', null, p ? `Edit ${p.name}` : 'Add a provider'),
    field('Provider name', name), field('Entity ID', entity, 'The provider\'s SAML entity ID.'),
    field('Sign-in address', address, keep || 'The provider\'s HTTP-Redirect address. It must start with https.'),
    field('Signing certificate', cert, keep || 'The provider\'s signing certificate, in PEM or base64.'),
    field('Enabled', enabled), ATTRIBUTES.map(([k, label]) => field(label, attrs[k])),
    h('div', { class: 'actions' }, save('Save'), button('Cancel', () => area.close()))));
  }

  await load();
  el.append(h('h1', { tabindex: '-1' }, 'Sign-in providers'),
    h('p', { class: 'lead' }, 'The identity providers people sign in through. At least one stays enabled.'),
    h('p', { class: 'lead' }, 'Other sign-in settings are left out because the platform signs in from these provider records and the server\'s own key files.'),
    h('div', { class: 'bar' }, add), area.host, list, await newPeople());
}
