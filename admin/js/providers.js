// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
import { setupPanel } from './setupstatus.js';
import { at, call } from './api.js';
import { attempt, button, confirm, dateText, rowButton, field, formArea, h, save, say, table } from './ui.js';
import { configForm } from './settings.js';
import { shown } from './teampick.js';
import { firstAction, leaving } from './firstsignin.js';

const ATTRIBUTES = [['email_attr', 'Email attribute'], ['fname_attr', 'First name attribute'], ['lname_attr', 'Last name attribute'], ['team_attr', 'Team attribute']];

// What happens when someone with no account signs in. The team list offers every team, and a stored value
// naming no team is shown as it is, so opening and saving the form never changes it unasked.
async function newPeople() {
  const [conf, teams] = await Promise.all([call('GET', '/config'), call('GET', '/oap/teams')]);
  const current = conf.saml_team_default === null || conf.saml_team_default === undefined ? '' : String(conf.saml_team_default);
  // a hidden team is not offered (#1 R45, D.4627); a stored one is still shown as it is, labeled hidden
  const offered = shown(teams);
  const stored = teams.find((t) => String(t.id) === current && !offered.includes(t));
  const choices = offered.map((t) => [String(t.id), `${t.name} (team ${t.id}${t.archived ? ', archived: nobody joins it' : ''})`]);
  if (stored) choices.unshift([current, `${stored.name} (team ${stored.id}, hidden)`]);
  if (!choices.some(([v]) => v === current)) choices.unshift([current, current ? `${current}: no such team` : 'No team chosen']);
  const groups = [['New people', [
    { name: 'saml_user_default', label: 'Make an account for a person who signs in without one', kind: 'check',
      hint: 'Off, a person with no account is refused.' },
    { name: 'saml_team_default', label: 'Team a new account joins', kind: 'choice', choices,
      hint: 'If this names no team, a person with no account is refused and the message names this setting.' },
  ]], ['Free sign-up', [
    { name: 'free_signup', label: 'Free sign-up', kind: 'choice',
      choices: [['off', 'Off: nobody signs up'], ['test', 'Test only: only the addresses on the test list'], ['on', 'On: anyone signs up']],
      hint: 'Test only or On gives each new person a team of their own, with only the apps named below, instead of the team above. Off is the shipped state. Every change is in the audit log.' },
    { name: 'free_signup_test_addresses', label: 'Test list: addresses that may sign up in Test only', kind: 'long',
      hint: 'One email address per line. Any other address is refused with the closed message.' },
    { name: 'free_signup_apps', label: 'Apps a new Free team may use', kind: 'text',
      hint: 'App ids separated by commas: the product this site offers free. Empty: Free sign-up is refused as closed, so no team is made with nothing to use.' },
    { name: 'contact_sales_url', label: 'Contact sales goes to', kind: 'text',
      hint: 'Where the site\'s Contact sales address (/contact-sales) leads: an https:// page or an email address (for example sales@example.com). Empty: the address shows "No sales contact is set".' },
  ]], ['Free team guard rails', [
    { name: 'signup_limit_address_hour', label: 'Sign-ups per network address, per hour', kind: 'number',
      hint: 'Past this, a sign-up from that address is refused with a plain message and nothing is created. 0 means no limit.' },
    { name: 'signup_limit_address_day', label: 'Sign-ups per network address, per day', kind: 'number', hint: '0 means no limit.' },
    { name: 'signup_limit_domain_hour', label: 'Sign-ups per email domain, per hour', kind: 'number',
      hint: '0 (no limit) as shipped: each email address signs up only once, and a domain limit would refuse ordinary Gmail and Outlook sign-ups.' },
    { name: 'signup_limit_domain_day', label: 'Sign-ups per email domain, per day', kind: 'number',
      hint: '0 means no limit. Every refusal is in the audit log. Sign-ups by invitation are not counted.' },
    { name: 'free_owner_storage_mb', label: 'Storage per Free team owner, shared by all the teams they own (MB)', kind: 'number',
      hint: '10240 is 10 GB. Files any member adds count against the team\'s owner. Applies to every owner at once.' },
    { name: 'free_storage_mb', label: 'Storage of a new Free team that has no owner (MB)', kind: 'number',
      hint: '1024 is 1 GB. Used only by a Free team with no owner; one team is changed by its own setting team_storage_mb_<team id>.' },
    { name: 'free_ai', label: 'AI on a new Free team', kind: 'choice', choices: [['off', 'Off']],
      hint: 'Off is the only choice until a daily dollar cap is available.' },
  ]]];
  return h('section', null, h('h2', null, 'New people'),
    h('p', { class: 'lead' }, 'Unless Free sign-up gives the person a team of their own, a new account is minimal: one team, no admin, no site rights, and no key. The address of an archived or deleted account is always refused.'),
    configForm(conf, groups, 'Save sign-up settings', () => 'Sign-up settings saved.'));
}

// Metadata sources: SAML metadata the platform reads providers from. A source may name the certificate its metadata
// is signed with; then a refresh takes only a document whose signature verifies with it. Without one, a refresh never
// replaces a provider's certificates (security review F-001).
async function sources() {
  const list = h('div');
  const add = button('Add source', () => open(null), { write: true });
  const area = formArea(add);
  const signed = (s) => (s.signing_cert_sha256
    ? `Verified with SHA-256 ${s.signing_cert_sha256.slice(0, 16)}…`
    : 'Not verified: certificates are never replaced');

  async function load() {
    const rows = await call('GET', '/idps_sources');
    const columns = [
      { title: 'Address', cell: (s) => s.url },
      { title: 'Signature', cell: (s) => h('span', { class: 'pill' }, signed(s)) },
      { title: 'Daily refresh', cell: (s) => (s.auto_refresh ? 'On' : 'Off') },
      { title: 'Last read', cell: (s) => dateText(s.last_fetched_at) },
      { title: '', cell: (s) => h('div', { class: 'actions' },
        rowButton('Refresh', s.url, () => refresh(s), { write: true }),
        rowButton('Edit', s.url, () => open(s), { write: true }),
        rowButton('Remove', s.url, () => remove(s), { class: 'danger', write: true })) },
    ];
    list.replaceChildren(rows.length ? table('Metadata sources', columns, rows) : h('p', { class: 'empty' }, 'No metadata sources.'));
  }

  async function refresh(s) {
    await attempt(async () => {
      await call('PATCH', at`/idps_sources/${s.id}`, { action: 'refresh' });
      say(`${s.url} is read again.`);
      await load();
    });
  }

  async function remove(s) {
    const yes = await confirm({ title: 'Remove this source?', text: `Providers it added stay; ${s.url} is no longer read.`, action: 'Remove' });
    if (!yes) return;
    await attempt(async () => {
      await call('DELETE', at`/idps_sources/${s.id}`);
      say(`${s.url} is removed.`);
      await load();
    });
  }

  function open(s) {
    const url = h('input', { type: 'url', required: !s, disabled: Boolean(s), autocomplete: 'off', value: s ? s.url : '' });
    const auto = h('input', { type: 'checkbox', checked: s ? Boolean(s.auto_refresh) : true });
    const cert = h('textarea', { spellcheck: 'false' });
    const clear = h('input', { type: 'checkbox' });
    area.open(h('form', { onsubmit: (e) => {
      e.preventDefault();
      attempt(async () => {
        const send = {};
        if (!s || auto.checked !== Boolean(s.auto_refresh)) send.auto_refresh = auto.checked ? 1 : 0;
        if (cert.value.trim()) send.signing_cert = cert.value.trim();
        else if (s && clear.checked) send.signing_cert = '';
        if (s && !Object.keys(send).length) { area.close(); return; }
        if (s) await call('PATCH', at`/idps_sources/${s.id}`, send);
        else await call('POST', '/idps_sources', { url: url.value.trim(), ...send });
        area.close();
        say(s ? 'Saved.' : `${url.value.trim()} is added.`);
        await load();
      });
    } }, h('h2', null, s ? 'Edit metadata source' : 'Add a metadata source'),
    field('Metadata address', url, s ? undefined : 'The https address of the SAML 2.0 metadata.'),
    field('Read it daily', auto),
    field('Metadata signing certificate', cert, (s && s.signing_cert_sha256 ? 'Leave empty to keep the current one. ' : '')
      + 'The certificate the metadata document is signed with, in PEM or base64. With it, a document that is unsigned or does not verify is refused.'),
    s && s.signing_cert_sha256 ? field('Stop verifying the signature', clear, 'Without a certificate, a refresh never replaces a provider\'s certificates.') : null,
    h('div', { class: 'actions' }, save('Save'), button('Cancel', () => area.close()))));
  }

  await load();
  return h('section', null, h('h2', null, 'Metadata sources'),
    h('p', { class: 'lead' }, 'A provider a source adds starts disabled. Give a source its metadata signing certificate so its updates are verified.'),
    h('div', { class: 'bar' }, add), area.host, list);
}

export async function providers(el) {
  const list = h('div');
  const add = button('Add provider', () => open(null), { class: 'primary', write: true });
  const area = formArea(add);

  // First sign-ins: with two or more enabled providers, an account that has not signed in yet signs in first
  // only through the provider named here; with none named it is refused. The same act as `oap sign-in-binding first-provider`.
  function firstNote(rows) {
    const enabled = rows.filter((p) => p.enabled);
    const named = rows.find((p) => p.first_sign_in);
    if (enabled.length < 2) {
      return h('p', { class: 'lead', id: 'first-sign-in' }, named
        ? `First sign-ins: ${named.name}. It matters only while two or more providers are enabled.`
        : 'First sign-ins: one provider is enabled, so an account that has not signed in yet signs in through it.');
    }
    if (!named) {
      return h('p', { class: 'notice bad', id: 'first-sign-in', role: 'status' },
        'No provider is named for first sign-ins. Two or more providers are enabled, so an account that has not signed in yet is refused. Choose one with "Use for first sign-ins".');
    }
    return h('p', { class: 'lead', id: 'first-sign-in' }, named.enabled
      ? `First sign-ins: ${named.name}. An account that has not signed in yet signs in first only through it. To change it, choose "Use for first sign-ins" on another enabled provider.`
      : `First sign-ins: ${named.name}, which is disabled, so an account that has not signed in yet is refused. Choose an enabled provider.`);
  }

  async function setFirst(p, on) {
    const yes = await confirm(on
      ? { title: `Use ${p.name} for first sign-ins?`, text: `An account that has not signed in yet signs in first only through ${p.name} while two or more providers are enabled. This is recorded in the audit log.`, action: 'Use for first sign-ins' }
      : { title: `Stop using ${p.name} for first sign-ins?`, text: 'With two or more providers enabled, an account that has not signed in yet is then refused until you choose one. This is recorded in the audit log.', action: 'Stop using for first sign-ins' });
    if (!yes) return;
    await attempt(async () => {
      await call('PATCH', at`/idps/${p.id}`, { first_sign_in: on ? 1 : 0 });
      say(on ? `${p.name} takes first sign-ins.` : 'No provider is named for first sign-ins.');
      await load();
    });
  }

  let rows = [];

  // #110 R24 (2): before the provider named for first sign-ins is turned off or removed, say who could not sign in,
  // and when two or more providers stay enabled require one of them, sent in the same request. false: cancelled.
  async function successor(p, title, action) {
    const note = leaving(p, rows);
    if (!note) return { to: null };
    const yes = await confirm({ title, text: note.text, action,
      choose: note.choose.length ? { label: 'Provider for first sign-ins', options: note.choose } : undefined });
    if (!yes) return false;
    return { to: note.choose.length ? Number(yes.choice) : note.to, asked: true };
  }

  async function load() {
    rows = await call('GET', '/idps');
    const columns = [
      { title: 'Name', cell: (p) => p.name },
      { title: 'Entity ID', cell: (p) => p.entityid },
      { title: 'Status', cell: (p) => h('span', { class: 'pill' }, p.enabled ? 'Enabled' : 'Disabled') },
      { title: 'First sign-ins', cell: (p) => (p.first_sign_in ? h('span', { class: 'pill' }, 'First sign-ins') : '') },
      { title: '', cell: (p) => h('div', { class: 'actions' },
        firstAction(p, rows) === 'stop'
          ? rowButton('Stop using for first sign-ins', p.name, () => setFirst(p, false), { write: true })
          : (firstAction(p, rows) === 'use' ? rowButton('Use for first sign-ins', p.name, () => setFirst(p, true), { write: true }) : null),
        rowButton('Edit', p.name, () => open(p), { write: true }),
        rowButton('Remove', p.name, () => remove(p), { class: 'danger', write: true })) },
    ];
    list.replaceChildren(firstNote(rows),
      rows.length ? table('Sign-in providers', columns, rows) : h('p', { class: 'empty' }, 'No providers.'));
  }

  async function remove(p) {
    const next = await successor(p, `Remove ${p.name}?`, 'Remove');
    if (!next) return;
    const yes = next.asked || await confirm({ title: 'Remove this provider?', text: `Nobody can sign in through ${p.name} afterwards.`, action: 'Remove' });
    if (!yes) return;
    await attempt(async () => {
      await call('DELETE', at`/idps/${p.id}` + (next.to ? at`?first_sign_in_to=${next.to}` : ''));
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
        if (p && send.enabled === 0) {          // turning off the provider named for first sign-ins (#110 R24 (2))
          const next = await successor(p, `Turn off ${p.name}?`, 'Turn off');
          if (!next) return;
          if (next.to) send.first_sign_in_to = next.to;
        }
        if (p) await call('PATCH', at`/idps/${p.id}`, send);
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
    h('div', { class: 'bar' }, add), area.host, list, await sources(), await newPeople());
  // #110 R26 (D.4810): the same setup line Overview shows, from the administrators' health answer.
  try {
    const health = await call('GET', '/oap/health');
    el.querySelector('h1').after(setupPanel(health.setup));
  } catch (e) { /* the screen still works without it; Overview says Unknown */ }
}
