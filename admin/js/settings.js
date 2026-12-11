// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
// Every screen here is one route, GET and PATCH /config. A save sends only what changed.
import { ApiError, call } from './api.js';
import { attempt, button, confirm, field, h, save, say, tile } from './ui.js';
import { RIGHTS, otherHolders } from './people.js';

const GROUPS = [
  ['Messages', [
    { name: 'announcement', label: 'Announcement', kind: 'long', hint: 'Shown to everyone who is signed in.' },
    { name: 'login_announcement', label: 'Sign-in announcement', kind: 'long', hint: 'Shown before people sign in.' },
    { name: 'support_url', label: 'Support address' },
    { name: 'logout_url', label: 'Address after signing out' },
  ]],
  ['Revisions', [
    { name: 'max_revisions', label: 'Revisions kept for each entry or item', kind: 'number' },
    { name: 'min_days_revisions', label: 'Days to keep every revision', kind: 'number' },
    { name: 'min_delta_revisions', label: 'Characters changed before a new revision is kept', kind: 'number' },
  ]],
  ['Teams', [
    { name: 'allow_purge', label: 'Allow a team\'s entries and items to be purged', kind: 'check' },
  ]],
];

const MAIL_GROUPS = [
  ['Mail server', [
    { name: 'smtp_address', label: 'Server address' },
    { name: 'smtp_port', label: 'Port', kind: 'number' },
    { name: 'smtp_encryption', label: 'Encryption', kind: 'choice', choices: [['', 'None'], ['tls', 'STARTTLS'], ['ssl', 'TLS']] },
    { name: 'smtp_verify_cert', label: 'Check the server\'s certificate', kind: 'check' },
    { name: 'smtp_username', label: 'Sign-in', hint: 'Leave empty if the server takes mail without one.' },
    { name: 'smtp_password', label: 'Password', kind: 'secret' },
  ]],
  ['Messages', [
    { name: 'mail_from', label: 'From address' },
    { name: 'mail_subject_prefix', label: 'Subject prefix' },
    { name: 'email_send_grouped', label: 'Group a person\'s notifications into one email', kind: 'check' },
  ]],
];

const BASE_HINT = 'Off, no entry or item can be given this access. One that already has it keeps it.';

// #110 R25 (1) asks for the admin_validate switch here. John Jones's decision of 2026-12-03 (task 1214, question 568):
// accounts on 3 are approved at their first sign-in, with no administrator approval, so the switch is not offered and
// the setting keeps the setup record's value. An account that waits (refused on People, or made while the setup record
// turned approval on) is still shown and can be approved on People.
const SECURITY_GROUPS = [
  ['Compatibility API', [
    { name: 'inventory_require_edit_rights', label: 'Location records', kind: 'check', hint: 'On, only people with the right to change location records can change them. The right is given on People.' },
    // oap-vocabulary: begin compatibility-api - the setting's Compatibility API name, sent as it is and never shown
    { name: 'compounds_require_edit_rights', label: 'Catalog records', kind: 'check', hint: 'On, only people with the right to change catalog records can change them. The right is given on People.' },
    // oap-vocabulary: end
  ]],
  ['Permissions', [
    { name: 'allow_permission_full', label: 'Allow access for anyone with the link', kind: 'check', hint: BASE_HINT },
    { name: 'allow_permission_organization', label: 'Allow access for every signed-in person', kind: 'check', hint: BASE_HINT },
    { name: 'allow_permission_team', label: 'Allow access for the members of the team', kind: 'check', hint: BASE_HINT },
    { name: 'allow_permission_user', label: 'Allow access for the owner and team administrators', kind: 'check', hint: BASE_HINT },
    { name: 'allow_permission_useronly', label: 'Allow access for the owner only', kind: 'check', hint: BASE_HINT },
    { name: 'allow_users_change_identity', label: 'People may change their own first and last name', kind: 'check', hint: 'Off, only a site administrator can change them. An email address is always a site administrator\'s change.' },
  ]],
];

const STORAGE_GROUPS = [
  ['Uploads', [
    { name: 'upload_max_size', label: 'Largest upload, in bytes', kind: 'number', hint: 'A change takes effect on the next upload. Empty or 0 means 100 MB. The web server caps each request too, so a higher number does not raise what it accepts.' },
  ]],
];

const OTHER_GROUPS = [
  ['Timestamping', [
    { name: 'ts_authority', label: 'Authority name', hint: 'Recorded with each timestamp.' },
    { name: 'ts_url', label: 'Authority address' },
    { name: 'ts_login', label: 'Sign-in', hint: 'Leave empty if the authority takes requests without one.' },
    { name: 'ts_password', label: 'Password', kind: 'secret' },
    { name: 'ts_cert', label: 'Authority certificate', kind: 'long', hint: 'In PEM form. Each timestamp is checked against it.' },
    { name: 'ts_require_trusted', label: 'Require trusted timestamps', kind: 'check', hint: 'When on, no new timestamp is accepted unless the authority certificate above is set. A timestamp is called trusted only when it verifies against that certificate.' },
    { name: 'ts_limit', label: 'Timestamp limit', kind: 'number', hint: 'Above 0, each timestamp counts against the balance. 0 means no limit.' },
    { name: 'ts_balance', label: 'Timestamp balance', kind: 'number', hint: 'Timestamps left. With a limit set, timestamping stops at 0.' },
  ]],
];

const isOn = (v) => ['1', 'true', 'yes', 'on'].includes(String(v).toLowerCase());
const text = (v) => (v === null || v === undefined ? '' : String(v));

// #103 R100, SF#18 (D.2992-F017): the missing-certificate warning on the Timestamping group. A timestamp is called
// trusted only when it verifies against ts_cert (oap/signing/trust.py), so without one every timestamp made reads
// "not verified", and with ts_require_trusted on none is accepted at all. Nothing is said while timestamping is not
// set up (no authority address and the rule off).
export function timestampWarning(conf) {
  if (text(conf.ts_cert).trim()) return null;
  if (isOn(text(conf.ts_require_trusted))) {
    return 'No authority certificate is set, and trusted timestamps are required: every new timestamp is refused until the certificate is set.';
  }
  if (text(conf.ts_url).trim()) {
    return 'No authority certificate is set. Timestamps are still made, but none can be checked, so each one reads "not verified". Paste the authority\'s certificate below.';
  }
  return null;
}
const WARNINGS = { Timestamping: timestampWarning };

function control(item, conf) {
  const v = text(conf[item.name]);
  if (item.kind === 'secret') return h('input', { type: 'password', name: item.name, autocomplete: 'new-password' });
  if (item.kind === 'long') return h('textarea', { name: item.name }, v);
  if (item.kind === 'check') return h('input', { type: 'checkbox', name: item.name, checked: isOn(v) });
  if (item.kind === 'number') return h('input', { type: 'number', min: '0', step: '1', name: item.name, value: v });
  if (item.kind === 'choice') {
    return h('select', { name: item.name }, item.choices.map(([value, label]) => h('option', { value, selected: value === v.toLowerCase() || undefined }, label)));
  }
  return h('input', { type: 'text', name: item.name, value: v, autocomplete: 'off' });
}

function read(control) {
  if (control.type === 'checkbox') return control.checked ? '1' : '0';
  return control.value;
}

// What a field holds when nobody has touched it, in the form read() gives. A secret is never read back.
function baseline(item, conf) {
  if (item.kind === 'secret') return '';
  const v = text(conf[item.name]);
  return item.kind === 'check' ? (isOn(v) ? '1' : '0') : v;
}

function changes(form, groups, conf) {
  const out = {};
  for (const [, items] of groups) {
    for (const item of items) {
      const value = read(form.elements[item.name]);
      if (value !== baseline(item, conf)) out[item.name] = value;
    }
  }
  return out;
}

// A stored password that does not open under the server's secret-sealing key cannot be used, and says so.
const secretWords = (isSet, unseals) => (!isSet ? 'No password is stored.'
  : unseals === false
    ? 'A password is stored but cannot be used: it was sealed under a different secret-sealing key from the one this server has now. Type it again to store it under the current key, or put the original key back.'
    : 'A password is stored. It cannot be read back. Type here only to replace it.');

const savedCount = (n) => `Saved ${n} setting${n === 1 ? '' : 's'}.`;

// One form over /config. A secret field can be set, replaced and cleared, and says only whether one is stored.
export function configForm(first, groups, saveWord, savedWords = savedCount, before = null) {
  let conf = first;
  const items = groups.flatMap(([, list]) => list);
  const secrets = items.filter((item) => item.kind === 'secret').map(({ name }) => name);
  const warns = [];
  const warning = (legend) => {
    if (!WARNINGS[legend]) return null;
    const el = h('p', { class: 'banner', role: 'status' });
    warns.push([el, WARNINGS[legend]]);
    return el;
  };
  const showWarnings = () => warns.forEach(([el, words]) => { const t = words(conf); el.textContent = t || ''; el.hidden = !t; });
  const hintOf = (item) => item.hint || (item.kind === 'secret' ? secretWords(conf[`${item.name}_is_set`], conf[`${item.name}_unseals`]) : undefined);
  const form = h('form', { class: 'panel', onsubmit: (e) => {
    e.preventDefault();
    attempt(async () => {
      const send = changes(form, groups, conf);
      const count = Object.keys(send).length;
      if (!count) { say('Nothing has changed.'); return; }
      if (before && !(await before(send, conf))) { say('Nothing has changed.'); return; }
      conf = await call('PATCH', '/config', send);
      showSecrets();
      showWarnings();
      say(savedWords(count));
    });
  } }, groups.map(([legend, list]) => h('fieldset', null, h('legend', null, legend), warning(legend),
    list.map((item) => field(item.label, control(item, conf), hintOf(item))))));
  const clears = secrets.map((name) => button('Clear stored password', () => attempt(async () => {
    conf = await call('PATCH', '/config', { [name]: '' });
    say('The stored password is cleared.');
    showSecrets();
  }), { write: true }));
  function showSecrets() {
    secrets.forEach((name, i) => {
      const box = form.elements[name];
      box.value = '';
      document.getElementById(box.getAttribute('aria-describedby')).textContent = secretWords(conf[`${name}_is_set`], conf[`${name}_unseals`]);
      clears[i].hidden = !conf[`${name}_is_set`];
    });
  }
  form.append(h('div', { class: 'actions' }, save(saveWord), clears));
  showWarnings();
  secrets.forEach((name, i) => { clears[i].hidden = !conf[`${name}_is_set`]; });
  return form;
}

export async function settings(el) {
  const conf = await call('GET', '/config');
  el.append(h('h1', { tabindex: '-1' }, 'Site settings'),
    h('p', { class: 'lead' }, 'Settings not listed here can be changed through the API.'),
    configForm(conf, GROUPS, 'Save settings'));
}

// #110 R35, #103 R124 (Home 1380 q741): email every active person, in the platform's two steps. The first request sends
// nothing and answers 409 with how many people it would reach; ask() shows that number, and the same message is sent
// again with it. Anything else is the platform's own refusal, shown as it is.
export async function sendToEveryone(body, ask, post = (b) => call('POST', '/oap/mail/everyone', b)) {
  try {
    return await post(body);
  } catch (err) {
    if (!(err instanceof ApiError) || err.status !== 409 || !err.headers) throw err;
    const n = Number(err.headers.get('x-oap-recipients'));
    if (!Number.isInteger(n) || n < 0) throw err;
    if (!(await ask(n))) return null;
    return post({ ...body, confirm_recipients: n });
  }
}

export const recipientsWords = (n) => (n === 1 ? 'It goes to 1 person: every active person on this installation.'
  : `It goes to ${n} people: every active person on this installation.`);

function everyoneForm() {
  const subject = h('input', { type: 'text', required: true, autocomplete: 'off', maxlength: '300' });
  const text = h('textarea', { required: true });
  return h('form', { class: 'panel', onsubmit: (e) => {
    e.preventDefault();
    attempt(async () => {
      const done = await sendToEveryone({ subject: subject.value.trim(), text: text.value },
        (n) => confirm({ title: 'Email everyone?', text: recipientsWords(n), action: 'Send to everyone', danger: false }));
      if (!done) { say('Nothing was sent.'); return; }
      subject.value = '';
      text.value = '';
      say(`Sent to ${done.recipients} ${done.recipients === 1 ? 'person' : 'people'}. Each message goes out through the mail queue; the send is in the audit log.`);
    });
  } }, h('h2', null, 'Email everyone'),
  h('p', { class: 'lead' }, 'Sends one email to every active person: not archived, approved and not past an end date. You are told how many first.'),
  field('Subject', subject), field('Message', text, 'Plain text.'),
  h('button', { type: 'submit', class: 'primary', write: true }, 'Email everyone'));
}

export async function mail(el) {
  const conf = await call('GET', '/config');
  const form = configForm(conf, MAIL_GROUPS, 'Save mail settings', () => 'Mail settings saved.');

  const to = h('input', { type: 'email', required: true, autocomplete: 'off' });
  const test = h('form', { class: 'panel', onsubmit: (e) => {
    e.preventDefault();
    attempt(async () => {
      await call('POST', '/instance', { action: 'test', email: to.value.trim() });
      say(`Test email sent to ${to.value.trim()}.`);
    });
  } }, h('h2', null, 'Test email'), h('p', { class: 'lead' }, 'Save your changes first. The answer comes from the mail server.'),
  field('Send to', to), h('button', { type: 'submit', class: 'primary', write: true }, 'Send test email'));
  el.append(h('h1', { tabindex: '-1' }, 'Mail'),
    h('p', { class: 'lead' }, 'Onboarding emails and the email domain are left out because the platform does not act on them, and onboarding text a team sets for itself is the team\'s.'),
    form, test, everyoneForm());
}

// #110 R25 (4), #103 R42: a limit change in its two steps. The platform answers the first with 409 and how many open
// sessions the change affects, and changes nothing; ask() shows that number and the same change is sent again with it.
// Floors and whole minutes are the platform's to check: its plain message is shown, and there is no maximum.
export async function changeLimits(send, ask, patch = (body) => call('PATCH', '/config', body)) {
  try {
    return await patch(send);
  } catch (err) {
    if (!(err instanceof ApiError) || err.status !== 409 || !err.headers) throw err;
    const n = Number(err.headers.get('x-oap-open-sessions'));
    if (!Number.isInteger(n) || n < 0) throw err;
    if (!(await ask(n, err.message))) return null;
    return patch({ ...send, confirm_open_sessions: n });
  }
}

export const openSessionsWords = (n) => (n === 1 ? 'It applies to 1 open session at its next request.'
  : `It applies to ${n} open sessions at their next request.`);

function limitsForm(conf) {
  const idle = h('input', { type: 'number', step: '1', name: 'autologout_time', value: text(conf.autologout_time), inputmode: 'numeric' });
  const total = h('input', { type: 'number', step: '1', name: 'cookie_validity_time', value: text(conf.cookie_validity_time), inputmode: 'numeric' });
  let now = { autologout_time: text(conf.autologout_time), cookie_validity_time: text(conf.cookie_validity_time) };
  const form = h('form', { class: 'panel', onsubmit: (e) => {
    e.preventDefault();
    attempt(async () => {
      const send = {};
      if (idle.value !== now.autologout_time) send.autologout_time = idle.value;
      if (total.value !== now.cookie_validity_time) send.cookie_validity_time = total.value;
      if (!Object.keys(send).length) { say('Nothing has changed.'); return; }
      const done = await changeLimits(send, (n) => confirm({ title: 'Change the session limits?', text: openSessionsWords(n),
        action: 'Change limits', danger: false }));
      if (!done) { say('Nothing has changed.'); return; }
      now = { autologout_time: text(done.autologout_time), cookie_validity_time: text(done.cookie_validity_time) };
      say('Session limits saved.');
    });
  } }, h('fieldset', null, h('legend', null, 'Session limits'),
    field('Idle limit, in minutes', idle, 'A session ends after this long with no typing, clicking, tapping or scrolling. The starting setting is 15. At least 5.'),
    field('Total limit, in minutes', total, 'A session ends this long after sign-in, however much it is used. The starting setting is 720 (12 hours). At least 30, and not less than the idle limit.')),
  h('p', { class: 'hint' }, 'Set these under your own policies: shorter or longer, with no maximum. A change applies to sessions already open, at their next request, and you are told how many first. Each change is in the audit log.'),
  h('div', { class: 'actions' }, save('Save session limits')));
  return form;
}

// #110 R30 (6): before a right's setting is turned on while no active person holds the right, a warning and a second
// confirmation. holders is the number of active people with the right, or null when it could not be read (unknown).
export function noHolderWarning(settingName, holders) {
  const right = RIGHTS.find((r) => r.setting === settingName);
  if (!right || (holders !== null && holders > 0)) return null;
  const how = holders === null ? `The number of people with the ${right.what} could not be read, so nobody may have it.`
    : `No active person has the ${right.what}.`;
  return `${how} Turned on, nobody will be able to change those records until a site administrator gives someone the ${right.what} on People.`;
}

export async function rightsSettingsAgreed(send, ask, people = () => call('GET', '/users?limit=-1')) {
  const turning = Object.keys(send).filter((n) => send[n] === '1' && RIGHTS.some((r) => r.setting === n));
  if (!turning.length) return true;
  let users = null;
  try { users = await people(); } catch { /* unknown */ }
  const today = new Date().toISOString().slice(0, 10);
  for (const name of turning) {
    const right = RIGHTS.find((r) => r.setting === name);
    const words = noHolderWarning(name, otherHolders(users, right.name, null, today));
    if (words && !(await ask(words))) return false;
  }
  return true;
}

export async function security(el) {
  const conf = await call('GET', '/config');
  el.append(h('h1', { tabindex: '-1' }, 'Security'),
    h('p', { class: 'lead' }, 'People sign in through identity providers, so password, lockout and two-factor rules are the provider\'s and are left out here.'),
    limitsForm(conf),
    configForm(conf, SECURITY_GROUPS, 'Save security settings', savedCount,
      (send) => rightsSettingsAgreed(send, (words) => confirm({ title: 'Turn this setting on?', text: words, action: 'Turn it on' }))),
    h('p', { class: 'hint' }, 'The matching rights are given on ', h('a', { href: '#people' }, 'People'), '.'));
}

export async function storage(el) {
  const [conf, info, health] = await Promise.all([call('GET', '/config'), call('GET', '/info'), call('GET', '/oap/health')]);
  const state = health.checks.file_store;
  const good = state === 'ok';
  el.append(h('h1', { tabindex: '-1' }, 'File storage'),
    h('p', { class: 'lead' }, 'Where files are kept is set on the server, so it is left out here.'),
    h('dl', { class: 'tiles' },
      tile('Stored', info.uploads_filesize_sum_formatted),
      tile('File store', good ? 'Healthy' : 'Not healthy', good ? 'good' : 'bad')),
    good ? null : h('p', { class: 'lead' }, `File store: ${state}`),
    configForm(conf, STORAGE_GROUPS, 'Save file storage settings'));
}

export async function other(el) {
  const conf = await call('GET', '/config');
  el.append(h('h1', { tabindex: '-1' }, 'Other server settings'),
    h('p', { class: 'lead' }, 'Revisions, announcements and the support address are on Site settings, and settings the platform stores but never acts on are left out here.'),
    configForm(conf, OTHER_GROUPS, 'Save server settings'));
}
