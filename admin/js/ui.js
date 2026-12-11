// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
// What every screen is built from. Text reaches the page only as text nodes, never as markup.
import { ApiError } from './api.js';

export const READ_ONLY = 'Turned off because this installation is read-only.';
const SVG = 'http://www.w3.org/2000/svg';
let serial = 0;
const uid = (word) => `${word}-${serial += 1}`;

export function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else if (k === 'write') el.dataset.write = '1';
    else if (k === 'value' || k === 'checked' || k === 'disabled' || k === 'hidden') el[k] = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  el.append(...kids.flat().filter((x) => x !== undefined && x !== null && x !== false));
  return el;
}

export function icon(name) {
  const svg = document.createElementNS(SVG, 'svg');
  svg.setAttribute('class', 'icon');
  svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS(SVG, 'use');
  use.setAttribute('href', `vendor/icons.svg#${name}`);
  svg.append(use);
  return svg;
}

// The platform's refusals, in the words of this program where its own would puzzle a reader.
const PLAIN = [
  [/Aborting deletion/i, 'This team is not empty. Move its people and its entries and items out first.'],
  [/read-only/i, 'This installation is read-only, so nothing can be changed.'],
  [/Only a sysadmin/i, 'Only a site administrator can do that.'],
];

export function plain(err) {
  if (!(err instanceof ApiError)) return 'Something went wrong in this page. Reload it and try again.';
  const hit = PLAIN.find(([re]) => re.test(err.message));
  return hit ? hit[1] : err.message;
}

let noticeBox = null;
export const useNotice = (el) => { noticeBox = el; };

export function say(text, good = true) {
  if (!noticeBox) return;
  noticeBox.className = `notice ${good ? 'good' : 'bad'}`;
  noticeBox.setAttribute('role', good ? 'status' : 'alert');
  noticeBox.textContent = text;
}

export const quiet = () => { if (noticeBox) noticeBox.textContent = ''; };

// An action that may be refused: the refusal is shown, in place of anything being thrown.
export async function attempt(fn) {
  try {
    return await fn();
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) {
      window.dispatchEvent(new CustomEvent('signedout'));
      return undefined;
    }
    say(plain(err), false);
    return undefined;
  }
}

export function field(label, control, hint) {
  const id = control.id || uid('field');
  control.id = id;
  const help = hint ? h('p', { class: 'hint', id: `${id}-hint` }, hint) : null;
  if (help) control.setAttribute('aria-describedby', help.id);
  if (control.type === 'checkbox') {
    return h('div', { class: 'field check' }, h('label', { for: id }, control, label), help);
  }
  return h('div', { class: 'field' }, h('label', { for: id }, label), control, help);
}

export const button = (text, onclick, props) => h('button', { type: 'button', onclick, ...props }, text);
// A row's button: the word on the screen, and what it acts on for a person using a screen reader.
export const rowButton = (text, target, onclick, props) => button([text, h('span', { class: 'sr-only' }, ` ${target}`)], onclick, props);
export const save = (text = 'Save') => h('button', { type: 'submit', class: 'primary', write: true }, text);

export function table(caption, columns, rows) {
  const head = h('tr', { role: 'row' }, columns.map((c) => h('th', { role: 'columnheader', scope: 'col' }, c.title)));
  const body = rows.map((row) => h('tr', { role: 'row' }, columns.map((c) => {
    const content = c.cell(row);
    return h('td', { role: 'cell', 'data-label': c.title || undefined }, content === null || content === undefined ? '' : content);
  })));
  return h('div', { class: 'tablewrap' }, h('table', { role: 'table' },
    h('caption', { class: 'sr-only' }, caption), h('thead', null, head), h('tbody', null, body)));
}

// A question that must be answered before something happens. typed: the exact text to type first. reason: a label for an
// optional reason box; then a yes answers { reason } (the text typed, trimmed) instead of true.
// choose: { label, options: [[value, text], ...] } asks for one of the options before the action can go, and the
// answer is { choice } (with reason, { reason, choice }); nothing is picked for the person (#110 R24 (2)).
export function confirm({ title, text, action, typed, danger = true, reason, choose }) {
  return new Promise((resolve) => {
    const dialog = h('dialog', { 'aria-labelledby': 'confirm-title' });
    const close = (answer) => { dialog.close(); dialog.remove(); resolve(answer); };
    const go = h('button', { type: 'submit', class: danger ? 'danger' : 'primary', disabled: Boolean(typed || choose) }, action);
    const ready = () => { go.disabled = Boolean((typed && box.value !== typed) || (choose && !pick.value)); };
    const box = typed ? h('input', { type: 'text', autocomplete: 'off', oninput: ready }) : null;
    const pick = choose ? h('select', { required: true, onchange: ready }, h('option', { value: '' }, 'Choose one'),
      choose.options.map(([value, label]) => h('option', { value: String(value) }, label))) : null;
    const why = reason ? h('input', { type: 'text', autocomplete: 'off', maxlength: '500' }) : null;
    const answer = () => {
      if (!why && !pick) return true;
      return Object.assign({}, why ? { reason: why.value.trim() } : {}, pick ? { choice: pick.value } : {});
    };
    dialog.append(h('form', { onsubmit: (e) => { e.preventDefault(); if (!go.disabled) close(answer()); } },
      h('h2', { id: 'confirm-title' }, title), h('p', null, text),
      typed && field(`Type ${typed} to confirm`, box),
      pick && field(choose.label, pick),
      why && field(reason, why, 'Optional. Kept in the audit log.'),
      h('div', { class: 'actions' }, button('Cancel', () => close(false)), go)));
    dialog.addEventListener('cancel', (e) => { e.preventDefault(); close(false); });
    document.body.append(dialog);
    dialog.showModal();
  });
}

// On a read-only installation each write control stays on the screen, off, and says why.
export function holdWrites(root, readOnly) {
  for (const el of root.querySelectorAll('[data-write]')) {
    el.disabled = readOnly;
    if (readOnly) {
      el.title = READ_ONLY;
      el.setAttribute('aria-description', READ_ONLY);
    } else {
      el.removeAttribute('title');
      el.removeAttribute('aria-description');
    }
  }
  for (const el of root.querySelectorAll('form:not([role=search]) input, form:not([role=search]) select, form:not([role=search]) textarea')) {
    if (readOnly) el.disabled = true;
  }
}

// A list with an Add button: one form open at a time, and the Add button away while it is.
export function formArea(addButton) {
  const host = h('div');
  const close = () => { host.replaceChildren(); if (addButton) addButton.hidden = false; };
  const open = (form) => {
    host.replaceChildren(h('div', { class: 'panel' }, form));
    if (addButton) addButton.hidden = true;
    const first = form.querySelector('input, select, textarea');
    if (first) first.focus();
  };
  return { host, open, close };
}

// A label and its value, on the tiles of Overview, File storage and Background jobs.
export const tile = (name, value, cls) => h('div', { class: 'tile' }, h('dt', null, name), h('dd', { class: cls }, String(value)));

export const dateText = (at) => (at ? String(at).slice(0, 16) : 'Never');
