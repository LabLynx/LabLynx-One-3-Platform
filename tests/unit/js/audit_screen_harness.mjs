// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
// Runs admin/js/audit.js against a small stand-in for the page, to see what the Admin audit screen asks the platform for.
// Prints one JSON object of what it saw. Used by tests/unit/test_audit_screen.py.
import { pathToFileURL } from 'node:url';

class Node {
  constructor(tag) { this.tag = tag; this.kids = []; this.attrs = {}; this.dataset = {}; this.listeners = {}; this.value = ''; this.className = ''; this.hidden = false; this.disabled = false; this.textContent = ''; }
  append(...k) { for (const x of k) this.kids.push(typeof x === 'string' ? Object.assign(new Node('#text'), { textContent: x }) : x); }
  replaceChildren(...k) { this.kids = []; this.append(...k); }
  setAttribute(k, v) { this.attrs[k] = v; }
  addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); }
  remove() { }
  click() { for (const f of this.listeners.click || []) f({ currentTarget: this, preventDefault() { } }); }
  async fire(t) { await Promise.all((this.listeners[t] || []).map((f) => f({ currentTarget: this, target: this, preventDefault() { } }))); await new Promise((r) => setTimeout(r, 15)); }
  text() { return this.textContent + this.kids.map((k) => k.text()).join(''); }
  all(out = []) { out.push(this); this.kids.forEach((k) => k.all(out)); return out; }
}
const seen = { urls: [], blobs: [], downloads: [] };
globalThis.document = { createElement: (t) => new Node(t), createElementNS: (_n, t) => new Node(t), body: new Node('body') };
globalThis.window = { dispatchEvent() { } };
globalThis.CustomEvent = class { };
const origCreate = document.createElement;
document.body.append = (n) => { if (n.attrs && n.attrs.download) seen.downloads.push(n.attrs.download); };
URL.createObjectURL = (b) => { seen.blobs.push(b); return 'blob:x'; };
URL.revokeObjectURL = () => { };
globalThis.fetch = async (url) => {
  seen.urls.push(url); if (process.env.DBG) console.error("FETCH", url);
  const json = (o) => ({ ok: true, status: 200, text: async () => JSON.stringify(o) });
  if (url.includes('format=csv')) return { ok: true, status: 200, text: async () => 'Entry,When\r\n1,2026-12-07\r\n' };
  if (url.includes('/users')) return json([{ userid: 7, fullname: 'Bob Test', email: 'bob@example.com' }]);
  if (url.includes('access-report')) return json({ rows: [{ event_id: 9, at: '2026-12-07T10:00:00Z', person: 'Bob Test', access: 'view', kind: 'entries', record_id: 5, application: null }], next: url.includes('cursor') ? null : '9.1.5' });
  return json({ events: [], next: null });
};

const base = process.argv[2];
const { audit, reportQuery } = await import(pathToFileURL(`${base}/admin/js/audit.js`).href);
const el = new Node('main');
await audit(el);
await new Promise((r) => setTimeout(r, 20));
const all = el.all();
const forms = all.filter((n) => n.tag === 'form');
const out = { opened: seen.urls.slice(), forms: forms.length };
// the Filter button: a search
seen.urls.length = 0;
await forms[0].fire('submit');
out.filter = seen.urls.slice();
// the report, with nothing named
seen.urls.length = 0;
await forms[1].fire('submit');
out.empty = seen.urls.slice();
// a record
const inputs = forms[1].all().filter((n) => n.tag === 'input' || n.tag === 'select');
const [kind, number, person] = inputs;
kind.value = 'items'; number.value = '5';
seen.urls.length = 0;
await forms[1].fire('submit');
out.record = seen.urls.slice();
out.shown = el.text().includes('Bob Test');
const mores = all.filter((n) => n.tag === "button" && n.text() === "Show more"); const more = mores[mores.length - 1]; out.nMore = mores.length;
seen.urls.length = 0;
await more.fire('click');
out.more = seen.urls.slice();
// a person and a date range
number.value = ''; person.value = '7';
const dates = forms[1].all().filter((n) => n.tag === 'input' && n.attrs.type === 'date');
dates[0].value = '2026-12-01'; dates[1].value = '2026-12-07';
seen.urls.length = 0;
await forms[1].fire('submit');
out.person = seen.urls.slice();
// the CSV file
seen.urls.length = 0;
const save = all.find((n) => n.tag === 'button' && n.text() === 'Save as CSV');
await save.fire('click');
await new Promise((r) => setTimeout(r, 20));
out.csv = seen.urls.slice();
out.downloads = seen.downloads;
out.blobs = seen.blobs.length;
out.noInner = !all.some((n) => 'innerHTML' in n);
out.query = reportQuery({ kind: 'entries', number: '3', person: '', since: '', until: '' }, { format: 'csv' });
out.queryNone = reportQuery({ kind: 'entries', number: ' ', person: '', since: '', until: '' });
console.log(JSON.stringify(out));
