// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
// The one way this program reaches the platform: the published API, with the signed-in person's
// session. Every write carries the session's forged-request token.
const API = '../api/v2';
let token = '';

export class ApiError extends Error {
  constructor(status, message, headers) {
    super(message);
    this.status = status;
    this.headers = headers || null;     // the answer's headers, where a screen needs one (a limit change's count)
  }
}

// ASVS V1.2.2: an address built from data (an id, a name) carries each value encoded as one path part, so a value can
// never add a path step, a query or a fragment. Every call whose path holds a value is written at`/teams/${id}`.
export function at(strings, ...values) {
  return strings.reduce((out, part, i) => out + part + (i < values.length ? encodeURIComponent(String(values[i])) : ''), '');
}

export async function call(method, path, body) {
  const init = { method, credentials: 'same-origin', headers: { Accept: 'application/json' } };
  if (body instanceof FormData) {
    init.body = body;       // the browser names the multipart boundary itself
  } else if (body !== undefined) {
    init.body = JSON.stringify(body);
    init.headers['Content-Type'] = 'application/json';
  }
  if (method !== 'GET') {
    if (!token) await loadSession();
    init.headers['X-CSRF-Token'] = token;
  }
  let r;
  try {
    r = await fetch(API + path, init);
  } catch {
    throw new ApiError(0, 'The platform did not answer. Check the connection and try again.');
  }
  const text = await r.text();
  let data = text;
  try { data = text ? JSON.parse(text) : null; } catch { /* not JSON: keep the text */ }
  if (!r.ok) {
    const said = data && typeof data === 'object' ? data.message : '';
    const more = data && typeof data === 'object' && data.description && data.description !== said ? ` ${data.description}` : '';
    throw new ApiError(r.status, (said || `The platform answered ${r.status}.`) + more, r.headers);
  }
  return data;
}

export async function loadSession() {
  const s = await call('GET', '/oap/session');
  token = (s && s.csrf_token) || '';
  return s;
}

// Sign-in is a page the browser goes to, not a call: the platform sends it to the identity provider
// and back to this address, the screen after the # included.
export function signInAddress() {
  return `../auth/saml/login?next=${encodeURIComponent(location.pathname + location.hash)}`;
}

export async function signOut() {
  const answer = await call('DELETE', `/oap/session?slo=1&next=${encodeURIComponent(location.pathname)}`);
  token = '';
  return answer && answer.logout_url;
}

// #103 R42: the activity signal. Only a person really typing, clicking, tapping or scrolling sends it, and at most once
// a minute; no read, save or poll moves the session's idle clock. If it can't get through, the person is warned.
let lastSignal = 0;
export function watchActivity(warn) {
  const signal = () => {
    const now = Date.now();
    if (now - lastSignal < 60000) return;
    lastSignal = now;
    call('POST', '/oap/session/activity').catch((e) => warn(e));
  };
  for (const kind of ['keydown', 'pointerdown', 'touchstart', 'wheel']) {
    addEventListener(kind, signal, { capture: true, passive: true });
  }
}
