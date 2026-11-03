// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
// The one way this program reaches the platform: the published API, with the signed-in person's
// session. Every write carries the session's forged-request token.
const API = '../api/v2';
let token = '';

export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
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
    throw new ApiError(r.status, (said || `The platform answered ${r.status}.`) + more);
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
