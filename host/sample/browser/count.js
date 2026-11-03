// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
// The screen asks this application's own server side, which holds the key. The browser never sees it.
const out = document.getElementById('count');
fetch('api/count').then((r) => r.json()).then((body) => {
  out.textContent = body.teams === undefined ? body.message : `This application can read ${body.teams} teams.`;
}).catch(() => { out.textContent = 'The application did not answer.'; });
