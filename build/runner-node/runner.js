// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
// The Node.js runner image's entry point (Status row 674; #111 R40, R42, R44). Node.js built-ins only.
//
// The same contract as build/runner-python/runner.py, for a package whose manifest names Node.js. The package's code is
// read-only at /opt/lablynx/app and its data folder is /opt/lablynx/data, the paths of the Node.js service template
// (oap/deploy/oap-app-node@.service). This program:
//
// 1. runs the relay forwarder (R44): OAP_RELAY_LOCAL (a loopback host:port) is carried to OAP_RELAY_TARGET and nowhere
//    else. Off unless both are set. It starts first, because the application may call out as it starts;
// 2. hands the application its key: /run/secrets/oap_api_key becomes OAP_API_KEY;
// 3. starts the package's server at the template's entry point: node /opt/lablynx/app/server/app.js, working directory
//    /opt/lablynx/app/server, NODE_PATH=/opt/lablynx/app/server/lib, NODE_ENV=production, OAP_APP_DATA, umask 0;
// 4. once the application answers on 127.0.0.1:OAP_APP_PORT, carries the container's own address at that port to it,
//    so the web front can reach an application that listens on loopback only;
// 5. passes SIGTERM and SIGINT on and exits with the application's exit code.
//
// `node runner.js health` is the image's health check: GET http://127.0.0.1:OAP_APP_PORT + OAP_APP_HEALTH, 2xx healthy.
//
// Unit mode, as in the Python runner: when OAP_UNIT is set the service is one of an application's units
// (oap/docs/host-guide.md, "Units under this driver"), and three things differ, nothing else:
// - /run/secrets/oap_unit_keys (TEAM:KEY,TEAM:KEY) becomes OAP_UNIT_KEYS and its first key OAP_API_KEY; no oap_api_key
//   is read, and a missing or empty keys secret is refused (exit 2). The unit's own secret stays a file;
// - node OAP_UNIT_ENTRY, the kind's start file, runs in place of server/app.js, with the same working directory,
//   NODE_PATH, data folder and umask. No entry, or one outside the code folder, is refused;
// - the health check and the inbound forwarder use OAP_UNIT_PORT and OAP_UNIT_HEALTH.
'use strict';
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');
const http = require('http');
const { spawn } = require('child_process');

const CODE = process.env.OAP_RUNNER_CODE || '/opt/lablynx/app';
const DATA = process.env.OAP_RUNNER_DATA || '/opt/lablynx/data';
const SECRETS = process.env.OAP_RUNNER_SECRETS || '/run/secrets';
const KEY_SECRET = 'oap_api_key';
const UNIT_KEYS_SECRET = 'oap_unit_keys';

function unitMode(env) { return !!env.OAP_UNIT; }

// The first key of TEAM:KEY,TEAM:KEY (or the bare key, where the unit was given only one).
function firstKey(keys) {
  const first = (keys || '').split(',')[0].trim();
  const i = first.indexOf(':');
  return i > 0 && /^[0-9]+$/.test(first.slice(0, i)) ? first.slice(i + 1) : first;
}

// The kind's start file, which must be inside the code folder.
function unitEntry(env) {
  const given = env.OAP_UNIT_ENTRY || '';
  const entry = path.normalize(given);
  if (!given || !entry.startsWith(path.normalize(CODE) + path.sep)) {
    throw new Error('unit mode needs OAP_UNIT_ENTRY, a start file inside ' + CODE + ', not ' + JSON.stringify(given));
  }
  return entry;
}

// Where the health check asks and the inbound forwarder listens: the unit's port in unit mode.
function portNames(env) {
  return unitMode(env) ? ['OAP_UNIT_PORT', 'OAP_UNIT_HEALTH'] : ['OAP_APP_PORT', 'OAP_APP_HEALTH'];
}

function say(text) { process.stderr.write('runner: ' + text + '\n'); }

function address(text) {
  const i = (text || '').lastIndexOf(':');
  const host = i > 0 ? text.slice(0, i) : '';
  const port = i > 0 ? text.slice(i + 1) : '';
  if (!host || !/^[0-9]+$/.test(port)) throw new Error('not a host:port address: ' + JSON.stringify(text));
  return { host, port: Number(port) };
}

// Carry every connection made to (host, port) to target, and to nothing else.
function forward(host, port, target) {
  return new Promise((resolve, reject) => {
    const server = net.createServer((client) => {
      const upstream = net.connect(target.port, target.host);
      upstream.on('error', (e) => { say('could not reach ' + target.host + ':' + target.port + ': ' + e.message); client.destroy(); });
      client.on('error', () => upstream.destroy());
      client.pipe(upstream);
      upstream.pipe(client);
    });
    server.once('error', reject);
    server.listen(port, host, () => resolve(server));
  });
}

function ownAddresses() {
  const out = new Set();
  for (const list of Object.values(os.networkInterfaces())) {
    for (const a of list || []) {
      if (a.family === 'IPv4' && !a.internal) out.add(a.address);
    }
  }
  return [...out].sort();
}

function answers(port) {
  return new Promise((resolve) => {
    const s = net.connect(port, '127.0.0.1');
    s.once('connect', () => { s.destroy(); resolve(true); });
    s.once('error', () => resolve(false));
  });
}

async function startInbound(port, child, waitMs = 60000) {
  const until = Date.now() + waitMs;
  while (child.exitCode === null && Date.now() < until) {
    if (await answers(port)) {
      for (const ip of ownAddresses()) {
        try {
          await forward(ip, port, { host: '127.0.0.1', port });
          say('inbound ' + ip + ':' + port + ' -> 127.0.0.1:' + port);
        } catch (e) { /* the application listens on every address itself */ }
      }
      return;
    }
    await new Promise((r) => setTimeout(r, 200));
  }
}

function health() {
  const [portName, healthName] = portNames(process.env);
  const port = process.env[portName] || '';
  const where = process.env[healthName] || '/healthz';
  if (!/^[0-9]+$/.test(port)) process.exit(1);
  const req = http.get({ host: '127.0.0.1', port: Number(port), path: where, timeout: 5000 }, (res) => {
    res.resume();
    process.exit(res.statusCode >= 200 && res.statusCode < 300 ? 0 : 1);
  });
  req.on('timeout', () => req.destroy());
  req.on('error', () => process.exit(1));
}

async function main() {
  if (process.argv[2] === 'health') return health();
  const env = Object.assign({}, process.env);
  let entry = null;
  if (unitMode(env)) {
    // The Host names the file (OAP_UNIT_KEYS_FILE), as under both drivers; the secrets folder is the fallback.
    const where = env.OAP_UNIT_KEYS_FILE || path.join(SECRETS, UNIT_KEYS_SECRET);
    let keys = '';
    try { keys = fs.readFileSync(where, 'utf8').trim(); } catch (e) { keys = ''; }
    try {
      if (!firstKey(keys)) throw new Error("unit mode: the unit's keys secret " + where + ' is missing or empty');
      entry = unitEntry(env);
    } catch (e) {
      say('refused: ' + e.message);
      process.exit(2);
    }
    env.OAP_UNIT_KEYS = keys;
    env.OAP_API_KEY = firstKey(keys);
  } else {
    const key = path.join(SECRETS, KEY_SECRET);
    if (fs.existsSync(key)) env.OAP_API_KEY = fs.readFileSync(key, 'utf8').trim();
  }
  if (!env.NODE_PATH) env.NODE_PATH = path.join(CODE, 'server', 'lib');
  env.NODE_ENV = env.NODE_ENV || 'production';
  env.OAP_APP_DATA = DATA;
  if (env.OAP_RELAY_LOCAL && env.OAP_RELAY_TARGET) {
    try {
      const local = address(env.OAP_RELAY_LOCAL);
      if (!local.host.startsWith('127.')) throw new Error('OAP_RELAY_LOCAL must be a loopback address, not ' + env.OAP_RELAY_LOCAL);
      await forward(local.host, local.port, address(env.OAP_RELAY_TARGET));
      say('relay ' + env.OAP_RELAY_LOCAL + ' -> ' + env.OAP_RELAY_TARGET);
    } catch (e) {
      say('relay forwarder refused: ' + e.message);
      process.exit(2);
    }
  }
  process.umask(0);
  const server = path.join(CODE, 'server');
  const child = spawn(process.execPath, [entry || path.join(server, 'app.js')], { cwd: server, env, stdio: 'inherit' });
  for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => child.kill(sig));
  // Ended by a signal: 128 + its number, as a shell reports it.
  child.on('exit', (code, signal) => process.exit(code === null ? 128 + (os.constants.signals[signal] || 0) : code));
  const inbound = env[portNames(env)[0]] || '';
  if (/^[0-9]+$/.test(inbound)) startInbound(Number(inbound), child);
}

main();
