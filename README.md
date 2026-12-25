<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright (c) 2026 LabLynx, Inc. -->

# LabLynx.One Platform

The code and settings call it LabLynx OAP (LabLynx Open Application Platform).

LabLynx OAP is LabLynx's own headless, generic content management system: a PostgreSQL database, an
HTTP API, and the Python backend behind them. It stores records, people, teams, permissions, files
and a tamper-evident audit log, and serves all of it through one API. It has no screens of its own.

LabLynx OAP is licensed under the **GNU Affero General Public License, version 3** (`AGPL-3.0-only`).
See [LICENSE](LICENSE).

## What it is for

LabLynx OAP is a black box that applications build on. LabLynx.One, LabLynx's laboratory informatics
product, runs on top of it and reaches it only through its API. You can do the same:

- **Build on it through the API, under any license you choose.** An application that talks to
  LabLynx OAP over its API is your own work.
- **Change LabLynx OAP itself, and the AGPL applies to your changes.** If you modify LabLynx OAP and let
  people use your modified version over a network, you must offer them its source code under the
  AGPL-3.0.

Direct database access is possible, but the goal is an API complete enough that nobody needs it.
Please build on the API.

The API is the Compatibility API, LabLynx's own, kept stable so that integrations and scripts written
for LabLynx.One 2.x keep working; LabLynx OAP adds to it under `/api/v2/oap/`. LabLynx.One is compatible
with ELN data sources, including the ELN Consortium's .eln format. LabLynx OAP is written from its own
specification and the API contract, and contains no code copied or adapted from any other electronic
laboratory record system.

## Status

Work in progress. Version 0.3.0 in this repository is not a release: a release is marked with a tag, and there is none
yet. The schema, the API, the background worker, single sign-on (SAML 2.0), signatures, trusted timestamps, exports
(PDF/A included) and an S3 file store are built. Expect changes.

## Requirements

- Linux
- Python 3.12 or later
- PostgreSQL 18, reached over its local socket with peer authentication, or over TCP with the password in the file
  `OAP_DATABASE_PASSWORD_FILE` names (a password in the database URL is always refused)

## Install

The full steps, including serving the LabLynx OAP Admin program, are in `docs/install-guide.md`.

```
git clone https://github.com/LabLynx/LabLynx-One-Platform.git
cd LabLynx-One-Platform
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Create a database owned by the operating-system user that will run LabLynx OAP:

```
createdb lablynx_one
```

## Configure

Settings are read from an env file (`/etc/oap/oap.env`, or the file `OAP_ENV_FILE` names), then
from the environment. The main ones:

| Setting | What it is |
|---|---|
| `OAP_DATABASE_URL` | The PostgreSQL database, e.g. `postgresql:///lablynx_one` |
| `OAP_BASE_URL` | The address people reach the site at, e.g. `https://lab.example.org` |
| `OAP_ROOT_PATH` | The path the API is served under behind the web server, if not `/` |
| `OAP_TIMEZONE` | The site's time zone, e.g. `America/Chicago` (times are stored in UTC) |
| `OAP_FILES_BACKEND` | Where uploaded files go: `disk` (the default) or `s3` |
| `OAP_FILES_ROOT` | The folder for files on disk, e.g. `/var/lib/oap/files` |
| `OAP_S3_ENDPOINT`, `OAP_S3_BUCKET`, `OAP_S3_REGION`, `OAP_S3_CREDENTIALS_FILE` | S3-compatible storage, when `OAP_FILES_BACKEND=s3` |
| `OAP_S3_CREDENTIALS` | `instance` to use the server's AWS instance role (temporary keys from the instance metadata service, refreshed before they expire) instead of a key file. This is also the behavior when `OAP_S3_CREDENTIALS_FILE` is not set |
| `OAP_API_KEY_PEPPER_FILE` | The pepper file API keys are hashed with (made by `init-pepper`) |
| `OAP_SECRET_KEY_FILE` | The key stored secrets are sealed with (made by `init-secret-key`) |
| `OAP_LOG_LEVEL` | `INFO` by default |

Create the pepper API keys are hashed with, and the key stored secrets are sealed with:

```
.venv/bin/python -m oap.cli init-pepper
.venv/bin/python -m oap.cli init-secret-key   # the key site secrets, such as the mail password, are sealed with
```

## Run

```
.venv/bin/python -m oap.cli migrate          # build or update the schema
.venv/bin/python -m oap.cli status           # which migrations are applied
.venv/bin/python -m oap.cli bootstrap --email admin@example.com --firstname Ada --lastname Admin \
    --team "First team" --key-file ./admin.key  # the first administrator and an API key (file mode 0600);
                                                # refused on an installation with a setup record (#103 R93)
.venv/bin/uvicorn oap.main:app --host 127.0.0.1 --port 8710
```

The API listens on 127.0.0.1 only. Run it, and the background worker (`.venv/bin/python -m oap.cli worker`), under your system's service manager,
and put a web server in front of it for anything else. Other commands:

```
.venv/bin/python -m oap.cli fresh-compare    # does a fresh build of every migration match this database?
.venv/bin/python -m oap.cli audit-verify     # the audit chain and its outside copy: exit 0 PASS, 1 FAIL, 2 INCOMPLETE
.venv/bin/python -m oap.cli audit-copy-check # the outside copy's setup test (docs/install-guide.md)
.venv/bin/python -m oap.cli worker           # the background worker (--once for one pass)
```

## Test

```
.venv/bin/pip install -r requirements-test.txt
.venv/bin/python -m pytest -q tests/unit
```

The unit tests need the local PostgreSQL socket and the right to create databases: each run makes
its own scratch database, named `oap_scratch_` and a suffix, and drops it at the end.
`tests/sqlcheck.py` is the static check that no SQL is built from text.

## Layout

```
oap/              the Python package: api/ (routers), auth/, perms/ (the permission engine), records/,
                  people/, files/, exports/, pdf/, signing/, packages/, audit/, search/, query/, worker/,
                  db/ and migrations/
admin/            LabLynx OAP Admin: the administrator's screens, static files for your web server
host/             the Host, which installs and runs applications, and its sample applications
deploy/           the service files the Host runs under
tests/unit/       the unit tests
docs/             the install, admin, host and application guides, release notes, and the database
                  schema (docs/design/)
```

## Rules the code keeps

- The schema changes only by adding a numbered migration; an applied migration is never edited.
- Every SQL statement is parameterized. A table or column name enters SQL text only through
  `db.ident()`.
- Logs never carry a request body, a query string, a header, a key or a cookie.
- Runtime dependencies are under permissive licenses only (`docs/dependencies.json`).
- Every source file starts with the SPDX line and the copyright line.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

Copyright (c) 2026 LabLynx, Inc.

---

Copyright © 2026 LabLynx, Inc. Licensed under the Creative Commons Attribution 4.0 International License (CC BY 4.0). https://creativecommons.org/licenses/by/4.0/
