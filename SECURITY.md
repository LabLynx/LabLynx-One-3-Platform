<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright (c) 2026 LabLynx, Inc. -->

# Security

## Reporting a vulnerability

Please do not report a security problem in a public issue.

Report it privately through GitHub: on this repository's **Security** tab, choose **Report a
vulnerability**. Include what you found, how to reproduce it, and which version or commit you
tested. We will acknowledge the report, keep you informed while we work on it, and credit you
when the fix is published, unless you ask us not to.

## Supported versions

The LabLynx Open Application Platform (LabLynx OAP) has not had a release yet. Fixes go to the `main` branch. Once releases begin, this file
will say which versions receive security fixes.

## What LabLynx OAP does to stay safe

- API keys are stored as HMAC-SHA256 hashes with a server-side pepper, never as the key itself.
- Site secrets are sealed with AES-256-GCM.
- The database is reached over its local socket with peer authentication, so there is no password to
  leak. Over TCP, the password is read only from the file `OAP_DATABASE_PASSWORD_FILE` names, and a
  password in the database URL is always refused.
- The audit log is hash-chained, and `oap audit-verify` recomputes the chain.
- Every SQL statement is parameterized.
- Requests are rate-limited per key or session.
- Logs never carry a request body, a query string, a header, a key or a cookie.

---

Copyright © 2026 LabLynx, Inc. Licensed under the Creative Commons Attribution 4.0 International License (CC BY 4.0). https://creativecommons.org/licenses/by/4.0/
