<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (c) 2026 LabLynx, Inc. -->
# Outside connections of LabLynx OAP

Made from `oap/connections.py` by `tools/outside_connections.py`; a test fails when this file differs from the code (#103 R110 (4)).

| Connection | Code | On a release installation | Exceptions |
|---|---|---|---|
| Database | `oap/db/__init__.py` | R99 (1): encrypted, certificate and name checked, no exception. | none allowed |
| Email (SMTP) | `oap/mail.py` | Implicit TLS or STARTTLS, with the server's certificate and name checked. | none listed |
| File storage (S3 compatible) | `oap/files/s3.py` | https only, with the server's certificate and name checked. | none listed |
| Timestamp authority | `oap/signing/tsa.py` | https only; the address is also checked against the server's own network (oap/outbound.py). | none listed |
| Sign-in provider metadata source | `oap/people/idp_refresh.py` | https only; the address is also checked against the server's own network (oap/outbound.py). | none listed |
| Outside audit copy (S3 compatible storage, or lablynxone-api's audit-copy service for a hosted installation) | `oap/audit/outside.py` | https only, certificate and name always checked; no redirect followed. | none listed |
| Access grant codes by another way the customer names | `oap/auth/grants.py` | No connection of its own: runs the customer's program (OAP_GRANT_CODE_SENDER) with the message on its input; what that program connects to is the customer's own, and a failure is shown and recorded. | none allowed |
| Checked outbound requests (shared code) | `oap/outbound.py` | Carries the requests of the two lines above it; refuses the server's own network. | none allowed |

A connection that cannot meet its rule is allowed only as a listed exception with its own written rule, its own proof by test and John's approval (`oap/connection_exceptions.json`). None is listed at release unless the table says so. The database takes no exception.
