<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright (c) 2026 LabLynx, Inc. -->
# Sample application

The example for anyone building an application for the LabLynx Open Application Platform: server code in `server/`, a screen in
`browser/`, and this guide in `docs/`. It asks for two permissions. With `api:teams.read` it shows how many teams its
key can read. A key on its own reads no record; records are read for a person who is signed in.

With `api:identity.read` it shows the last step of learning who is signed in (the application guide, "Who is signed
in"). LabLynx OAP sends the person's browser back to this application's address with a one-use ticket in the fragment.
The screen posts the ticket and its state to `api/redeem`, and the server presents them to LabLynx OAP with its own key.
The server answers whether the ticket was accepted and, if it was, the person's user id. A second try at the same ticket
is refused. A real application also checks that the state is the one it gave this visitor before it trusts the answer.

## Versions

1.2.0 is the released sample. 1.2.1 and 1.2.2 exist to prove an update and a failed update on a real server. Both are
built from this folder with only the manifest's version changed. 1.2.1 runs
like 1.2.0. 1.2.2 never starts, on purpose, so it never answers its health check, and the Host must keep the version
before it serving.

---

Copyright © 2026 LabLynx, Inc. Licensed under the Creative Commons Attribution 4.0 International License (CC BY 4.0). https://creativecommons.org/licenses/by/4.0/
