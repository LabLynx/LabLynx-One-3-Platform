<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright (c) 2026 LabLynx, Inc. -->
# LabLynx Open Application Platform Host (LabLynx OAP Host)

A separate program on each server. An administrator uploads a sealed package and approves what it asks for.
The LabLynx Open Application Platform (LabLynx OAP) records what should be running. The Host checks the seal
itself, puts the application in place as its own locked-down service, and reports back. It also updates LabLynx
OAP and undoes a failed update on its own.

The Host never imports LabLynx OAP. It reaches LabLynx OAP only through the published API, it starts every
connection, it listens on nothing, and it keeps working while LabLynx OAP is down. A stolen administrator key
alone never gets code run: the publisher keys and the validated mark are files on the server, and no API route
can change them. Going back to an older version is a command on the server for the same reason.

- `docs/host-guide.md` is the guide for whoever runs a server.
- `docs/application-guide.md` is the guide for whoever builds an application.
- `sample/` is the example application: its source, its sealed package, and the public half of the throwaway
  key that sealed it. That key proves the sealing works. Trust it on a demonstration server only.

Commands: `python -m oap_host --help`. The Host needs Python 3.12 or later and the `cryptography` library.

---

Copyright © 2026 LabLynx, Inc. Licensed under the Creative Commons Attribution 4.0 International License (CC BY 4.0). https://creativecommons.org/licenses/by/4.0/
