<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright (c) 2026 LabLynx, Inc. -->
# Units sample

A package that runs more than one service. It declares two unit kinds, `run` and `edit`, each for one team, and its
application service asks LabLynx Open Application Platform (LabLynx OAP) for its units with its own key. It exists to prove units
on a real server, and it is not a template for a product.

- `server/app.py` is the application's own service. It asks for units on behalf of a caller on the server's loopback,
  and it never answers the Host's request to pause before a backup, on purpose, so the Host's 30-second limit is proved.
- `server/run.py` and `server/edit.py` start a unit (`server/lib/sample_unit.py`). A unit keeps `kept.json` at mode 0600
  in its own folder, and answers from inside what it can and cannot reach.
- The `edit` unit is a team's editor. A person reaches it only through the application's own address: the page sends
  the person's ticket to `POST /api/team/<team>/session`, the application's service hands it to that team's running
  edit unit, and the unit redeems it with its own key, so a person outside the team is refused. The service then
  forwards `GET /api/team/<team>/editor` and the websocket at `/api/team/<team>/editor/ws` to the unit, both ways, and
  never passes on a Cookie, an Authorization or its own session header.

The check needs three sealed versions, built from this folder with only the manifest's version changed: 1.0.0, 1.0.1,
and 1.0.2, whose `run` unit will not start, on purpose, so the Host must put the units' folders back.

---

Copyright © 2026 LabLynx, Inc. Licensed under the Creative Commons Attribution 4.0 International License (CC BY 4.0). https://creativecommons.org/licenses/by/4.0/
