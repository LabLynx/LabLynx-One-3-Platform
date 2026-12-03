<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright (c) 2026 LabLynx, Inc. -->

# Contributing to the LabLynx Open Application Platform (LabLynx OAP)

Thank you for your interest. LabLynx OAP is in early development. Read this before you open an issue or a pull request.

## Issues

Bug reports and questions are welcome as GitHub issues. A good report says what you ran, what
you expected and what happened instead, with the LabLynx OAP version (or commit) and your Python and
PostgreSQL versions. Never put a password, an API key or personal data in an issue.

Security problems are not issues: see [SECURITY.md](SECURITY.md).

## Pull requests

Pull requests are read, but at this stage LabLynx may make a change itself rather than merge it as it
stands. Before you start anything large, open an issue so we can
agree the approach.

By opening a pull request you agree that your contribution is licensed under the
AGPL-3.0-only license of this repository.

A pull request is ready when:

- the unit tests pass (`python -m pytest -q tests/unit`), including the static SQL check;
- every new source file starts with these two lines, in the file's comment syntax:

  ```
  SPDX-License-Identifier: AGPL-3.0-only
  Copyright (c) 2026 LabLynx, Inc.
  ```

  (Add your own copyright line under it if you wish.)
- a schema change is a new numbered migration, never an edit to an applied one;
- every SQL statement is parameterized, and table or column names go through `db.ident()`;
- a new runtime dependency is under a permissive license and recorded in `docs/dependencies.json`.

## Clean room

LabLynx OAP is written from its own specification and the API contract, and contains no code copied or
adapted from any other electronic laboratory record system. Do not contribute code copied or adapted from another
electronic laboratory record system, or from any source whose license does not allow it.

---

Copyright © 2026 LabLynx, Inc. Licensed under the Creative Commons Attribution 4.0 International License (CC BY 4.0). https://creativecommons.org/licenses/by/4.0/
