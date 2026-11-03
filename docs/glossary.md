<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (c) 2026 LabLynx, Inc. -->
# Glossary

**LabLynx Open Application Platform (LabLynx OAP).** LabLynx's own headless, generic content management system: a database, an HTTP API
and the Python backend code those need. Its server has no screens. Its administrator's screens,
LabLynx OAP Admin, are a separate browser program that ships with it and reaches it only through the
API. It is licensed AGPL-3.0. It is a black box: anyone may build applications on it under any license
they choose, provided they do not fork it. It contains no eLabFTW code. Earlier documents use two
older names for it; both are retired (Charter Article 4.3).

**LabLynx.One.** LabLynx's proprietary product. It runs on top of LabLynx OAP and reaches it only
through its API. The product name is LabLynx.One.

**eLabFTW.** A separate, complete electronic lab notebook with its own screens. It is a different
program from LabLynx OAP. LabLynx OAP's Compatibility API answers the same calls; no code is shared.
