# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Packages as data, the record of what should be running, and the limits on application keys.

LabLynx OAP stores a package, reads its manifest to check and show it, and keeps the record. It never
unpacks the rest, and loads or starts nothing. LabLynx OAP Host, a separate program, does all of that
(Charter 6.2, 12.10)."""
