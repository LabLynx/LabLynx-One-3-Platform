#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# The api image's entry (Status row 674): oap-api.service's ExecStartPre, then its ExecStart (the stack's command).
set -eu
python -m oap.cli migrate
exec "$@"
