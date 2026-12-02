#!/bin/sh
# Copyright (c) 2026 LabLynx, Inc. All rights reserved.
# The api image's entry (Status row 674): oap-api.service's ExecStartPre, then its ExecStart (the stack's command).
set -eu
python -m oap.cli migrate
exec "$@"
