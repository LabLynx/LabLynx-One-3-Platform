# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""LabLynx Open Application Platform (LabLynx OAP): a headless, generic content management system.

Written from LabLynx OAP's own design specification and the API contract only: no upstream source
code is ever an input.
"""
import os

__version__ = "1.0.0-rc.1"
# The API revision the Compatibility API answers for: GET /info reports it as compatibility_api_version.
MIRRORED_API_VERSION = "5.6.12"
MIRRORED_API_VERSION_INT = 50612
API_REVISION = 1

# An install command writes the exact version it put in place here. Read once, when the process starts,
# so the answer names the code that is running, not a file that changed after it started.
INSTALLED_VERSION_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "INSTALLED_VERSION")


def read_installed_version(path=INSTALLED_VERSION_FILE):
    """The installed version, or the package's own number where no install command stamped this tree."""
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip() or __version__
    except OSError:
        return __version__


RUNNING_VERSION = read_installed_version()
