# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Strict path segments for {kind}, {links} and {lookup} (and the platform's own {ownkind} and
{ownlookup}), so /api/v2/teams never reaches a {kind} route and the reverse: a path matches one route
or none."""
from starlette.convertors import Convertor, register_url_convertor

from ..records import kinds as K


class _Choice(Convertor):
    def __init__(self, names):
        self.regex = "|".join(sorted(names, key=len, reverse=True))

    def convert(self, value):
        return value

    def to_string(self, value):
        return str(value)


register_url_convertor("kind", _Choice(K.KINDS))
register_url_convertor("links", _Choice(["experiments_links", "items_links"]))  # Compatibility API path segments
register_url_convertor("lookup", _Choice(K.LOOKUPS))
# The platform's own routes under /api/v2/oap take the platform's own names (Charter 7.1, 7.2).
register_url_convertor("ownkind", _Choice(K.BY_OWN_NAME))
register_url_convertor("ownlookup", _Choice(K.OWN_LOOKUPS))
