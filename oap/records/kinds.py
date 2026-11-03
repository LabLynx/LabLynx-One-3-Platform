# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Record kinds: one generic records table; oap.record_kinds says what each kind is.
The four kinds of schema v1 are fixed rows of migration 0001; this mirrors them for the code."""
# oap-vocabulary: record-kind - the stored kind codes and the columns beside them wait on Charter 7.3
from dataclasses import dataclass

from .. import errors


@dataclass(frozen=True)
class Kind:
    id: int
    code: str
    lookup_group: int
    is_template: bool
    template_kind: str      # the kind whose records are templates for this one
    bookable: bool
    sequence: str
    singular: str
    page: str


KINDS = {
    "experiments": Kind(1, "experiments", 1, False, "experiments_templates", False, "oap.record_id_experiments",
                        "Experiment", "experiments"),
    "items": Kind(2, "items", 2, False, "items_types", True, "oap.record_id_items", "Resource", "database"),
    "experiments_templates": Kind(3, "experiments_templates", 1, True, None, False,
                                  "oap.record_id_experiments_templates", "Experiment template", "templates"),
    "items_types": Kind(4, "items_types", 2, True, None, False, "oap.record_id_items_types", "Resource template",
                        "resources-templates"),
}
BY_ID = {k.id: k for k in KINDS.values()}


def get(code):
    k = KINDS.get(code)
    if k is None:
        raise errors.bad("Invalid endpoint: %s" % code)
    return k


# The platform's OWN names for the kinds, on its own routes under /api/v2/oap (Charter 7.1,
# 7.2: Entries and Items). The stored codes above stay as they are (the record kind waits for
# the Charter 7.3 amendment); a route takes and answers these names and maps them at the edge. The
# old values are accepted for 90 days by api/old_names.py, and nowhere else.
OWN_NAMES = {"experiments": "entries", "items": "items", "experiments_templates": "entries_templates",
             "items_types": "items_types"}
BY_OWN_NAME = {own: KINDS[code] for code, own in OWN_NAMES.items()}
# Statuses and categories on the platform's own reorder route, by own name: the stored lookup code.
OWN_LOOKUPS = {"entries_status": "experiments_status", "items_status": "items_status",
               "entries_categories": "experiments_categories", "items_categories": "items_categories"}


def own(name):
    """The Kind for one of the platform's own kind names, or 400."""
    k = BY_OWN_NAME.get(name)
    if k is None:
        raise errors.bad("Incorrect value for kind: one of %s" % ", ".join(BY_OWN_NAME))
    return k


def own_name(kind):
    """The platform's own name for a Kind (or a stored code)."""
    return OWN_NAMES[kind if isinstance(kind, str) else kind.code]


# The team setting that lets a non-admin member create a record of a kind.
CREATE_SETTING = {"experiments": "users_canwrite_experiments", "items": "users_canwrite_resources",
                  "experiments_templates": "users_canwrite_experiments_templates",
                  "items_types": "users_canwrite_resources_templates"}

# Lookups (statuses and categories) as the API names them: (table, lookup_group, team setting).
LOOKUPS = {
    "experiments_status": ("statuses", 1, "users_canwrite_experiments_status"),
    "items_status": ("statuses", 2, "users_canwrite_resources_status"),
    "experiments_categories": ("categories", 1, "users_canwrite_experiments_categories"),
    "resources_categories": ("categories", 2, "users_canwrite_resources_categories"),
    "items_categories": ("categories", 2, "users_canwrite_resources_categories"),
}
