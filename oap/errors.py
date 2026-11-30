# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Errors in the mirror API's envelope: {code, message, description} with the HTTP status in code,
as the Compatibility API answers."""


class OAPError(Exception):
    def __init__(self, status, message, description="", headers=None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.description = description
        self.headers = headers or {}

    def body(self):
        return {"code": self.status, "message": self.message, "description": self.description}


def bad(message, description=""):
    return OAPError(400, message, description)


def forbidden(message="You do not have permission to do that.", description=""):
    return OAPError(403, message, description)


# 2.x's own answer to a record the caller may not see (read on 2.x, 2026-11-10). A Compatibility API caller
# gets it, not a 404, because LabLynx decided to match 2.x.
NOT_ALLOWED_MESSAGE = "Sorry, you are not allowed to perform that action."


def not_allowed():
    """The 403 the Compatibility API answers for a record that exists but that the caller may not see."""
    return OAPError(403, NOT_ALLOWED_MESSAGE)


def not_found(message="Nothing to show with this id", description=""):
    return OAPError(404, message, description)


def conflict(message, description=""):
    return OAPError(409, message, description)


def locked(message="This entry is locked.", description=""):
    return OAPError(423, message, description)


def not_yet(what):
    """A catalog entry this build does not serve yet (it is later work, not a refusal)."""
    return OAPError(501, "Not yet on 3.x: %s is not built in this LabLynx OAP version." % what)


READ_ONLY_MESSAGE = "This is a read-only preview of LabLynx.One 3.x."
