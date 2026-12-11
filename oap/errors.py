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


# D.2771 (DR-16): a write the disk refused for space has its own answer, not a bare 500
FULL_MESSAGE = "The server's file store is full. Nothing was saved."
_FULL_ERRNOS = (28, 122)        # ENOSPC, EDQUOT (Linux)


def is_full(exc):
    """True when this failure, or one it was raised from, is the disk refusing a write for space or quota."""
    seen = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        if isinstance(exc, OSError) and exc.errno in _FULL_ERRNOS:
            return True
        exc = exc.__cause__ or exc.__context__
    return False


def full_answer(request_id):
    """The 507 envelope for a full file store."""
    return {"code": 507, "message": FULL_MESSAGE, "description": "request id %s" % (request_id or "")}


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


WRITE_NOT_KNOWN = "It isn't known whether this change was saved. Check before you try it again."


def write_not_known():
    """#103 R118: the connection to the database was lost while a change was being saved. It is never repeated by itself."""
    return OAPError(503, WRITE_NOT_KNOWN, "The connection to the database was lost. LabLynx OAP did not repeat the change.")


def connection_lost():
    """#103 R118: the connection was lost and could not be replaced under this request. Nothing was changed."""
    return OAPError(503, "The database could not be reached. Nothing was changed. Try again.")


def not_yet(what):
    """A catalog entry this build does not serve yet (it is later work, not a refusal)."""
    return OAPError(501, "Not yet on 3.x: %s is not built in this LabLynx OAP version." % what)


READ_ONLY_MESSAGE = "This is a read-only preview of LabLynx.One 3.x."
