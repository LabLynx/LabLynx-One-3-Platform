# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Waiting for the database at start.

In a stack update the database service may be restarting while the api and the worker start. They used to exit at once
("Can't create a connection to host db"), which Swarm retried, but the early failures held the update up. A start now
waits for the connection and tries again, with a growing pause, for up to the setting OAP_DB_WAIT_SECONDS (120 by
default), and says so once per try. Only a refused or missing connection is waited out; any other error is raised at once,
and a database still unreachable at the end raises DatabaseUnreachable, which says how long it waited.
"""
import logging
import time

import pg8000.exceptions

from . import connect

DEFAULT_TIMEOUT = 120.0
FIRST_PAUSE = 0.5
LONGEST_PAUSE = 8.0

# What "not up yet" looks like: pg8000 wraps a refused connection in InterfaceError; a socket that is missing or
# unresolvable is an OSError.
WAITABLE = (pg8000.exceptions.InterfaceError, OSError)


class DatabaseUnreachable(RuntimeError):
    pass


def _log_line(logger):
    def say(message, tries, waited):
        logger.info(message, extra={"oap": {"event": "waiting for database",
                                            "detail": {"try": tries, "waited_s": round(waited, 1)}}})
    return say


def wait_for_db(params, timeout=DEFAULT_TIMEOUT, log=None, connect_fn=None, sleep=time.sleep, clock=time.monotonic):
    """Opens one connection (and closes it) as soon as the database answers. `log(message, tries, waited)` gets one call
    per failed try. Returns the number of tries made."""
    connect_fn = connect_fn or connect
    log = log or _log_line(logging.getLogger("oap.db"))
    started = clock()
    tries = 0
    pause = FIRST_PAUSE
    while True:
        tries += 1
        try:
            con = connect_fn(params)
        except WAITABLE as e:
            waited = clock() - started
            if waited + pause > timeout:
                raise DatabaseUnreachable("the database did not answer in %d seconds (%d tries; last error: %s)"
                                          % (timeout, tries, type(e).__name__)) from e
            log("database not reachable yet (%s); try %d, waited %.1f s, trying again in %.1f s"
                % (type(e).__name__, tries, waited, pause), tries, waited)
            sleep(pause)
            pause = min(pause * 2, LONGEST_PAUSE)
            continue
        try:
            con.close()
        except Exception:
            pass
        return tries
