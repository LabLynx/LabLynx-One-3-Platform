# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Database access: a small connection pool and one transaction per unit of work.

Every statement is parameterized: SQL text is written in the code with :name markers and the
values travel separately. Nothing outside oap/ connects to LabLynx OAP database: applications reach
the data through the API.
"""
import contextvars
import datetime as dt
import json
import math
import queue
import re
import threading
import time
from collections import OrderedDict
from contextlib import contextmanager

import pg8000.converters
import pg8000.native as pgn

from . import lockwait

DatabaseError = pgn.DatabaseError
InterfaceError = pgn.InterfaceError


JSON_TYPES = (114, 3802)      # the database's type numbers for json and jsonb


def _whole(text):
    """A whole number, or its digits as text when it is past what Python turns into a number. Whatever a record holds, one
    value must not cost the read of the rest of it."""
    try:
        return int(text)
    except ValueError:
        return text


def _real(text):
    """A number with a fraction or an exponent, or its text when it is too large for a float to hold."""
    number = float(text)
    return text if math.isinf(number) else number


def read_json(text):
    """A stored JSON value as Python holds it. The default reader stops at a number too long for Python, part way through
    a row, and a value it read as infinity could not be answered."""
    return json.loads(text, parse_int=_whole, parse_float=_real)


def read_instant(text):
    """A timestamptz. The library's reader takes a third of the time of a long list. It stays for what this one cannot
    read, such as 'infinity' or a year BC."""
    try:
        return dt.datetime.fromisoformat(text)
    except ValueError:
        return pg8000.converters.timestamptz_in(text)


def pg_tool(params):
    """How pg_dump, pg_restore and psql reach the database the Platform's own connections reach: the arguments that name
    the server and the account, and the environment to run them in. Over the local socket, --host is the socket's folder
    and --port its number, as before; over TCP, the host and port, with the password in PGPASSWORD for the tool alone
    (never on its command line, where any account on the server could read it)."""
    import os
    env = {k: v for k, v in os.environ.items() if k != "PGPASSWORD"}
    if params.get("unix_sock"):
        folder, sock = os.path.split(params["unix_sock"])
        port = sock.rsplit(".", 1)[-1]
        args = ["--host=" + folder] + (["--port=" + port] if port.isdigit() else [])
    elif params.get("host"):
        args = ["--host=" + str(params["host"]), "--port=%d" % int(params.get("port") or 5432)]
        if params.get("password"):
            env["PGPASSWORD"] = params["password"]
        if params.get("_sslmode"):                # the link's TLS, as the Platform's own connections have it (F-007)
            env["PGSSLMODE"] = params["_sslmode"]
            if params.get("_sslrootcert"):
                env["PGSSLROOTCERT"] = params["_sslrootcert"]
    else:
        raise ValueError("the database settings name neither a socket nor a host")
    return args + ["--username=" + params["user"]], env


def connect(params):
    con = pgn.Connection(application_name="oap", **{k: v for k, v in params.items() if not k.startswith("_")})
    for oid in JSON_TYPES:
        con.register_in_adapter(oid, read_json)
    con.register_in_adapter(pg8000.converters.TIMESTAMPTZ, read_instant)
    con.run("SET TIME ZONE 'UTC'")
    con.run("SET search_path = oap, public")
    return con


# PREPARED ONCE PER CONNECTION. A statement with values was sent the unnamed way: parse, then
# describe, then bind and run, three round trips, and the statement's text worked over in Python and parsed and planned by
# the database every time (the record's row statement: 2.4 ms a call, 0.24 ms prepared). Now each connection prepares a
# statement the first time it meets its text and runs it by name after that: one round trip. The database plans it as
# it plans any prepared statement (plan_cache_mode auto: a plan for the values given, and a generic plan only once that
# is estimated to cost no more). The most kept on one connection is PREPARED_MOST; the least recently used goes first.
PREPARED_MOST = 400


def prepared(con, sql):
    """This connection's prepared statement for this SQL text, made the first time."""
    cache = getattr(con, "_oap_prepared", None)
    if cache is None:
        cache = con._oap_prepared = OrderedDict()
    ps = cache.get(sql)
    if ps is not None:
        cache.move_to_end(sql)
        return ps
    ps = con.prepare(sql)
    cache[sql] = ps
    while len(cache) > PREPARED_MOST:
        _sql, old = cache.popitem(last=False)
        try:
            old.close()
        except DatabaseError:
            pass
    return ps


def forget(con, sql):
    """Drop a statement from the connection's prepared statements (it is made again the next time it is run)."""
    cache = getattr(con, "_oap_prepared", None)
    if cache is not None:
        cache.pop(sql, None)


# A LOST CONNECTION (#103 R118). The database going away under a request shows as the library's InterfaceError or an
# OSError, or as the server's own last words (admin shutdown, crash shutdown, connection failure classes).
LOST_CODES = frozenset(("57P01", "57P02", "57P03", "08000", "08001", "08003", "08004", "08006", "08007"))


def lost(exc):
    """Whether this error is the connection to the database being lost (and not the database refusing a statement)."""
    if isinstance(exc, (InterfaceError, OSError)):
        return True
    if isinstance(exc, DatabaseError):
        info = exc.args[0] if exc.args else None
        return isinstance(info, dict) and info.get("C") in LOST_CODES
    return False


# What a statement does, from its text. A transaction that has so far run only plain reads has nothing a new connection
# would lose (no write, no lock, no setting), so a statement lost with the connection can be run again on a new one. A
# statement that writes, or any statement after one, is never run again: whether the write finished is not known.
_WRITES = re.compile(r"\b(INSERT|UPDATE|DELETE|MERGE|TRUNCATE|COPY|CALL|DO|CREATE|ALTER|DROP|GRANT|REVOKE)\b"
                     r"|\boap\.\w+\s*\(|\b(nextval|setval|pg_notify|set_config|lo_\w+)\s*\(", re.I)
_ROW_LOCK = re.compile(r"\bFOR\s+(UPDATE|NO\s+KEY\s+UPDATE|SHARE|KEY\s+SHARE)\b", re.I)
_HOLDS = re.compile(_ROW_LOCK.pattern + r"|\bpg_(try_)?advisory\w*\s*\(|\bLOCK\b", re.I)
_READS = ("SELECT", "WITH", "VALUES", "SHOW", "TABLE")


def statement_kind(sql):
    """(writes, holds): whether the statement might write, and whether it takes a lock or changes the session."""
    head = sql.lstrip()[:12].upper()
    if not head.startswith(_READS):
        return (not head.startswith(("BEGIN", "ROLLBACK", "COMMIT", "SAVEPOINT", "RELEASE", "SET", "RESET")),
                True)             # a SAVEPOINT or a SET is something a new connection would not have
    return bool(_WRITES.search(_ROW_LOCK.sub("", sql))), bool(_HOLDS.search(sql))


AUDIT_APPEND = "SELECT oap.audit_append(CAST(:p AS jsonb))"
AUDIT_APPEND_MANY = "SELECT oap.audit_append_many(CAST(:ps AS jsonb))"
_CHAIN_APPENDS = frozenset((AUDIT_APPEND, AUDIT_APPEND_MANY))


class Tx:
    """A transaction on one connection. Rows come back as dicts.

    AUDIT ROWS LAST. oap.audit_append chains every audit row under one
    site-wide lock (pg_advisory_xact_lock 7031001) that is held until the transaction ends. Written where the change is
    made, the lock was held through everything the write did afterwards (tags, identifiers, extra fields, the search
    text, reading the record back), so the whole site made one write at a time and the Platform's throughput was capped
    at 20 to 35 requests a second. A transaction opened by Pool.tx (defer_audit=True) therefore QUEUES its audit rows and
    appends them, in the order they were written, just before COMMIT: the same rows, in the same transaction (they commit
    or roll back with the change), chained under the same lock, which is now held for the append and the commit only.
    A statement that reads oap.audit_events or calls oap.audit_append directly appends the queue first, so the
    transaction always sees its own rows and keeps their order; a SAVEPOINT appends it first too, so ROLLBACK TO
    SAVEPOINT can drop exactly the rows queued after it, as the database drops the rest."""

    def __init__(self, con, defer_audit=False):
        self.con = con
        self.out_of_step = False
        self._audit = [] if defer_audit else None
        self._columns, self._count = None, -1
        self._chain_locked = False
        self.lost = False                  # the connection was lost under a statement that could not be run again
        self.wrote = False                 # a statement that might write has run (R118): nothing may be repeated
        self._plain = True                 # only plain reads so far: a new connection would lose nothing
        self._done = 0                     # statements finished
        self._pool, self._readonly, self._repeatable, self._scope = None, False, False, None

    def _take_chain_lock(self):
        """The chain's lock, taken here before the transaction's first append so the wait for it alone is timed, and
        published as R107 (7)'s measurement (db/lockwait.py). The append takes the same lock again, which costs nothing
        once it is held."""
        self._chain_locked = True
        t0 = time.monotonic()
        self._exec(lockwait.TAKE)
        lockwait.WAITS.add(time.monotonic() - t0)

    def queue_audit(self, payload_json):
        """Queue one audit row (already JSON) to be appended before COMMIT. False when this transaction does not
        defer, so the caller appends it at once."""
        if self._audit is None:
            return False
        self._audit.append(payload_json)
        return True

    def flush_audit(self):
        """Append the queued audit rows, in order; the id of the last one, or None when nothing was queued."""
        last = None
        while self._audit:
            queued, self._audit = self._audit, []
            # The rows of one transaction in ONE statement. The first append takes the chain's site-wide lock and
            # it is held to COMMIT, so one round trip a row (each a wait for this process's other threads) was spent
            # with every other write on the site waiting; oap.audit_append_many (migration 0022) appends them in order.
            if len(queued) == 1:
                rows = self._exec(AUDIT_APPEND, p=queued[0])
            else:
                rows = self._exec(AUDIT_APPEND_MANY, ps="[" + ",".join(queued) + "]")
            last = rows[0][0] if rows else None
        return last

    def _before(self, sql):
        if not self._audit:
            return
        head = sql.lstrip()[:40].upper()
        if head.startswith("ROLLBACK TO"):
            self._audit = []          # queued after the last SAVEPOINT (which flushed): undone with the rest
        elif head.startswith("SAVEPOINT") or "audit_events" in sql or "audit_append" in sql:
            self.flush_audit()

    def _run(self, sql, **params):
        if self._audit:
            self._before(sql)
        return self._exec(sql, **params)

    def _exec(self, sql, **params):
        """One statement. The database's own refusal leaves the connection ready for the next. A lost connection (R118)
        is replaced and the statement run again on the new one, when nothing the transaction did would be lost and the
        statement writes nothing; otherwise it goes up as a lost connection. Anything else that stops one, such as a value
        that cannot be read, leaves the rest of the answer unread on the connection, and the next statement there would
        read it as its own, so that connection is never used again."""
        if sql in _CHAIN_APPENDS and not self._chain_locked:
            self._take_chain_lock()
        writes, holds = statement_kind(sql)
        again = True
        while True:
            try:
                rows = self._exec_once(sql, params)
            except DatabaseError as exc:
                if not lost(exc):
                    raise
                self.out_of_step = True
                err = exc
            except Exception as exc:
                self.out_of_step = True
                if not lost(exc):
                    raise
                err = exc
            else:
                self._done += 1
                self.wrote = self.wrote or writes
                self._plain = self._plain and not writes and not holds
                return rows
            if again and self._plain and not writes and self._pool is not None and \
                    (not self._repeatable or self._done == 0) and self._pool._replace(self):
                again = False
                continue
            self.wrote = self.wrote or writes        # a write the loss stopped may or may not have been applied
            self.lost = True
            raise err

    def _exec_once(self, sql, params):
        if not params:
            rows = self.con.run(sql)                 # no values: the simple protocol, one round trip already
            self._columns, self._count = self.con.columns, self.con.row_count
            return rows
        ps = prepared(self.con, sql)
        try:
            rows = ps.run(**params)
        except DatabaseError:
            forget(self.con, sql)                    # e.g. a plan the schema has since changed under: made again next time
            raise
        self._columns, self._count = ps.columns, ps._context.row_count
        return rows

    def all(self, sql, **params):
        rows = self._run(sql, **params)
        cols = [c["name"] for c in (self._columns or [])]
        return [dict(zip(cols, r)) for r in (rows or [])]

    def one(self, sql, **params):
        rows = self.all(sql, **params)
        return rows[0] if rows else None

    def val(self, sql, **params):
        rows = self._run(sql, **params)
        return rows[0][0] if rows else None

    def rows(self, sql, **params):
        """The rows as the database sent them, as lists."""
        return self._run(sql, **params)

    def run(self, sql, **params):
        self._run(sql, **params)
        return self._count

    def script(self, sql):
        """Several statements, simple-query protocol (migrations only)."""
        self.flush_audit() if self._audit else None
        self.con.execute_simple(sql)


def ident(name, allowed):
    """An identifier (table or column name) for SQL text, only from a closed list written in the
    code: a constant set, frozenset, tuple or dict, or a compiled pattern a name must fully match.
    Anything else raises before a statement is built. Values never go through here: they are
    always parameters, so no value can ever change the shape of a statement."""
    if not isinstance(name, str):
        raise ValueError("an SQL identifier must be text")
    ok = allowed.fullmatch(name) if hasattr(allowed, "fullmatch") else name in allowed
    if not ok:
        raise ValueError("refused SQL identifier %r: not in the closed list" % name[:40])
    return name


def sql_fragment(fn):
    """Marks a function that returns SQL text (or a tuple whose first item is SQL text). It does
    nothing at run time; tests/sqlcheck.py checks every return of such a function the way it
    checks the text handed to the database, and then trusts calls to it."""
    return fn


def jsonb(value):
    """A value for a :param::jsonb placeholder."""
    return None if value is None else json.dumps(value, separators=(",", ":"), ensure_ascii=False)


_scope = contextvars.ContextVar("oap_request_scope", default=None)


class _Scope:
    """One request's hold on one connection (#103 R118): the small questions a request asks, one after another, share it."""
    __slots__ = ("pool", "con", "busy", "closed", "lock", "checkouts")

    def __init__(self, pool):
        self.pool, self.con, self.busy, self.closed = pool, None, False, False
        self.lock = threading.Lock()
        self.checkouts = 0            # how many connections the request took from the pool: one, unless one was lost


class Pool:
    """The connections. WITHIN A REQUEST (request()) the transactions that follow one another share one connection, taken
    when the first of them begins and given back when the request ends; one that begins while another of the same request
    is open (a transaction inside a transaction, or another thread of the request) takes its own. A LOST CONNECTION
    (R118): a read gets a new one without showing an error; a write that might be repeated is never repeated, and the
    request says it isn't known whether it finished (errors.write_not_known). EVERY TRANSACTION ENDS WITH COMMIT or
    ROLLBACK where it began, so a connection, however it is kept, never holds an old view of the data between uses."""

    def __init__(self, params, size=10):
        self.params = params
        self.size = size
        self._idle = queue.LifoQueue()
        self._made = 0
        self._lock = threading.Lock()
        self.reconnects = 0           # connections replaced under a statement (R118)

    def _get(self):
        """A connection and whether it sat idle in the pool (True) or was made just now (False)."""
        try:
            return self._idle.get_nowait(), True
        except queue.Empty:
            pass
        with self._lock:
            if self._made < self.size:
                self._made += 1
                try:
                    return connect(self.params), False
                except Exception:
                    self._made -= 1
                    raise
        return self._idle.get(timeout=30), True

    @contextmanager
    def request(self):
        """One request's scope: its transactions share one connection (R118). Entered by the middleware."""
        sc = _Scope(self)
        token = _scope.set(sc)
        try:
            yield sc
        finally:
            _scope.reset(token)
            with sc.lock:
                sc.closed = True
                con, sc.con = (None, None) if sc.busy else (sc.con, None)     # a busy one is given back by its transaction
            if con is not None:
                self._put(con)

    def _acquire(self):
        """A connection for the next transaction, whether it sat idle, and the request's scope if it holds it."""
        sc = _scope.get()
        if sc is not None and sc.pool is self:
            with sc.lock:
                mine = not sc.closed and not sc.busy
                if mine:
                    sc.busy = True
                    con = sc.con
            if mine:
                if con is not None:
                    return con, True, sc
                try:
                    con, reused = self._get()
                except BaseException:
                    with sc.lock:
                        sc.busy = False
                    raise
                with sc.lock:
                    sc.con = con
                    sc.checkouts += 1
                return con, reused, sc
        return (*self._get(), None)

    def _release(self, con, broken, sc):
        if sc is None:
            self._put(con, broken)
            return
        with sc.lock:
            sc.busy = False
            if broken:
                sc.con = None
            keep = not broken and not sc.closed
            if not keep and not broken:
                sc.con = None
        if keep:
            return
        self._put(con, broken)

    def _begin(self, readonly, repeatable=False):
        """A connection with its transaction begun, and the request's scope if it holds it. A connection that sat idle may
        have been closed by the database meanwhile (a database restart under a running service, or the network cutting
        an idle connection), and only its first statement finds out. Nothing of the request has run on it yet, so it is
        dropped and the next one tried; a connection made just now that cannot begin is a real failure and goes up."""
        for _ in range(self.size + 1):
            con, reused, sc = self._acquire()
            try:
                con.run(("BEGIN READ ONLY" if readonly else "BEGIN") + (" ISOLATION LEVEL REPEATABLE READ" if repeatable else ""))
                return con, sc
            except BaseException as exc:
                self._release(con, True, sc)
                if not (lost(exc) and reused):
                    raise
        raise InterfaceError("no usable database connection")

    def _replace(self, tx):
        """The transaction's connection was lost under a plain read: a new one, with the transaction begun again. False
        when none could be had (the loss then goes up)."""
        try:
            self._release(tx.con, True, tx._scope)
            con, sc = self._begin(tx._readonly, tx._repeatable)
        except Exception:  # noqa: BLE001 - the loss itself is what goes up
            return False
        tx.con, tx._scope, tx.out_of_step = con, sc, False
        tx._columns, tx._count = None, -1
        with self._lock:
            self.reconnects += 1
        return True

    def _put(self, con, broken=False):
        if broken:
            try:
                con.close()
            except Exception:
                pass
            with self._lock:
                self._made -= 1
            return
        self._idle.put(con)

    @contextmanager
    def tx(self, readonly=False, repeatable=False):
        """repeatable=True: every statement sees one snapshot of the database (a consistent view, #103 R89 (1))."""
        con, sc = self._begin(readonly, repeatable)
        tx = Tx(con, defer_audit=not readonly)
        tx._pool, tx._readonly, tx._repeatable, tx._scope = self, readonly, repeatable, sc
        broken = False
        try:
            try:
                yield tx
                tx.flush_audit()             # the audit rows last, so the chain's lock is held only to COMMIT
            except BaseException as exc:
                broken = tx.out_of_step
                if not broken:
                    try:
                        tx.con.run("ROLLBACK")
                    except Exception:
                        broken = True
                if tx.lost:
                    raise self._lost_answer(tx) from exc
                raise
            try:
                tx.con.run("COMMIT")
            except BaseException as exc:
                if not lost(exc):
                    raise
                broken = True
                if tx.wrote:
                    tx.lost = True
                    raise self._lost_answer(tx) from exc
                # nothing was written: nothing is lost with the connection, and the request has its answer
        except (InterfaceError, OSError):
            broken = True
            raise
        finally:
            self._release(tx.con, broken, tx._scope)

    @staticmethod
    def _lost_answer(tx):
        """What the request says when its connection was lost and the statement could not be run again."""
        from .. import errors
        return errors.write_not_known() if tx.wrote else errors.connection_lost()

    def close(self):
        while True:
            try:
                self._idle.get_nowait().close()
            except queue.Empty:
                break
            except Exception:
                pass
        self._made = 0
