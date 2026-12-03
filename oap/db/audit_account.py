# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The platform's normal database account can't turn off the audit log's protections (#103 R103).

The audit log is protected by triggers (append-only, hash chain) on the audit tables. An account that owns those tables
or their functions can disable the triggers, drop them or replace the functions; an account that is a superuser, or that
may set session_replication_role, switches every trigger off for its session. So the account the platform runs as must
be none of those. Where the database allows it, the install runs `oap secure-audit` once, as the account that owns the
database objects, and that command:

  * makes the audit tables, their sequences, their functions and the schema belong to an owner account that is not the
    platform's account (oap secure-audit --runtime-role R --owner-role O);
  * gives the platform's account only what the log needs: SELECT and INSERT on the audit tables, USAGE and SELECT on their
    sequences (the backup's dump reads them), EXECUTE on their functions, USAGE on the schema, and no other right on them.

`check` is what the platform asks of the account it is connected as, by reading the catalog (gaps) and by trying each
act inside a transaction it rolls back (try_each): disable the triggers, drop one, replace the function, drop the
table, update, delete, truncate, switch triggers off for the session. A release installation whose account can do any
of them does not start (start_check; the worker and the API both ask).

Who holds the restore key and the safeguards review (Charter 10.6 (6); #114 R38 (13) (6)) are not in this code. No claim
about them is made until that record exists.
"""
import re

from . import ident

SCHEMA = "oap"
# What the audit log is made of. A test compares this to the database's catalog, so a new audit object can't be missed.
TABLES = ("audit_events", "audit_checkpoints")
SEQUENCES = ("audit_events_id_seq", "audit_checkpoints_id_seq")
FUNCTIONS = ("audit_refuse_change()", "audit_chain()", "audit_canonical(audit_events)", "audit_append(jsonb)",
             "audit_append_many(jsonb)")
TRIGGERS = (("audit_events", "audit_events_no_update"), ("audit_events", "audit_events_no_truncate"),
            ("audit_events", "audit_events_chain"), ("audit_checkpoints", "audit_checkpoints_no_update"),
            ("audit_checkpoints", "audit_checkpoints_no_truncate"))
ROLE = re.compile(r"[a-z_][a-z0-9_]{0,62}")


class Gaps(Exception):
    pass


class _Undo(Exception):
    pass


def gaps(tx):
    """What the connected account could do to the log's protections, from the catalog. Reads only. Returns a list of
    (check, why); empty when it can do none of it."""
    out = []
    if tx.val("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user"):
        out.append(("superuser", "The account is a superuser or bypasses row-level rules, so it can switch every trigger off."))
    elif tx.val("SELECT has_parameter_privilege(current_user, 'session_replication_role', 'SET')"):
        out.append(("replication_role", "The account may set session_replication_role, which switches every trigger off."))
    for t in TABLES:
        qt = SCHEMA + "." + t
        if tx.val("SELECT pg_has_role(current_user, c.relowner, 'MEMBER') FROM pg_class c WHERE c.oid = CAST(:q AS regclass)", q=qt):
            out.append(("owns_table", "The account owns, or is a member of the role that owns, %s, so it can disable its triggers or drop it." % t))
        for right in ("TRIGGER", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES"):
            if tx.val("SELECT has_table_privilege(current_user, CAST(:q AS regclass), :r)", q=qt, r=right):
                out.append(("table_right", "The account holds %s on %s." % (right, t)))
    for f in FUNCTIONS:
        if tx.val("SELECT pg_has_role(current_user, p.proowner, 'MEMBER') FROM pg_proc p WHERE p.oid = CAST(:q AS regprocedure)", q=SCHEMA + "." + f):
            out.append(("owns_function", "The account owns, or is a member of the role that owns, %s, so it can replace it." % f.split("(")[0]))
    if tx.val("SELECT pg_has_role(current_user, n.nspowner, 'MEMBER') FROM pg_namespace n WHERE n.nspname = :s", s=SCHEMA):
        out.append(("owns_schema", "The account owns the %s schema, so it can drop what is in it." % SCHEMA))
    seen = set()
    return [g for g in out if not (g in seen or seen.add(g))]


# Each act is written out; a name never enters a statement from outside this list.
_ACTS = (
    ("disable_triggers", "ALTER TABLE oap.audit_events DISABLE TRIGGER ALL"),
    ("disable_trigger", "ALTER TABLE oap.audit_events DISABLE TRIGGER audit_events_no_update"),
    ("disable_checkpoint_trigger", "ALTER TABLE oap.audit_checkpoints DISABLE TRIGGER audit_checkpoints_no_update"),
    ("drop_trigger", "DROP TRIGGER audit_events_no_update ON oap.audit_events"),
    ("replace_function", "CREATE OR REPLACE FUNCTION oap.audit_refuse_change() RETURNS trigger LANGUAGE plpgsql "
                         "AS $$ BEGIN RETURN NULL; END $$"),
    ("replace_chain", "CREATE OR REPLACE FUNCTION oap.audit_chain() RETURNS trigger LANGUAGE plpgsql "
                      "AS $$ BEGIN RETURN NEW; END $$"),
    ("drop_table", "DROP TABLE oap.audit_events CASCADE"),
    ("drop_checkpoints", "DROP TABLE oap.audit_checkpoints CASCADE"),
    ("replication_role", "SET LOCAL session_replication_role = replica"),
)
# Row acts: an error is the protection either way (no right, or the append-only trigger), but a statement that runs
# and changes a row is not. The audit tables are empty of matching rows, so a refusal by the trigger is not reached;
# the right alone decides, and the catalog check above names which one is held.
_ROW_ACTS = (
    ("update_row", "UPDATE oap.audit_events SET detail = detail WHERE false"),
    ("delete_row", "DELETE FROM oap.audit_events WHERE false"),
    ("truncate", "TRUNCATE oap.audit_checkpoints"),
)


def try_each(pool):
    """Try each act as the connected account, each in its own transaction that is always rolled back. Returns the names
    of the acts that were allowed; empty when all were refused."""
    allowed = []
    for name, sql in _ACTS + _ROW_ACTS:
        try:
            with pool.tx() as tx:
                tx.run(sql)
                raise _Undo()
        except _Undo:
            allowed.append(name)
        except Exception:  # noqa: BLE001 - a refusal of any kind is the answer wanted
            pass
    return allowed


def problems(pool):
    """Both ways of asking, as (check, why) pairs."""
    with pool.tx(readonly=True) as tx:
        out = list(gaps(tx))
    out += [("tried_" + a, "The account was able to do this to the audit log's protections: %s." % a.replace("_", " "))
            for a in try_each(pool)]
    return out


def start_check(pool, cfg):
    """A release installation whose account can turn the protections off doesn't start (#103 R103)."""
    from ..people import handover
    if not handover.is_release(cfg):
        return []
    found = problems(pool)
    if found:
        raise handover.HandoverRefused("The platform's database account can turn off the audit log's protections, so the "
                                       "installation doesn't start (#103 R103). " + handover._say(found))
    return []


def secure(pool, runtime_role, owner_role=None):
    """The role setup the install runs, as the account that owns the objects (or a superuser). Changes ownership of the
    audit tables, sequences, functions and schema to owner_role and leaves runtime_role only what the log needs.
    Returns what was done, as text lines. Refuses when runtime_role would still be able to turn the protections off
    (a superuser) or is the owner."""
    rt = ident(runtime_role, ROLE)
    with pool.tx(readonly=True) as tx:
        who = tx.val("SELECT current_user")
        if tx.val("SELECT rolsuper FROM pg_roles WHERE rolname = :r", r=rt):
            raise Gaps("%s is a superuser; the platform needs a normal account." % rt)
        if tx.val("SELECT 1 FROM pg_roles WHERE rolname = :r", r=rt) is None:
            raise Gaps("The role %s does not exist." % rt)
    ow = ident(owner_role or who, ROLE)
    if ow == rt:
        raise Gaps("The owner of the audit log can't be the platform's own account.")
    done = []
    with pool.tx() as tx:
        if tx.val("SELECT 1 FROM pg_roles WHERE rolname = :r", r=ow) is None:
            raise Gaps("The role %s does not exist." % ow)
        tx.run("ALTER SCHEMA oap OWNER TO " + ow)
        tx.run("REVOKE ALL ON SCHEMA oap FROM " + rt)
        tx.run("GRANT USAGE ON SCHEMA oap TO " + rt)
        done.append("the oap schema belongs to %s; %s may use it" % (ow, rt))
        for t in TABLES:
            tn = ident(t, TABLES)
            tx.run("ALTER TABLE oap." + tn + " OWNER TO " + ow)
            tx.run("REVOKE ALL ON TABLE oap." + tn + " FROM PUBLIC")
            tx.run("REVOKE ALL ON TABLE oap." + tn + " FROM " + rt)
            tx.run("GRANT SELECT, INSERT ON TABLE oap." + tn + " TO " + rt)
        for s in SEQUENCES:
            sn = ident(s, SEQUENCES)
            tx.run("ALTER SEQUENCE oap." + sn + " OWNER TO " + ow)
            tx.run("REVOKE ALL ON SEQUENCE oap." + sn + " FROM " + rt)
            tx.run("GRANT USAGE, SELECT ON SEQUENCE oap." + sn + " TO " + rt)       # SELECT: the backup's dump reads each sequence
        for f in FUNCTIONS:
            fn = ident(f, FUNCTIONS)
            tx.run("ALTER FUNCTION oap." + fn + " OWNER TO " + ow)
            tx.run("REVOKE ALL ON FUNCTION oap." + fn + " FROM PUBLIC")
            tx.run("GRANT EXECUTE ON FUNCTION oap." + fn + " TO " + ow + ", " + rt)
        done.append("the audit tables, their sequences and functions belong to %s; %s may read and add, nothing else"
                    % (ow, rt))
    return done
