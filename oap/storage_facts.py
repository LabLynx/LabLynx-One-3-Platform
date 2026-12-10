# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R85 (X-42): the Platform answers its own storage facts, so nothing outside the Platform's own code opens its
database to prove them (R7). Read in a read-only transaction; it answers names, counts, lengths and yes/no only, never a
stored value, hash, token or secret, and writes nothing.

Each fact is one a Platform qualification step proved by reading the database through the protocol executor's stand-in
(work list D.3354); the queries are those steps' own, so the answer means what the steps checked."""

SCHEMA = "oap"


def may_ask(p):
    """A site administrator's own session, or a site-scope key whose person is a site administrator. Never acting (R65),
    never an application's key (a limited key, the Host's included), a job, or a key made under an access grant."""
    if not getattr(p, "is_sysadmin", False):
        return False
    if getattr(p, "acting", False) or getattr(p, "job", False) or getattr(p, "limit", None) is not None \
            or getattr(p, "grant", None) is not None:
        return False
    return getattr(p, "via", "apikey") == "session" or bool(getattr(p, "site_scope", False))


def _triggers(tx, table):
    return [r["tgname"] for r in tx.all(
        "SELECT t.tgname FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = :s AND c.relname = :t AND NOT t.tgisinternal ORDER BY 1", s=SCHEMA, t=table)]


def facts(tx, host_key=""):
    """(a) to (i) of R85; (j) is record_uuid()."""
    exists = bool(tx.val("SELECT count(*) FROM information_schema.schemata WHERE schema_name = :s", s=SCHEMA))
    tables = tx.val("SELECT count(*) FROM information_schema.tables WHERE table_schema = :s AND table_type = 'BASE TABLE'",
                    s=SCHEMA)
    pw = tx.all("SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = :s "
                "AND column_name ILIKE '%pass%' ORDER BY 1, 2", s=SCHEMA)
    ip = tx.all("SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = :s "
                "AND (data_type = 'inet' OR column_name = 'ip' OR column_name ILIKE '%ip_addr%') ORDER BY 1, 2", s=SCHEMA)
    sealed = tx.all("SELECT name, value IS NOT NULL AS plain FROM oap.site_config WHERE value_enc IS NOT NULL ORDER BY name")
    queued = tx.val("SELECT coalesce(max(n), 0) FROM (SELECT count(*) AS n FROM oap.jobs WHERE state = 'queued' "
                    "AND dedupe_key IS NOT NULL GROUP BY dedupe_key) q")
    ids = tx.val("SELECT count(*) FROM (SELECT user_id, idp_id FROM oap.user_identities GROUP BY user_id, idp_id "
                 "HAVING count(DISTINCT name_id) > 1) q")
    if host_key:
        stored = bool(tx.val("SELECT count(*) FROM oap.api_keys WHERE strpos(hash::text, :v) > 0", v=host_key))
    else:
        stored = None
    s = tx.one("SELECT user_id, app, octet_length(token_hash) AS token_hash_bytes, session_hash IS NOT NULL AS has_session, "
               "api_key_id IS NOT NULL AS has_key, teams, opened_at <= last_used_at AS opened_before_last_use "
               "FROM oap.application_sessions ORDER BY id DESC LIMIT 1")
    return {
        "schema": {"name": SCHEMA, "exists": exists, "base_tables": int(tables or 0)},
        "password_columns": ["%s.%s" % (r["table_name"], r["column_name"]) for r in pw],
        "ip_columns": ["%s.%s" % (r["table_name"], r["column_name"]) for r in ip],
        "sealed_settings": [{"name": r["name"], "plain_value_stored": bool(r["plain"]), "sealed": True} for r in sealed],
        "triggers": {"audit_events": _triggers(tx, "audit_events"), "audit_checkpoints": _triggers(tx, "audit_checkpoints")},
        "queued_per_dedupe_key": int(queued or 0),
        "identifiers_per_provider": int(ids or 0),
        "host_key_stored": stored,
        "latest_application_session": None if not s else {
            "user_id": s["user_id"], "app": s["app"], "token_hash_bytes": s["token_hash_bytes"],
            "has_session": bool(s["has_session"]), "has_key": bool(s["has_key"]), "teams": list(s["teams"] or []),
            "opened_before_last_use": bool(s["opened_before_last_use"])},
    }


def record_uuid(tx, experiment):
    """(j): an experiment's UUID and the UUID's version number; None when there is no such experiment."""
    r = tx.one("SELECT uuid::text AS uuid FROM oap.records WHERE kind_id = 1 AND id = :i", i=int(experiment))
    if not r or not r["uuid"]:
        return None
    return {"experiment": int(experiment), "uuid": r["uuid"], "version": int(r["uuid"][14], 16)}
