-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- 0007: the platform's schema is named oap (the terminology pass, Charter 7.6).
--
-- A rename of the schema is a change to the catalog only: every table, sequence, index, constraint,
-- trigger, column default and function keeps its object id and its contents, and anything that
-- refers to them by object id (foreign keys, defaults such as nextval('...'::regclass), triggers,
-- a function's argument types) follows the rename by itself. No row of any table changes.
--
-- What does NOT follow it is text. A PL/pgSQL function body is stored as written, so the three
-- functions whose bodies name the old schema are written again below, identical to their last
-- version (0001 for audit_refuse_change, 0002 for audit_chain and audit_append) except that they
-- name oap. audit_canonical's body names no schema and is left as it is, so the audit chain's hash
-- of every row, old and new, is unchanged. The audit origin value 'occ' (the column default, the
-- check constraint and audit_append's default) is a stored value inside the hashed rows, not the
-- schema's name, and is deliberately left as it is.
--
-- record_kinds.id_sequence holds the text 'occ.record_id_...'; it is a stored value that no code
-- reads (numbering uses the columns' own defaults and the sequences by object id), and this
-- migration changes no row, so it is left as it is.
--
-- The runner records this migration in oap.schema_migrations: it looks for its bookkeeping under
-- oap first and occ second, both before and after this file runs (oap/oap/db/migrate.py).

ALTER SCHEMA occ RENAME TO oap;
SET search_path = oap, public;

CREATE OR REPLACE FUNCTION oap.audit_refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'oap.audit_events is append-only (% refused)', TG_OP USING ERRCODE = 'insufficient_privilege';
END $$;

CREATE OR REPLACE FUNCTION oap.audit_chain() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    v_prev bytea;
    v_last bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(7031001);
    SELECT id, hash INTO v_last, v_prev FROM oap.audit_events ORDER BY id DESC LIMIT 1;
    IF v_last IS NOT NULL AND NEW.id <= v_last THEN
        -- the id was drawn before this writer held the lock and another row overtook it
        NEW.id := nextval(pg_get_serial_sequence('oap.audit_events', 'id'));
    END IF;
    NEW.at := clock_timestamp();
    NEW.prev_hash := coalesce(v_prev, '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea);
    NEW.hash := sha256(NEW.prev_hash || convert_to(oap.audit_canonical(NEW), 'UTF8'));
    RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION oap.audit_append(p jsonb) RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE
    v_id bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(7031001);
    INSERT INTO oap.audit_events (actor_kind, actor_user_id, api_key_id, team_id, category, kind_id,
            record_id, rid, target, old_value, new_value, detail, request_id, origin, orig_at, prev_hash, hash)
    VALUES (p->>'actor_kind', (p->>'actor_user_id')::int, (p->>'api_key_id')::int, (p->>'team_id')::int,
            p->>'category', (p->>'kind_id')::smallint, (p->>'record_id')::int, (p->>'rid')::bigint,
            p->>'target', p->>'old_value', p->>'new_value', p->'detail', (p->>'request_id')::uuid,
            coalesce(p->>'origin', 'occ'), (p->>'orig_at')::timestamptz,
            '\x'::bytea, '\x'::bytea)                    -- placeholders; audit_events_chain sets both
    RETURNING id INTO v_id;
    RETURN v_id;
END $$;
