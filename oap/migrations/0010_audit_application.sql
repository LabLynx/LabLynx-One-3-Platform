-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- The audit log names the application.
--
-- oap.audit_events gains one column, application: the application a limited key belongs to, set by the
-- platform from the credential and never from a request. It stays empty for a session, a person's own key,
-- a Host key and system, sync and migration rows.
--
-- The column joins the hashed row without disturbing the chain. A row with an application uses canonical
-- form "v": 2, which is form 1 with that column added. A row without one keeps form 1 exactly, byte for
-- byte, so every row already in the chain verifies unchanged and no stored hash is touched. Because the
-- form follows the stored value, clearing an application or forging one onto an empty row changes the
-- text the verifier recomputes, and the row is reported.
--
-- audit_chain is not replaced: it calls audit_canonical on the new row, and NEW carries the column.
ALTER TABLE oap.audit_events ADD COLUMN application text;

CREATE OR REPLACE FUNCTION oap.audit_canonical(r oap.audit_events) RETURNS text LANGUAGE sql STABLE AS $$
    SELECT CASE WHEN r.application IS NULL THEN f.row_form::text
                ELSE (f.row_form || jsonb_build_object('v', 2, 'application', r.application))::text END
      FROM (SELECT jsonb_build_object(
        'v',             1,
        'id',            r.id,
        'at',            to_char(r.at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
        'actor_kind',    r.actor_kind,
        'actor_user_id', r.actor_user_id,
        'api_key_id',    r.api_key_id,
        'team_id',       r.team_id,
        'category',      r.category,
        'kind_id',       r.kind_id,
        'record_id',     r.record_id,
        'rid',           r.rid,
        'target',        r.target,
        'old_value',     r.old_value,
        'new_value',     r.new_value,
        'detail',        r.detail,
        'request_id',    r.request_id::text,
        'origin',        r.origin,
        'orig_at',       to_char(r.orig_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
      ) AS row_form) f
$$;

CREATE OR REPLACE FUNCTION oap.audit_append(p jsonb) RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE
    v_id bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(7031001);
    INSERT INTO oap.audit_events (actor_kind, actor_user_id, api_key_id, team_id, category, kind_id,
            record_id, rid, target, old_value, new_value, detail, request_id, origin, orig_at, application,
            prev_hash, hash)
    VALUES (p->>'actor_kind', (p->>'actor_user_id')::int, (p->>'api_key_id')::int, (p->>'team_id')::int,
            p->>'category', (p->>'kind_id')::smallint, (p->>'record_id')::int, (p->>'rid')::bigint,
            p->>'target', p->>'old_value', p->>'new_value', p->'detail', (p->>'request_id')::uuid,
            coalesce(p->>'origin', 'occ'), (p->>'orig_at')::timestamptz, p->>'application',
            '\x'::bytea, '\x'::bytea)                    -- placeholders; audit_events_chain sets both
    RETURNING id INTO v_id;
    RETURN v_id;
END $$;
