-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- 0022: what the database needs under load (Platform 0.3.x).
--
-- (1) oap.audit_append_many(ps jsonb): the audit rows of one transaction, appended in one call, in the order of the array.
-- Each element is exactly what oap.audit_append takes, and each is appended by oap.audit_append itself, so the chain, the
-- lock (pg_advisory_xact_lock 7031001, held to the end of the transaction) and every stored value are what one call a row
-- gives. It exists because the chain's lock is held from the first append to COMMIT: the Platform appended a transaction's
-- rows one statement each, and every round trip in between was time the whole site's writes waited. Returns the id of the
-- last row appended, or NULL for an empty array.
CREATE OR REPLACE FUNCTION oap.audit_append_many(ps jsonb) RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE
    v_id bigint;
    v_p  jsonb;
BEGIN
    FOR v_p IN SELECT e.value FROM jsonb_array_elements(ps) WITH ORDINALITY AS e(value, n) ORDER BY e.n LOOP
        v_id := oap.audit_append(v_p);
    END LOOP;
    RETURN v_id;
END $$;

-- (2) Search's where-found (search/found.py) tests a word against twelve places of every live record of a team; none of
-- the tests could use an index, so every search read every record of the team, its main text and its extra fields turned
-- into text, and it was 60 % of the database's busy time in a load run at 150 people. One trigram
-- index over the record's own five searched columns together lets the statement first gather the records that can hold
-- the word. oap.record_find_text is the text that index holds: the title, the main text as stored, the extra fields as
-- their JSON text, the custom id and the unique id, joined by spaces. It is IMMUTABLE (it reads only its arguments), so
-- it can be indexed, and found.py calls it with the same five columns, so the index serves the call.
CREATE OR REPLACE FUNCTION oap.record_find_text(title text, body text, metadata jsonb, custom_id integer, elabid text)
    RETURNS text LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT coalesce(title, '') || ' ' || coalesce(body, '') || ' ' || coalesce(CAST(metadata AS text), '') || ' '
           || coalesce(CAST(custom_id AS text), '') || ' ' || coalesce(elabid, '')
$$;
CREATE INDEX IF NOT EXISTS records_find_trgm_ix ON oap.records
    USING gin (oap.record_find_text(title, body, metadata, custom_id, elabid) gin_trgm_ops);

-- (3) Indexes for reads that scanned a whole table under load. Each only adds an index; no table, column, constraint or
-- default changes. Plain CREATE INDEX inside the migration's transaction: migrate runs before the API starts, and each
-- table is locked for writes only while its index is built.
--
-- Sign-offs' "Raised by me" asks for the open requests a person raised (records/requests.search, requester_userid):
-- request_actions had an index by target and by record only, so every such read scanned every request ever made.
CREATE INDEX IF NOT EXISTS request_actions_requester_ix ON oap.request_actions (requester_id, state);
-- The job worker puts back jobs a stopped worker left running before each claim (worker/jobs.reap): finished jobs are
-- kept, so the scan for state = 'running' grew with every export ever made.
CREATE INDEX IF NOT EXISTS jobs_running_ix ON oap.jobs (locked_at) WHERE state = 'running';
-- Entry Numbering asks whether a number is already some older record's custom id (records/identifiers.taken), across
-- kinds and teams; no index started with custom_id. Few records carry one, so the index is small.
CREATE INDEX IF NOT EXISTS records_custom_id_ix ON oap.records (custom_id) WHERE custom_id IS NOT NULL;
