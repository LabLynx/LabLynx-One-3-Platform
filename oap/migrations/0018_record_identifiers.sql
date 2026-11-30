-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- 0018: record identifiers. Three generic capabilities an application builds on: a unique record identifier that is
-- never given twice, numbered sequences handed out atomically, and a change to an identifier that needs a reason.
-- Nothing here is switched on by this migration: the site setting 'identifier_scope' (oap.site_config) is off until a
-- site administrator chooses 'team' or 'site', and a team gives identifiers only once a team administrator stores a
-- rule for it.
--
-- oap.identifier_rules     one rule per team: how a new record's identifier is put together (an ordered list of parts:
--                          text, the year, the identifier number of a record linked at creation, the sequence) and the
--                          suffix a record created under another one takes. Who stored it and when is kept beside it,
--                          and every change is in the audit log as identifier.rule.
-- oap.sequences            named counters. A value is taken with one INSERT ... ON CONFLICT DO UPDATE ... RETURNING, so
--                          two transactions never take the same value: the second waits for the first's row lock.
-- oap.record_identifiers   every identifier ever given, held by its record or retired. A value is unique whatever its
--                          case. A retired value stays here for good and is never given again, also after its record
--                          is purged, which is why rid carries no foreign key. One held value per record at most.
CREATE TABLE oap.identifier_rules (
    team_id   integer     PRIMARY KEY REFERENCES oap.teams(id),
    rule      jsonb       NOT NULL,
    made_by   integer     REFERENCES oap.users(id),
    made_at   timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT identifier_rules_object_ck CHECK (jsonb_typeof(rule) = 'object')
);

CREATE TABLE oap.sequences (
    name        text        PRIMARY KEY,
    value       bigint      NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT sequences_value_ck CHECK (value >= 0)
);

CREATE TABLE oap.record_identifiers (
    value       text        PRIMARY KEY,
    rid         bigint      NOT NULL,
    team_id     integer     NOT NULL,
    number      bigint,
    state       text        NOT NULL DEFAULT 'held',
    given_at    timestamptz NOT NULL DEFAULT clock_timestamp(),
    given_by    integer,
    retired_at  timestamptz,
    CONSTRAINT record_identifiers_state_ck CHECK (state IN ('held', 'retired')),
    CONSTRAINT record_identifiers_retired_ck CHECK ((state = 'retired') = (retired_at IS NOT NULL)),
    CONSTRAINT record_identifiers_value_ck CHECK (length(value) BETWEEN 1 AND 120 AND value = btrim(value))
);
CREATE UNIQUE INDEX record_identifiers_value_ux ON oap.record_identifiers (lower(value));
CREATE UNIQUE INDEX record_identifiers_held_ux ON oap.record_identifiers (rid) WHERE state = 'held';
