-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- 0039: correcting a record entered on the wrong patient, subject or sample (#103 R104). A correction is asked for,
-- then approved or refused by someone the lab has named; approving marks the record a wrong copy. Nothing is removed:
-- the record, its versions, its signatures and its audit rows stay exactly as they were, and the correction row itself
-- is never removed while the record exists (a record with a correction cannot be purged: no full removal in 1.0.0).
-- The records table is not changed (R112): a record is a wrong copy when it has an approved correction.
-- A wrong copy is closed to every read except for people the lab approved to review corrections (perms/engine.py).
CREATE TABLE oap.corrections (
    id               bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    rid              bigint      NOT NULL REFERENCES oap.records (rid),
    team_id          integer     NOT NULL REFERENCES oap.teams (id),
    status           text        NOT NULL DEFAULT 'requested' CHECK (status IN ('requested', 'approved', 'refused')),
    requested_by     integer     NOT NULL REFERENCES oap.users (id),
    requested_at     timestamptz NOT NULL DEFAULT now(),
    reason           text        NOT NULL,
    replacement_rid  bigint      REFERENCES oap.records (rid),
    decided_by       integer     REFERENCES oap.users (id),
    decided_at       timestamptz,
    decision_reason  text,
    CONSTRAINT corrections_decided_together CHECK ((status = 'requested') = (decided_by IS NULL AND decided_at IS NULL))
);
CREATE UNIQUE INDEX corrections_one_open_ix ON oap.corrections (rid) WHERE status = 'requested';
CREATE UNIQUE INDEX corrections_one_approved_ix ON oap.corrections (rid) WHERE status = 'approved';
CREATE INDEX corrections_team_ix ON oap.corrections (team_id, status);
