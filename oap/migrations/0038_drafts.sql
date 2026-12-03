-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- 0038: unsaved work kept on the server (#103 R96 (2)). A draft belongs to one person and one record, so a person has at
-- most one draft of a record and nobody else's draft is ever read or written through it. It holds what the person was
-- typing as one JSON object; base_modified_at is the record's last change when the draft was started, so a later change
-- by someone else shows as a conflict and never overwrites either side. It is kept in the same database as the records,
-- and goes with the person or the record. Saving a draft makes no record version and no audit row of a record change.
CREATE TABLE oap.drafts (
    id                bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id           integer     NOT NULL REFERENCES oap.users (id) ON DELETE CASCADE,
    rid               bigint      NOT NULL REFERENCES oap.records (rid) ON DELETE CASCADE,
    base_modified_at  timestamptz,
    content           jsonb       NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT drafts_one_per_person_and_record UNIQUE (user_id, rid)
);
CREATE INDEX drafts_updated_ix ON oap.drafts (updated_at);
