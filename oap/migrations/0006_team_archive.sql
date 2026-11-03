-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- 0006: a site administrator archives or restores a whole team in one action.
--
-- Archiving a team sets every record of it to archived (state 2), archives every membership in it
-- and hides the team. Restoring puts all three back exactly as they were, so the archive has to
-- remember what it changed: records that were already archived, or deleted, before the archive are
-- left alone and stay that way after the restore; a team that was already hidden stays hidden.
--
--   * occ.team_archives is one row per archive of a team: the team's visibility before it, who
--     archived it and when, and who restored it and when. At most one archive of a team is open
--     (not restored) at a time. Rows are kept after the restore: nothing here is ever deleted.
--   * occ.team_archive_records names each record the archive changed, with its state before.
--   * occ.team_archive_memberships names each membership the archive changed (each was active).
--
-- A record removed later by a purge takes its row here with it (ON DELETE CASCADE); a restore puts
-- back only what is still in the state the archive left it in.
CREATE TABLE occ.team_archives (
    id             integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    team_id        integer     NOT NULL REFERENCES occ.teams(id) ON DELETE CASCADE,
    prior_visible  boolean     NOT NULL,
    archived_at    timestamptz NOT NULL DEFAULT now(),
    archived_by    integer     NOT NULL REFERENCES occ.users(id),
    restored_at    timestamptz,
    restored_by    integer     REFERENCES occ.users(id),
    CONSTRAINT team_archives_restored_ck CHECK ((restored_at IS NULL) = (restored_by IS NULL))
);
CREATE UNIQUE INDEX team_archives_open_uq ON occ.team_archives (team_id) WHERE restored_at IS NULL;

CREATE TABLE occ.team_archive_records (
    archive_id   integer  NOT NULL REFERENCES occ.team_archives(id) ON DELETE CASCADE,
    rid          bigint   NOT NULL REFERENCES occ.records(rid) ON DELETE CASCADE,
    prior_state  smallint NOT NULL,
    PRIMARY KEY (archive_id, rid)
);
CREATE INDEX team_archive_records_rid_ix ON occ.team_archive_records (rid);

CREATE TABLE occ.team_archive_memberships (
    archive_id  integer NOT NULL REFERENCES occ.team_archives(id) ON DELETE CASCADE,
    user_id     integer NOT NULL REFERENCES occ.users(id) ON DELETE CASCADE,
    PRIMARY KEY (archive_id, user_id)
);
