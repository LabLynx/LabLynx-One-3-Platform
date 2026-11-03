-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- Lists come straight from an index, in the orders people use.
--
-- A list sorts with empty values last, then by id, both in one direction. No index held that order, so a list sorted
-- the whole of what it could see to answer one page: seconds on a million records against the 300 ms target. Every
-- account carried from 2.x has its team, by last change, saved as its list; date is the order a list has otherwise.
-- One index cannot serve both directions, because reading it backward would put empty values first, so date has two.
-- Two older indexes are covered by these and go: records_date_ix, and records_list_ix, which had empty values first.
CREATE INDEX records_date_id_desc_ix ON oap.records (kind_id, date DESC NULLS LAST, id DESC);
CREATE INDEX records_date_id_asc_ix ON oap.records (kind_id, date ASC NULLS LAST, id ASC);
CREATE INDEX records_changed_ix ON oap.records (kind_id, modified_at DESC NULLS LAST, id DESC);
CREATE INDEX records_team_changed_ix ON oap.records (kind_id, team_id, modified_at DESC NULLS LAST, id DESC);

DROP INDEX oap.records_date_ix;
DROP INDEX oap.records_list_ix;
