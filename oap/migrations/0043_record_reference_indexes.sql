-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- 0043: an index for every reference to a record that had none (work list D.3145). Removing a record makes the
-- database find every row that refers to it, through each foreign key on oap.records (rid): drafts and pins (whose own
-- indexes start with the person, not the record), a scheduled event's experiment and linked item, a procurement request,
-- and the record that replaces a corrected one. With no index each of those is a read of the whole table, once for every
-- record removed, so a team's purge took time in proportion to its records times those tables' rows: 2,000 records 1.6 s,
-- 5,000 9.1 s, 10,000 28 s, and a team of 20,000 to 26,000 records ran past the web server's two minutes and was answered
-- with an error, leaving the team and its people in place. Each statement only adds an index; no table, column,
-- constraint or default changes, and no row is read or written differently.
-- This is LabLynx OAP's own database; it is not the frozen 2.x schema.
CREATE INDEX IF NOT EXISTS drafts_rid_ix ON oap.drafts (rid);
CREATE INDEX IF NOT EXISTS pins_rid_ix ON oap.pins (rid);
CREATE INDEX IF NOT EXISTS events_experiment_rid_ix ON oap.events (experiment_rid) WHERE experiment_rid IS NOT NULL;
CREATE INDEX IF NOT EXISTS events_item_link_rid_ix ON oap.events (item_link_rid) WHERE item_link_rid IS NOT NULL;
CREATE INDEX IF NOT EXISTS procurement_requests_rid_ix ON oap.procurement_requests (rid);
CREATE INDEX IF NOT EXISTS corrections_replacement_rid_ix ON oap.corrections (replacement_rid) WHERE replacement_rid IS NOT NULL;
