-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- 0041: an audit entry held in R108's add-only store (#103 R115 (5)). A change of the installation write lock that moves
-- the time earlier, or to now, takes effect even when its audit entry can't be saved, and the entry is kept here until it
-- can be entered in R38's chain. payload is the entry as the chain takes it. The row can't change (0032's trigger), so a
-- held entry is known to be entered by the chain entry that names the row (detail held_refused_id), never by a mark on it.
-- This is LabLynx OAP's own database; it is not the frozen 2.x schema.
ALTER TABLE oap.refused_tries ADD COLUMN payload jsonb;
CREATE INDEX refused_tries_held_ix ON oap.refused_tries (id) WHERE payload IS NOT NULL;
