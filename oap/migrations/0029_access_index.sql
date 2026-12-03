-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- 0029: the index of record access (#103 R107 (2), (10)). Every view, search, download, export, report and printable
-- copy of records is an entry in the audit chain (oap.audit_events), saved before any record data leaves the server, and
-- the entry names every record it disclosed (detail.records). The entries are the proof. This table is only an index
-- built from them, so 'who saw this record' finds every access without reading the whole log: one row per record per
-- entry. It holds no person, time, search words or record contents; those are read from the entry it points to. It can
-- be rebuilt from the entries and is checked against them (oap access-index --check | --rebuild, audit/access.py).
--
-- copy_ref names a saved copy made by an application's server (a report, a record document, a printable copy, a cached
-- figure or form), as '<application> <copy number>', for the entries made through POST /api/v2/oap/access-records.
-- Each later call for the same copy checks again every record that earlier calls named, so the earlier calls are found
-- by it (R107 (10)).
--
-- (Numbered 0029: 0028 is the installation write lock, #103 R115, built beside this.)
CREATE TABLE oap.access_index (
    event_id    bigint   NOT NULL,     -- oap.audit_events.id; no foreign key, so a long list adds no per-row lookup
    kind_id     smallint NOT NULL,
    record_id   integer  NOT NULL,
    copy_ref    text,
    PRIMARY KEY (kind_id, record_id, event_id)
);
CREATE INDEX access_index_event_ix ON oap.access_index (event_id);
CREATE INDEX access_index_copy_ix ON oap.access_index (copy_ref) WHERE copy_ref IS NOT NULL;
