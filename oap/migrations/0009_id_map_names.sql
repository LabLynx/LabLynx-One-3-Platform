-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- 0009: the replication tool's id_map names its columns for the platform (the terminology pass,
-- Charter 7.6).
--
-- A column rename is a change to the catalog only: no row of the table is read or written, however
-- many it holds, and the table's privileges, its primary key, its foreign key and the index behind
-- the unique constraint all stay. The text of no function or view names these columns, so nothing
-- has to be written again. Only the name of a NOT NULL constraint does not follow its column, and
-- PostgreSQL 18 names those; an older server has none, so they are renamed only where they exist.
--
-- The table is locked for the moment the rename takes. If anything else holds the table, this stops
-- after 30 seconds and changes nothing, rather than queueing every later reader behind it; the
-- service's next start tries again.

SET LOCAL lock_timeout = '30s';

ALTER TABLE oap.id_map RENAME COLUMN occ_table TO oap_table;
ALTER TABLE oap.id_map RENAME COLUMN occ_id TO oap_id;
ALTER TABLE oap.id_map RENAME COLUMN occ_hash TO oap_hash;
ALTER TABLE oap.id_map RENAME CONSTRAINT id_map_occ_uq TO id_map_oap_uq;

DO $$
DECLARE
    pair text[];
BEGIN
    FOREACH pair SLICE 1 IN ARRAY ARRAY[['id_map_occ_table_not_null', 'id_map_oap_table_not_null'],
                                        ['id_map_occ_id_not_null', 'id_map_oap_id_not_null']] LOOP
        IF EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'oap.id_map'::regclass AND conname = pair[1]) THEN
            EXECUTE format('ALTER TABLE oap.id_map RENAME CONSTRAINT %I TO %I', pair[1], pair[2]);
        END IF;
    END LOOP;
END $$;
