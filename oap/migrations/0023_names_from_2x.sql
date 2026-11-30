-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- 0023: what a migration from 2.x carried takes the Platform's own names (#130 v2; John Jones, 2026-11-26).
--
-- The Platform names no other product. Until now it kept 2.x's own names for five things it carries from 2.x; from
-- now on a migration converts them on the way in (oap/sync/source_map.py), and this brings what is already stored to
-- the same names:
--   records' display settings  metadata key 2.x used    ->  metadata.lablynx   (each record changed is audited below)
--   id_map.system              2.x's name               ->  '2x'
--   sync_settings.source_label 2.x's name and release   ->  '2x-<release>', and the default '2x-5.6.12'
--   carried branding files     <2.x's name>_branding_N  ->  branding_2x_N, in site_assets and in id_map
--   audit origin of carried history: new rows say '2x-import'.
-- Rows already in the audit log are NOT changed: the log is append-only and hash-chained, so its stored values stay
-- as they were written, and the check on origin is widened to "the Platform's own (the column's default), or an
-- import" so both old and new rows hold.
--
-- 0001 was restated at the same time to create these names on a new database (migrate.py, REWORDED); on a database
-- that ran the old 0001 this file leaves the same schema a new database has.
--
-- 2.x's own name is needed once, to find what to rename. It is written below as its bytes, so the Platform's tree
-- holds no other product's name.
DO $$
DECLARE
    v_old  text := convert_from(decode('656c6162667477', 'hex'), 'UTF8');
    v_rec  record;
    v_new  jsonb;
BEGIN
    -- records: the display settings move to the Platform's own key, and each record changed is audited. LabLynx
    -- already keeps its own additions under that key (extra_field_tables), so the two objects are merged, LabLynx's
    -- own winning on a name both hold (oap/sync/source_map.py, to_platform_metadata, does the same on the way in).
    FOR v_rec IN SELECT rid, kind_id, id, team_id, metadata FROM oap.records WHERE metadata ? v_old ORDER BY rid LOOP
        v_new := (v_rec.metadata - v_old) || jsonb_build_object('lablynx',
            CASE WHEN jsonb_typeof(v_rec.metadata -> v_old) = 'object' AND jsonb_typeof(v_rec.metadata -> 'lablynx') = 'object'
                     THEN (v_rec.metadata -> v_old) || (v_rec.metadata -> 'lablynx')
                 WHEN jsonb_typeof(v_rec.metadata -> 'lablynx') = 'object' THEN v_rec.metadata -> 'lablynx'
                 ELSE v_rec.metadata -> v_old END);
        UPDATE oap.records SET metadata = v_new WHERE rid = v_rec.rid;
        PERFORM oap.audit_append(jsonb_build_object(
            'actor_kind', 'migration', 'category', 'record.update', 'kind_id', v_rec.kind_id,
            'record_id', v_rec.id, 'rid', v_rec.rid, 'team_id', v_rec.team_id, 'target', 'metadata',
            'old_value', v_rec.metadata::text,
            'new_value', v_new::text,
            'detail', jsonb_build_object('migration', '0023_names_from_2x',
                                         'why', 'display settings moved to the Platform''s own key (#130 v2)')));
    END LOOP;

    -- the replication's bookkeeping
    UPDATE oap.id_map SET oap_id = 'branding_2x_' || substr(oap_id, length(v_old || '_branding_') + 1)
     WHERE system = v_old AND oap_table = 'site_assets' AND oap_id LIKE v_old || '\_branding\_%';
    UPDATE oap.id_map SET system = '2x' WHERE system = v_old;
    UPDATE oap.site_assets SET name = 'branding_2x_' || substr(name, length(v_old || '_branding_') + 1)
     WHERE name LIKE v_old || '\_branding\_%';
    UPDATE oap.sync_settings SET source_label = '2x' || substr(source_label, length(v_old) + 1)
     WHERE source_label LIKE v_old || '-%';
END $$;

ALTER TABLE oap.sync_settings ALTER COLUMN source_label SET DEFAULT '2x-5.6.12';

ALTER TABLE oap.audit_events DROP CONSTRAINT audit_origin_ck;
-- the Platform's own origin is the column's default, read from the catalog rather than written out again here
DO $$
BEGIN
    EXECUTE format('ALTER TABLE oap.audit_events ADD CONSTRAINT audit_origin_ck CHECK (origin = %s OR origin LIKE %L)',
                   (SELECT pg_get_expr(d.adbin, d.adrelid) FROM pg_attrdef d
                      JOIN pg_attribute a ON a.attrelid = d.adrelid AND a.attnum = d.adnum
                     WHERE d.adrelid = 'oap.audit_events'::regclass AND a.attname = 'origin'),
                   '%-import');
END $$;

COMMENT ON COLUMN oap.records.metadata IS 'Extra fields and their groups: {"extra_fields": {name: {type, value, ...}}, "lablynx": {...}}. JSONB because each team defines its own fields; indexed with GIN.';
