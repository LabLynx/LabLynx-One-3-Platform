-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- A checkpoint is what the audit chain is compared with, so it can be added and never changed, as the chain's own rows.
CREATE OR REPLACE FUNCTION oap.audit_refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'oap.% is append-only (% refused)', TG_TABLE_NAME, TG_OP USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER audit_checkpoints_no_update BEFORE UPDATE OR DELETE ON oap.audit_checkpoints
    FOR EACH ROW EXECUTE FUNCTION oap.audit_refuse_change();
CREATE TRIGGER audit_checkpoints_no_truncate BEFORE TRUNCATE ON oap.audit_checkpoints
    FOR EACH STATEMENT EXECUTE FUNCTION oap.audit_refuse_change();
