-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- 0021: rebuild every btree index over a char(n) column, once.
-- PostgreSQL 18.7 (2026-11-12, the CVE-2026-16240 fix) changed how a btree index over char(n) compares its values, and
-- its release notes ask for such indexes to be rebuilt: the fix protects only entries written after it. In the Platform's
-- schema there are three: idp_certs_uq (idp_certs.sha256, char(64)), record_access's primary key and
-- record_access_principal_ix. Their values are fixed-length hexadecimal and code strings with no trailing spaces, so no
-- wrong answer is expected; the rebuild makes that certain rather than expected.
--
-- Nothing in the schema changes: no table, column, index, constraint or default is added, altered or dropped. The indexes
-- are found by what they are (btree, in the oap schema, with a key column of type character), not by name, so the step is
-- right on a database made by any earlier migration and takes any later such index too. Running it again is harmless: a
-- rebuild gives the same index. REINDEX INDEX (not CONCURRENTLY) runs inside this migration's transaction and holds each
-- index's table locked while it is rebuilt; the three tables are small (a provider's certificates and record grants), and
-- migrate runs before the API starts.
DO $$
DECLARE
    ix regclass;
BEGIN
    FOR ix IN
        SELECT DISTINCT i.indexrelid::regclass
        FROM pg_index i
        JOIN pg_class c ON c.oid = i.indexrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_am am ON am.oid = c.relam
        JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY (i.indkey)
        WHERE n.nspname = 'oap' AND am.amname = 'btree' AND a.atttypid = 'bpchar'::regtype
        ORDER BY 1
    LOOP
        EXECUTE format('REINDEX INDEX %s', ix);
    END LOOP;
END
$$;
