-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- 1.0.1-test only: what a later version's data change looks like (never shipped)
CREATE TABLE oap.update_test_marker (id serial PRIMARY KEY, note text NOT NULL);
INSERT INTO oap.update_test_marker (note) VALUES ('added by 1.0.1-test');
ALTER TABLE oap.teams ADD COLUMN update_test_col text;
UPDATE oap.teams SET update_test_col = 'set by 1.0.1-test';
INSERT INTO oap.site_config (name, value) VALUES ('update_test', '1.0.1-test');
