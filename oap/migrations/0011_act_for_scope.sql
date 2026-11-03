-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- An application's key may act for a named person.
--
-- oap.key_limits gains act_for_scope: team, site, or empty. A site administrator sets it when making the key, and it
-- says whom the key may name. Every key that exists today stays empty, so it can name nobody. The column changes no
-- audit row: a row written for a named person already holds the person, the key, the application and the team.
ALTER TABLE oap.key_limits ADD COLUMN act_for_scope text;

ALTER TABLE oap.key_limits ADD CONSTRAINT key_limits_act_for_scope_ck
    CHECK (act_for_scope IS NULL OR (role = 'application' AND act_for_scope IN ('team', 'site')));
