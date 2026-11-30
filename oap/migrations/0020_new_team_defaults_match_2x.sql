-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
-- oap-vocabulary: elab-facing - these team settings keep 2.x's column names, which the Compatibility API reads and writes as they are
--
-- 0020: a NEW team lets its members do what a new 2.x team lets them do.
-- On 2.x every users_canwrite_* team setting starts on. Schema v1 started five of them off: members could not make
-- resource templates, nor edit the categories and statuses of experiments and resources, until a team admin allowed it.
-- Only the defaults change. A team that exists already keeps exactly the settings it has, and a team migrated from 2.x
-- brings its own values, as before.
ALTER TABLE oap.teams
    ALTER COLUMN users_canwrite_experiments_categories SET DEFAULT true,
    ALTER COLUMN users_canwrite_experiments_status     SET DEFAULT true,
    ALTER COLUMN users_canwrite_resources_categories   SET DEFAULT true,
    ALTER COLUMN users_canwrite_resources_status       SET DEFAULT true,
    ALTER COLUMN users_canwrite_resources_templates    SET DEFAULT true;
