-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- 0017: units. A unit is a service an application asks LabLynx OAP Host to start and stop, one per team
-- or per group of teams a site administrator approved sharing one. These rows are only a request: the Host reads them on
-- the wanted record it already reads, checks each against the package it sealed itself, and does the work.
--
-- oap.unit_ceilings  the most units of one kind an application may have, as an administrator approved it. approved_by and
--                    approved_at are the approval on record that an installation marked validated asks for.
-- oap.units          one row per unit an application asked for: its kind, its teams, whether it should be running or
--                    is removed, and what the Host last reported of it. keys_sealed holds the unit's own API keys,
--                    one per team, encrypted, only until the Host reports it has them, as oap.wanted.app_key_sealed does.
-- oap.unit_sharing   a site administrator's approval that one unit serves more than one team: exactly those teams.
-- oap.key_limits     gains unit: a key of role unit is one unit's, bound to one of its teams (api_keys.team_id).
-- oap.host_reports   gains unit: a report about a unit names it, so it never stands for the application's last report.
CREATE TABLE oap.unit_ceilings (
    app          text        NOT NULL,
    kind         text        NOT NULL,
    ceiling      integer     NOT NULL,
    made_by      integer     NOT NULL REFERENCES oap.users(id),
    made_at      timestamptz NOT NULL DEFAULT now(),
    approved_by  integer     REFERENCES oap.users(id),
    approved_at  timestamptz,
    PRIMARY KEY (app, kind),
    CONSTRAINT unit_ceilings_ceiling_ck CHECK (ceiling >= 0),
    CONSTRAINT unit_ceilings_approval_ck CHECK ((approved_by IS NULL) = (approved_at IS NULL))
);

CREATE TABLE oap.units (
    app               text        NOT NULL,
    name              text        NOT NULL,
    kind              text        NOT NULL,
    teams             integer[]   NOT NULL,
    state             text        NOT NULL,
    requested_by      integer     REFERENCES oap.users(id),
    requested_at      timestamptz NOT NULL DEFAULT clock_timestamp(),
    keys_sealed       bytea,
    reported_state    text,
    reported_version  text,
    reported_address  text,
    reported_reason   text,
    reported_at       timestamptz,
    PRIMARY KEY (app, name),
    CONSTRAINT units_state_ck CHECK (state IN ('running', 'stopped', 'removed')),
    CONSTRAINT units_teams_ck CHECK (cardinality(teams) >= 1)
);

CREATE TABLE oap.unit_sharing (
    app          text        NOT NULL,
    name         text        NOT NULL,
    teams        integer[]   NOT NULL,
    approved_by  integer     NOT NULL REFERENCES oap.users(id),
    approved_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (app, name)
);

ALTER TABLE oap.key_limits ADD COLUMN unit text;
ALTER TABLE oap.key_limits DROP CONSTRAINT key_limits_role_ck;
ALTER TABLE oap.key_limits ADD CONSTRAINT key_limits_role_ck CHECK (role IN ('host', 'application', 'unit'));
ALTER TABLE oap.key_limits DROP CONSTRAINT key_limits_app_ck;
ALTER TABLE oap.key_limits ADD CONSTRAINT key_limits_app_ck CHECK ((role = 'host') = (app IS NULL) AND (role = 'unit') = (unit IS NOT NULL));
ALTER TABLE oap.key_limits DROP CONSTRAINT key_limits_act_for_scope_ck;
ALTER TABLE oap.key_limits ADD CONSTRAINT key_limits_act_for_scope_ck
    CHECK (act_for_scope IS NULL OR (role = 'application' AND act_for_scope IN ('team', 'site')) OR (role = 'unit' AND act_for_scope = 'team'));
DROP INDEX oap.key_limits_app_uq;
CREATE UNIQUE INDEX key_limits_app_uq ON oap.key_limits (app) WHERE role = 'application';
CREATE INDEX key_limits_unit_ix ON oap.key_limits (app, unit) WHERE role = 'unit';

ALTER TABLE oap.host_reports ADD COLUMN unit text NOT NULL DEFAULT '';
