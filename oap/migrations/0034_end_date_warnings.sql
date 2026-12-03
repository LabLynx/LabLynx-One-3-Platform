-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- 0034: the warnings before an account's end date (#103 R113 (4)). The site administrators and the person are warned 30
-- days and 7 days before an end date. A warning is made from the stored dates by the first request that arrives on or after
-- its day, so no job has to run. Each warning is given once: a row is one warning for one account's one end date at one
-- distance, and the pair cannot be made twice. The person's notice is shown at their next sign-in (notice_shown_at is set
-- when it is). A changed end date is a new end date, so it has its own warnings.
CREATE TABLE oap.end_date_warnings (
    id               bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id          integer     NOT NULL REFERENCES oap.users (id) ON DELETE CASCADE,
    valid_until      date        NOT NULL,
    days             integer     NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    notice_shown_at  timestamptz,
    CONSTRAINT end_date_warnings_days_ck CHECK (days IN (30, 7)),
    CONSTRAINT end_date_warnings_once UNIQUE (user_id, valid_until, days)
);
CREATE INDEX end_date_warnings_unshown_ix ON oap.end_date_warnings (user_id) WHERE notice_shown_at IS NULL;
