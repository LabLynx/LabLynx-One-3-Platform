-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- 0025: an API key may have an end (security code review of 3.0.2, F-018's remainder; work list D.3161). A key a person
-- makes through the API now ends after the site's api_key_max_days (365 by default) unless they choose an earlier day,
-- and a key past its expires_at is refused like a revoked one (auth/apikeys.py). Keys that exist already, keys carried
-- from 2.x, the Host's key, application and unit keys and keys made on the command line keep an empty expires_at and so
-- keep working as before.
ALTER TABLE oap.api_keys ADD COLUMN expires_at timestamptz;
