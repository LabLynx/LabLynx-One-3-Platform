-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- 0005: single sign-on refuses an assertion it has already accepted.
--
-- A SAML assertion is a bearer token for a few minutes: whoever holds it could present it again.
-- The OCC keeps the SHA-256 of each accepted assertion (its issuer and ID) until the assertion
-- itself expires, in the database rather than in one process's memory, so a replay is refused
-- whichever server worker receives it. Rows past expires_at are deleted on the next sign-in.
CREATE TABLE occ.saml_replay (
    id_hash     bytea       PRIMARY KEY,
    expires_at  timestamptz NOT NULL,
    CONSTRAINT saml_replay_hash_len_ck CHECK (octet_length(id_hash) = 32)
);
CREATE INDEX saml_replay_expiry_ix ON occ.saml_replay (expires_at);
