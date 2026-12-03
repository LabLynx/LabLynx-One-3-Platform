-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- 0032: the store of refused tries (#103 R108). Every refused try to view, search, download, export or print records, and
-- every refused sign-in, is saved here, apart from R107's access entries and apart from oap.audit_events (a refused try
-- adds nothing to either, R108 (4)).
--
-- A row is one group inside one batch: who tried (a key or session number, or the source address when the credential is
-- unknown), the route, the kind of refusal, the minute, a count and the first and last times. The counts of one group in
-- different batches are added together when read. A row never holds a secret, a value that was presented, search words or
-- record contents, and it never shows whether a requested record exists (R108 (2)).
--
--   batch_id          one batch is saved in one transaction, before its refusal is sent
--   who_kind          'key', 'session', 'source' (credential unknown) or 'overflow'
--   who_ref           the credential's number, or the source address; NULL in the overflow group
--   overflow          the one counted group for tries past the cap of new groups per minute
--
-- ADD-ONLY: the platform's account can insert and read, and nothing else. Changing or removing a row is refused by trigger
-- for every account except the role oap_refused_remover, the protected account whose tested job (oap refused-remove)
-- removes batches after the time the client chose (R108 (5)). No time is chosen by default, so nothing is ever removed.
CREATE TABLE oap.refused_tries (
    id          bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    batch_id    bigint      NOT NULL,
    minute      timestamptz NOT NULL,
    who_kind    text        NOT NULL,
    who_ref     text,
    route       text        NOT NULL,
    kind        text        NOT NULL,
    team_id     integer,
    n           integer     NOT NULL DEFAULT 1,
    first_at    timestamptz NOT NULL,
    last_at     timestamptz NOT NULL,
    overflow    boolean     NOT NULL DEFAULT false,
    saved_at    timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT refused_tries_who_ck CHECK (who_kind IN ('key', 'session', 'source', 'overflow')),
    CONSTRAINT refused_tries_n_ck CHECK (n >= 1),
    CONSTRAINT refused_tries_overflow_ck CHECK (overflow = (who_kind = 'overflow'))
);
CREATE SEQUENCE oap.refused_batch_seq;
CREATE INDEX refused_tries_minute_ix ON oap.refused_tries (minute);

CREATE FUNCTION oap.refused_tries_keep() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_user = 'oap_refused_remover' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'oap.refused_tries is add-only (% refused)', TG_OP USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER refused_tries_keep BEFORE UPDATE OR DELETE ON oap.refused_tries
    FOR EACH ROW EXECUTE FUNCTION oap.refused_tries_keep();
CREATE TRIGGER refused_tries_no_truncate BEFORE TRUNCATE ON oap.refused_tries
    FOR EACH STATEMENT EXECUTE FUNCTION oap.refused_tries_keep();
