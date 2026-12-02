-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- 0026: one-use request numbers (#103 R37). A create that carries X-OAP-Request-Number saves, in the same transaction
-- as what it makes, the number, whose it is, a keyed fingerprint of the whole request and its result (the answer's
-- status and the numbers of what was made, never record contents). A repeat returns the first result and makes
-- nothing. Numbers are never removed or reused: they are backed up and restored with the records.
CREATE TABLE oap.request_numbers (
    owner        text        NOT NULL,     -- u:<user id>[/a:<application>], a:<application>, or k:<key id>
    number       uuid        NOT NULL,
    route        text        NOT NULL,
    team_id      bigint,
    fingerprint  bytea       NOT NULL,     -- HMAC-SHA256 under a key derived from the server's secret-sealing key
    key_id       text        NOT NULL,     -- which derived key made the fingerprint (a changed secret can't compare)
    result       jsonb,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (owner, number),
    CONSTRAINT request_numbers_fingerprint_ck CHECK (octet_length(fingerprint) = 32)
);

CREATE FUNCTION oap.request_numbers_keep() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.result IS NULL AND NEW.owner = OLD.owner AND NEW.number = OLD.number
       AND NEW.route = OLD.route AND NEW.fingerprint = OLD.fingerprint AND NEW.key_id = OLD.key_id
       AND NEW.team_id IS NOT DISTINCT FROM OLD.team_id THEN
        RETURN NEW;                            -- the result is written once, in the transaction that made the item
    END IF;
    RAISE EXCEPTION 'oap.request_numbers is kept: a number is never removed, reused or changed';
END $$;

CREATE TRIGGER request_numbers_keep BEFORE UPDATE OR DELETE ON oap.request_numbers
    FOR EACH ROW EXECUTE FUNCTION oap.request_numbers_keep();
CREATE TRIGGER request_numbers_no_truncate BEFORE TRUNCATE ON oap.request_numbers
    FOR EACH STATEMENT EXECUTE FUNCTION oap.request_numbers_keep();
