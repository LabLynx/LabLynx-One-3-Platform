-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- oap.outside_addresses: the outside addresses an administrator of the installation approved. One
-- row for each caller and address. caller is '' for the application's own service, or a unit's name once an application
-- can run units: an address approved for one caller opens for no other. purpose is null for an address the package's
-- manifest names, or the purpose it declares that the installation chose this address for. approved_by and approved_at
-- are the approval on record that an installation marked validated asks for; they stay empty for a row made
-- without one. Who made the row and when is kept beside it, and every change is in the audit log as
-- application.outside_address. Nothing here opens anything: LabLynx OAP Host reads these rows on the record it already
-- reads, checks each against the package it sealed, and writes the relay's list itself.
CREATE TABLE oap.outside_addresses (
    app          text        NOT NULL,
    caller       text        NOT NULL DEFAULT '',
    address      text        NOT NULL,
    purpose      text,
    made_by      integer     NOT NULL REFERENCES oap.users(id),
    made_at      timestamptz NOT NULL DEFAULT now(),
    approved_by  integer     REFERENCES oap.users(id),
    approved_at  timestamptz,
    PRIMARY KEY (app, caller, address),
    CONSTRAINT outside_addresses_approval_ck CHECK ((approved_by IS NULL) = (approved_at IS NULL))
);
