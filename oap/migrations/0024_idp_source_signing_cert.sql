-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- 0024: a metadata source may name the certificate its metadata document is signed with (security code review of the
-- 0.3.0 test copy, F-001). oap.idp_sources.signing_cert holds that certificate as base64 DER, the way oap.idp_certs
-- holds a provider's. With it set, a refresh verifies the document's own XML signature and refuses a document that is
-- unsigned or does not verify; with it empty, a refresh never takes a certificate it cannot verify for a provider that
-- already has one (people/idp_refresh.py). Empty on every existing source: nothing changes until a sysadmin sets it.
ALTER TABLE oap.idp_sources ADD COLUMN signing_cert text;
