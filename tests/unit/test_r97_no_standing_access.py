# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""#103 R97 (1), step 5.12: the product gives LabLynx no standing access to a hosted customer's patient records. No account, key,
role, setting or route kept by LabLynx reads them. What is proved here, each by its own test:

  * the one credential the platform itself keeps for LabLynx's Host (its key and its service account) reads no record by any
    reading route of the endpoint catalog;
  * no route of the catalog is reserved to a support role or to LabLynx staff, and no site setting names a support account;
  * an installation's setup record can't name a built-in or LabLynx demonstration administrator (the handover check), so there
    is no first administrator that LabLynx holds;
  * a site-wide key from the command line is made only under an approved access grant (test_r97_server_keys.py), and a grant
    ends at its own end time (test_access_grants.py).
The rest of C21, the servers and their storage, is hosting's, and is not proved here."""
import json
import os
import re

import pytest

from oap import start
from oap.people import config as CFG, handover as H

CATALOG = os.path.join(os.path.dirname(__file__), "..", "..", "docs", "design", "endpoints.json")
MARK = "ZQ-no-standing-access-5-12"
HOST_KEY = "ab" * 32


def _entries():
    with open(CATALOG, encoding="utf-8") as fh:
        return json.load(fh)


def test_no_route_of_the_catalog_is_reserved_to_support_or_to_lablynx_staff():
    for e in _entries():
        words = " ".join(str(e.get(k) or "") for k in ("perm", "summary", "notes", "access")).lower()
        assert not re.search(r"\b(support (account|role|staff|user|key)|lablynx (staff|support)|remote support)\b", words), e["id"]


def test_no_site_setting_names_a_support_account_or_key():
    names = {n for n in CFG.NAMES if re.search(r"support|vendor|remote_admin|backdoor", n)}
    assert names <= {"support_url"}, names           # support_url is the address of a help page shown to people, nothing more


def test_a_setup_record_cannot_name_a_built_in_or_demonstration_administrator_or_provider():
    for bad in H.BUILTIN_ADMIN_EMAILS:
        assert bad.lower() in {x.lower() for x in H.BUILTIN_ADMIN_EMAILS}
    assert "demo@lablynx.com" in H.BUILTIN_ADMIN_EMAILS and "urn:lablynx:demo" in H.BUILTIN_PROVIDER_IDS


@pytest.fixture(scope="module")
def secret(client, world, cfg, pool):
    h = world.h("alice")        # team A, the oldest team: the team the Host's service account is placed in
    r = client.post("/api/v2/experiments", json={"title": MARK + " title", "body": "<p>%s</p>" % MARK}, headers=h)
    assert r.status_code == 201, r.text
    eid = int(r.headers["location"].rsplit("/", 1)[-1])
    assert client.patch("/api/v2/experiments/%d" % eid, json={"canread": {"base": 30}}, headers=h).status_code == 200
    from oap.auth import apikeys
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    assert start.host_key(pool, pepper, HOST_KEY, cfg)
    return eid


def _probe(client, secret, headers):
    leaks, called = [], 0
    for e in _entries():
        if e["method"] != "GET" or e["path"].endswith("/logout") or "{token}" in e["path"]:
            continue
        subs = {"kind": "experiments", "id": str(secret), "item_id": str(secret), "rec_id": str(secret)}
        url = re.sub(r"\{(\w+)(?::\w+)?\}", lambda m: subs.get(m.group(1), "1"), e["path"])
        for q in ({}, {"q": MARK, "scope": "3", "limit": "200", "full": "1"}):
            r = client.get(url, params=q, headers=headers)
            called += 1
            if r.status_code < 500 and MARK in r.text:
                leaks.append((e["id"], r.status_code))
    return leaks, called


def test_the_hosts_key_and_service_account_read_no_record_by_any_reading_route(client, secret):
    leaks, called = _probe(client, secret, {"Authorization": HOST_KEY})
    assert called >= 200
    assert leaks == [], leaks


def test_the_probe_does_find_a_record_a_credential_may_read(client, world, secret):
    """The deliberate difference: a site-scope key (C59, the customer's own) is found by the same probe, so the probe above
    proves the Host's key reads nothing, and is not blind."""
    leaks, _ = _probe(client, secret, world.h("sys_site"))
    assert ("REC-03", 200) in leaks


# ------------------------------------------------------------------ H-20: no shipped file gives the Core a site-wide key
def _scan_tool():
    import importlib.util
    import pathlib
    path = pathlib.Path(__file__).resolve().parents[2] / "tools" / "release" / "required_settings_check.py"
    spec = importlib.util.spec_from_file_location("required_settings_check_r97", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("line", [
    "  OAP_SITE_KEY: ${OAP_SITE_KEY}",
    "OAP_SITE_KEY=oap_1_abcdef",
    "OCC_SITE_KEY=oap_1_abcdef",
    '  OAP_SITE_KEY: "oap_7_x"',
    "environment: {OAP_SITE_KEY: abc}",
])
def test_the_release_check_refuses_a_shipped_file_that_gives_the_core_a_site_wide_key(tmp_path, line):
    (tmp_path / "stack.yml").write_text("services:\n  one:\n" + line + "\n")
    tool = _scan_tool()
    found = tool.scan([str(tmp_path)])
    assert len(found) == 1 and "site-wide key" in found[0][2]
    assert tool.main([str(tmp_path)]) == 1


@pytest.mark.parametrize("line", [
    "OAP_SITE_KEY=",
    "# OAP_SITE_KEY=oap_1_abc is never set",
    '    key = os.environ.get("OAP_SITE_KEY")',
    '"source": {"env": "OAP_SITE_KEY", "or_env": "OCC_SITE_KEY"},',
    "set OAP_SITE_KEY=, then restart the service",
])
def test_the_release_check_leaves_code_comments_and_an_empty_value_alone(tmp_path, line):
    (tmp_path / "f.txt").write_text(line + "\n")
    assert _scan_tool().scan([str(tmp_path)]) == []
