# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""What the lab owner's screen needs from the Platform (#157 step 5, D.5798), through the API against the scratch database.

1  the owner names the lab's LabPortal staff by email address, the way the screen does (the id still works); an address with no account
   is named pending (T36, tests/unit/test_labportal_staff_pending_t36.py) and something that is neither is refused
2  the lab's view tells the owner whether LabPortal is on (live, trial, lapsed, not purchased) and who its staff are
3  only the lab's account owner or a site administrator reads that part of the view or changes staff; an outsider sees no lab
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_labportal_157 import RUN, _free_apps_named, api, make, make_lab, session, sysadmin  # noqa: E402,F401


def view(client, who, lab_id):
    return api(client, "get", "/labs/%d" % lab_id, who)


def test_the_owner_names_staff_by_email_and_the_view_lists_them(client, make, sysadmin):
    owner, _staff, lab_id = make_lab(client, make, sysadmin, "ownscr", grant=False)
    v = view(client, owner, lab_id).json()
    assert v["labportal"]["state"] == "not_purchased" and v["labportal"]["staff_people"] == []
    # the owner cannot switch it on, and cannot name staff while it is off (LabPortal is the lab's to buy)
    assert api(client, "put", "/labs/%d/labportal" % lab_id, owner).status_code == 403
    person = make("ownscr-person", home=owner.teams[0])
    assert api(client, "put", "/labs/%d/labportal/staff/%s" % (lab_id, person.email), owner).status_code == 403
    assert api(client, "put", "/labs/%d/labportal" % lab_id, sysadmin, json={"source": "sales"}).status_code == 200
    assert view(client, owner, lab_id).json()["labportal"]["state"] == "live"
    r = api(client, "put", "/labs/%d/labportal/staff/%s" % (lab_id, person.email), owner)
    assert r.status_code == 200 and r.json()["staff"] == [person.id]
    assert [p["email"] for p in r.json()["staff_people"]] == [person.email]
    # again by email with other letter case: the same person, once
    r = api(client, "put", "/labs/%d/labportal/staff/%s" % (lab_id, person.email.upper()), owner)
    assert r.status_code == 200 and r.json()["staff"] == [person.id]
    assert [p["email"] for p in view(client, owner, lab_id).json()["labportal"]["staff_people"]] == [person.email]
    # something that is neither a person's id nor an email address is refused with a plain message, and the list is unchanged
    r = api(client, "put", "/labs/%d/labportal/staff/nobody-%s" % (lab_id, RUN), owner)
    assert r.status_code == 404 and "No person" in r.json()["message"]
    # an address with no account is named pending (T36): it is not yet staff
    r = api(client, "put", "/labs/%d/labportal/staff/nobody-%s@example.com" % (lab_id, RUN), owner)
    assert r.status_code == 200 and r.json()["staff"] == [person.id]
    assert [g["email"] for g in r.json()["staff_pending"]] == ["nobody-%s@example.com" % RUN]
    assert api(client, "delete", "/labs/%d/labportal/staff/nobody-%s@example.com" % (lab_id, RUN), owner).json()["staff_pending"] == []
    assert [p["email"] for p in view(client, owner, lab_id).json()["labportal"]["staff_people"]] == [person.email]
    # the state follows the entitlement: trial, then lapsed (the staff list stays for when it is bought again)
    assert api(client, "put", "/labs/%d/labportal" % lab_id, sysadmin, json={"source": "sales", "trial": True}).status_code == 200
    assert view(client, owner, lab_id).json()["labportal"]["state"] == "trial"
    assert api(client, "delete", "/labs/%d/labportal" % lab_id, sysadmin).status_code == 200
    lp = view(client, owner, lab_id).json()["labportal"]
    assert lp["state"] == "lapsed" and [p["email"] for p in lp["staff_people"]] == [person.email]
    # removing by email works while it is on
    assert api(client, "put", "/labs/%d/labportal" % lab_id, sysadmin, json={"source": "sales"}).status_code == 200
    r = api(client, "delete", "/labs/%d/labportal/staff/%s" % (lab_id, person.email), owner)
    assert r.status_code == 200 and r.json()["staff"] == [] and r.json()["staff_people"] == []


def test_an_outsider_cannot_name_staff_or_read_the_labs_portal_state(client, make, sysadmin):
    owner, _staff, lab_id = make_lab(client, make, sysadmin, "ownout", grant=False)
    other = make("ownout-other", teams=1)
    assert view(client, other, lab_id).status_code == 404                      # another owner's lab is not disclosed
    assert api(client, "put", "/labs/%d/labportal/staff/%s" % (lab_id, other.email), other).status_code in (403, 404)
    assert view(client, owner, lab_id).json()["labportal"]["staff_people"] == []
