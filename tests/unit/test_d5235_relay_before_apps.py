# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (stand-in drivers; nothing is run on any server)
"""D.5235 (5.7 on lablynxone-test, 2026-12-11): Core's license check-ins failed with ReadError at 00:57 and 01:10 UTC,
each just after a backup started everything again, and at 03:41 after a restore. Core checks in as it starts, through
its runner's local relay port, which forwards to lablynxone_relay; the start order put the applications before the
relay (api, lablynx-one, alerts, admin, relay, ...), so the forward found no relay ("could not reach
lablynxone_relay:8719: Temporary failure in name resolution") and the connection closed with no answer. The relay
and the Host now start right after the API and before every application, after a backup and after a restore.
"""
import os

import stack_update_world  # noqa: F401  (puts host/ on the path)
from oap_host import stack_update as SU

IMAGES = {s: "img-" + s for s in ("api", "worker", "backup", "backup-nightly", "host", "relay", "admin", "alerts", "db",
                                  "front", "lablynx-one", "notebook")}


class D:
    def __init__(self):
        self.started = []

    def writers(self):
        return [s for s in IMAGES if s not in SU.KEPT_UP]

    def start(self, svc, image):
        self.started.append(svc)
        return True

    def stop(self, svc):
        return True

    def image_of(self, svc):
        return "img-" + svc

    def health(self, svc):
        return True, "ready"

    def platform_step(self, step, image):
        return {"schema": "s", "tables": {}} if step == "db-sums" else {}

    def folder_step(self, step, part, image):
        return {"tree_sha256": "1" * 64}

    def maintenance(self, on, notice):
        pass

    def alert(self, text):
        pass

    def report(self, row):
        pass


def test_after_a_backup_the_relay_and_the_host_start_before_any_application(tmp_path):
    u = SU.Update(D(), str(tmp_path))
    start = u.start_list({"from": {"images": dict(IMAGES)}})
    assert start[:3] == ["api", "relay", "host"], start
    for app in ("lablynx-one", "notebook"):
        assert start.index("relay") < start.index(app)


def test_after_a_restore_the_relay_and_the_host_start_before_any_application(tmp_path):
    root = str(tmp_path)
    os.makedirs(os.path.join(root, "updates", "u-r"))
    with open(os.path.join(root, "open"), "w") as fh:
        fh.write("u-r")
    plan = {"update_id": "u-r", "kind": "restore", "approved_by": "t", "folders": [],
            "from": {"version": "installed", "images": dict(IMAGES)}, "to": {"version": "installed", "images": dict(IMAGES)}}
    st = {"plan": plan, "fingerprint": "f" * 64, "phase": "rollback", "done": [], "read_only_was": False,
          "set": {"complete": True, "counts": {}, "db_sums": {"schema": "s", "tables": {}},
                  "parts": {"db": {"name": "x"}, "files": {"name": "y", "tree_sha256": "1" * 64}}}}
    d = D()
    assert SU.Update(d, root, log=lambda *_: None).rollback(st) == 1
    after = d.started[d.started.index("api") + 1:]           # rb:earlier starts the API; then the rest
    assert after[:2] == ["relay", "host"], d.started


NEXT = dict(IMAGES, **{"lablynx-one": "img-lablynx-one-2", "api": "img-api-2"})


def test_an_update_starts_the_relay_before_the_applications_it_checks(tmp_path):
    """5.6 runs this path next: an update starts the API and each changed application while closed, to check them; the
    relay stayed stopped until the update was accepted, so Core's check-in at its start found no relay."""
    u = SU.Update(D(), str(tmp_path))
    plan = {"from": {"images": dict(IMAGES)}, "to": {"images": dict(NEXT)}}
    order = u.check_services(plan)
    assert order[:2] == ["api", "relay"], order
    assert order.index("relay") < order.index("lablynx-one")
    assert u.changed(plan) == ["api", "lablynx-one"]


def test_an_update_that_changes_no_application_starts_no_relay_early(tmp_path):
    u = SU.Update(D(), str(tmp_path))
    plan = {"from": {"images": dict(IMAGES)}, "to": {"images": dict(IMAGES, api="img-api-2")}}
    assert u.check_services(plan) == ["api"]
