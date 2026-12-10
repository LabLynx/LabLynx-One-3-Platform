# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""6.2 review P62-01: the stack update applies only images the installation's sealed records allow (#111 R67 (1) (d)).

check_plan judged a plan by its own values, so a plan naming an image built outside the release passed every check.
Now, before step 1 passes, the Host's two sealed records are checked (oap_host/sealed_list.py, as at install) and the
plan's starting state and its next state must each be one complete state the stack record allows: the same version of
LabLynx OAP, each part (api, worker, ...) at exactly that state's digest, and any other service at a digest the state
lists. The matched states are recorded in the update's journal. Proved with a test publisher's key made here, never a
real seal, and a stand-in driver: nothing is started or stopped, and no database is touched."""
import base64
import hashlib
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap_host import package as pkg  # noqa: E402
from oap_host import sealed_list as SL  # noqa: E402
from oap_host import stack_update as SU  # noqa: E402

D = {n: "sha256:" + c * 64 for n, c in (("api1", "1"), ("api2", "2"), ("run", "3"), ("evil", "9"), ("front", "4"))}


def img(name, d):
    return "registry.example/lablynx/lablynxone-%s@%s" % (name, D[d])


def _key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    sk = Ed25519PrivateKey.generate()
    raw = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return sk, {"name": "Test records publisher", "key_id": hashlib.sha256(raw).hexdigest()[:16],
                "public_key": base64.b64encode(raw).decode(), "records": True}


def _canon(obj):
    return json.dumps(obj, indent=1, sort_keys=True).encode() + b"\n"


def _seal(sk, entry, raw):
    rec = json.loads(raw)
    sig = sk.sign(pkg.statement(rec["name"], rec["version"], pkg.fingerprint(raw)))
    return json.dumps(pkg.seal_body(entry["name"], entry["key_id"], base64.b64encode(sig).decode())).encode()


def write_records(folder, states_extra=()):
    """Two sealed records: the active state (OAP 1.0.1, api2) and an earlier complete state (OAP 1.0.0, api1)."""
    sk, entry = _key()
    oap = {"format": 1, "kind": SL.RECORD_KINDS["oap"], "name": "lablynx-oap", "version": "1.0.1", "images": {}}
    oap_raw = _canon(oap)
    oap_fp = pkg.fingerprint(oap_raw)

    def state(order, version, api, active):
        return {"order": order, "state": "complete", "versions": {"core": "3.0.3", "entries": "3.0.3", "oap": version},
                "packages": {"core": "c" * 64, "entries": "d" * 64},
                "images": {"api": {"digest": D[api]}, "worker": {"digest": D[api]}, "front": {"digest": D["front"]},
                           "runner-python": {"digest": D["run"]}},
                "active_records": active}
    stack = {"format": 1, "kind": SL.RECORD_KINDS["stack"], "name": "lablynx-one-stack", "version": "3.0.4",
             "packages": {"core": {"name": "lablynx-core", "version": "3.0.3", "manifest_fingerprint": "c" * 64,
                                   "permissions": ["api:entries.read"]},
                          "entries": {"name": "lablynx-entries", "version": "3.0.3", "manifest_fingerprint": "d" * 64,
                                      "permissions": ["api:entries.read"]}},
             "oap": [{"version": "1.0.1", "release_record_fingerprint": oap_fp}],
             "allowed_states": [state(1, "1.0.0", "api1", {"oap": "e" * 64, "stack": "f" * 64}),
                                state(2, "1.0.1", "api2", {"oap": oap_fp, "stack": SL.THIS_RECORD})] + list(states_extra)}
    stack_raw = _canon(stack)
    os.makedirs(folder, exist_ok=True)
    for kind, raw in (("oap", oap_raw), ("stack", stack_raw)):
        with open(os.path.join(folder, kind + ".json"), "wb") as fh:
            fh.write(raw)
        with open(os.path.join(folder, kind + ".seal.json"), "wb") as fh:
            fh.write(_seal(sk, entry, raw))
    return {entry["key_id"]: entry}


def plan(**to):
    frm = {"api": img("api", "api1"), "worker": img("api", "api1"), "front": img("front", "front"),
           "lablynx-one": img("runner-python", "run")}
    nxt = dict(frm, api=img("api", "api2"), worker=img("api", "api2"))
    nxt.update(to)
    return {"update_id": "p62-01", "approved_by": "x", "downtime_notice": "Down for an update.",
            "starting_versions": ["1.0.0"], "from": {"version": "1.0.0", "images": frm},
            "to": {"version": "1.0.1", "images": nxt}, "folders": []}


class Driver:
    """Nothing runs: what runs now is the plan's starting state, and every act is only recorded."""

    def __init__(self, now, records):
        self.now, self.records, self.acts, self.reports = now, records, [], []

    def running(self):
        return dict(self.now)

    def room(self):
        return 1 << 40, 1

    def platform_step(self, what, image):
        self.acts.append(what.split(":", 1)[0])
        return {"major": 18}

    def report(self, row):
        self.reports.append(row)

    def sealed_records(self):
        return self.records

    def __getattr__(self, name):            # any act that changes the server is a failure of this test
        raise AssertionError("the update acted on the server (%s) after a refused check" % name)


@pytest.fixture
def records(tmp_path):
    folder = str(tmp_path / "records")
    return folder, write_records(folder)


def run(tmp_path, records, p):
    d = Driver(p["from"]["images"], records)
    code = SU.Update(d, str(tmp_path / "state"), log=lambda *_: None).run(p)
    return code, d


def refused(tmp_path):
    with open(os.path.join(str(tmp_path / "state"), "records.jsonl")) as fh:
        rows = [json.loads(x) for x in fh]
    return rows[-1]["reasons"] if rows and rows[-1]["result"] == "refused" else None


def test_an_image_no_sealed_record_lists_is_refused_before_anything_changes(tmp_path, records):
    code, d = run(tmp_path, records, plan(api=img("api", "evil")))
    assert code == 2
    assert any("next state" in r or "'s to state" in r for r in refused(tmp_path)), refused(tmp_path)
    assert "backup" not in d.acts and not os.path.isdir(str(tmp_path / "state" / "updates" / "p62-01"))


def test_a_listed_digest_in_the_wrong_part_is_refused(tmp_path, records):
    code, _d = run(tmp_path, records, plan(worker=img("api", "api1")))      # the old worker beside the new API
    assert code == 2 and refused(tmp_path)


def test_a_starting_state_the_records_do_not_allow_is_refused(tmp_path, records):
    p = plan()
    p["from"]["images"]["front"] = img("front", "evil")
    code, _d = run(tmp_path, records, p)
    assert code == 2 and any("from state" in r for r in refused(tmp_path)), refused(tmp_path)


def test_a_version_the_state_does_not_name_is_refused(tmp_path, records):
    p = plan()
    p["to"]["version"] = "1.0.2"
    code, _d = run(tmp_path, records, p)
    assert code == 2 and refused(tmp_path)


def test_without_sealed_records_nothing_is_updated(tmp_path):
    code, _d = run(tmp_path, (str(tmp_path / "none"), {}), plan())
    assert code == 2 and any("sealed records" in r for r in refused(tmp_path)), refused(tmp_path)


def test_records_changed_after_sealing_are_refused(tmp_path, records):
    folder, pubs = records
    with open(os.path.join(folder, "stack.json"), "ab") as fh:
        fh.write(b" ")
    code, _d = run(tmp_path, (folder, pubs), plan())
    assert code == 2 and any("sealed records" in r for r in refused(tmp_path)), refused(tmp_path)


def test_a_plan_of_two_allowed_states_matches_them_and_says_which(records):
    folder, pubs = records
    why, matched = SU.sealed_check(plan(), folder, pubs)
    assert why == [], why
    assert matched["from"]["order"] == 1 and matched["to"]["order"] == 2
    assert len(matched["to"]["state_sha256"]) == 64 and set(matched["records"]) == {"oap", "stack"}


def test_the_check_passes_and_is_journaled_when_the_plan_is_two_allowed_states(tmp_path, records):
    """The procedure goes past step 1 (the stand-in then stops it at the first act) and the journal's check row names
    the matched states."""
    p = plan()
    d = Driver(p["from"]["images"], records)
    with pytest.raises(AssertionError, match="acted on the server"):
        SU.Update(d, str(tmp_path / "state"), log=lambda *_: None).run(p)
    with open(str(tmp_path / "state" / "updates" / "p62-01" / "journal.jsonl")) as fh:
        rows = [json.loads(x) for x in fh]
    check = [r for r in rows if r["step"] == "check" and r["event"] == "passed"]
    assert check and check[0]["sealed"]["to"]["order"] == 2 and check[0]["sealed"]["from"]["order"] == 1


def test_the_swarm_driver_needs_the_records_folder_and_publishers():
    d = SU.SwarmDriver("lablynxone", run=lambda *a, **k: None)
    with pytest.raises(SU.Refused):
        d.sealed_records()
