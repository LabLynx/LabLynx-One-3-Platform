# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Work list D.4889: the Host keeps what a pass learned for the next pass.

The service (oap_host serve) builds a new Host from state.json on every pass. A pass that read the record and reported
the checked list of the sealed records, with no report queued, saved nothing, so the next pass lost the record's stamp
(the long-held read never started and the Host read the record every second), lost the list it had reported (status
said null and the list was sent again on every pass) and lost the result of a later record's check. Found on the wiped
b4 install on 2026-12-10. Proved here as the service runs it: one pass, then a new Host read from disk.

Touches no live system: the API is a stand-in in this process."""
import io
import json
import os
import urllib.error

from host_stand_in import Server
from oap_host import provisioner as prov
from test_d4118_host_sealed_list import _key, _records, _seal

STAMP = "2026-12-10T12:00:00.000001+00:00"


class Reply:
    def __init__(self, body, headers=None):
        self.body = json.dumps(body).encode()
        self.headers = headers or {}

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False


def server_with_records(tmp_path):
    """A Host with long-held reads switched on and the installation's two sealed records in its records folder."""
    server = Server(tmp_path, long_poll_seconds=25)
    sk, entry = _key()
    with open(server.path("etc/oap-host/publishers.json"), encoding="utf-8") as fh:
        pubs = json.load(fh)
    pubs["publishers"].append(entry)
    with open(server.path("etc/oap-host/publishers.json"), "w", encoding="utf-8") as fh:
        json.dump(pubs, fh)
    folder = server.path("etc/oap-host/records")
    os.makedirs(folder)
    oap_raw, stack_raw = _records()
    for kind, raw in (("oap", oap_raw), ("stack", stack_raw)):
        with open(os.path.join(folder, kind + ".json"), "wb") as fh:
            fh.write(raw)
        with open(os.path.join(folder, kind + ".seal.json"), "wb") as fh:
            fh.write(_seal(sk, entry, raw))
    return server


class API:
    """The Platform's side, in this process: an empty record with its stamp, and the checked-list route."""

    def __init__(self, put_answers=None, later=None):
        self.sent = []
        self.put_answers = put_answers
        self.later = later or []

    def on(self, h):
        def call(method, route, body=None, raw=None, timeout=30):
            self.sent.append((method, route))
            if method == "GET" and route.startswith("/oap/wanted"):
                return Reply([], {"X-OAP-Wanted-Stamp": STAMP})
            if (method, route) == ("PUT", "/oap/sealed-records/checked-list"):
                if self.put_answers:
                    raise urllib.error.HTTPError(route, self.put_answers, "refused", {}, io.BytesIO(b"{}"))
                return Reply({"ok": True})
            if (method, route) == ("GET", "/oap/sealed-records"):
                return Reply(self.later)
            if method == "POST" and route.startswith("/oap/sealed-records/"):
                return Reply({"ok": True})
            if (method, route) == ("GET", "/oap/store/requests"):
                return Reply([])
            raise prov.Away("not part of this test")
        h.call = call
        return h

    def puts(self):
        return [s for s in self.sent if s[0] == "PUT"]


def test_one_pass_keeps_the_reported_list_and_the_records_stamp_on_disk(tmp_path):
    server = server_with_records(tmp_path)
    api = API()
    first = api.on(server.host())
    first.once()
    assert first.sealed.status()["result"] == "reported"        # true in memory before the fix too

    again = server.host()                                       # the next pass, as serve() builds it
    assert again.status()["sealed_records"]["result"] == "reported"
    assert again.status()["sealed_records"]["records"] == first.sealed.status()["records"]
    assert again.state.get("wanted_stamp") == STAMP
    assert again.long_poll() == "?wait=25&since=%s" % STAMP.replace(":", "%3A").replace("+", "%2B")


def test_a_second_pass_with_the_same_list_sends_nothing(tmp_path):
    server = server_with_records(tmp_path)
    api = API()
    api.on(server.host()).once()
    assert len(api.puts()) == 1
    api.on(server.host()).once()
    assert len(api.puts()) == 1, "the unchanged list was sent again on the next pass"
    wanted = [r for m, r in api.sent if m == "GET" and r.startswith("/oap/wanted")]
    assert wanted[0] == "/oap/wanted" and wanted[1].startswith("/oap/wanted?wait=25&since=")


def test_a_refused_list_is_logged_and_its_reason_kept(tmp_path, capsys):
    server = server_with_records(tmp_path)
    api = API(put_answers=409)
    api.on(server.host()).once()
    assert "LabLynx OAP answered 409 to the checked list" in capsys.readouterr().err
    st = server.host().status()["sealed_records"]
    assert st["result"] == "refused" and "409" in st["reason"]


def test_a_later_records_check_is_kept_for_the_status(tmp_path):
    server = server_with_records(tmp_path)
    row = {"id": 4, "state": "approved", "kind": "stack", "approved_by": 2, "fingerprint": "e" * 64, "record": "", "seal": ""}
    api = API(later=[row])
    api.on(server.host()).once()
    later = server.host().status()["sealed_records"]["later"]
    assert later and later["result"] == "reported" and later["records"][0]["id"] == 4
