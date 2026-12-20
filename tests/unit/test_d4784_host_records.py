# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""D.4784 (6.2 note on P62-01): the stack update's sealed-records check reads the Host's OWN records folder and
publishers file, from its host.json, never a folder an operator names by argument.

--records and --publishers may only repeat the Host's own; any other folder is refused unless --rehearsal says the run is
a rehearsal (5.6's records folders, D.4762/D.4783), which must then name both. Nothing here starts, stops or reads a
stack: only the choice of folder is tested, on scratch folders."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap_host import stack_update as SU  # noqa: E402


@pytest.fixture
def host(tmp_path):
    root = tmp_path / "root"
    (root / "etc/oap-host/records").mkdir(parents=True)
    (root / "etc/oap-host/publishers.json").write_text(json.dumps({"publishers": []}))
    cfg = root / "etc/oap-host/host.json"
    cfg.write_text(json.dumps({"publishers_file": "etc/oap-host/publishers.json"}))
    other = tmp_path / "rehearsal"
    other.mkdir()
    (other / "publishers.json").write_text(json.dumps({"publishers": []}))
    return {"cfg": str(cfg), "records": str(root / "etc/oap-host/records"),
            "pub": str(root / "etc/oap-host/publishers.json"), "other": str(other),
            "other_pub": str(other / "publishers.json")}


def test_default_is_the_hosts_own(host):
    assert SU.choose_records(None, None, host["cfg"]) == (host["records"], host["pub"])


def test_records_dir_from_host_json(host, tmp_path):
    cfg = json.load(open(host["cfg"]))
    cfg["records_dir"] = "srv/records"
    open(host["cfg"], "w").write(json.dumps(cfg))
    rec, _ = SU.choose_records(None, None, host["cfg"])
    assert rec == str(tmp_path / "root" / "srv/records")


def test_repeating_the_hosts_own_is_allowed(host):
    assert SU.choose_records(host["records"], host["pub"], host["cfg"]) == (host["records"], host["pub"])


def test_another_folder_is_refused_without_rehearsal(host):
    with pytest.raises(SU.Refused, match="only the Host's own"):
        SU.choose_records(host["other"], host["other_pub"], host["cfg"])
    with pytest.raises(SU.Refused, match="only the Host's own"):
        SU.choose_records(host["other"], host["pub"], host["cfg"])
    with pytest.raises(SU.Refused, match="only the Host's own"):
        SU.choose_records(host["other"], None, host["cfg"])


def test_rehearsal_names_both(host):
    assert SU.choose_records(host["other"], host["other_pub"], host["cfg"], rehearsal=True) == (host["other"], host["other_pub"])
    with pytest.raises(SU.Refused, match="a rehearsal names"):
        SU.choose_records(host["other"], None, host["cfg"], rehearsal=True)


def test_no_host_json_is_refused(tmp_path):
    with pytest.raises(SU.Refused, match="cannot be read"):
        SU.choose_records(None, None, str(tmp_path / "missing/etc/oap-host/host.json"))


def test_host_json_without_publishers_is_refused(host):
    open(host["cfg"], "w").write(json.dumps({}))
    with pytest.raises(SU.Refused, match="no publishers_file"):
        SU.choose_records(None, None, host["cfg"])


def test_the_command_refuses_another_folder(host, tmp_path, capsys):
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps({}))
    rc = SU.main(["--state", str(tmp_path / "state"), "--host-config", host["cfg"], "--records", host["other"],
                  "--publishers", host["other_pub"], "run", str(plan)])
    assert rc == 2
    assert "only the Host's own" in capsys.readouterr().out
