# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""An application's data folder across its versions. Written before the code, as its contract (Charter 12.6, 17.5).

Each version runs under an account of its own today, so a file one version writes with mode 0600 is lost to the next. Both
versions share one folder during an update, nothing backs that folder up, and a rollback has nothing to restore. What these
add for whoever builds it. Each is a line to change here, with the reason, if the build decides otherwise.

  ONE ACCOUNT. Host.account(app) names the account an application runs as. It is the same across versions and across a
  removal and a new install, because the folder outlives both. It differs between applications. The template stops
  making an account from the instance. The template cannot get the application's name out of <app>--<version>, so how the
  account reaches the service is the build's to settle, and the real proof is on an install.

  THE BACKUP. Two more commands in host.json: data_backup APP FILE and data_restore APP FILE, each exit 0 on success. They are
  commands because the Host's account cannot read a file the application wrote with mode 0600. FILE is under
  var/lib/oap-host/. The update procedure gains the step data_backup, after unpack and before start. A backup that fails
  stops the update with the old version running, result failed, and a reason that says so.

  A CHANGE THAT CANNOT RUN BESIDE THE OLD VERSION. An optional manifest key, "data_change": "stops_old". Any other value is
  refused. asks() adds data:stops-old. The Host then stops the old version before it starts the new one, so the two never
  run on one folder, and users wait. If the new version does not become healthy, the Host restores the backup and starts
  the old version again, result failed. Without the key the update goes as it does today, new beside old, and a failure
  restores nothing.

  A ROLLBACK. rollback --preview gains would_lose: a plain statement of what is lost, which names the version the backup
  was taken from. Its token ties the run to that statement. rollback --confirm stops what is running, restores the
  backup taken before the update it is undoing, and only then starts the older version.

Temporary folders only. Nothing is started, and nothing here reaches a live installation.
"""
import os
import stat

import pytest

from host_stand_in import APP, Server
from oap_host import package as host_package
from oap_host.package import Refused
from test_packages_api import package, upload, uploaded

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TEMPLATE = os.path.join(HERE, "deploy", "oap-app@.service")
if not os.path.exists(TEMPLATE):
    pytest.skip("a published copy: the deploy folder is not part of it", allow_module_level=True)

NOT_BUILT = pytest.mark.xfail(strict=True, reason="not built yet")
ONE, TWO = ("oap-app@%s.service" % ("sample-app--" + v) for v in ("1.0.0", "2.0.0"))
STOPS_OLD = {"data_change": "stops_old"}
_serial = iter(range(1, 100000))


class Killed(BaseException):
    """The Host stopping at a step, as a power cut would stop it. Nothing in the Host catches this."""


def _next(stem):
    return "%s-%d" % (stem, next(_serial))


def write_data(server, name="secrets.json", text="written by one", mode=0o600):
    path = os.path.join(server.data(), name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.chmod(path, mode)
    return path


def read_data(server, name="secrets.json"):
    with open(os.path.join(server.data(), name), encoding="utf-8") as fh:
        return fh.read()


def approved(sealed):
    return host_package.asks(sealed.manifest) if hasattr(host_package, "asks") else []


def installed(server, version="1.0.0", **keys):
    sealed = server.seal(version, **keys)
    h = server.install(sealed, approved_asks=approved(sealed))
    assert [r["result"] for r in h.state["pending"]][-1] == "ok", h.state["pending"]
    return sealed, h


def update(server, version="2.0.0", **keys):
    sealed = server.seal(version, **keys)
    h = server.host()
    h.consider(server.entry(sealed, approved_asks=approved(sealed), requested_at="2026-11-02"))
    return sealed, h


def results(h):
    return [(r["result"], r.get("step")) for r in h.state["pending"]]


# ------------------------------------------------------------------------------------------------------ one account

def test_an_application_has_one_account_across_its_versions(tmp_path):
    server = Server(tmp_path)
    assert server.host().account(APP) == server.host().account(APP)
    installed(server)
    update(server)
    assert server.host().account(APP) == server.host().account(APP)


def test_two_applications_have_two_accounts(tmp_path):
    h = Server(tmp_path).host()
    assert h.account(APP) != h.account("other-app")


def test_the_account_survives_a_removal_because_the_folder_does(tmp_path):
    server = Server(tmp_path)
    sealed, h = installed(server)
    before = h.account(APP)
    h.consider(server.entry(sealed, action="remove", requested_at="2026-11-02"))
    assert server.host().account(APP) == before


def active_lines():
    with open(TEMPLATE, encoding="utf-8") as fh:
        return [line.strip() for line in fh if line.strip() and not line.startswith("#")]


def test_the_template_no_longer_makes_an_account_from_the_instance():
    lines = active_lines()
    named = [line for line in lines if line.startswith("User=")]
    assert named or "DynamicUser=yes" not in lines, "with no User= each instance, so each version, gets an account of its own"
    assert not [line for line in named if "%i" in line or "%n" in line or "%N" in line]


def test_the_data_folder_stays_at_one_path_for_every_version(tmp_path):
    server = Server(tmp_path)
    installed(server)
    update(server)
    assert os.path.realpath(server.path("var/lib/oap-host/instances/sample-app--2.0.0/data")) == os.path.realpath(server.data())


def test_p62_08_a_new_data_folder_is_never_world_writable(tmp_path):
    """6.2 review P62-08: the Host makes the folder 0700, its own, and the root account step gives it to the
    application's account (deploy/oap-app-step.py own_all). It was 0777 until that step ran."""
    server = Server(tmp_path)
    installed(server)
    assert stat.S_IMODE(os.stat(os.path.realpath(server.data())).st_mode) == 0o700


def test_a_new_version_finds_the_folder_as_the_old_one_left_it(tmp_path):
    server = Server(tmp_path)
    installed(server)
    path = write_data(server)
    update(server)
    assert read_data(server) == "written by one" and stat.S_IMODE(os.stat(path).st_mode) == 0o600


# ------------------------------------------------------------------------------------------------------- the backup

def test_the_update_procedure_names_the_backup_before_the_new_version_starts():
    from oap_host.host import PROCEDURES
    steps = PROCEDURES["update"]
    assert steps.index("unpack") < steps.index("data_backup") < steps.index("start")


def test_the_folder_is_backed_up_before_the_new_version_starts(tmp_path):
    server = Server(tmp_path)
    installed(server)
    write_data(server)
    update(server)
    backed, started = server.first("data_backup", APP), server.first("service", "start", TWO)
    assert backed is not None and started is not None and backed < started
    made = server.ran[backed][2]
    assert os.path.getsize(made) > 0 and os.path.realpath(made).startswith(os.path.realpath(server.path("var/lib/oap-host")) + os.sep)


def test_a_backup_that_fails_stops_the_update_and_the_old_version_keeps_serving(tmp_path):
    server = Server(tmp_path)
    installed(server)
    server.failing.add("data_backup")
    _sealed, h = update(server)
    assert ONE in server.running and TWO not in server.running
    assert server.route()["version"] == "1.0.0"
    failed = h.state["pending"][-1]
    assert failed["result"] == "failed" and "back" in failed["reason"]


def test_an_additive_update_still_runs_new_beside_old(tmp_path):
    server = Server(tmp_path)
    installed(server)
    update(server)
    assert server.together and server.running == {TWO}


# ----------------------------------------------------------------------------------- a change that cannot run beside

def test_the_platform_takes_the_declaration_and_shows_it(client, world):
    pkg = uploaded(client, world, _next("declares"), extra=STOPS_OLD)
    assert pkg["data_change"] == "stops_old" and "data:stops-old" in pkg["asks"]


def test_the_host_reads_the_declaration_as_within_what_a_package_may_ask():
    assert host_package.beyond_api({"permissions": [], "data_change": "stops_old"}) == []
    assert host_package.asks({"permissions": [], "data_change": "stops_old"}) == ["data:stops-old"]


@pytest.mark.parametrize("value", ["sometimes", True, 1, None, ["stops_old"]], ids=range(5))
def test_any_other_declaration_is_refused_on_both_sides(client, world, value):
    assert upload(client, world, package(_next("odd"), extra={"data_change": value})).status_code == 422
    assert host_package.beyond_api({"permissions": [], "data_change": value})


def test_a_declared_change_stops_the_old_version_first(tmp_path):
    server = Server(tmp_path)
    installed(server)
    _sealed, h = update(server, **STOPS_OLD)
    assert results(h)[-1][0] == "ok"
    assert not server.together, "both versions ran on one folder"
    assert server.first("service", "stop", ONE) < server.first("service", "start", TWO)
    assert server.running == {TWO}


def test_a_declared_change_backs_up_only_once_the_old_version_has_stopped(tmp_path):
    server = Server(tmp_path)
    installed(server)
    update(server, **STOPS_OLD)
    assert server.first("service", "stop", ONE) < server.first("data_backup", APP)


def test_a_declared_change_that_fails_puts_the_data_and_the_old_version_back(tmp_path):
    server = Server(tmp_path)
    installed(server)
    write_data(server)
    server.unhealthy.add("2.0.0")
    sealed = server.seal("2.0.0", **STOPS_OLD)
    h = server.host()
    h.consider(server.entry(sealed, approved_asks=approved(sealed), requested_at="2026-11-02"))
    assert server.first("data_restore", APP) is not None
    assert server.running == {ONE} and server.route()["version"] == "1.0.0"
    assert read_data(server) == "written by one"
    assert results(h)[-1][0] == "failed"


def test_an_additive_change_that_fails_restores_nothing(tmp_path):
    server = Server(tmp_path)
    installed(server)
    write_data(server)
    server.unhealthy.add("2.0.0")
    update(server)
    assert server.first("data_restore", APP) is None and server.running == {ONE}


@pytest.mark.parametrize("step", ["data_backup/before", "data_backup/after", "start/before", "start/after", "health/before", "open/before"])
def test_a_host_killed_during_a_declared_change_finishes_and_never_runs_both(tmp_path, monkeypatch, step):
    server = Server(tmp_path)
    installed(server)
    sealed = server.seal("2.0.0", **STOPS_OLD)
    stage, when = step.split("/")

    def stop_here(_proc, at, moment):
        if (at, moment) == (stage, when):
            raise Killed()
    h = server.host()
    monkeypatch.setattr(h, "crash", stop_here)
    with pytest.raises(Killed):
        h.consider(server.entry(sealed, approved_asks=approved(sealed), requested_at="2026-11-02"))
    server.host().resume()
    assert server.running == {TWO} and not server.together
    assert server.route()["version"] == "2.0.0"


# ------------------------------------------------------------------------------------------------------- a rollback

def after_a_bad_update(server):
    """Version one wrote its data, version two changed it, and a person now wants version one back."""
    first, _h = installed(server)
    write_data(server)
    update(server)
    write_data(server, text="changed by two")
    return first


def test_the_preview_states_what_would_be_lost(tmp_path):
    server = Server(tmp_path)
    first = after_a_bad_update(server)
    view = server.host().rollback_view(first.path)[0]
    assert view["would_lose"] and "1.0.0" in str(view["would_lose"])


def test_a_rollback_restores_the_folder(tmp_path):
    server = Server(tmp_path)
    first = after_a_bad_update(server)
    h = server.host()
    token = h.rollback_view(first.path)[0]["token"]
    assert h.rollback(first.path, token, "A. Admin") == 0
    assert read_data(server) == "written by one"


def test_a_rollback_restores_with_nothing_running_on_the_folder(tmp_path):
    server = Server(tmp_path)
    first = after_a_bad_update(server)
    h = server.host()
    h.rollback(first.path, h.rollback_view(first.path)[0]["token"], "A. Admin")
    assert server.running_at_restore == set()
    assert server.running == {ONE}


def test_a_rollback_without_the_previews_token_changes_nothing(tmp_path):
    server = Server(tmp_path)
    first = after_a_bad_update(server)
    with pytest.raises(Refused):
        server.host().rollback(first.path, "not-the-token", "A. Admin")
    assert read_data(server) == "changed by two" and server.running == {TWO}


def test_the_rollback_procedure_restores_before_it_starts():
    from oap_host.host import PROCEDURES
    steps = PROCEDURES["rollback"]
    assert steps.index("stop_old") < steps.index("data_restore") < steps.index("start")


def test_a_removal_still_leaves_the_folder_and_says_so(tmp_path):
    server = Server(tmp_path)
    sealed, h = installed(server)
    write_data(server)
    h.consider(server.entry(sealed, action="remove", requested_at="2026-11-02"))
    assert read_data(server) == "written by one"
    assert h.state["pending"][-1]["left_behind"] == ["var/lib/oap-apps/" + APP]
