# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#110 R26 and R29 on Overview (work list D.4810; release row 5.19, Home 1348 q699).

R26: Overview and Sign-in providers show whether this installation's setup is complete, who checked it and when, and which
check is missing, from the administrators' health answer; a built-in default is said plainly (no update, no validated mark,
a new installation is needed) and nothing a person does clears it; no secret is ever shown; only a site administrator reads
it. R29: the write lock is shown apart from read_only, with the time writes end or ended or that no time is set; a missing,
unreadable or old value is Unknown, never Allowed; each site administrator's one notice at sign-in is shown; no write-lock
text names an application (A31: a planted 'Core' fails).
"""
import json
import os
import shutil
import subprocess

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from oap.people import handover  # noqa: E402

NODE = shutil.which("node")


def _js(tmp_path, body):
    d = tmp_path / ("js%d" % len(list(tmp_path.iterdir())))
    shutil.copytree(os.path.join(HERE, "admin", "js"), d)
    (d / "package.json").write_text('{"type": "module"}')
    (d / "run.mjs").write_text(body)
    out = subprocess.run([NODE, str(d / "run.mjs")], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


needs_node = pytest.mark.skipif(NODE is None, reason="needs node for the Admin screen's own code")


# --------------------------------------------------------------------------------------------------- R29: the tile
@needs_node
def test_r29_lock_tile_times_unknown_and_never_allowed_when_unsure(tmp_path):
    cases = {
        "missing": None,
        "unreadable": {"locked": True, "writes_until": None, "time": "unreadable"},
        "notset": {"locked": True, "writes_until": None, "time": "not set"},
        "ends": {"locked": False, "writes_until": "2027-01-31T23:00:00Z", "time": "ends"},
        "ended": {"locked": True, "writes_until": "2027-01-31T23:00:00Z", "time": "ended"},
        "stale": {"locked": True, "writes_until": "2027-01-31T23:00:00Z", "time": "set"},
        "garbled": {"locked": False},
    }
    got = _js(tmp_path, "import { lockTileText } from './overview.js';\nconst c = %s;\n"
                        "const o = {}; for (const k of Object.keys(c)) o[k] = lockTileText(c[k], 'America/Chicago');\n"
                        "console.log(JSON.stringify(o));\n" % json.dumps(cases))
    assert got["missing"] == ["Unknown", "bad"] and got["unreadable"] == ["Unknown", "bad"]
    assert got["garbled"] == ["Unknown", "bad"]                       # a value it can't read is never 'Allowed'
    assert got["notset"] == ["Locked (no time set)", "bad"]
    assert got["ends"] == ["Allowed until 2027-01-31 17:00:00 (America/Chicago)", "good"]
    assert got["ended"] == ["Locked since 2027-01-31 17:00:00 (America/Chicago)", "bad"]
    assert got["stale"] == ["Locked", "bad"]                          # on for another reason: says only that it's on
    for text, _cls in got.values():
        assert "core" not in text.lower() and "license" not in text.lower() and "application" not in text.lower()


def test_r29_no_write_lock_text_names_an_application_and_a_planted_core_fails():
    """A31: no fixed text in the Overview lock code or the sign-in notice names Core or any application."""
    src = open(os.path.join(HERE, "admin", "js", "overview.js")).read()
    lock_part = src[src.index("#103 R115 (7)"):src.index("// #103 R92 (2)")]
    main = open(os.path.join(HERE, "admin", "js", "main.js")).read()
    notice_part = main[main.index("export function lockNoticeText"):main.index("function frame()")]

    def strings(code):
        import re
        code = re.sub(r"(?m)//.*$", "", code)                          # comments are not shown text
        return [s for s in re.findall(r"`([^`]*)`|'([^']*)'", code) for s in s if s]

    def names_app(code):
        return any(w in s for s in strings(code) for w in ("Core", "Note" + "book", "LabLynx.One"))
    assert not names_app(lock_part) and not names_app(notice_part)
    assert names_app(lock_part.replace("'Unknown'", "'Unknown (ask Core)'"))   # the bite: a planted 'Core' is found


@needs_node
def test_r29_each_administrators_sign_in_notice_is_shown_from_the_platform(tmp_path):
    got = _js(tmp_path, "globalThis.document = undefined;\n"
                        "const { lockNoticeText } = await import('./main.js').catch(async () => {\n"
                        "  const src = (await import('node:fs')).readFileSync(new URL('./main.js', import.meta.url), 'utf8');\n"
                        "  const m = src.slice(src.indexOf('export function lockNoticeText'), src.indexOf('async function lockNotice'));\n"
                        "  return await import('data:text/javascript,' + encodeURIComponent(m));\n"
                        "});\n"
                        "console.log(JSON.stringify([lockNoticeText([{kind: 'account_ending', message: 'x'},"
                        " {kind: 'write_lock', message: 'Changes to records will end on T.'}]), lockNoticeText([]),"
                        " lockNoticeText(undefined)]));\n")
    assert got == ["Changes to records will end on T.", None, None]
    main = open(os.path.join(HERE, "admin", "js", "main.js")).read()
    assert "lockNotice();" in main and "'/oap/notices'" in main


# --------------------------------------------------------------------------------------------- R26: the screens
@needs_node
def test_r26_setup_tile_and_panel_say_complete_missing_and_built_in_plainly(tmp_path):
    states = {
        "complete": {"state": "complete", "complete": True, "missing": [], "builtin": False, "checked_at": "2026-12-10T15:00:00Z",
                     "checked_by": "Test checker"},
        "incomplete": {"state": "incomplete", "complete": False, "builtin": False, "checked_at": "2026-12-10T15:00:00Z",
                       "checked_by": "Test checker", "missing": ["No sign-in provider is turned on."]},
        "builtin": {"state": "incomplete", "complete": False, "builtin": True, "builtin_words": handover.BUILTIN_WORDS,
                    "missing": ["A built-in provider is set up."]},
        "none": {"state": "none", "complete": False, "builtin": False, "missing": ["This installation has no setup record."]},
        "missing": None,
    }
    got = _js(tmp_path, "import { setupLines } from './setupstatus.js';\n"
                        "const STATE = %s; const WORDS = { complete: 'Complete', incomplete: 'Not complete', none: 'No setup record' };\n"
                        "const o = {}; for (const k of Object.keys(STATE)) o[k] = setupLines(STATE[k]);\n"
                        "console.log(JSON.stringify(o));\n" % json.dumps(states))
    assert got["complete"] == ["Checked by Test checker at 2026-12-10T15:00:00Z."]
    assert "No sign-in provider is turned on." in got["incomplete"]
    b = " ".join(got["builtin"])
    assert "can't be updated or marked validated" in b and "a new installation is needed" in b
    assert got["none"] == ["This installation has no setup record."] and got["missing"] == ["The setup state can't be read."]
    src = open(os.path.join(HERE, "admin", "js", "setupstatus.js")).read()
    assert "call(" not in src and "POST" not in src and "PUT" not in src     # a display only: no route can change setup


def test_r26_setup_state_reads_only_shows_no_secret_and_keeps_built_in(monkeypatch):
    class Tx:
        def __enter__(self): return self
        def __exit__(self, *a): return False

    class Pool:
        def tx(self, readonly=False):
            assert readonly, "the setup state only reads"
            return Tx()
    cfg = type("Cfg", (), {})()
    rec = {"checked_at": "2026-12-10T15:00:00Z", "checked_by": "Test checker", "provider": {"check": {"fingerprint": "f" * 64}},
           "first_admin": {"email": "first@example.org"}}
    monkeypatch.setattr(handover.SR, "load", lambda c: rec)
    monkeypatch.setattr(handover, "is_release", lambda c: True)
    monkeypatch.setattr(handover, "record_problems", lambda r, now=None: [])
    monkeypatch.setattr(handover, "settings_problems", lambda c: [])
    monkeypatch.setattr(handover, "database_problems", lambda tx, r: [])
    monkeypatch.setattr(handover, "builtin_setting_problems", lambda c: [])
    monkeypatch.setattr(handover, "builtin_database_problems", lambda tx: [])
    s = handover.setup_state(Pool(), cfg)
    assert s["state"] == "complete" and s["complete"] and not s["builtin"] and s["missing"] == []
    assert s["checked_by"] == "Test checker" and s["checked_at"] == "2026-12-10T15:00:00Z"
    assert "f" * 64 not in json.dumps(s) and "first@example.org" not in json.dumps(s)   # no value from the record
    monkeypatch.setattr(handover, "database_problems", lambda tx, r: [("provider_on", "No sign-in provider is turned on."),
                                                                     ("provider_on", "No sign-in provider is turned on.")])
    s = handover.setup_state(Pool(), cfg)
    assert s["state"] == "incomplete" and s["missing"] == ["No sign-in provider is turned on."]   # each said once
    monkeypatch.setattr(handover, "builtin_database_problems", lambda tx: [("builtin", "A built-in provider is set up.")])
    s = handover.setup_state(Pool(), cfg)
    assert s["builtin"] and s["builtin_words"] == handover.BUILTIN_WORDS and not s["complete"]
    monkeypatch.setattr(handover.SR, "load", lambda c: None)
    s = handover.setup_state(Pool(), cfg)
    assert s["state"] == "none" and s["builtin"]                       # a built-in value is never cleared by a missing record

    def boom(c):
        raise ValueError("unreadable")
    monkeypatch.setattr(handover.SR, "load", boom)
    assert handover.setup_state(Pool(), cfg)["state"] == "unreadable"


def test_r26_health_answer_carries_setup_and_admin_reads_it_on_both_screens():
    src = open(os.path.join(HERE, "oap", "api", "platform", "additions.py")).read()
    body = src[src.index('def health(request'):src.index('@router.get("/jobs"')]
    assert "handover.setup_state(c.pool, c.settings)" in body and '"setup": setup' in body
    assert "if not c.principal.is_sysadmin" in body                    # only a site administrator reads it
    ov = open(os.path.join(HERE, "admin", "js", "overview.js")).read()
    pv = open(os.path.join(HERE, "admin", "js", "providers.js")).read()
    assert "setupTile(health.setup)" in ov and "setupPanel(health.setup)" in ov and "setupPanel(health.setup)" in pv


def test_r26_health_route_gives_the_setup_state_to_a_site_administrator_only(client, world):
    """The live route: a site administrator's health answer carries the setup state (this test world has no setup record,
    so it says so); anyone else is refused the whole answer."""
    r = client.get("/api/v2/oap/health", headers=world.h("sys"))
    st = r.json()["setup"]
    assert r.status_code == 200 and st["state"] in ("none", "incomplete", "complete", "unreadable", "unknown")
    assert isinstance(st["missing"], list) and st["complete"] is (st["state"] == "complete")
    assert client.get("/api/v2/oap/health", headers=world.h("alice")).status_code == 403


def test_the_admin_guide_says_what_the_screens_show():
    """The manual's sentences for R26 and R29 stay true to the screens (the validation-script question, D.4810)."""
    g = open(os.path.join(HERE, "docs", "admin-guide.md")).read()
    for words in ("The **Setup** tile", "can't be updated or marked validated", "a new installation is needed",
                  "**Sign-in providers** shows the same panel", "*Allowed until*", "*Locked since*", "*Locked (no time set)*",
                  "*Unknown*, never as allowed", "shows it at the top of the screen when you sign in"):
        assert words in g, words
