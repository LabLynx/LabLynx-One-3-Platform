# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
# TARGETS: a scratch Platform on a private PostgreSQL server, and the Admin program's own scripts under node (no network)
"""#103 R100, SF#18 (D.2992-F017): the Timestamping settings warn when no authority certificate is set.

A timestamp is called trusted only when it verifies against ts_cert (oap/signing/trust.py). Without one, every
timestamp made reads "not verified", and with ts_require_trusted on, none is accepted. The Admin program's
Timestamping group says which, from the same three settings GET /config answers, and says nothing once the
certificate is set or while timestamping is not set up at all."""
import json
import os
import shutil
import subprocess

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
JS = os.path.join(HERE, "admin", "js")
CONFIG = "/api/v2/config"


def _node(tmp_path, body):
    d = tmp_path / "js"
    shutil.copytree(JS, d)
    (d / "package.json").write_text('{"type": "module"}')
    (d / "run.mjs").write_text(body)
    out = subprocess.run(["node", str(d / "run.mjs")], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def test_the_warning_says_what_a_missing_certificate_does(tmp_path):
    got = _node(tmp_path, """
import { timestampWarning as w } from './settings.js';
const PEM = '-----BEGIN CERTIFICATE-----\\nMII\\n-----END CERTIFICATE-----';
console.log(JSON.stringify({
  unset: w({}), offNoUrl: w({ ts_require_trusted: '0', ts_url: '' }),
  urlNoCert: w({ ts_url: 'https://tsa.example.test' }), blankCert: w({ ts_url: 'https://tsa.example.test', ts_cert: '  ' }),
  required: w({ ts_require_trusted: '1' }), requiredUrl: w({ ts_require_trusted: 'on', ts_url: 'https://tsa.example.test' }),
  certSet: w({ ts_url: 'https://tsa.example.test', ts_cert: PEM }), certRequired: w({ ts_require_trusted: '1', ts_cert: PEM }),
}));""")
    assert got["unset"] is None and got["offNoUrl"] is None          # timestamping not set up: nothing to warn about
    assert got["urlNoCert"] == got["blankCert"]
    assert "No authority certificate is set" in got["urlNoCert"] and '"not verified"' in got["urlNoCert"]
    assert got["required"] == got["requiredUrl"]
    assert "every new timestamp is refused" in got["required"]
    assert got["certSet"] is None and got["certRequired"] is None


def test_the_timestamping_group_shows_it_and_refreshes_it_after_a_save():
    with open(os.path.join(JS, "settings.js"), encoding="utf-8") as fh:
        src = fh.read()
    assert "const WARNINGS = { Timestamping: timestampWarning };" in src
    assert "h('legend', null, legend), warning(legend)," in src       # drawn in its own fieldset, under the legend
    assert "role: 'status'" in src                                    # read out by a screen reader when it changes
    save = src[src.index("conf = await call('PATCH', '/config', send);"):]
    assert save.index("showWarnings();") < save.index("say(savedWords(count));")
    assert src.count("showWarnings();") == 2                          # when the form is drawn, and after each save


def test_config_answers_the_three_settings_the_warning_reads(client, world, pool):
    with pool.tx() as tx:
        before = tx.all("SELECT name, value FROM oap.site_config WHERE name IN ('ts_url', 'ts_cert', 'ts_require_trusted')")
    try:
        r = client.patch(CONFIG, json={"ts_url": "https://tsa.example.test", "ts_cert": "", "ts_require_trusted": "1"},
                         headers=world.h("sys"))
        assert r.status_code == 200, r.text
        got = client.get(CONFIG, headers=world.h("sys")).json()
        assert got["ts_url"] == "https://tsa.example.test"
        assert not (got.get("ts_cert") or "").strip()
        assert str(got["ts_require_trusted"]) == "1"
    finally:
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.site_config WHERE name IN ('ts_url', 'ts_cert', 'ts_require_trusted')")
            for row in before:
                tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, :v)", n=row["name"], v=row["value"])
