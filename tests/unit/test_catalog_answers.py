# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The API answers as its own catalog says (#103 R11): one run of tests/catalog_requests.json on a scratch Platform.

Each step names a catalog entry (docs/api-contract.json). Before anything is sent, the step itself is checked against
the catalog: its path fits the entry's path, its expected status is one of the entry's status codes, and every field
it checks is a field the entry's answer names. Then the request is sent, in order, as the person the step names, and
the answer must have that status, carry those fields, and hold the values a later read checks (the read-back). The
expected values are written from the catalog and from what each request sends; nothing is compared with any other
system.

A catalog entry no step exercises yet is named in the file's not_yet list with the reason, so the run says exactly
how much of the catalog it covers, and an entry can't be left out silently: every entry is either exercised or
listed, never both, and the list names no entry the catalog lacks.
"""
import copy
import datetime as dt
import json
import os
import re

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
CONTRACT = os.path.join(REPO, "docs", "api-contract.json")
REQUESTS = os.path.join(REPO, "tests", "catalog_requests.json")


def _load():
    with open(CONTRACT, encoding="utf-8") as fh:
        catalog = {e["id"]: e for e in json.load(fh)}
    with open(REQUESTS, encoding="utf-8") as fh:
        table = json.load(fh)
    return catalog, table


def codes_of(entry, shorthand):
    """The status codes a catalog entry lists, with its one-letter shorthand (R, W, C, D) written out."""
    out = set()
    for part in str(entry.get("codes", "")).split(","):
        part = part.strip()
        if not part:
            continue
        if part in shorthand:
            out.update(int(x) for x in shorthand[part].split(","))
        else:
            out.add(int(part))
    return out


def path_fits(template, path):
    """True when a concrete path (its query string left out) fits the catalog's path, each {name} one segment."""
    bare = path.split("?", 1)[0]
    pattern = "^" + re.sub(r"\\\{[^/]+?\\\}", "[^/]+", re.escape(template)) + "$"
    return re.match(pattern, bare) is not None


def field_named(entry, field, also=()):
    """True when the catalog's answer for an entry names the field (as a whole word), or, where the answer is "the
    row fields", "comment object" and the like, the answer or request body of an entry the table's object_named_by
    gives for it (also)."""
    texts = [entry.get("response", "")] + [t for e in also for t in (e.get("response", ""), e.get("body", ""))]
    word = r"(?<![A-Za-z0-9_])%s(?![A-Za-z0-9_])" % re.escape(field)
    return any(re.search(word, t) for t in texts)


def step_problems(step, catalog, shorthand, named_by=None):
    """What is wrong with a step before it is sent: a missing entry, a path that does not fit, an expected status the
    catalog does not list, a checked field the catalog's answer does not name."""
    entry = catalog.get(step["step"])
    if entry is None:
        return ["%s: no such catalog entry" % step["step"]]
    out = []
    if not path_fits(entry["path"], step["path"]):
        out.append("%s: %s does not fit %s" % (step["step"], step["path"], entry["path"]))
    if step["expect"] not in codes_of(entry, shorthand):
        out.append("%s: expects %s, which the catalog does not list (%s)" % (step["step"], step["expect"],
                                                                           entry["codes"]))
    if step.get("keyed_by_id") and "keyed by" not in entry.get("response", ""):
        out.append("%s: reads the answer as keyed by id, which the catalog does not say" % step["step"])
    also = [catalog[i] for i in (named_by or {}).get(step["step"], []) if i in catalog]
    for f in list(step.get("fields", [])) + list(step.get("equals", {})):
        if not field_named(entry, f, also):
            out.append("%s: checks %r, which the catalog's answer does not name" % (step["step"], f))
    return out


def coverage_problems(table, catalog):
    """Every catalog entry is exercised or listed in not_yet, never both, and not_yet names only real entries."""
    used = {s["step"] for s in table["steps"]}
    later = set(table.get("not_yet", {}))
    out = ["%s: neither exercised nor listed in not_yet" % i for i in sorted(set(catalog) - used - later)]
    out += ["%s: exercised and also listed in not_yet" % i for i in sorted(used & later)]
    out += ["%s: in not_yet but not in the catalog" % i for i in sorted(later - set(catalog))]
    out += ["%s: in not_yet with no reason" % i for i in sorted(later) if not str(table["not_yet"][i]).strip()]
    return out


def fill(value, names):
    """Fill {name} placeholders. A string that is exactly one placeholder becomes the saved value itself (an id)."""
    if isinstance(value, str):
        m = re.fullmatch(r"\{(\w+)\}", value)
        if m and m.group(1) in names:
            return names[m.group(1)]
        return re.sub(r"\{(\w+)\}", lambda m: str(names[m.group(1)]) if m.group(1) in names else m.group(0), value)
    if isinstance(value, list):
        return [fill(v, names) for v in value]
    if isinstance(value, dict):
        return {k: fill(v, names) for k, v in value.items()}
    return value


def _rows(body):
    return body if isinstance(body, list) else [body]


def answer_problems(step, status, headers, text, names):
    """What is wrong with an answer: the status, a missing field, a read-back value that differs."""
    label = "%s %s" % (step["step"], step["path"])
    if status != step["expect"]:
        return ["%s: answered %s, expected %s (%s)" % (label, status, step["expect"], text[:200])]
    out = []
    if "body_is" in step and text != step["body_is"]:
        out.append("%s: the bytes differ" % label)
    if "location_ends" in step and not headers.get("location", "").endswith(step["location_ends"]):
        out.append("%s: Location %r" % (label, headers.get("location")))
    wants = step.get("fields") or step.get("equals") or step.get("has") or step.get("contains_id")
    if not wants:
        return out
    try:
        body = json.loads(text)
    except ValueError:
        return out + ["%s: the answer is not JSON" % label]
    rows = list(body.values()) if step.get("keyed_by_id") and isinstance(body, dict) else _rows(body)
    for f in step.get("fields", []):
        if not rows or not isinstance(rows[0], dict) or f not in rows[0]:
            out.append("%s: no field %r in the answer" % (label, f))
    for f, want in fill(step.get("equals", {}), names).items():
        if not isinstance(body, dict) or body.get(f) != want:
            out.append("%s: %s is %r, expected %r" % (label, f, body.get(f) if isinstance(body, dict) else None, want))
    has = fill(step.get("has", {}), names)
    if has and not any(isinstance(r, dict) and all(r.get(k) == v for k, v in has.items()) for r in rows):
        out.append("%s: no row with %r" % (label, has))
    if "contains_id" in step and not any(isinstance(r, dict) and r.get("id") == names[step["contains_id"]]
                                         for r in rows):
        out.append("%s: id %s is not listed" % (label, names[step["contains_id"]]))
    return out


def save_values(step, headers, text, names):
    for name, how in step.get("save", {}).items():
        if how == "location":
            names[name] = int(headers["location"].rstrip("/").rsplit("/", 1)[-1])
            continue
        if how.startswith("header:"):
            names[name] = int(headers[how.split(":", 1)[1]])
            continue
        body = json.loads(text)
        parts = how.split(":")[1:]
        if isinstance(body, dict) and len(parts) == 1:          # json:<field> of a one-object answer
            names[name] = body[parts[0]]
            continue
        if parts[0] == "ids":
            names[name] = [r["id"] for r in body]
            continue
        if parts[0] == "find":
            key, val = parts[1].split("=", 1)
            row = next(r for r in body if str(r.get(key)) == val)
            names[name] = row[parts[2]]
        else:
            names[name] = body[int(parts[0])][parts[1]]


def run_steps(client, world, steps, names):
    problems = []
    for step in steps:
        path = fill(step["path"], names)
        headers = dict(world.h(step["as"])) if step.get("as") else {}
        catalog_method = CATALOG[step["step"]]["method"]
        kw = {"headers": headers}
        if "files" in step:
            kw["files"] = {k: tuple([v[0], v[1].encode()] + v[2:]) for k, v in step["files"].items()}
            kw["data"] = fill(step.get("data", {}), names)
        elif "json" in step:
            kw["json"] = fill(step["json"], names)
        r = client.request(catalog_method, path, **kw)
        found = answer_problems(dict(step, path=path), r.status_code, r.headers, r.text, names)
        problems += found
        if not found:
            save_values(step, r.headers, r.text, names)
        elif step.get("save"):
            break                                    # later steps need what this one should have made
    return problems


CATALOG, TABLE = _load()
SHORT = TABLE["codes_shorthand"]
NAMED_BY = TABLE["object_named_by"]


def test_every_step_fits_its_catalog_entry():
    problems = [p for s in TABLE["steps"] for p in step_problems(s, CATALOG, SHORT, NAMED_BY)]
    assert not problems, "\n".join(problems)


def test_every_catalog_entry_is_exercised_or_listed_with_a_reason():
    assert coverage_problems(TABLE, CATALOG) == []


def test_the_table_and_this_file_carry_no_other_products_words_or_data():
    for name in (REQUESTS, os.path.abspath(__file__)):
        with open(name, encoding="utf-8") as fh:
            text = fh.read().lower()
        for word in ("2." + "x", "elab" + "ftw", "demo-" + "teams", "lablynx" + ".one"):
            assert word not in text, (name, word)


def _approve_catalog_storage(pool, world):
    """The app storage steps' app, catalog-notes, with storage:samples:read and :write approved, as a site administrator
    approves them when making the app's key (D.5805, R3): nothing is reachable before approval."""
    from oap.packages import limits
    with pool.tx() as tx:
        for what in ("read", "write"):
            tx.run("INSERT INTO oap.app_permissions (app, permission, approved_by) VALUES ('catalog-notes', :m, :u) "
                   "ON CONFLICT (app, permission) DO NOTHING", m=limits.ACTING + "storage:samples:" + what, u=world.users["sys"])


def test_every_step_answers_as_the_catalog_says_on_a_scratch_platform(client, pool, world):
    _approve_catalog_storage(pool, world)
    names = {"A": world.teams["A"], "B": world.teams["B"], "C": world.teams["C"], "group": world.group}
    names.update({"%s_id" % k: v for k, v in world.users.items()})
    now = dt.datetime.now(dt.timezone.utc).replace(minute=0, second=0, microsecond=0)
    for day, hour in ((1, 0), (2, 10), (2, 11), (4, 0)):
        at = (now + dt.timedelta(days=day)).replace(hour=hour)
        names["t_%d_%02d" % (day, hour)] = at.strftime("%Y-%m-%d %H:%M:%S") if hour == 0 else at.isoformat()
    problems = run_steps(client, world, TABLE["steps"], names)
    assert not problems, "\n".join(problems)


# ------------------------------------------------------------------------------------------- planted faults
def test_planted_a_status_the_catalog_does_not_list_is_refused():
    step = dict(next(s for s in TABLE["steps"] if s["step"] == "REC-03"), expect=500)
    assert step_problems(step, CATALOG, SHORT)


def test_planted_a_field_the_catalog_does_not_name_is_refused():
    step = copy.deepcopy(next(s for s in TABLE["steps"] if s["step"] == "REC-03"))
    step["fields"].append("not_a_catalog_field")
    assert any("not_a_catalog_field" in p for p in step_problems(step, CATALOG, SHORT, NAMED_BY))


def test_planted_a_path_that_does_not_fit_is_refused():
    step = dict(next(s for s in TABLE["steps"] if s["step"] == "TAG-01"), path="/api/v2/experiments/1/labels")
    assert step_problems(step, CATALOG, SHORT)


def test_planted_a_missing_field_or_changed_read_back_fails_the_answer():
    step = {"step": "REC-03", "path": "/x", "expect": 200, "fields": ["title", "elabid"], "equals": {"title": "A"}}
    good = json.dumps({"title": "A", "elabid": "e"})
    assert answer_problems(step, 200, {}, good, {}) == []
    assert answer_problems(step, 200, {}, json.dumps({"title": "A"}), {})          # a field removed
    assert answer_problems(step, 200, {}, json.dumps({"title": "B", "elabid": "e"}), {})   # read-back changed
    assert answer_problems(step, 423, {}, good, {})                                  # 423 where 200 was expected


def test_planted_an_entry_left_out_of_both_lists_is_named():
    table = copy.deepcopy(TABLE)
    gone = table["steps"][0]["step"]
    table["steps"] = [s for s in table["steps"] if s["step"] != gone]
    assert any(p.startswith(gone + ":") for p in coverage_problems(table, CATALOG))
    table = copy.deepcopy(TABLE)
    table.setdefault("not_yet", {})[TABLE["steps"][0]["step"]] = "planted"
    assert coverage_problems(table, CATALOG)
