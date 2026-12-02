# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Where one word is found in the records a person may read (LabLynx.One's Search).

A word is looked for in twelve places of a record: its title, its main text, its extra fields, its
custom id, its elabid, its category, its status, its owner's name, its notes, its steps, its tags and
the names (and comments) of the files attached to it. The answer says, for every record that has the
word somewhere, WHERE it was found, in the words Search shows a person ("the title", "a note"...).

The contents of an attached file are never read: only its name and its comment.

THE PERMISSION RULE IS IN THE STATEMENT. The engine's list filter for the caller is one of the
statement's conditions, so a record the caller may not read is never looked at, never counted and
never named; nothing is fetched first and trimmed afterwards. Archived and deleted records (state 2
and 3), deleted notes and steps, and archived or deleted files are never searched.

Matching ignores case and finds a word inside a longer one (ILIKE with the word escaped), so a % or
an _ typed by a person is a character, not a wildcard. Nothing typed is kept or logged.
"""
from ..db import sql_fragment
from ..perms import engine
from .grammar import like_escape

# where it was found, in Search's words, one per column f0 to f11 of the statement below, in this order
LABELS = ("the title", "the write-up", "a field", "the reference number", "the unique id", "the category",
          "the status", "the owner", "a note", "a step", "a tag", "an attached file")
MOST = 20000            # the most records one answer names
MOST_TEAMS = 500
MOST_ONLY = 20000

# The word is :w. Written out whole, so the text handed to the database is the code's own (tests/sqlcheck.py).
COLUMNS = ("(r.title ILIKE :w) AS f0, "
           "(coalesce(r.body, '') ILIKE :w) AS f1, "
           # #103 R117: on a record where a value is hidden from the reader, its fields never say where a word is
           "(coalesce(CAST(r.metadata AS text), '') ILIKE :w AND r.rid <> ALL(CAST(:r117_any AS bigint[]))) AS f2, "
           # lxnum-123: begin (a record's identifier is searched with its custom id: Entry Numbering, held from a Platform release)
           "(coalesce(CAST(r.custom_id AS text), '') ILIKE :w OR EXISTS (SELECT 1 FROM oap.record_identifiers ri "
           "WHERE ri.rid = r.rid AND ri.state = 'held' AND ri.value ILIKE :w)) AS f3, "
           # lxnum-123: instead
           #> "(coalesce(CAST(r.custom_id AS text), '') ILIKE :w) AS f3, "
           # lxnum-123: end
           "(r.elabid ILIKE :w) AS f4, "
           "(coalesce(c.title, '') ILIKE :w) AS f5, "
           "(coalesce(s.title, '') ILIKE :w) AS f6, "
           "(coalesce(u.firstname || ' ' || u.lastname, '') ILIKE :w) AS f7, "
           "EXISTS (SELECT 1 FROM oap.comments cm WHERE cm.rid = r.rid AND cm.deleted_at IS NULL "
           "AND cm.body ILIKE :w) AS f8, "
           "EXISTS (SELECT 1 FROM oap.steps st WHERE st.rid = r.rid AND st.deleted_at IS NULL "
           "AND st.body ILIKE :w) AS f9, "
           "EXISTS (SELECT 1 FROM oap.record_tags rt JOIN oap.tags tg ON tg.id = rt.tag_id "
           "WHERE rt.rid = r.rid AND tg.tag ILIKE :w) AS f10, "
           "EXISTS (SELECT 1 FROM oap.uploads up WHERE up.rid = r.rid AND up.state = 1 "
           "AND (up.real_name || ' ' || coalesce(up.comment, '')) ILIKE :w) AS f11")
ANYWHERE = "f0 OR f1 OR f2 OR f3 OR f4 OR f5 OR f6 OR f7 OR f8 OR f9 OR f10 OR f11"

# THE RECORDS THAT CAN HAVE THE WORD, FOUND FROM INDEXES FIRST. The twelve tests above, made on
# every live record of the teams, were 60 % of the database's busy time in a load run at 150 people: none of
# them can use an index, and the record's text, its extra fields turned into text and four look-ups ran for every record
# of a team of 10,000 on every search. So the statement first gathers the records that CAN hold the word, each place from
# where it is kept: the record's own columns through one trigram index over all of them together (oap.record_find_text,
# migration 0022), the category, status and owner through their own small tables, and notes, steps, tags, files and
# identifiers from their own tables. That set holds every record any of the twelve tests would find (it may hold more:
# the index's text joins the columns with spaces), and the twelve tests then run on it alone, unchanged, so the answer is
# exactly what it was.
CANDIDATES = ("r.rid IN (SELECT q.rid FROM oap.records q WHERE q.kind_id = :k AND q.state = 1 "
              "AND q.team_id = ANY(CAST(:teams AS int[])) "
              "AND oap.record_find_text(q.title, q.body, q.metadata, q.custom_id, q.elabid) ILIKE :w "
              "UNION SELECT q.rid FROM oap.records q JOIN oap.categories qc ON qc.lookup_group = q.lookup_group "
              "AND qc.id = q.category_id WHERE q.kind_id = :k AND q.team_id = ANY(CAST(:teams AS int[])) "
              "AND qc.title ILIKE :w "
              "UNION SELECT q.rid FROM oap.records q JOIN oap.statuses qs ON qs.lookup_group = q.lookup_group "
              "AND qs.id = q.status_id WHERE q.kind_id = :k AND q.team_id = ANY(CAST(:teams AS int[])) "
              "AND qs.title ILIKE :w "
              "UNION SELECT q.rid FROM oap.records q JOIN oap.users qu ON qu.id = q.owner_id "
              "WHERE q.kind_id = :k AND q.team_id = ANY(CAST(:teams AS int[])) "
              "AND coalesce(qu.firstname || ' ' || qu.lastname, '') ILIKE :w "
              "UNION SELECT cm.rid FROM oap.comments cm WHERE cm.deleted_at IS NULL AND cm.body ILIKE :w "
              "UNION SELECT st.rid FROM oap.steps st WHERE st.deleted_at IS NULL AND st.body ILIKE :w "
              "UNION SELECT rt.rid FROM oap.record_tags rt JOIN oap.tags tg ON tg.id = rt.tag_id WHERE tg.tag ILIKE :w "
              "UNION SELECT up.rid FROM oap.uploads up WHERE up.state = 1 "
              "AND (up.real_name || ' ' || coalesce(up.comment, '')) ILIKE :w "
              "UNION SELECT ri.rid FROM oap.record_identifiers ri WHERE ri.state = 'held' AND ri.value ILIKE :w)")


@sql_fragment
def statement(p, narrowed, candidates=True):
    """(SQL, params) for one word: every readable live record of one kind in the teams asked for that
    has it somewhere, with one true or false column per place. candidates=False tests every record (the statement as it
    was before the narrowing; tests/unit/test_where_found_narrowed.py holds the two to the same answer)."""
    perm, params = engine.list_filter(p, engine.READ, "r")
    sql = ("SELECT * FROM (SELECT r.id, " + COLUMNS + " FROM oap.records r "
           "LEFT JOIN oap.categories c ON c.lookup_group = r.lookup_group AND c.id = r.category_id "
           "LEFT JOIN oap.statuses s ON s.lookup_group = r.lookup_group AND s.id = r.status_id "
           "JOIN oap.users u ON u.id = r.owner_id "
           "WHERE r.kind_id = :k AND r.state = 1 AND r.team_id = ANY(CAST(:teams AS int[])) AND " + perm
           + (" AND r.id = ANY(CAST(:only AS int[]))" if narrowed else "")
           + (" AND " + CANDIDATES if candidates else "")
           + ") x WHERE " + ANYWHERE + " ORDER BY id LIMIT :cap")
    return sql, params


def where_found(tx, p, kind, word, teams, only=None, cap=MOST):
    """{record id: [where it was found, ...]} for one word."""
    word = str(word or "")
    if not word.strip() or not teams or (only is not None and not only):
        return {}
    sql, params = statement(p, only is not None)
    from ..records import private_links
    params = dict(params, k=kind.id, teams=sorted({int(t) for t in teams}), cap=int(cap),
                  w="%" + like_escape(word) + "%", r117_any=private_links.hidden_rids(tx, p, kind.id)[0])
    if only is not None:
        params["only"] = sorted({int(i) for i in only})
    out = {}
    for row in tx.all(sql, **params):
        out[int(row["id"])] = [label for i, label in enumerate(LABELS) if row.get("f%d" % i)]
    return out
