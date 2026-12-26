# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A lab's public Welcome page (#157 step 4, R14 to R16, R18).

WHAT IT IS. A lab can have a public page at <site>/<lab web name>: whatever the account owner wants to promote, teach or support
the lab's clients with. The owner builds it in a no-code editor from BLOCKS (a heading, text, a picture, a link, a document, a
Sign in button). The editor keeps a DRAFT, previews it, and PUBLISHES it. No HTML is ever accepted: the page is built here from
the blocks, every word of it escaped, so there is nothing for an injected script to be (R14).

THE PURCHASE GATE (R16). The page exists only while the lab holds LabPortal, purchased and not a trial: ONE entitlement lookup,
people/labportal.welcome_allowed(). With no license, a trial, a lapsed license, no published page, or a web name waiting for a
site administrator's review, the public address answers EXACTLY what an address no lab has answers (not_found_page()): the same
status, the same body, so the address never tells a visitor whether a lab exists.

LAPSE. When the license lapses the page goes dark and the web name is held for its owner: it stays the lab's, so no other lab can
take it, and the lab's screen shows the day the 90 days end (HOLD_DAYS). Buying again lights the page, unchanged.

WELL-KNOWN NAMES. A light list of well-known laboratory names is compared with the web name when the page is published, and at
every request. A close match is held for a site administrator's review (review pending) and the page stays dark until approved.

THE ADDRESS (R18). The lab is looked up by the address asked for (labs.resolve), whether it came as a path segment or as the
first label of a host name, and nothing here assumes the path form. The page's links are built from a base the caller names.
"""
import datetime as dt
import html
import re

from .. import errors
from ..audit import writer as audit
from ..db import jsonb
from ..files import filetype
from ..files import store as fstore
from . import labportal as LP
from . import freelimits
from . import labs as L

HOLD_DAYS = 90
TITLE_MAX = 120
TAGLINE_MAX = 300
TEXT_MAX = 5000
SHORT_MAX = 200
URL_MAX = 500
BLOCKS_MAX = 60
FILES_MAX = 100
PICTURE_MAX = 5 * 1024 * 1024
DOCUMENT_MAX = 25 * 1024 * 1024
BLOCK_TYPES = ("heading", "text", "picture", "link", "document", "signin")
PICTURE_TYPES = ("image/png", "image/jpeg", "image/gif", "image/webp")
REFUSED_DOC_TYPES = ("text/html", "application/xhtml+xml", "image/svg+xml", "text/javascript", "application/javascript",
                     "application/x-javascript", "text/xml", "application/xml")
URL_OK = re.compile(r"(https://[^\s<>\"'`\\]+|mailto:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\Z")
NOT_ON = "The Welcome page needs LabPortal, bought for this lab. Ask LabLynx sales."
TRIAL = "A LabPortal trial does not include the public Welcome page."

# R16: a light list of well-known laboratory names. A web name close to one of these is held for a site administrator.
WELL_KNOWN = (
    "labcorp", "questdiagnostics", "quest", "mayoclinic", "mayo", "mayomedicallaboratories", "clevelandclinic", "arup", "arupLaboratories",
    "bioreference", "sonic", "sonichealthcare", "eurofins", "intertek", "sgs", "bureauveritas", "alsglobal", "als", "pace", "paceanalytical",
    "charlesriver", "covance", "iqvia", "syneoshealth", "ppd", "thermofisher", "agilent", "waters", "sigmaaldrich", "merck",
    "pfizer", "novartis", "roche", "genentech", "astrazeneca", "gsk", "glaxosmithkline", "sanofi", "bayer", "moderna", "amgen",
    "johnshopkins", "harvard", "stanford", "mit", "yale", "ucsf", "nih", "cdc", "fda", "who", "epa", "usda", "nist",
    "myriad", "natera", "invitae", "guardanthealth", "illumina", "23andme", "ancestry", "grail", "exactsciences",
    "bioagilytix", "wuxiapptec", "labvantage", "lablynx", "labware", "starlims", "benchling", "limsabc")
WELL_KNOWN = tuple(sorted({w.lower() for w in WELL_KNOWN}))
_SUFFIX = re.compile(r"(labs?|laboratory|laboratories|diagnostics|clinic|inc|llc|ltd|group|health|science|sciences)\Z")

NOT_FOUND_BODY = ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
                  '<title>Not found</title></head><body style="font:15px/1.6 system-ui,sans-serif;max-width:34rem;margin:14vh auto;padding:0 1.5rem">'
                  '<h1 style="font-size:1.25rem">Not found</h1><p>There is nothing at this address.</p></body></html>')
PAGE_CSP = ("default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; "
            "frame-ancestors 'none'")


# ------------------------------------------------------------------------------------------------ well-known names
def _lev(a, b, cap):
    """Edit distance of two short strings, stopping early once it passes cap."""
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        if min(cur) > cap:
            return cap + 1
        prev = cur
    return prev[-1]


def close_to_well_known(web_name):
    """The well-known name a web name is close to (the same, or one or two letters away, ignoring hyphens and a trailing
    labs/diagnostics/clinic and the like), or None. Short names must match closely, so the list does not catch every name."""
    raw = re.sub(r"[^a-z0-9]", "", str(web_name or "").lower())
    if not raw:
        return None
    forms = {raw, _SUFFIX.sub("", raw) or raw}
    for w in WELL_KNOWN:
        for f in forms:
            cap = 0 if len(w) <= 4 else (1 if len(w) <= 7 else 2)
            if len(f) >= 3 and _lev(f, w, cap) <= cap:
                return w
    return None


# ------------------------------------------------------------------------------------------------ the editor's content
def _text(v, field, limit, required=False):
    s = "" if v is None else str(v).replace("\r\n", "\n").replace("\r", "\n")
    s = "".join(ch for ch in s if ch == "\n" or ch == "\t" or ch >= " " and ch != "\x7f").strip()
    if required and not s:
        raise errors.bad("Incorrect value for %s: it cannot be empty" % field)
    if len(s) > limit:
        raise errors.bad("Incorrect value for %s: at most %d characters" % (field, limit))
    return s


def _url(v, field):
    s = str(v or "").strip()
    if len(s) > URL_MAX or not URL_OK.match(s):
        raise errors.bad("Incorrect value for %s: an https:// address, or mailto: and an email address" % field)
    return s


def _file_id(tx, lab_id, v, kind, field):
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise errors.bad("Incorrect value for %s: a file this page holds" % field)
    got = tx.val("SELECT kind FROM oap.lab_welcome_files WHERE id = :i AND lab_id = :l", i=n, l=lab_id) if 0 < n < 2 ** 31 else None
    if got is None:
        raise errors.bad("Incorrect value for %s: no such file on this page" % field)
    if got != kind:
        raise errors.bad("Incorrect value for %s: that file is a %s, not a %s" % (field, got, kind))
    return n


def clean_content(tx, lab_id, raw):
    """The editor's content as it is kept: only known block types, every text trimmed and limited, every address https or mailto,
    every file one this lab holds. Anything else is refused with the field named. HTML is not a thing here: text stays text."""
    if not isinstance(raw, dict):
        raise errors.bad("Incorrect value: send {title, tagline, blocks}")
    blocks = raw.get("blocks") or []
    if not isinstance(blocks, list) or len(blocks) > BLOCKS_MAX:
        raise errors.bad("Incorrect value for blocks: a list of at most %d" % BLOCKS_MAX)
    out = []
    for i, b in enumerate(blocks):
        if not isinstance(b, dict) or b.get("type") not in BLOCK_TYPES:
            raise errors.bad("Incorrect value for blocks[%d]: type is one of %s" % (i, ", ".join(BLOCK_TYPES)))
        t, f = b["type"], "blocks[%d]" % i
        if t == "heading":
            out.append({"type": t, "text": _text(b.get("text"), f + ".text", SHORT_MAX, True)})
        elif t == "text":
            out.append({"type": t, "text": _text(b.get("text"), f + ".text", TEXT_MAX, True)})
        elif t == "picture":
            out.append({"type": t, "file": _file_id(tx, lab_id, b.get("file"), "picture", f + ".file"),
                        "alt": _text(b.get("alt"), f + ".alt", SHORT_MAX), "caption": _text(b.get("caption"), f + ".caption", SHORT_MAX)})
        elif t == "link":
            out.append({"type": t, "text": _text(b.get("text"), f + ".text", 120, True), "url": _url(b.get("url"), f + ".url")})
        elif t == "document":
            out.append({"type": t, "file": _file_id(tx, lab_id, b.get("file"), "document", f + ".file"),
                        "text": _text(b.get("text"), f + ".text", 120)})
        else:
            out.append({"type": t, "text": _text(b.get("text"), f + ".text", 40) or "Sign in"})
    return {"title": _text(raw.get("title"), "title", TITLE_MAX), "tagline": _text(raw.get("tagline"), "tagline", TAGLINE_MAX),
            "blocks": out}


# ------------------------------------------------------------------------------------------------ the gate
def state_of(tx, lab):
    """Why the lab's page is, or is not, live: one of live, unpublished, review, trial, lapsed, not_purchased. (Only the lab's own
    people see this; a visitor sees nothing but live or not found.)"""
    e = LP.lookup(tx, lab["id"])
    if not e["held"]:
        return "lapsed" if e["source"] else "not_purchased"
    if e["trial"]:
        return "trial"
    w = tx.one("SELECT published, review, review_name FROM oap.lab_welcome WHERE lab_id = :l", l=lab["id"])
    if w is None or w["published"] is None:
        return "unpublished"
    if _held_for_review(lab["web_name"], w):
        return "review"
    return "live"


def _held_for_review(web, w):
    return bool(close_to_well_known(web)) and not (w["review"] == "approved" and w["review_name"] == web)


def hold_until(tx, lab):
    """The day the 90 days of a lapsed license end (the address stays the lab's anyway), or None while the license is held."""
    e = LP.lookup(tx, lab["id"])
    if e["held"] or not e["until"]:
        return None
    return (dt.datetime.fromisoformat(e["until"]) + dt.timedelta(days=HOLD_DAYS)).date().isoformat()


def public_lab(tx, address):
    """THE public gate: {lab, content, forwards} for an address whose page is live, else None. Every reason for None looks the
    same to the caller, who answers not_found_page() for it."""
    row = L.resolve(tx, address)
    if row is None or not LP.welcome_allowed(tx, row["id"]):
        return None
    lab = tx.one("SELECT id, name, web_name, branding FROM oap.labs WHERE id = :i", i=row["id"])
    w = tx.one("SELECT published, review, review_name FROM oap.lab_welcome WHERE lab_id = :l", l=lab["id"])
    if w is None or w["published"] is None or _held_for_review(lab["web_name"], w):
        return None
    return {"lab": lab, "content": w["published"], "forwards": row["forwards"]}


def published_files(content):
    return {int(b["file"]) for b in (content or {}).get("blocks", []) if b.get("file") is not None}


# ------------------------------------------------------------------------------------------------ owner side
def _row(tx, lab_id):
    return tx.one("SELECT * FROM oap.lab_welcome WHERE lab_id = :l", l=lab_id)


def _ensure(tx, lab_id):
    tx.run("INSERT INTO oap.lab_welcome (lab_id) VALUES (:l) ON CONFLICT DO NOTHING", l=lab_id)
    return _row(tx, lab_id)


def files_of(tx, lab_id):
    return [{"id": r["id"], "name": r["name"], "kind": r["kind"], "mime": r["mime"], "size": r["size"]} for r in
            tx.all("SELECT id, name, kind, mime, size FROM oap.lab_welcome_files WHERE lab_id = :l ORDER BY id", l=lab_id)]


def view(tx, p, lab_id):
    """The editor's view: the draft, whether a published copy exists, the lab's state, the held address and the files."""
    lab = L._lab(tx, lab_id)
    if not L._can_see(tx, p, lab):
        raise errors.not_found("No lab with that id")
    w = _row(tx, lab["id"])
    st = state_of(tx, lab)
    return {"lab": lab["id"], "web_name": lab["web_name"], "state": st, "live": st == "live",
            "purchased": st in ("live", "unpublished", "review"),
            "words": {"live": "Your Welcome page is live.", "unpublished": "Not published yet.",
                      "review": "Held for a LabLynx administrator, who checks names close to a well-known laboratory.",
                      "trial": TRIAL, "lapsed": "LabPortal has lapsed: the page is dark and your address is held for you.",
                      "not_purchased": NOT_ON}[st],
            "draft": (w["draft"] if w else None) or {}, "has_published": bool(w and w["published"] is not None),
            "published_at": w["published_at"].isoformat() if w and w["published_at"] else None,
            "held_until": hold_until(tx, lab), "close_to": close_to_well_known(lab["web_name"]),
            "public_path": "/" + lab["web_name"], "files": files_of(tx, lab["id"])}


def _may_edit(tx, p, lab):
    L._manager(tx, p, lab)
    if not LP.held(tx, lab["id"]):
        raise errors.forbidden(NOT_ON)
    if LP.lookup(tx, lab["id"])["trial"]:
        raise errors.forbidden(TRIAL)


def save(tx, p, actor, lab_id, body):
    lab = L._lab(tx, lab_id)
    if not L._can_see(tx, p, lab):
        raise errors.not_found("No lab with that id")
    _may_edit(tx, p, lab)
    content = clean_content(tx, lab["id"], body)
    _ensure(tx, lab["id"])
    tx.run("UPDATE oap.lab_welcome SET draft = CAST(:d AS jsonb), updated_at = clock_timestamp(), updated_by = :u WHERE lab_id = :l",
           d=jsonb(content), u=p.user_id, l=lab["id"])
    audit.write(tx, actor, "welcome.save", target="welcome", detail={"lab": lab["id"], "blocks": len(content["blocks"])})
    return view(tx, p, lab["id"])


def publish(tx, p, actor, lab_id):
    lab = L._lab(tx, lab_id)
    if not L._can_see(tx, p, lab):
        raise errors.not_found("No lab with that id")
    _may_edit(tx, p, lab)
    w = _ensure(tx, lab["id"])
    draft = w["draft"] or {}
    if not draft.get("title"):
        raise errors.bad("Give the page a title before you publish it.")
    web = lab["web_name"]
    review = w["review"]
    if close_to_well_known(web) and not (w["review"] == "approved" and w["review_name"] == web):
        review = "pending"
    elif review == "pending":
        review = "none"
    tx.run("UPDATE oap.lab_welcome SET published = CAST(:d AS jsonb), published_at = clock_timestamp(), published_by = :u, review = :r "
           "WHERE lab_id = :l", d=jsonb(draft), u=p.user_id, r=review, l=lab["id"])
    audit.write(tx, actor, "welcome.publish", target="welcome", new=web, detail={"lab": lab["id"], "review": review})
    if review == "pending":
        audit.write(tx, actor, "welcome.review_asked", target="welcome", new=web,
                    detail={"lab": lab["id"], "close_to": close_to_well_known(web)})
    return view(tx, p, lab["id"])


def unpublish(tx, p, actor, lab_id):
    lab = L._lab(tx, lab_id)
    if not L._can_see(tx, p, lab):
        raise errors.not_found("No lab with that id")
    L._manager(tx, p, lab)
    tx.run("UPDATE oap.lab_welcome SET published = NULL, published_at = NULL WHERE lab_id = :l", l=lab["id"])
    audit.write(tx, actor, "welcome.unpublish", target="welcome", detail={"lab": lab["id"]})
    return view(tx, p, lab["id"])


def approve(tx, p, actor, lab_id):
    """A site administrator approves the lab's web name although it is close to a well-known laboratory's."""
    if not p.is_sysadmin:
        raise errors.forbidden("Only a site administrator can approve a web name that is close to a well-known laboratory's.")
    if not p.can_write:
        raise errors.forbidden("This API key is read-only.")
    lab = L._lab(tx, lab_id)
    _ensure(tx, lab["id"])
    tx.run("UPDATE oap.lab_welcome SET review = 'approved', review_name = :n, reviewed_by = :u, reviewed_at = clock_timestamp() "
           "WHERE lab_id = :l", n=lab["web_name"], u=p.user_id, l=lab["id"])
    audit.write(tx, actor, "welcome.review_approved", target="welcome", new=lab["web_name"], detail={"lab": lab["id"]})
    return {"lab": lab["id"], "web_name": lab["web_name"], "review": "approved"}


def refuse(tx, p, actor, lab_id):
    """A site administrator refuses the web name: the page is taken down and leaves the review list, and stays dark until the lab
    chooses another web name or the name is approved. (The review column has no 'refused' value and the schema stays as it is,
    so a refusal is the page unpublished, the review cleared and an audit entry.)"""
    if not p.is_sysadmin:
        raise errors.forbidden("Only a site administrator can refuse a web name that is close to a well-known laboratory's.")
    if not p.can_write:
        raise errors.forbidden("This API key is read-only.")
    lab = L._lab(tx, lab_id)
    _ensure(tx, lab["id"])
    tx.run("UPDATE oap.lab_welcome SET published = NULL, published_at = NULL, review = 'none', review_name = NULL, reviewed_by = :u, "
           "reviewed_at = clock_timestamp() WHERE lab_id = :l", u=p.user_id, l=lab["id"])
    audit.write(tx, actor, "welcome.review_refused", target="welcome", new=lab["web_name"], detail={"lab": lab["id"]})
    return {"lab": lab["id"], "web_name": lab["web_name"], "review": "refused"}


def review_notice(tx):
    """The site administrators' notice that web names wait for review, or None. Made from the list, so it is there until the
    list is empty (no table of its own)."""
    n = len(reviews_all(tx))
    if not n:
        return None
    return {"id": "welcome_review", "kind": "welcome_review", "count": n,
            "message": "%d lab web name%s close to a well-known laboratory's %s waiting for your review (Name reviews)."
                       % (n, "" if n == 1 else "s", "is" if n == 1 else "are")}


def reviews_all(tx):
    return [{"lab": r["id"], "name": r["name"], "web_name": r["web_name"], "close_to": close_to_well_known(r["web_name"]),
             "asked_at": r["published_at"].isoformat() if r["published_at"] else None} for r in
            tx.all("SELECT l.id, l.name, l.web_name, w.published_at FROM oap.lab_welcome w JOIN oap.labs l ON l.id = w.lab_id "
                   "WHERE w.published IS NOT NULL AND w.review <> 'approved' ORDER BY w.published_at, l.id")
            if close_to_well_known(r["web_name"])]


def reviews(tx, p):
    """Labs whose Welcome page is waiting for a site administrator (a site administrator only)."""
    if not p.is_sysadmin:
        raise errors.forbidden("Only a site administrator can read the review list.")
    return reviews_all(tx)


# ------------------------------------------------------------------------------------------------ files
def classify(name, head, size):
    """(mime, kind) of an upload, from its own bytes and name. A picture is a PNG, JPEG, GIF or WebP; a drawing (SVG), a page or a
    script is refused, so nothing a visitor opens can run."""
    mime = filetype.decide(name, head)
    if mime in REFUSED_DOC_TYPES or mime.endswith("+xml") or "script" in mime:
        raise errors.OAPError(415, "That kind of file cannot go on a Welcome page.",
                              "Pictures are PNG, JPEG, GIF or WebP. Documents are PDF, Office, text, spreadsheet or ZIP files.")
    if mime in PICTURE_TYPES:
        if size > PICTURE_MAX:
            raise errors.OAPError(413, "The picture is too large.", "A picture on a Welcome page is at most %d MB." % (PICTURE_MAX >> 20))
        return mime, "picture"
    if size > DOCUMENT_MAX:
        raise errors.OAPError(413, "The document is too large.", "A document on a Welcome page is at most %d MB." % (DOCUMENT_MAX >> 20))
    return mime, "document"


def _check_room(tx, lab, size):
    """A10: a Welcome file counts against the lab owner's storage (the pool of their Free teams); over it, a plain refusal."""
    free = freelimits.owner_free_teams(tx, lab["owner_id"])
    if free:
        freelimits.check_storage(tx, free[0], adding=max(int(size or 0), 1))


def may_add_file(tx, p, lab_id, size=0):
    lab = L._lab(tx, lab_id)
    if not L._can_see(tx, p, lab):
        raise errors.not_found("No lab with that id")
    _may_edit(tx, p, lab)
    if tx.val("SELECT count(*) FROM oap.lab_welcome_files WHERE lab_id = :l", l=lab["id"]) >= FILES_MAX:
        raise errors.conflict("A Welcome page holds at most %d files. Remove one first." % FILES_MAX)
    _check_room(tx, lab, size)
    return lab


def add_file(tx, cfg, p, actor, lab_id, name, mime, kind, sha, size):
    lab = may_add_file(tx, p, lab_id, size)
    fstore.register(tx, fstore.for_settings(cfg), sha, size)
    nm = "".join(ch for ch in str(name or "").replace("\\", "/").rsplit("/", 1)[-1] if ch >= " " and ch != "\x7f").strip()[:255]
    if not nm:
        raise errors.bad("Incorrect value for file: it has no name")
    fid = tx.val("INSERT INTO oap.lab_welcome_files (lab_id, sha256, name, mime, size, kind, created_by) "
                 "VALUES (:l, :s, :n, :m, :z, :k, :u) RETURNING id", l=lab["id"], s=sha, n=nm, m=mime, z=size, k=kind, u=p.user_id)
    audit.write(tx, actor, "welcome.file_add", target="welcome_file", new=nm,
                detail={"lab": lab["id"], "file": fid, "kind": kind, "size": size, "sha256": sha.hex()})
    return {"id": fid, "name": nm, "kind": kind, "mime": mime, "size": size}


def remove_file(tx, cfg, p, actor, lab_id, file_id):
    lab = L._lab(tx, lab_id)
    if not L._can_see(tx, p, lab):
        raise errors.not_found("No lab with that id")
    L._manager(tx, p, lab)
    row = _file(tx, lab["id"], file_id)
    tx.run("DELETE FROM oap.lab_welcome_files WHERE id = :i", i=row["id"])
    fstore.delete_if_unreferenced(tx, fstore.for_settings(cfg), bytes(row["sha256"]))
    audit.write(tx, actor, "welcome.file_remove", target="welcome_file", old=row["name"], detail={"lab": lab["id"], "file": row["id"]})
    return {"removed": row["id"]}


def _file(tx, lab_id, file_id):
    try:
        n = int(file_id)
    except (TypeError, ValueError):
        n = 0
    row = tx.one("SELECT * FROM oap.lab_welcome_files WHERE id = :i AND lab_id = :l", i=n, l=lab_id) if 0 < n < 2 ** 31 else None
    if row is None:
        raise errors.not_found("No such file on this page")
    return row


def owner_file(tx, p, lab_id, file_id):
    lab = L._lab(tx, lab_id)
    if not L._can_see(tx, p, lab):
        raise errors.not_found("No lab with that id")
    return _file(tx, lab["id"], file_id)


def public_file(tx, address, file_id):
    """A file of a live page that the published page names, else None (the caller answers not found)."""
    got = public_lab(tx, address)
    if got is None:
        return None
    try:
        n = int(file_id)
    except (TypeError, ValueError):
        return None
    if n not in published_files(got["content"]):
        return None
    return tx.one("SELECT * FROM oap.lab_welcome_files WHERE id = :i AND lab_id = :l", i=n, l=got["lab"]["id"])


# ------------------------------------------------------------------------------------------------ the page
def _esc(s):
    return html.escape(str(s), quote=True)


def _lum(hexcolor):
    r, g, b = (int(hexcolor[i:i + 2], 16) / 255.0 for i in (1, 3, 5))
    f = lambda c: c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4     # noqa: E731
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)


def _on(color):
    """White or near-black text, whichever reads on this color."""
    return "#ffffff" if _lum(color) < 0.4 else "#14202b"


def theme(branding):
    b = branding or {}
    ok = lambda k, d: b.get(k) if re.fullmatch(r"#[0-9a-fA-F]{6}", str(b.get(k) or "")) else d     # noqa: E731
    primary, accent, text = ok("primary", "#1a5fb4"), ok("accent", "#e8f0fb"), ok("text", "#1f2933")
    logo = b.get("logo") if re.fullmatch(r"data:image/(png|jpeg|gif|webp);base64,[A-Za-z0-9+/]+=*", str(b.get("logo") or "")) else None
    return {"primary": primary, "accent": accent, "text": text, "on_primary": _on(primary), "logo": logo, "own": bool(b)}


CSS = """
*{box-sizing:border-box}
body{margin:0;font:16px/1.65 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:%(text)s;background:#fff}
.bar{background:%(primary)s;color:%(on_primary)s}
.bar .in{max-width:62rem;margin:0 auto;padding:.7rem 1.25rem;display:flex;align-items:center;gap:1rem}
.bar .brand{display:flex;align-items:center;gap:.7rem;font-weight:650;font-size:1.15rem;min-width:0}
.bar .brand img{height:2.4rem;max-width:12rem;object-fit:contain;background:#fff;border-radius:6px;padding:2px}
.bar .brand span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bar a.signin{margin-left:auto;color:%(primary)s;background:%(on_primary)s;text-decoration:none;font-weight:650;padding:.45rem 1.1rem;border-radius:8px;white-space:nowrap}
.hero{background:%(accent)s}
.hero .in{max-width:62rem;margin:0 auto;padding:2.2rem 1.25rem}
.hero h1{margin:0 0 .4rem;font-size:2rem;line-height:1.2}
.hero p{margin:0;font-size:1.15rem;max-width:44rem}
main{max-width:62rem;margin:0 auto;padding:1.5rem 1.25rem 3rem}
main>*{max-width:46rem}
h2{font-size:1.45rem;line-height:1.3;margin:1.8rem 0 .4rem}
p{margin:.6rem 0}
figure{margin:1.2rem 0;max-width:100%%}
figure img{max-width:100%%;height:auto;border-radius:8px;display:block}
figcaption{font-size:.9rem;opacity:.75;margin-top:.3rem}
a.link,a.doc{color:%(primary)s;font-weight:600}
p.l{margin:.5rem 0}
a.big{display:inline-block;margin:1.2rem 0;background:%(primary)s;color:%(on_primary)s;text-decoration:none;font-weight:650;padding:.75rem 1.8rem;border-radius:10px;font-size:1.1rem}
footer{border-top:1px solid #0001;padding:1rem 1.25rem;text-align:center;font-size:.85rem;opacity:.7}
.card{max-width:26rem;margin:9vh auto;padding:2rem 1.5rem;text-align:center}
.card img{max-height:5rem;max-width:80%%;object-fit:contain}
.card h1{font-size:1.4rem;margin:1rem 0 .3rem}
.card a.big{display:block;margin:1.5rem 0 .5rem}
@media (max-width:560px){.hero h1{font-size:1.5rem}.hero p{font-size:1rem}.bar .brand{font-size:1rem}.bar .brand img{height:2rem}}
"""


def _head(title, th):
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<meta name="referrer" content="no-referrer"><title>%s</title><style>%s</style></head>' % (_esc(title), CSS % th))


def _paragraphs(text):
    return "".join("<p>%s</p>" % _esc(p).replace("\n", "<br>") for p in re.split(r"\n\s*\n", text) if p.strip())


def render_page(lab, content, base, file_base, signin_href):
    """The Welcome page as HTML, from the lab's branding and the blocks. base is the page's own address, file_base where a file of
    the page is served (file_base + id) and signin_href where the Sign in button leads. Nothing is trusted: every text is escaped,
    every address was checked when it was saved and is escaped again here."""
    th = theme(lab.get("branding"))
    title = content.get("title") or lab["name"]
    mark = ('<img src="%s" alt="">' % th["logo"]) if th["logo"] else ""
    out = [_head("%s" % title, th), "<body>",
           '<header class="bar"><div class="in"><div class="brand">%s<span>%s</span></div><a class="signin" href="%s">Sign in</a></div></header>'
           % (mark, _esc(lab["name"]), _esc(signin_href))]
    out.append('<section class="hero"><div class="in"><h1>%s</h1>%s</div></section>'
               % (_esc(title), ("<p>%s</p>" % _esc(content["tagline"])) if content.get("tagline") else ""))
    out.append("<main>")
    for b in content.get("blocks", []):
        t = b.get("type")
        if t == "heading":
            out.append("<h2>%s</h2>" % _esc(b.get("text", "")))
        elif t == "text":
            out.append(_paragraphs(b.get("text", "")))
        elif t == "picture":
            cap = ("<figcaption>%s</figcaption>" % _esc(b["caption"])) if b.get("caption") else ""
            out.append('<figure><img src="%s%d" alt="%s">%s</figure>' % (_esc(file_base), int(b["file"]), _esc(b.get("alt", "")), cap))
        elif t == "link":
            out.append('<p class="l"><a class="link" href="%s" rel="noopener noreferrer nofollow" target="_blank">%s</a></p>'
                       % (_esc(b.get("url", "")), _esc(b.get("text", ""))))
        elif t == "document":
            out.append('<p class="l"><a class="doc" href="%s%d" rel="noopener noreferrer" download>%s</a></p>'
                       % (_esc(file_base), int(b["file"]), _esc(b.get("text") or "Download")))
        elif t == "signin":
            out.append('<p><a class="big" href="%s">%s</a></p>' % (_esc(signin_href), _esc(b.get("text") or "Sign in")))
    out.append("</main><footer>%s</footer></body></html>" % ("Sign in with the account your laboratory gave you." if th["own"] else "LabLynx.One"))
    return "".join(out)


def render_signin(lab, go_href, back_href):
    """The lab's own sign-in screen: its branding and a button on to the site's normal sign-in."""
    th = theme(lab.get("branding"))
    mark = ('<img src="%s" alt="%s">' % (th["logo"], _esc(lab["name"]))) if th["logo"] else ""
    return ("%s<body><div class='card'>%s<h1>%s</h1><p>Sign in to work with %s.</p>"
            "<a class='big' href='%s'>Sign in</a><p><a class='link' href='%s'>Back to the page</a></p></div></body></html>"
            % (_head("Sign in - " + lab["name"], th), mark, _esc(lab["name"]), _esc(lab["name"]), _esc(go_href), _esc(back_href)))


def address_of(path_segment=None, host=None, site_host=None):
    """R18: the address a lab is looked up by. A host name that is not the site's own (a lab's own subdomain or domain) names the
    lab by its first label; otherwise the path segment does. Nothing else in the lookup assumes either form."""
    h = str(host or "").split(":", 1)[0].strip().lower()
    s = str(site_host or "").split(":", 1)[0].strip().lower()
    if h and s and h != s and h.endswith("." + s):
        return h[:-(len(s) + 1)].split(".")[0]
    return str(path_segment or "").strip().lower().strip("/")
