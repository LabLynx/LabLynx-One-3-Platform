# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Times: stored UTC, written 'YYYY-MM-DD HH:MM:SS' in the site time zone (as 2.x writes
them), read as that or as ISO 8601 (2.x refuses ISO 8601 with a 'T'; LabLynx OAP accepts both)."""
import datetime as dt
import re
from zoneinfo import ZoneInfo

_tz = {"zone": ZoneInfo("UTC")}          # until set_zone: an unset time zone is UTC (#103 R113 (3))


def set_zone(name):
    _tz["zone"] = ZoneInfo(name)


def zone():
    return _tz["zone"]


def out(value):
    if value is None:
        return None
    if isinstance(value, dt.datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=dt.timezone.utc)
        return value.astimezone(_tz["zone"]).strftime("%Y-%m-%d %H:%M:%S")
    if isinstance(value, dt.date):
        return value.strftime("%Y-%m-%d")
    return str(value)


# ------------------------------------------------------------------ a person's own time zone (D.5152, #103 v45 R126)
# A person may choose their own time zone (their preference time_zone, PATCH /users/me). Records and every time the API
# answers stay as they are: stored UTC, written in the installation's zone above. What a person READS in an export made
# for them (a record's PDF) is shown in their zone, with the zone named. No preference means the installation's zone.
_NAMES = {}


def zone_names():
    """Every zone name a person may choose: the IANA names this interpreter knows."""
    if not _NAMES:
        from zoneinfo import available_timezones
        _NAMES["all"] = frozenset(available_timezones())
    return _NAMES["all"]


def valid_zone(name):
    """A chosen zone's name, or None for no choice (blank or null: the installation's zone). ValueError otherwise."""
    if name is None:
        return None
    s = str(name).strip()
    if not s:
        return None
    if s not in zone_names():
        raise ValueError("not a time zone")
    return s


def person_zone(prefs):
    """The zone a person's times are shown in: their own choice, else the installation's."""
    try:
        name = valid_zone((prefs or {}).get("time_zone"))
    except ValueError:
        name = None
    return ZoneInfo(name) if name else _tz["zone"]


def viewer_zone(tx, p):
    """The zone of the person a principal names (their preference), else the installation's."""
    uid = getattr(p, "user_id", None)
    if not uid:
        return _tz["zone"]
    return person_zone({"time_zone": tx.val("SELECT prefs->>'time_zone' FROM oap.users WHERE id = :u", u=uid)})


def zone_label(zone, when):
    """The zone's short name at that instant, as a person's browser names it in US English (Intl, en-US): the US-style
    letters (CST, CDT, HST, UTC) for the zones of the Americas and Hawaii that have them, else GMT with the offset
    (GMT, GMT+1, GMT+5:30, GMT-3). One rule, so a screen and an export name a zone alike."""
    local = when.astimezone(zone)
    key = getattr(zone, "key", "") or ""
    abbr = local.tzname() or ""
    if key in ("UTC", "Etc/UTC", "Etc/UCT", "UCT", "Universal", "Zulu", "Etc/Universal", "Etc/Zulu"):
        return "UTC"
    if abbr.isalpha() and (key.startswith(("America/", "US/", "Canada/")) or key in ("Pacific/Honolulu", "HST", "EST",
                                                                                   "MST", "EST5EDT", "CST6CDT",
                                                                                   "MST7MDT", "PST8PDT")):
        return abbr
    off = local.utcoffset() or dt.timedelta(0)
    mins = int(off.total_seconds() // 60)
    if not mins:
        return "GMT"
    sign, mins = ("+" if mins > 0 else "-"), abs(mins)
    return "GMT%s%d%s" % (sign, mins // 60, (":%02d" % (mins % 60)) if mins % 60 else "")


def shown(value, zone, seconds=False):
    """A time as a person reads it: in their zone, with the zone named ('2026-12-11 09:15 CST'). value is an aware or
    UTC datetime, or text as out() writes it (the installation's zone) or ISO 8601. A date alone, blank or anything that
    is not a time comes back as it was: a calendar date has no zone."""
    if value is None or value == "":
        return value
    if isinstance(value, dt.datetime):
        v = value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)
    else:
        s = str(value).strip()
        if len(s) < 16 or s[10] not in " T":
            return value
        try:
            v = parse_datetime(s)
        except ValueError:
            return value
    local = v.astimezone(zone)
    return local.strftime("%Y-%m-%d %H:%M" + (":%S" if seconds else "")) + " " + zone_label(zone, v)


def today():
    return dt.datetime.now(_tz["zone"]).date()


_DATE = re.compile(r"^(\d{4})-?(\d{2})-?(\d{2})$")


def parse_date(text):
    """'YYYY-MM-DD' or 'YYYYMMDD' -> date; raises ValueError on anything else, so a
    bad date is a 400, not a 500 as in 2.x."""
    m = _DATE.match(str(text).strip())
    if not m:
        raise ValueError("not a date")
    return dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))


def parse_datetime(text):
    """'YYYY-MM-DD HH:MM:SS' (site time) or ISO 8601 -> aware datetime."""
    s = str(text).strip()
    try:
        v = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("not a date and time")
    if v.tzinfo is None:
        v = v.replace(tzinfo=_tz["zone"])
    return v
