# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Who is calling: built once per request from an API key or a session."""
from dataclasses import dataclass, field

MOST_ID = 2 ** 31 - 1                  # the largest id a table holds


@dataclass(frozen=True)
class Principal:
    user_id: int
    team_id: int                       # the current team: where the caller creates
    is_sysadmin: bool = False
    write_exempt: bool = False
    member_teams: frozenset = field(default_factory=frozenset)   # active (not archived) memberships
    admin_teams: frozenset = field(default_factory=frozenset)
    group_ids: frozenset = field(default_factory=frozenset)
    api_key_id: int = None
    can_write: bool = True             # an API key may be read-only
    site_scope: bool = False           # sysadmin service keys only: may act across teams
    via: str = "apikey"                # apikey | session
    firstname: str = ""
    lastname: str = ""
    limit: object = None               # a limited key: {role, app, act_for_scope}; packages/limits.py decides what it may do
    acting: bool = False               # an application's key acting for this person: never signs
    only_team: int = None              # a team-scope key acting: no record of any other team exists for this request
    reads_teams: bool = False          # an application's key on the team reads it holds: any team, on those routes alone
    app_session: int = None            # acting: the application session it presented, named in the audit rows it writes
    job: bool = False                  # an application's key doing a job's work: no person, and only what the job rule opens
    held: frozenset = field(default_factory=frozenset)   # acting or a job: the permissions in force for the application

    @property
    def fullname(self):
        return ("%s %s" % (self.firstname, self.lastname)).strip()

    def is_admin_of(self, team_id):
        return team_id in self.admin_teams

    def is_member_of(self, team_id):
        return team_id in self.member_teams


def fits_a_table(number):
    """Whether this number could be an id. One that could not has no row, and the database must not be asked: it would fail
    rather than find nothing."""
    return 0 < number <= MOST_ID


def id_or_nobody(text):
    """The id a string of digits says, or 0, which is nobody, when it is longer than any id can be."""
    return int(text) if len(text) <= 10 and int(text) <= MOST_ID else 0


def load(tx, user_id, team_id, **extra):
    """A Principal for user_id acting in team_id, read from the database."""
    if not fits_a_table(user_id):
        return None
    u = tx.one("SELECT id, firstname, lastname, is_sysadmin, write_exempt, validated, archived_at, deleted_at "
               "FROM oap.users WHERE id = :id", id=user_id)
    if u is None or u["deleted_at"] is not None or u["archived_at"] is not None:
        return None
    mem = tx.all("SELECT team_id, is_admin FROM oap.memberships WHERE user_id = :id AND NOT is_archived", id=user_id)
    groups = tx.all("SELECT gm.group_id FROM oap.team_group_members gm JOIN oap.team_groups g ON g.id = gm.group_id "
                    "JOIN oap.memberships m ON m.team_id = g.team_id AND m.user_id = gm.user_id AND NOT m.is_archived "
                    "WHERE gm.user_id = :id", id=user_id)
    return Principal(user_id=u["id"], team_id=team_id, is_sysadmin=bool(u["is_sysadmin"]),
                     write_exempt=bool(u["write_exempt"]),
                     member_teams=frozenset(m["team_id"] for m in mem),
                     admin_teams=frozenset(m["team_id"] for m in mem if m["is_admin"]),
                     group_ids=frozenset(g["group_id"] for g in groups),
                     firstname=u["firstname"], lastname=u["lastname"], **extra)
