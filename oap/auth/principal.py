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
    held: frozenset = field(default_factory=frozenset)   # acting, a job or a key alone: the permissions in force for the application
    stands_in: frozenset = field(default_factory=frozenset)   # a key alone: the permission standing in for a site administrator on this route
    review_teams: frozenset = field(default_factory=frozenset)   # teams whose corrections (and wrong copies) this person reviews as a team administrator, when the lab's setting says so (R104)
    named_sysadmin: bool = False       # acting: the person the request names is a site administrator. It gives no site administrator's power (is_sysadmin stays false); only a route that says so reads it (records/field_names.py)
    grant: object = None               # a key made under an access grant: {id, routes} (auth/grants.py, #103 R114)
    isolated: bool = False             # the site keeps teams apart (team_isolation, D.5714): nothing of a team the person is not a member of exists for them

    def stands_in_for(self, permission):
        """Whether an application's key alone holds this permission where a site administrator is otherwise needed. It is
        set for one request on the one route packages/limits.py opens with it, never for a person."""
        return bool(self.limit) and not self.acting and permission in self.stands_in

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


def isolation_on(value):
    """team_isolation (D.5714, John 2026-12-23 11:45 AM CST: "teams are truly isolated"): on unless a site administrator set
    it to 0. On, a person reaches nothing of a team they are not an active member of: no record, whatever its sharing base or
    list says, no status or category the team's own records do not use, no storage unit, team name or count of it. A
    site-scope key (a site administrator's service reads) is not a person and still reads every team."""
    return str(value if value is not None else "1").strip().lower() not in ("0", "false", "no", "off")


def load(tx, user_id, team_id, **extra):
    """A Principal for user_id acting in team_id, read from the database."""
    if not fits_a_table(user_id):
        return None
    # The person, their memberships and their team groups in ONE statement. Every request reads who is asking,
    # an acting request twice, and the three reads were three round trips each time.
    u = tx.one("SELECT u.id, u.firstname, u.lastname, u.is_sysadmin, u.write_exempt, u.validated, u.valid_until, u.archived_at, u.deleted_at, "
               "ARRAY(SELECT m.team_id FROM oap.memberships m WHERE m.user_id = u.id AND NOT m.is_archived) AS member_teams, "
               "ARRAY(SELECT m.team_id FROM oap.memberships m WHERE m.user_id = u.id AND NOT m.is_archived "
               "AND m.is_admin) AS admin_teams, "
               "ARRAY(SELECT gm.group_id FROM oap.team_group_members gm JOIN oap.team_groups g ON g.id = gm.group_id "
               "JOIN oap.memberships m ON m.team_id = g.team_id AND m.user_id = gm.user_id AND NOT m.is_archived "
               "WHERE gm.user_id = u.id) AS group_ids, "
               "(SELECT value FROM oap.site_config WHERE name = 'correction_approvers' AND NOT is_secret) AS correction_approvers, "
               "(SELECT value FROM oap.site_config WHERE name = 'team_isolation' AND NOT is_secret) AS team_isolation "
               "FROM oap.users u WHERE u.id = :id", id=user_id)
    if u is None or u["deleted_at"] is not None or u["archived_at"] is not None:
        return None
    # #103 R93 (4a), R113: approved and not past an end date, read now from the database on every request
    from ..people.standing import in_standing
    if not in_standing(u["validated"], u["valid_until"]):
        return None
    # #103 R104 (4): the lab says who approves corrections; with team_admin, a team's administrators review its corrections
    review = frozenset(u["admin_teams"] or ()) if u["correction_approvers"] == "team_admin" else frozenset()
    return Principal(user_id=u["id"], team_id=team_id, is_sysadmin=bool(u["is_sysadmin"]), review_teams=review,
                     write_exempt=bool(u["write_exempt"]),
                     member_teams=frozenset(u["member_teams"] or ()),
                     admin_teams=frozenset(u["admin_teams"] or ()),
                     group_ids=frozenset(u["group_ids"] or ()),
                     firstname=u["firstname"], lastname=u["lastname"],
                     isolated=isolation_on(u["team_isolation"]), **extra)
