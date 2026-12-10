// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
// Which teams a picker that puts a person in a team may offer (My Teams #1 R45, work list D.4627): a team a site
// administrator has marked not visible is absent from every such picker; showing it again restores it. The site-admin
// lists of teams (Teams, Applications) still list it.

// Not hidden.
export const shown = (teams) => teams.filter((t) => t.visible === undefined || Boolean(Number(t.visible)));

// Not hidden and not archived: a new person can be put there.
export const joinable = (teams) => shown(teams).filter((t) => !Number(t.archived || 0));
