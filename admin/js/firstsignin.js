// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
// Which first-sign-ins control a provider's row offers (#103 R94; work list D.4290). The Platform refuses to un-name the
// provider named for first sign-ins while any provider is enabled (oap/people/config.py _apply_first_sign_in): the
// named one is changed by naming another enabled provider. So "Stop using" is offered only when no provider is enabled,
// and "Use" only on an enabled provider that is not named. Pure, so node tests it (tests/unit/test_d4290_first_sign_in_action.py).
export function firstAction(p, rows) {
  if (p.first_sign_in) return rows.some((r) => r.enabled) ? null : 'stop';
  return p.enabled ? 'use' : null;
}

// #110 R24 (2) (work list D.4527): what the screen says BEFORE the provider named for first sign-ins is turned off or
// removed. null for any other provider. With two or more providers staying enabled, a choice among them is required
// and sent in the same request (first_sign_in_to); with one staying enabled, that one will be named (the Platform names
// it, and the screen sends it too); with none, there is nothing to choose. Pure, so node tests it
// (tests/unit/test_r110_r24_named_provider_warning.py).
export function leaving(p, rows) {
  if (!p.first_sign_in) return null;
  const stay = rows.filter((r) => r.enabled && r.id !== p.id);
  const lead = `${p.name} is named for first sign-ins: an account that has not signed in yet signs in first only through it.`;
  if (stay.length >= 2) {
    return { text: `${lead} Without it, such an account could not sign in. Choose the provider that takes first sign-ins in its place; both changes are made together or neither is.`,
      choose: stay.map((r) => [r.id, r.name]), to: null };
  }
  if (stay.length === 1) {
    return { text: `${lead} ${stay[0].name} will be named for first sign-ins in its place.`, choose: [], to: stay[0].id };
  }
  return { text: `${lead} No other provider is enabled, so nobody new could sign in.`, choose: [], to: null };
}
