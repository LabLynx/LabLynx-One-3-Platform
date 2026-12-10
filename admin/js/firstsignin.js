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
