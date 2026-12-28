# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# lablynx/lablynxone-runner-node: the standard Node.js runner image (Status row 674; #111 R40, R42, R44).
# Built from the context tools/release/image_context.py stages with its list in build/boundary.oap.json (build/images.json).
#
# Holds Node.js 22.23.5 (the same Node.js 22 major as the demonstration server's application template, /usr/bin/node) and its
# built-in modules, one user that is not root (10001, #111's default app_user), the forwarder and health check of
# build/runner-node/runner.js, and nothing an application could install or compile with: npm, npx, corepack, yarn and
# the system package tools are removed. A package carries its own libraries (R42). The code is mounted read-only at
# /opt/lablynx/app and the data volume at /opt/lablynx/data: the template's paths, so this image's runner list entry is
# code_path /opt/lablynx/app, data_path /opt/lablynx/data.
# Under the provisioning service's /v1 API (the lablynxone stack) the data volume is mounted at /data instead
# (build/stack/provision/host.json, data_path /data), and a new volume is made empty and owned by root. So /data is
# made here too, owned by the runner's user, 0750: an empty volume mounted on a folder the image has takes that
# folder's owner and mode, so the application can write its data folder at start (work list D.2551; lablynx-one
# 2.99.0 stopped with PermissionError on /data on lablynxone-test, 2026-11-18).
# The same image runs an application's units: with OAP_UNIT set, runner.js reads the unit's keys secret, starts
# OAP_UNIT_ENTRY and health-checks OAP_UNIT_PORT (runner.js, "Unit mode"). Nothing in the image differs for a unit.
# A+ line 6 (work list D.3382, after D.3380): the newest Node.js 22 patch (node-platform in build/base-images.json), with
# every pending Debian update installed first (the March base carried 6 critical and 87 high pairs with a published fix:
# perl-base, util-linux, OpenSSL, zlib, and npm's bundled packages, which go with npm). The build is refused if any update
# is still pending afterwards; the package tools are removed only after that. scripts/secreport125/imagemodel.py shows
# what is left of the base's findings: none with a fix.
# #142 line 8.4c (rc4): the build is also refused without Debian's fixed shadow (passwd, login.defs 1:4.17.5-0+deb13u1,
# CVE-2026-150246); rc3's runners were reused from a build made before that fix.
FROM node:22.23.5-trixie-slim@sha256:f0960f8dc047f358e3fb428f36ccba21732194fa5f0cac849f401e63e62fb9e6

RUN apt-get update \
 && apt-get -y --no-install-recommends upgrade \
 && ! apt-get -s upgrade | grep -q '^Inst ' \
 && rm -rf /var/lib/apt/lists/* \
 && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' perl-base)" ge "5.40.1-6+deb13u1" \
 && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' passwd)" ge "1:4.17.5-0+deb13u1" \
 && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' login.defs)" ge "1:4.17.5-0+deb13u1" \
 && groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin app \
 && install -d -m 0755 /opt/lablynx/app /usr/local/lib/lablynx-runner \
 && install -d -o 10001 -g 10001 -m 0750 /opt/lablynx/data \
 && install -d -o 10001 -g 10001 -m 0750 /data \
 && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /opt/yarn-* \
      /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg \
 && rm -f /usr/bin/apt /usr/bin/apt-get /usr/bin/apt-cache /usr/bin/apt-config /usr/bin/apt-mark /usr/bin/apt-key \
      /usr/bin/dpkg /usr/bin/dpkg-deb /usr/bin/dpkg-query /usr/bin/dpkg-split /usr/bin/dpkg-divert \
      /usr/bin/dpkg-statoverride /usr/bin/dpkg-trigger /usr/bin/dpkg-maintscript-helper /usr/bin/dpkg-realpath \
      /usr/bin/dpkg-fsys-usrunmess
COPY build/runner-node/runner.js /usr/local/lib/lablynx-runner/runner.js

ENV NODE_ENV=production
WORKDIR /opt/lablynx/app/server
USER 10001:10001
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=3 \
  CMD ["node", "/usr/local/lib/lablynx-runner/runner.js", "health"]
ENTRYPOINT ["node", "/usr/local/lib/lablynx-runner/runner.js"]
