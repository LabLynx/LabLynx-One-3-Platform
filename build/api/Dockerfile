# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# lablynx/lablynxone-api: LabLynx OAP's API (Status row 674). Built from the repository root (build/images.json).
# Reproduces oap-api.service: the code at /opt/lablynx/oap, the exact packages of oap/requirements.txt in
# /opt/lablynx/venvs/oap, migrate before start, uvicorn on 8710 with two workers. Settings come from the file
# OAP_ENV_FILE names (a Swarm secret in the stack); nothing secret is in the image.
# No setuid or setgid file is left in the image (#118 v2 R2): a Swarm task cannot set no-new-privileges, so
# the image holds no privilege to gain. The bits are cleared after the last step that installs anything.
# Node.js 22.23.5 (node-platform, D.3382), the program alone: the record PDF draws a record's TeX with the MathJax files shipped in
# oap/pdf/mathjax, run by node (oap/pdf/texmath.py; #100 R8, #105 R38). Taken from the same pinned image as runner-node;
# no npm, no package. It needs libstdc++ and libgcc, which the python image already carries (apt depends on them).
FROM node:22.23.5-trixie-slim@sha256:f0960f8dc047f358e3fb428f36ccba21732194fa5f0cac849f401e63e62fb9e6 AS node

FROM python:3.14.10-slim-trixie@sha256:22eafb370920ad8b429e0aec3fff433e0669968519f5d60469d83729c138b28b

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
COPY oap/requirements.txt /tmp/requirements.txt
# Platform 0.2.1 (A+ line 6, work list D.3028; D.3380): no critical or high finding with a fix available is left in the image.
# The pinned base is the newest official python:3.14 image, but Debian's later security updates (zlib1g, DSA-6613-1;
# libzstd1, perl-base, util-linux, OpenSSL...) reach it only when upstream rebuilds it, so this step installs every pending
# Debian update, refuses the build if any update is still pending afterwards (one apt would keep back), and refuses it
# unless each package below is at least the version Debian fixed (a later Debian update passes; an older one never does).
# scripts/secreport125/imagemodel.py shows, before any build, what this leaves of the base's findings.
# The build job records each image's ID and the scan is made of the pushed digest, so what an image holds stays provable.
# The base's own pip (/usr/local, with its vendored urllib3, msgpack and setuptools) is removed: nothing runs it, and the
# Platform's packages are in /opt/lablynx/venvs/oap, which the next step makes with ensurepip's own bundled copy.
RUN apt-get update \
 && apt-get -y --no-install-recommends upgrade \
 && ! apt-get -s upgrade | grep -q '^Inst ' \
 && rm -rf /var/lib/apt/lists/* \
 && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' zlib1g)" ge "1:1.3.dfsg+really1.3.1-1+deb13u1" \
 && python -m pip uninstall --yes pip \
 && ! python -c "import pip" 2>/dev/null
# D.2994 (#103 R34 step 2): pg_dump and pg_restore for `oap fresh-compare` and the Platform step's backup and restore,
# which run in this image against the stack's database over TCP (db:5432). The client's major version is the stack's
# PostgreSQL's, 18 (build/stack/lablynxone-stack.yml, postgres:18.7-trixie): Debian trixie's own client is 17, and a
# pg_dump older than the server refuses to dump it. It comes from PostgreSQL's Debian repository, added by Debian's own
# postgresql-common script (its signing key ships in that Debian package), which is then removed; only the client stays.
# ENV PATH below puts /usr/lib/postgresql/18/bin first, so the tools are 18's whatever wrapper is installed.
RUN apt-get update \
 && apt-get install -y --no-install-recommends postgresql-common ca-certificates \
 && /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y \
 && apt-get install -y --no-install-recommends postgresql-client-18 \
 && apt-get purge -y --auto-remove postgresql-common \
 && rm -rf /var/lib/apt/lists/* \
 && /usr/lib/postgresql/18/bin/pg_dump --version | grep -q "(PostgreSQL) 18\." \
 && /usr/lib/postgresql/18/bin/pg_restore --version | grep -q "(PostgreSQL) 18\."
RUN python -m venv /opt/lablynx/venvs/oap \
 && /opt/lablynx/venvs/oap/bin/pip install --no-deps --only-binary=:all: -r /tmp/requirements.txt \
 && /opt/lablynx/venvs/oap/bin/pip uninstall --yes pip \
 && rm -f /tmp/requirements.txt \
 && groupadd --system --gid 10001 oap \
 && useradd --system --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin oap \
 && install -d -o 10001 -g 10001 -m 0750 /var/lib/oap \
 && install -d -o 10001 -g 10001 -m 0700 /var/lib/oap-backups \
 && install -d /opt/lablynx/migration-stores && ln -s /opt/lablynx/oap /opt/lablynx/migration-stores/oap \
 && find / -xdev -type f \( -perm -4000 -o -perm -2000 \) -exec chmod u-s,g-s {} +

COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY oap/ /opt/lablynx/oap/
# D.1750, D.1860 (#123 R20): a RELEASE image (--build-arg PLATFORM_RELEASE=<version>, the build job's `release` verb)
# carries no project held back from every release (boundary.json held_back, "platform"): the held files, catalog entries
# and marked hooks are taken out of the image's copy, and the image is refused if anything held is left, or if the
# code's own version (oap/oap/__init__.py) is not PLATFORM_RELEASE. A demo-site build leaves the argument empty: that is
# where held work is shown. The check and the boundary are removed in the same step.
ARG PLATFORM_RELEASE=
COPY deploy-repo/ci/check_platform_holds.py deploy-repo/boundary.json /tmp/holds/
RUN if [ -n "$PLATFORM_RELEASE" ]; then python3 /tmp/holds/check_platform_holds.py /opt/lablynx/oap \
      --boundary /tmp/holds/boundary.json --strip --version "$PLATFORM_RELEASE" || exit 1; fi \
 && rm -rf /tmp/holds \
 && find / -xdev -type f \( -perm -4000 -o -perm -2000 \) -exec chmod u-s,g-s {} +
COPY build/api/entry.sh /usr/local/bin/lablynxone-api-entry
# #118 D.1572: LabLynx.One's half of a client's migration (scripts/client_migration_stores.py, R18 to R21), so it runs as
# a one-off task of this image, with LabLynx.One scaled to zero:
#   python /opt/lablynx/migration-stores/scripts/client_migration_stores.py --from <2.x data> --to <3.x oap-apps>
# It finds its rule list, allow-list and LabDrive reader by the workspace's layout, so that layout is kept here, with
# the platform's own code (and so its rule list) linked in rather than copied twice (the link is made in the RUN above,
# so clearing setuid bits stays the last step of the last RUN). Standard library only.
COPY scripts/client_migration_stores.py scripts/one_package_migrate.py /opt/lablynx/migration-stores/scripts/
COPY deploy-repo/one-package/allow-list.json /opt/lablynx/migration-stores/deploy-repo/one-package/
COPY eln-ai-studio/services/api/labdrive_store.py /opt/lablynx/migration-stores/eln-ai-studio/services/api/

ENV PATH=/usr/lib/postgresql/18/bin:/opt/lablynx/venvs/oap/bin:$PATH
WORKDIR /opt/lablynx/oap
USER 10001:10001
EXPOSE 8710
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
  CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8710/healthz', timeout=5).status == 200 else 1)"]
ENTRYPOINT ["/usr/local/bin/lablynxone-api-entry"]
CMD ["uvicorn", "oap.main:app", "--host", "0.0.0.0", "--port", "8710", "--workers", "2", "--proxy-headers", "--forwarded-allow-ips", "*", "--no-access-log"]
