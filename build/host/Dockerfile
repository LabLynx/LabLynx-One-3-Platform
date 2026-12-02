# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# lablynx/lablynxone-host: LabLynx OAP Host under the Swarm driver (Status row 674; #111 R46). Built from the repository
# root (build/images.json).
#
# Reproduces oap-host.service: the Host's code at /opt/lablynx/oap-host-current/server on PYTHONPATH, its one library
# (cryptography) exactly as /opt/lablynx/oap-host-env holds it today (build/host/requirements.lock), and
# `python -m oap_host serve`. On a client's server the Host's whole world is a folder, /srv/oap-host (`--root`): its
# settings arrive there read-only as Swarm configs (host.json, the publisher file, the web settings), its state, backup
# store, code volume and route folder are volumes, and its two credentials are Swarm secrets, which the links made below
# put where host.json's key_file settings point. The relay service runs from this image too, with `oap_host relay`, and
# reads the list the Host writes to /srv/oap-host/etc/oap-relay (relay_list), a volume both mount. No Docker socket and no Swarm rights: the Host asks LimStudio (#111 R41).
# A+ line 6 (work list D.3380, after D.3033): the newest Python 3.14 patch (python-platform in build/base-images.json), with
# every pending Debian update installed first (the May base carried 3 critical and 61 high pairs with a published fix:
# perl-base, util-linux, OpenSSL, zlib...). The build is refused if any update is still pending afterwards.
# scripts/secreport125/imagemodel.py shows what is left of the base's findings: none with a fix.
FROM python:3.14.10-slim-trixie@sha256:22eafb370920ad8b429e0aec3fff433e0669968519f5d60469d83729c138b28b

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
COPY build/host/requirements.lock /tmp/requirements.lock
# The base's own pip (/usr/local) is removed as in the api image: nothing runs it, and the Host's one library is in
# /opt/lablynx/oap-host-env, which the next step makes with ensurepip's own bundled copy.
RUN apt-get update \
 && apt-get -y --no-install-recommends upgrade \
 && ! apt-get -s upgrade | grep -q '^Inst ' \
 && rm -rf /var/lib/apt/lists/* \
 && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' perl-base)" ge "5.40.1-6+deb13u1" \
 && python -m pip uninstall --yes pip \
 && ! python -c "import pip" 2>/dev/null
RUN python -m venv /opt/lablynx/oap-host-env \
 && /opt/lablynx/oap-host-env/bin/pip install --no-deps --only-binary=:all: -r /tmp/requirements.lock \
 && /opt/lablynx/oap-host-env/bin/pip uninstall --yes pip \
 && rm -f /tmp/requirements.lock \
 && groupadd --system --gid 10001 oap-host \
 && useradd --system --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin oap-host \
 && install -d -m 0755 /srv/oap-host/etc/oap-host /srv/oap-host/usr/local/lib/oap \
 && install -d -o 10001 -g 10001 -m 0750 /srv/oap-host/var/lib/oap-host /srv/oap-host/var/lib/oap-host/app-backups \
      /srv/oap-host/etc/oap-relay /srv/oap-host/etc/oap-apps \
 && install -d -o 10001 -g 10001 -m 0755 /srv/oap-host/opt/lablynx/apps /srv/oap-host/etc/oap-host/routes \
 && ln -s /run/secrets/oap_host_api_key /srv/oap-host/etc/oap-host/host.key \
 && ln -s /run/secrets/oap_host_provisioner_key /srv/oap-host/etc/oap-host/provisioner.key

COPY oap/host/oap_host/ /opt/lablynx/oap-host-current/server/oap_host/
# The runners' registry digests, written by lablynxone-build after it pushed them (task 789; swarm.py RUNNER_DIGESTS).
COPY build/host/runner-digests.json /opt/lablynx/oap-host-current/runner-digests.json

ENV PATH=/opt/lablynx/oap-host-env/bin:$PATH PYTHONPATH=/opt/lablynx/oap-host-current/server
USER 10001:10001
CMD ["python", "-m", "oap_host", "--root", "/srv/oap-host", "serve"]
