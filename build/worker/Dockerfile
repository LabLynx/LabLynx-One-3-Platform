# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# lablynx/lablynxone-worker: LabLynx OAP's background worker (Status row 674). Built from the repository root.
# Reproduces oap/deploy/oap-worker.service: the same code and packages as the api image, `python -m oap.cli worker`.
# Settings come from the file OAP_ENV_FILE names (a Swarm secret in the stack); nothing secret is in the image.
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
RUN python -m venv /opt/lablynx/venvs/oap \
 && /opt/lablynx/venvs/oap/bin/pip install --no-deps --only-binary=:all: -r /tmp/requirements.txt \
 && /opt/lablynx/venvs/oap/bin/pip uninstall --yes pip \
 && rm -f /tmp/requirements.txt \
 && groupadd --system --gid 10001 oap \
 && useradd --system --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin oap \
 && install -d -o 10001 -g 10001 -m 0750 /var/lib/oap

COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY oap/ /opt/lablynx/oap/
# D.1862: a RELEASE image (--build-arg PLATFORM_RELEASE=<version>) carries the same Platform code as the api's release
# image: the held work taken out, refused if anything held is left or the version differs (see build/api/Dockerfile).
ARG PLATFORM_RELEASE=
COPY deploy-repo/ci/check_platform_holds.py deploy-repo/boundary.json /tmp/holds/
RUN if [ -n "$PLATFORM_RELEASE" ]; then python3 /tmp/holds/check_platform_holds.py /opt/lablynx/oap \
      --boundary /tmp/holds/boundary.json --strip --version "$PLATFORM_RELEASE" || exit 1; fi \
 && rm -rf /tmp/holds \
 && find / -xdev -type f \( -perm -4000 -o -perm -2000 \) -exec chmod u-s,g-s {} +

ENV PATH=/opt/lablynx/venvs/oap/bin:$PATH
WORKDIR /opt/lablynx/oap
USER 10001:10001
STOPSIGNAL SIGTERM
CMD ["python", "-m", "oap.cli", "worker"]
