# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# lablynx/lablynxone-gateway: a unit's gateway (Task 751; #111 v19 R54, open question 22 decided (a)).
# Built from the context tools/release/image_context.py stages with its list in build/boundary.oap.json.
#
# One gateway service per unit, made by the provisioning service on the unit's own network and the application's. It
# holds Python's standard library and build/gateway/gateway.py, and nothing an application could install or compile with.
# Its user, 10002, is only the image's default and is not root: the provisioning service runs each gateway as its own
# unit's user id, from the server's unit range, so 10002 differs from the 10001 the other parts use on purpose and is
# never what a gateway runs as on a server. It carries the fixed list in OAP_GATEWAY_FORWARD and nothing else, and signs
# each connection it carries to the relay with its unit's gateway key (/run/secrets/oap_gateway_key, for the unit named in
# OAP_GATEWAY_CALLER), so the relay knows which unit calls.
# A+ line 6 (work list D.3380, after D.3033): the newest Python 3.14 patch (python-platform in build/base-images.json), with
# every pending Debian update installed first (the May base carried 3 critical and 61 high pairs with a published fix:
# perl-base, util-linux, OpenSSL, zlib...). The build is refused if any update is still pending afterwards; the package
# tools are removed only after that. scripts/secreport125/imagemodel.py shows what is left of the base's findings: none with a fix.
FROM python:3.14.10-slim-trixie@sha256:22eafb370920ad8b429e0aec3fff433e0669968519f5d60469d83729c138b28b

RUN apt-get update \
 && apt-get -y --no-install-recommends upgrade \
 && ! apt-get -s upgrade | grep -q '^Inst ' \
 && rm -rf /var/lib/apt/lists/* \
 && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' perl-base)" ge "5.40.1-6+deb13u1" \
 && groupadd --system --gid 10002 gateway \
 && useradd --system --uid 10002 --gid 10002 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin gateway \
 && install -d -m 0755 /usr/local/lib/lablynx-gateway \
 && rm -rf /usr/local/bin/pip* /usr/local/lib/python3.14/site-packages/pip* /usr/local/lib/python3.14/ensurepip \
      /usr/local/bin/idle* /usr/local/lib/python3.14/idlelib \
 && rm -f /usr/bin/apt /usr/bin/apt-get /usr/bin/apt-cache /usr/bin/apt-config /usr/bin/apt-mark /usr/bin/apt-key \
      /usr/bin/dpkg /usr/bin/dpkg-deb /usr/bin/dpkg-query /usr/bin/dpkg-split /usr/bin/dpkg-divert \
      /usr/bin/dpkg-statoverride /usr/bin/dpkg-trigger /usr/bin/dpkg-maintscript-helper /usr/bin/dpkg-realpath \
      /usr/bin/dpkg-fsys-usrunmess
COPY build/gateway/gateway.py /usr/local/lib/lablynx-gateway/gateway.py

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10002:10002
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python3", "/usr/local/lib/lablynx-gateway/gateway.py", "health"]
ENTRYPOINT ["python3", "/usr/local/lib/lablynx-gateway/gateway.py"]
