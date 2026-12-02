# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# lablynx/lablynxone-admin: LabLynx OAP Admin's screens (Status row 674). Built from its staged release context (build/images.json).
# LabLynx OAP Admin is static files with no server code (#110). The demonstration server serves oap/admin from
# /opt/lablynx/oap-demo/admin/; here the same files are served by nginx on 8080, as nginx's own unprivileged user, and
# the front proxies /admin/ to it.
# A+ line 6 (work list D.3382): nginx's current stable line, 1.30 on Alpine 3.24 (nginx-platform in build/base-images.json;
# the 1.28 line is no longer rebuilt upstream), with every pending Alpine update installed and the build refused if one is
# still pending afterwards. scripts/secreport125/imagemodel.py shows what is left of the base's findings: none.
FROM nginx:1.30.8-alpine@sha256:8eb04fe3b385090e9aa02961f77398ad09b6bf33ab07f6669a5bb7acce22c0d3

RUN apk upgrade --no-cache \
 && ! apk upgrade --no-cache --simulate | grep -q 'Upgrading ' \
 && rm -f /etc/nginx/conf.d/default.conf
COPY build/admin/nginx.conf /etc/nginx/nginx.conf
COPY build/admin/admin.conf /etc/nginx/conf.d/admin.conf
COPY admin/ /srv/oap-admin/

USER nginx
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/admin-healthz"]
# The image's own entry scripts edit /etc/nginx as root; this image needs none of them.
ENTRYPOINT ["nginx", "-g", "daemon off;"]
