# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# lablynx/lablynxone-db: the lablynxone stack's PostgreSQL, for its db and backup services (Platform 0.3.0; A+ line 6;
# work list D.3031, route b). Built from the context tools/release/image_context.py stages with its list in build/boundary.oap.json (build/images.json), FROM the pinned official image, which it
# changes in three ways only:
#   1. (in steps, so a failure names its step) Debian's pending security updates are installed, and the build is refused unless zlib1g and the four krb5 libraries
#      are at least the versions Debian fixed (DSA-6613-1 and DSA-6650-1). The official postgres:18.7-trixie was still built on
#      the 2026-11-05 debian:trixie on 2026-11-23, so it carried both (the digest re-pinned 2026-11-25, D.3380, carries both
#      fixes but not libzstd1's). The build is also refused if any update is still pending afterwards (one apt would keep
#      back; held packages are not pending). PostgreSQL's own packages are held, so the server
#      stays exactly 18.7, the build checks it, and the data directory is used as it is: same major version, same PGDATA
#      (/var/lib/postgresql/18/docker, the image's own), same volume, no dump and restore.
#   2. gosu is removed. The image's entry point uses it only to drop from root to postgres, and the stack starts db and backup
#      as postgres already (user: postgres), so it never ran; its Go standard library carried 26 findings, 1 critical.
#   3. No setuid or setgid file is left (#118 v2 R2, as the api image), and the image runs as postgres unless told otherwise.
#   4. (Platform 1.0.0; #103 R99, R103; work list D.3164) PostgreSQL serves TLS only. The entry point is build/db/lablynxone-db
#      serve, which starts the official entry point with ssl=on, the certificate and key the stack mounts (a Swarm config
#      and a Swarm secret, made at setup by `lablynxone-db make-tls`), TLS 1.3 at least, and build/db/pg_hba.conf (over
#      the network: TLS and a password only). Without a certificate and key it refuses to start. A new database also gets
#      the platform's runtime role, a normal account that owns the database (lablynxone-db runtime-role, run by the
#      official initialization), so the platform never runs as the superuser. No key is in the image.
# Nothing else: the initialization, the settings and the data layout are the official image's.
# A Platform release builds it (it declares ARG PLATFORM_RELEASE: sales-deploy/lablynxone-build/lablynxone-build.py), so
# every Platform release carries its own patched database image beside the api and the worker.
FROM postgres:18.7-trixie@sha256:c699303802144847d238196173655dbbecf7a96aeca1565f2b02eb671a1f0b6b

ARG PLATFORM_RELEASE=
ENV DEBIAN_FRONTEND=noninteractive
# Three steps, each traced (set -x), so a failed build names the command that failed (the first dry run on 2026-12-02 failed
# with apt's exit code 100 inside one long step and did not say which). The versions checked in step 2 exist in Debian's
# indexes: krb5 1.21.3-5+deb13u2 in trixie-security, PostgreSQL 18.7 (pgdg 18.7-1.pgdg13+2 in the base, +5 in the index).
# Only INSTALLED packages are held (second dry run, 2026-12-03, Umar): dpkg-query -W also lists names dpkg merely knows
# (status "un"), and apt-mark refuses those with exit code 100. The second status letter "i" means installed. The build
# is refused unless the server package itself ends up held, so the 18.7 pin can never quietly fall away.
RUN set -eux; apt-mark hold $(dpkg-query -W -f='${db:Status-Abbrev} ${Package}\n' 'postgresql*' 'libpq*' 2>/dev/null | awk '$1 ~ /^.i/ {print $2}'); \
    apt-mark showhold | grep -qx 'postgresql-18'; \
    apt-get -o Acquire::Retries=5 update; \
    apt-get -y --no-install-recommends -o Dpkg::Options::=--force-confold upgrade; \
    if apt-get -s upgrade | grep '^Inst '; then echo 'updates are still pending'; exit 1; fi; \
    rm -rf /var/lib/apt/lists/*
RUN set -eu; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' zlib1g)" ge "1:1.3.dfsg+really1.3.1-1+deb13u1"; \
    for p in libkrb5-3 libgssapi-krb5-2 libk5crypto3 libkrb5support0; do \
      dpkg --compare-versions "$(dpkg-query -W -f='${Version}' "$p")" ge "1.21.3-5+deb13u2" || { echo "$p is older than 1.21.3-5+deb13u2"; exit 1; }; done; \
    postgres -V | grep -E "\(PostgreSQL\) 18\.7( |$)"
# The ssl-cert package's placeholder key and certificate, made once when the official image was built, so the same for
# everyone who pulls it (third dry run, 2026-12-03, task 1177). PostgreSQL here never uses them: its TLS uses only the
# certificate and key the stack mounts (4, above). They are deleted, the build is refused if either is still there or if
# the stock settings turn TLS on (it is turned on only by the start program, with the stack's certificate), and the release's layer check refuses the final image if the key is still in it (known_base_keys).
RUN rm -f /etc/ssl/private/ssl-cert-snakeoil.key /etc/ssl/certs/ssl-cert-snakeoil.pem \
 && ! test -e /etc/ssl/private/ssl-cert-snakeoil.key && ! test -e /etc/ssl/certs/ssl-cert-snakeoil.pem \
 && ! grep -Eq '^[[:space:]]*ssl[[:space:]]*=[[:space:]]*on' /usr/share/postgresql/postgresql.conf.sample
RUN rm -f /usr/local/bin/gosu \
 && ! command -v gosu \
 && find / -xdev -type f \( -perm -4000 -o -perm -2000 \) -exec chmod u-s,g-s {} +

# D.4615 (7.1, 2026-12-09): a COPY with --chmod that creates its target's folder can give the new folder that mode too;
# with 0644 postgres could not enter /usr/local/share/lablynxone-db, and serve refused at every start ("the access rules
# ... missing, empty or unreadable"). The folders are made 0755 first, and the build is refused below unless the
# image's own user can read and run what the start program takes from the image.
RUN mkdir -p -m 0755 /usr/local/share/lablynxone-db /etc/lablynxone-db /etc/lablynxone-db/tls
COPY --chmod=0755 build/db/lablynxone-db /usr/local/bin/lablynxone-db
COPY --chmod=0644 build/db/pg_hba.conf /usr/local/share/lablynxone-db/pg_hba.conf
RUN printf '#!/bin/sh\nexec /usr/local/bin/lablynxone-db runtime-role\n' > /docker-entrypoint-initdb.d/10-lablynxone-runtime-role.sh \
 && chmod 0755 /docker-entrypoint-initdb.d/10-lablynxone-runtime-role.sh

USER postgres
RUN test -r /usr/local/share/lablynxone-db/pg_hba.conf && test -s /usr/local/share/lablynxone-db/pg_hba.conf \
 && test -r /usr/local/bin/lablynxone-db && test -x /usr/local/bin/lablynxone-db \
 && test -r /docker-entrypoint-initdb.d/10-lablynxone-runtime-role.sh && test -x /docker-entrypoint-initdb.d/10-lablynxone-runtime-role.sh \
 && test -x /etc/lablynxone-db/tls
ENTRYPOINT ["/usr/local/bin/lablynxone-db", "serve"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=5 CMD ["pg_isready", "-q"]
