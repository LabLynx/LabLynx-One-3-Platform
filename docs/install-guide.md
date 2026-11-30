<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright (c) 2026 LabLynx, Inc. -->
# LabLynx Open Application Platform: install guide

How to install LabLynx OAP: the platform first, then the
LabLynx OAP Admin program in front of it.

## The platform

Follow **Install** in the repository's `README.md`: the virtual environment, the settings, the database
migrations and the first site administrator. Then put a web server in front of it, with the platform under
a path such as `/oap/`, and set `OAP_ROOT_PATH` to that path.

Every write made with a browser session needs the session's forged-request token, on a new installation
and every other, and no setting turns that off. API keys are unaffected. A write with a session is refused
whatever token it carries when the browser shows it came from anywhere but `OAP_BASE_URL` exactly, so that address has to
be the one people use, with no slash at the end. A read with a session is refused when the browser says it came from
another address, unless the whole tab is moving there. A server calling the platform is not affected. Every answer from
the platform carries `Cross-Origin-Resource-Policy: same-origin`, so a page elsewhere cannot load it.

The platform fetches two addresses a site administrator sets: an identity provider's metadata source and the
timestamping authority. It never fetches one inside the server's own network (this machine, the cloud provider's
instance metadata, private, shared or reserved addresses), checked on the address the name resolves to and on every
redirect. An installation whose identity provider or timestamping authority is on its own private network names those
addresses or networks in `OAP_OUTBOUND_ALLOW`, comma-separated, each a single address or a whole network in CIDR form (address/prefix). The
setting is in the environment file only; no API route changes it.

The session cookie's path is `OAP_SESSION_COOKIE_PATH`, else `OAP_ROOT_PATH`, else `/`. Name `/` when another program on
the same host reads the session.

**A cookie at path `/`.** On a host to itself, or a host shared only with the one named application, set
`OAP_SESSION_COOKIE_HOST_PREFIX=1`. The session and sign-in cookies then carry the `__Host-` names, a browser refuses one
set by any other host, and the platform reads only those names. It will not start with this on and a path other than `/`,
or with an `OAP_BASE_URL` that is not https, and it will not start with this off beside the named application. Turning it
on signs everyone out once. An install whose cookie must carry a path keeps the plain names.

### What a new server sets up for itself at start

A server provisioned with only its settings and secrets has an empty database, so nobody can sign in to set it up. Three
settings let it set itself up when it starts. Each is used only while the platform lacks what it names, so an
installation set up by hand is never changed, and the environment wins over the settings file for all three.

| Setting | What happens at start |
|---|---|
| `OAP_FIRST_ADMIN_EMAIL` | While there is no site administrator, and none was ever made this way, the account with that address is made or found and becomes one, in the oldest team, or in a new team named Home. It happens once: removing that administrator later does not bring it back. That person then signs in through the provider as usual. |
| `OAP_HOST_KEY` | The Host's own key on this server, 64 lowercase hex characters, the same value the Host holds. The platform keeps only its HMAC, on a key of the Host's role, in the oldest team. A new value revokes the key an earlier value made. |
| `OAP_IDP_METADATA_URL` | While there is no identity provider, that https metadata address is added as a source and fetched. When it names exactly one identity provider, that provider is enabled, reading the `email`, `firstname` and `lastname` attributes. A federation aggregate that names several is added with every provider disabled, and a sysadmin enables the site's own one on the Sign-in providers screen. A later refresh of a source changes only the providers that source added, never one made by hand or by another source, and it never replaces a provider's certificates unless the source has a metadata signing certificate the document's signature verifies with (Administrator's Guide, *Metadata sources*). A fetch that fails is tried again at the next start; the platform still starts. |

Every change is in the audit log, made by the system and naming the setting.

## Where applications answer

Each application answers at a host of its own, never at the platform's. That comes from one file, root-owned, at
`/usr/local/lib/oap/oap-web.json`. No API route reaches it, and a package cannot name an address. With no valid file,
no application opens. Name the file in `OAP_WEB_SETTINGS_FILE` so the platform can send a sign-in back to the right place.

```json
{"apps_domain": "apps.example.org", "host_prefix": "", "platform_host": "lab.example.org",
 "reserved_hosts": ["lab.example.org"],
 "certificate": "/etc/tls/apps/fullchain.pem", "certificate_key": "/etc/tls/apps/privkey.pem",
 "shared_site": false, "own_publishers": [], "publishers_file": "/etc/oap-host/publishers.json", "sites": {}}
```

| Setting | What it says |
|---|---|
| `apps_domain`, `host_prefix` | An application's host is `<host_prefix><name>.<apps_domain>`. `OAP_APPS_DOMAIN` and `OAP_APPS_HOST_PREFIX` state the same two values for the platform, which will not start if they disagree with this file |
| `reserved_hosts` | Hosts an application name can never take |
| `platform_host` | The host in `OAP_BASE_URL`, or `other_platform_hosts` must name that host. The platform will not start otherwise |
| `platform_env` | The platform's settings file. On a shared site or beside the named application it must turn on `OAP_SESSION_COOKIE_HOST_PREFIX`, or no route opens |
| `other_platform_hosts` | Optional. Any other host that holds a person's session here, such as LabLynx OAP Admin's. Each is judged as `platform_host` is: an application cannot take it, the domain cannot be it or lie below it, and sharing its site needs `shared_site` |
| `certificate`, `certificate_key` | A wildcard for the domain. It covers one label, which is why a host is one label under it |
| `shared_site`, `own_publishers` | See below |
| `other_organizations`, `lablynx_publisher` | See below |
| `sites` | See a domain of its own, below |

If the file named in `OAP_WEB_SETTINGS_FILE` is missing, the platform will not start. If these settings stop holding, the
web step closes every open application, exits 3 and leaves `oap-apps.d` empty, because a broken publisher list must not
leave a route open. One bad route alone closes nothing else. A host that another site already answers at is refused.
The platform's own paths stay on a host it shares with the one named application, as long as the file can still be read.
If the file is unreadable or gone, that block goes too.

**To reopen after that,** read why with `journalctl -u oap-web-apply.service -n 5`, fix the settings, and run
`systemctl start oap-web-apply.service`. The Host keeps its route files, so every application comes back with no reinstall.

**A missing wildcard certificate is the one case that closes nothing.** If your catch-all uses the same certificate, the
closing step fails `nginx -t` on the catch-all, exits 1, and leaves everything as it was. nginx will not load after a
restart either, so restore the certificate first.

The domain must not be the platform's host or lie below it, and a name that would make a label over 63 characters does
not open. Include `/etc/nginx/oap-apps.d/*.conf` at the http level of nginx, not inside a server block, and add a catch-all
for the domain that answers 404, so a mistyped name reaches nothing. nginx needs
`server_names_hash_bucket_size 128` for the longest host.

**The same site as the platform.** Two hosts count as one site when their last two labels match, so `other.co.uk` and
`platform.co.uk` are refused until `shared_site` is on. A browser gives no wall between them, so with it on the
installation must meet all of this, or no route opens and the Host installs nothing: `OAP_SESSION_COOKIE_HOST_PREFIX=1`,
and every key in the publisher file on `own_publishers`. Only the installation's own code runs there.

**A domain that also carries another organization's installation.** Set `other_organizations` to `true` and
`lablynx_publisher` to LabLynx's publisher key id. `own_publishers` must then be that key and no other, or no route opens
and the Host installs nothing, the one named application included. A client's own key never goes on the list: a
client's own application goes on a domain of its own.

**A domain of its own.** An outside publisher's application, or a brand's, goes on its own domain:

```json
"sites": {"my-app": {"host": "www.brand.example", "certificate": "/etc/tls/brand/fullchain.pem", "certificate_key": "/etc/tls/brand/privkey.pem"}}
```

It answers on HTTPS, port 80 redirects there, and its HSTS header stays on that host. Two applications never share a host.

**After the file is in place,** run `openssl x509 -in <certificate> -noout -checkhost <host>` for each host. The web
step checks that a certificate exists, not that it covers the host.

**The one exception.** `own_host_application` names one application that answers at the platform's own host:

```json
"own_host_application": {"app": "lablynx-one", "server_path": "/app-api/", "platform_port": 8711}
```

Its browser files are at the root and its server at `server_path`, because `/api/` there is the platform's. The platform
keeps `/api/`, `/auth/saml/` and `/app/download.php`. Those paths cannot be framed, and the web server gives them
`Cross-Origin-Resource-Policy` itself, so its own error pages carry it too. That application can do whatever the person opening it can,
administrator's acts included, so it must be sealed by a key on `own_publishers`, and every install of it says so in the
audit log. Use it only for code you would trust with an administrator's session.

## LabLynx OAP Admin

The program is the `admin/` folder of this repository: static files with no server code. The platform does
not serve it. Your web server does, beside the platform, under the same path:

| Address | What answers it |
|---|---|
| `<root>/admin/` | the static files in `admin/` |
| `<root>/api/v2/` and `<root>/auth/saml/` | the platform |

The program finds the platform by address: it calls `../api/v2` from `<root>/admin/`. So the two must share a
site and a root path, and the address must end in the slash.

For nginx, with the platform under `/oap/`, add this beside the platform's location. The longer path wins:

```
location = /oap/admin { return 301 /oap/admin/; }
location ^~ /oap/admin/ {
    alias /path/to/this/repository/admin/;
    index index.html;
    add_header Cache-Control "no-cache";
    add_header X-Frame-Options "DENY";
    add_header Content-Security-Policy "frame-ancestors 'none'";
    add_header Cross-Origin-Resource-Policy "same-origin";
}
```

Then check three things:

1. `<root>/admin/` shows **Sign in**.
2. Single sign-on is set up on the platform, because the program has no password sign-in of its own.
3. A site administrator can sign in and **Overview** says the installation is healthy.

Nothing else needs installing. Updating the program means replacing the `admin/` folder. A person with the
program open gets the new version when the page next loads.

---

Copyright © 2026 LabLynx, Inc. Licensed under the Creative Commons Attribution 4.0 International License (CC BY 4.0). https://creativecommons.org/licenses/by/4.0/
