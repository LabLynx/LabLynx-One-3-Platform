# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The site's one address (plan line T1 of #152, R11): the Platform's public address, the setting OAP_BASE_URL
(settings.base_url) plus the published prefix (settings.root_path).

Every address the Platform hands out is made here, from the settings object at the moment it is asked, so changing
the setting changes the next address with no restart and no host name is written in the code: the sign-in return
addresses (saml.sp_from_settings, the login redirect), invitation links and the web address in an email body.
With the setting unset the default (the local address) is used, exactly as before.
"""


def site_address(cfg):
    """The address the Platform answers at: no trailing slash."""
    return (cfg.base_url or "").rstrip("/") + (cfg.root_path or "")


def url(cfg, path=""):
    """The address of a path on this site."""
    return site_address(cfg) + ("/" + path.lstrip("/") if path else "")


def signin_return(cfg):
    """Where the sign-in provider sends the person back: the assertion consumer address."""
    return url(cfg, "/auth/saml/acs")


def invitation_link(cfg, token):
    """The one-time link in an invitation email."""
    return url(cfg, "/invite/" + str(token))


def email_body(cfg, greeting, path="", closing=""):
    """A plain email body whose web address is this site's: greeting, the link, closing."""
    parts = [greeting, url(cfg, path)]
    if closing:
        parts.append(closing)
    return "\n\n".join(parts)


# The three stable addresses for LabLynx's marketing site (#152 R20, R10; plan line T7). Each is made here from the one
# address setting, so they follow it like every other address; api/sitelinks.py answers them.
SIGNUP_PATH = "/signup"
SIGNIN_PATH = "/signin"
CONTACT_SALES_PATH = "/contact-sales"


def signup_link(cfg):
    """Sign up: the sign-in page while Free sign-up is test or on; the closed message while it is off."""
    return url(cfg, SIGNUP_PATH)


def signin_link(cfg):
    """Sign in: straight to the sign-in page."""
    return url(cfg, SIGNIN_PATH)


def contact_sales_link(cfg):
    """Contact sales: goes on to the address in the site setting contact_sales_url."""
    return url(cfg, CONTACT_SALES_PATH)


def site_links(cfg):
    """The three addresses, by name, in the order they are written down for the marketing site."""
    return {"Sign up": signup_link(cfg), "Sign in": signin_link(cfg), "Contact sales": contact_sales_link(cfg)}
