# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Email: SMTP settings from oap.site_config, the outbox, and sending.

Settings carry the names the mirror's configuration uses: smtp_address, smtp_port,
smtp_encryption ('ssl' implicit TLS, 'tls' STARTTLS, '' or 'none' plain), smtp_username,
smtp_password (a SECRET: sealed, never returned), smtp_verify_cert, mail_from, mail_reply_to (the Reply-To
address, empty for none).

The password is read only as the sealed secret (oap/people/config.py: AES-256-GCM under the
key file) and only for LabLynx OAP's own sending. A password stored in clear text, or one that cannot
be unsealed, makes settings() refuse with MailNotConfigured rather than read it from anywhere else:
a secret is never taken from a place it was not sealed into.
Nothing here logs an address list, a body or a password; a failure is logged by its type only.
"""
import email.message
import email.utils
import smtplib
import ssl

from . import connections, outbound, settings as settings_mod

NAMES = ("smtp_address", "smtp_port", "smtp_encryption", "smtp_username", "smtp_verify_cert", "mail_from",
         "email_send_grouped", "mail_subject_prefix", "mail_reply_to")
SECRET_NAMES = ("smtp_password",)
TIMEOUT_S = 20
TEST_FAILED = "Could not send email! Full error message has been logged."
MAX_REASON = 500


class MailNotConfigured(Exception):
    pass


class MailRefused(MailNotConfigured):
    """On a release installation the mail connection is not encrypted and checked (#103 R110)."""


def _release_rule(cfg, release=None):
    """R110 (1), (2): TLS (ssl or tls) with the certificate and name checked, or a listed exception."""
    try:
        connections.require("email", cfg["encryption"] in ("ssl", "tls") and bool(cfg["verify"]),
                            "the mail connection must use ssl or tls and check the server's certificate (smtp_encryption, "
                            "smtp_verify_cert).", release=release)
    except connections.ConnectionRefused as ex:
        raise MailRefused(str(ex)) from None


class MailPasswordUnreadable(MailNotConfigured):
    """The stored password cannot be unsealed. Its words name the cause and are answered to the administrator;
    they never hold the password."""


def _rows(tx):
    return {r["name"]: r for r in tx.all("SELECT name, value, is_secret FROM oap.site_config "
                                         "WHERE name = ANY(CAST(:n AS text[]))", n=list(NAMES + SECRET_NAMES))}


def settings(tx, cfg=None):
    """The SMTP settings; cfg (the process settings) is needed to unseal a password."""
    rows = _rows(tx)
    v = {n: (rows[n]["value"] if n in rows and not rows[n]["is_secret"] else None) for n in NAMES}
    if getattr(cfg, "mail_catcher", ""):
        # The process settings outrank the stored ones: a stored value can be changed through the API
        # or arrive with a replication, and neither may take mail off this machine.
        host, port = settings_mod.catcher_address(cfg.mail_catcher)
        out = {"host": host, "port": port, "encryption": "", "username": "", "verify": True,
                "mail_from": (v["mail_from"] or "").strip() or "notifications@localhost",
                "grouped": str(v["email_send_grouped"] or "0") in ("1", "true"),
                "prefix": (v["mail_subject_prefix"] or "").strip(), "reply_to": (v["mail_reply_to"] or "").strip(), "password": None, "catcher": True}
        _release_rule(out, connections.is_release(cfg))
        return out
    if not (v["smtp_address"] or "").strip():
        raise MailNotConfigured("no mail server is configured (smtp_address)")
    pw = rows.get("smtp_password")
    password = None
    if pw is not None and pw["value"]:
        raise MailNotConfigured("the mail server's password is stored unsealed; set it again through the API")
    if pw is not None and pw["is_secret"]:
        if cfg is None:
            raise MailNotConfigured("the mail server's password is sealed and no key file was given")
        from .people import config as config_mod
        try:
            password = config_mod.secret(tx, cfg, "smtp_password")
        except config_mod.SealKeyWrong:
            raise MailPasswordUnreadable("The mail server's password cannot be unsealed: %s." % config_mod.WRONG_KEY_WORDS)
        except config_mod.SealKeyMissing:
            raise MailPasswordUnreadable("The mail server's password cannot be read: the server's secret key file is "
                                         "missing (oap init-secret-key).")
        except Exception as e:  # noqa: BLE001 - only the type is kept, never the value
            raise MailNotConfigured("the mail server's sealed password cannot be unsealed (%s)" % type(e).__name__)
    try:
        port = int(v["smtp_port"] or 25)
    except ValueError:
        raise MailNotConfigured("smtp_port is not a number")
    out = {"host": v["smtp_address"].strip(), "port": port,
            "encryption": (v["smtp_encryption"] or "").strip().lower(),
            "username": (v["smtp_username"] or "").strip(),
            "verify": str(v["smtp_verify_cert"] if v["smtp_verify_cert"] is not None else "1") not in ("0", "false"),
            "mail_from": (v["mail_from"] or "").strip() or "notifications@localhost",
            "grouped": str(v["email_send_grouped"] or "0") in ("1", "true"),
            "prefix": (v["mail_subject_prefix"] or "").strip(), "reply_to": (v["mail_reply_to"] or "").strip(), "password": password or None}
    _release_rule(out, connections.is_release(cfg) if cfg is not None else None)
    return out


def valid_address(addr):
    a = str(addr or "").strip()
    if not a or len(a) > 254 or any(ch in a for ch in "\r\n<>,; ") or a.count("@") != 1:
        return False
    local, domain = a.split("@")
    return bool(local) and "." in domain and not domain.startswith(".") and not domain.endswith(".")


def build(cfg, to, subject, text, html=None):
    m = email.message.EmailMessage()
    m["From"] = cfg["mail_from"]
    m["To"] = to
    if cfg.get("reply_to") and valid_address(cfg["reply_to"]):
        m["Reply-To"] = cfg["reply_to"]
    m["Subject"] = subject
    m["Date"] = email.utils.formatdate(localtime=False)
    m["Message-ID"] = email.utils.make_msgid(domain=cfg["mail_from"].split("@")[-1] or "localhost")
    m.set_content(text or "")
    if html:
        m.add_alternative(html, subtype="html")
    return m


def reason(exc):
    """What the mail server, or the attempt to reach it, said: a site administrator reads this. It carries
    the server's reply or the connection's error, which never hold the password."""
    if isinstance(exc, smtplib.SMTPRecipientsRefused) and exc.recipients:
        code, said = next(iter(exc.recipients.values()))
    elif isinstance(exc, smtplib.SMTPResponseException):
        code, said = exc.smtp_code, exc.smtp_error
    else:
        code, said = None, getattr(exc, "strerror", None) or str(exc) or type(exc).__name__
    if isinstance(said, bytes):
        said = said.decode("utf-8", "replace")
    text = " ".join(str(said).split())[:MAX_REASON]
    return "The mail server said: %s %s" % (code, text) if code else "The mail server could not be reached: %s" % text


def _checked_smtp(implicit_tls, ctx):
    """An SMTP connection made only to an address the outbound filter allows (D.4010, 6.0 review P-L1).

    smtp_address is a stored setting a site administrator changes through the API, so, like an identity provider's
    metadata address, it is never let reach inside the server's own network unless OAP_OUTBOUND_ALLOW names it: the
    name is resolved, each address checked and the connection made to that same checked address
    (outbound.connect). The mail test then cannot be used to find which internal ports answer. TLS still checks the
    certificate against the name the administrator typed."""
    base = smtplib.SMTP_SSL if implicit_tls else smtplib.SMTP

    class Checked(base):
        def _get_socket(self, host, port, timeout):
            if timeout is not None and not timeout:
                raise ValueError("Non-blocking socket (timeout=0) is not supported")
            sock = outbound.connect((host, port), timeout, self.source_address)
            if implicit_tls:
                sock = ctx.wrap_socket(sock, server_hostname=self._host)
            return sock
    return Checked


def send(cfg, msg):
    """Deliver one message; raises on any failure (smtplib's and ssl's own exceptions)."""
    _release_rule(cfg)
    ctx = ssl.create_default_context()
    if not cfg["verify"]:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if cfg.get("catcher"):
        # the process settings' own catcher on this machine (OAP_MAIL_CATCHER): an operator's setting, never the API's
        if cfg["encryption"] == "ssl":
            s = smtplib.SMTP_SSL(cfg["host"], cfg["port"], timeout=TIMEOUT_S, context=ctx)
        else:
            s = smtplib.SMTP(cfg["host"], cfg["port"], timeout=TIMEOUT_S)
    else:
        s = _checked_smtp(cfg["encryption"] == "ssl", ctx)(cfg["host"], cfg["port"], timeout=TIMEOUT_S)
    try:
        if cfg["encryption"] == "tls":
            s.starttls(context=ctx)
        if cfg["username"] and cfg.get("password"):
            s.login(cfg["username"], cfg["password"])
        s.send_message(msg)
    finally:
        try:
            s.quit()
        except Exception:  # noqa: BLE001 - the connection may already be gone
            pass


def queue(tx, to, subject, text, html=None, notification_id=None):
    return tx.val("INSERT INTO oap.email_outbox (to_address, subject, body_text, body_html, notification_id) "
                  "VALUES (:t, :s, :b, :h, :n) RETURNING id", t=to, s=subject, b=text, h=html, n=notification_id)
