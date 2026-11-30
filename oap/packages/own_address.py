# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Whether an outside address leads to this server itself, asked when an administrator approves it.

The Host's relay refuses such an address when it is used (oap_host/relay.py, Relay.never). This asks the same question
earlier, so an address that can never open is refused on the Admin screen, with the reason, instead of going on the list
and failing only when a function uses it. The relay stays the last word: it still refuses at use whatever is on the list.

The rules are the relay's own: a loopback, link-local, unspecified, multicast or reserved address; an address the kernel
says this machine holds (local_addresses, the relay's own reading of /proc/net/fib_trie and /proc/net/if_inet6). The
Platform adds what it knows and the relay does not: its own public name (OAP_BASE_URL's host) and every address that
name leads to, because a server behind a cloud provider's address translation does not hold its public address.
test_application_outside.py proves that local_addresses here and in the relay read the same addresses.

A name is looked up once, at approval. A name that does not resolve here is not refused for that: the relay looks it up
again at use and refuses it then if it leads here.
"""
import binascii
import ipaddress
import socket
from urllib.parse import urlparse


def _ip(text):
    ip = ipaddress.ip_address(text)
    if ip.version == 6 and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def _proc_rows(name):
    try:
        with open(name, encoding="ascii") as fh:
            return [line.split() for line in list(fh)[1:]]
    except OSError:
        return []


def local_addresses():
    """Every address this machine holds, from the kernel: the IPv4 ones in its local routing table and every IPv6 one.
    The same reading as oap_host/relay.py local_addresses."""
    found = set()
    try:
        with open("/proc/net/fib_trie", encoding="ascii") as fh:
            last = None
            for line in fh:
                words = line.split()
                if len(words) >= 2 and words[0] in ("|--", "+--"):
                    last = words[1].split("/")[0]
                elif last and "/32 host LOCAL" in line:
                    found.add(last)
    except OSError:
        pass
    for row in _proc_rows("/proc/net/if_inet6"):
        try:
            found.add(socket.inet_ntop(socket.AF_INET6, binascii.unhexlify(row[0])))
        except (ValueError, OSError, IndexError):
            pass
    out = set()
    for text in found:
        try:
            out.add(_ip(text))
        except ValueError:
            pass
    return out


def resolve(host):
    """Every address a name leads to; an empty list when it leads nowhere from here."""
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})
    except (OSError, UnicodeError):
        return []


def never(ip, here):
    """Why an address never opens, as the relay says it (Relay.never without the Host's own networks), or None."""
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        return "an address of this machine, a link-local or a reserved address"
    if ip in here:
        return "an address of this machine"
    return None


def _host(address):
    host = address.rsplit(":", 1)[0]
    return host[1:-1] if host.startswith("[") and host.endswith("]") else host.lower()


def why_here(address, base_url):
    """Why an approved address would lead to this server itself, or None. address is 'host:port' (already checked in shape)."""
    host = _host(address)
    own_name = (urlparse(base_url or "").hostname or "").lower()
    if own_name and host == own_name:
        return "%s is this server's own name" % host
    try:
        ips = [_ip(host)]
    except ValueError:
        ips = []
        for text in resolve(host):
            try:
                ips.append(_ip(text))
            except ValueError:
                pass
    if not ips:
        return None
    here = local_addresses()
    own = set()
    if own_name:
        try:
            own = {_ip(own_name)}
        except ValueError:
            own = {_ip(t) for t in resolve(own_name)}
    for ip in ips:
        why = never(ip, here)
        if why:
            return "%s leads to %s, %s" % (host, ip, why) if str(ip) != host else "%s is %s" % (host, why)
        if ip in own:
            return "%s leads to %s, the address this server's own name %s leads to" % (host, ip, own_name) \
                if str(ip) != host else "%s is the address this server's own name %s leads to" % (host, own_name)
    return None
