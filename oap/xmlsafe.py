# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Reading XML that came from somewhere else, with no document type declaration.

A document type declaration is where entities are declared, and nested entities can grow a small document into a very
large one when it is read. LabLynx OAP's own XML (SAML metadata, an S3 store's listings) never needs one, so a
document that carries one is refused before it is read into a tree.

The refusal is made by expat itself, the parser ElementTree uses: it reads the document in whatever encoding the
document says it is in (UTF-16 included), and stops at the declaration, before any entity is defined or used. A search
of the bytes for "<!DOCTYPE" cannot see a declaration written in UTF-16, which is why it is not used.
"""
import xml.etree.ElementTree as ET
import xml.parsers.expat as _expat


class DTDRefused(ValueError):
    """The document carries a document type or entity declaration."""


def refuse_dtd(data):
    """Raise DTDRefused when the document declares a document type or an entity; ET.ParseError when it is not
    well-formed. Returns nothing for a document with neither."""
    def stop(*_a):
        raise DTDRefused("the document carries a document type declaration")

    p = _expat.ParserCreate()
    p.StartDoctypeDeclHandler = stop
    p.EntityDeclHandler = stop
    p.SetParamEntityParsing(_expat.XML_PARAM_ENTITY_PARSING_NEVER)
    try:
        p.Parse(data, True)
    except _expat.ExpatError as ex:
        raise ET.ParseError(str(ex)) from None


def fromstring(data):
    """ET.fromstring, after refuse_dtd."""
    refuse_dtd(data)
    return ET.fromstring(data)
