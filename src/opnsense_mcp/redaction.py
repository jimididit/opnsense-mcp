"""Redact secrets from OPNsense config.xml. Fails closed: any parse problem -> error."""

from __future__ import annotations

import defusedxml.ElementTree as ET  # noqa: N817

SENSITIVE_TAGS = {
    "password", "passwd", "secret", "apikey", "api_key", "key", "prv", "privkey", "psk",
    "pre-shared-key", "presharedkey", "community", "authpass", "privpass", "bcrypt-hash",
    "sha512-hash", "otp_seed", "token", "cert", "crt", "ca",
}
SENSITIVE_SUBSTRINGS = ("password", "passwd", "secret", "privkey", "private", "token", "psk", "apikey")
REDACTED = "[REDACTED]"


class RedactionError(RuntimeError):
    pass


def _is_sensitive(tag: str) -> bool:
    t = tag.lower()
    return t in SENSITIVE_TAGS or any(s in t for s in SENSITIVE_SUBSTRINGS)


def redact_config_xml(xml_text: str, include_sensitive: bool = False) -> str:
    try:
        root = ET.fromstring(xml_text, forbid_dtd=True)
    except Exception:
        raise RedactionError("config could not be parsed; refusing to return it") from None
    if include_sensitive:
        return xml_text
    for el in root.iter():
        if _is_sensitive(el.tag) and (el.text or len(el)):
            for child in list(el):
                el.remove(child)
            el.text = REDACTED
        for attr in list(el.attrib):
            if _is_sensitive(attr):
                el.set(attr, REDACTED)
    return str(ET.tostring(root, encoding="unicode"))
