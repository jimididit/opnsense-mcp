"""Failed requests name their likely cause, without echoing exception text."""

import ssl

import httpx
import pytest

from opnsense_mcp.api_client import transport_error_message


def wrapped(code: int) -> httpx.ConnectError:
    cert = ssl.SSLCertVerificationError("TOPSECRET 192.0.2.1 detail")
    cert.verify_code = code
    try:
        raise httpx.ConnectError("TOPSECRET outer") from cert
    except httpx.ConnectError as exc:
        return exc


@pytest.mark.parametrize(("code", "phrase"), [
    (19, "not signed by a CA"), (20, "not signed by a CA"), (18, "not signed by a CA"),
    (62, "not one of the names"), (64, "not one of the names"),
    (10, "expired"), (9, "expired"),
    (999, "was rejected"),
])
def test_certificate_failures(code, phrase):
    msg = transport_error_message(wrapped(code))
    assert msg.startswith("TLS certificate check failed (ConnectError)") and phrase in msg
    assert "TOPSECRET" not in msg and "192.0.2.1" not in msg


def test_certificate_error_found_through_context():
    cert = ssl.SSLCertVerificationError("x")
    cert.verify_code = 19
    try:
        try:
            raise cert
        except ssl.SSLCertVerificationError:
            raise httpx.ConnectError("outer")  # noqa: B904  (implicit __context__ on purpose)
    except httpx.ConnectError as exc:
        assert "not signed by a CA" in transport_error_message(exc)


def test_timeout_connect_and_other():
    assert "timed out (ConnectTimeout)" in transport_error_message(httpx.ConnectTimeout("TOPSECRET"))
    assert "could not connect to the firewall (ConnectError)" in transport_error_message(httpx.ConnectError("x"))
    assert transport_error_message(httpx.RemoteProtocolError("TOPSECRET")) == "request failed: RemoteProtocolError"
