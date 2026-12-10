"""0.13.0 minimal DER reader: the expiry of a certificate, and of the ssl-certificates setting."""
import base64
import datetime
import json

from harvester_reports.config import merge_config
from harvester_reports.der import not_after
from harvester_reports.model import build_model
from harvester_reports.snapshot import Snapshot


def tlv(tag, value):
    n = len(value)
    if n < 0x80:
        head = bytes([tag, n])
    else:
        size = n.to_bytes((n.bit_length() + 7) // 8, "big")
        head = bytes([tag, 0x80 | len(size)]) + size
    return head + value


def cert_der(not_after_text, generalized=False, version=True, cn=b"demo.example.test"):
    """A structurally valid (unsigned) X.509 certificate: only the fields the reader walks matter."""
    alg = tlv(0x30, tlv(0x06, b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b") + tlv(0x05, b""))
    name = tlv(0x30, tlv(0x31, tlv(0x30, tlv(0x06, b"\x55\x04\x03") + tlv(0x0c, cn))))
    tag = 0x18 if generalized else 0x17
    validity = tlv(0x30, tlv(0x17, b"250101000000Z") + tlv(tag, not_after_text))
    spki = tlv(0x30, alg + tlv(0x03, b"\x00" + b"\x01" * 300))  # long enough for a multi-byte length
    tbs = (tlv(0xA0, tlv(0x02, b"\x02")) if version else b"") + tlv(0x02, b"\x01\x02") + alg + name + validity + name + spki
    return tlv(0x30, tlv(0x30, tbs) + alg + tlv(0x03, b"\x00" + b"\x00" * 64))


def pem(der):
    body = base64.b64encode(der).decode()
    return "-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n" % "\n".join(
        body[i:i + 64] for i in range(0, len(body), 64))


UTC = datetime.timezone.utc


def test_valid_certificate_der_and_pem():
    der = cert_der(b"300615120000Z")
    assert not_after(der) == datetime.datetime(2030, 6, 15, 12, 0, 0, tzinfo=UTC)
    assert not_after(pem(der)) == not_after(pem(der).encode()) == not_after(der)
    assert not_after(cert_der(b"20991231235959Z", generalized=True)) == datetime.datetime(2099, 12, 31, 23, 59, 59,
                                                                                         tzinfo=UTC)
    assert not_after(cert_der(b"300615120000Z", version=False)).year == 2030  # v1, no explicit version


def test_expired_certificate_is_read_as_past():
    assert not_after(cert_der(b"240101000000Z")) < datetime.datetime(2026, 1, 1, tzinfo=UTC)
    assert not_after(cert_der(b"491231000000Z")).year == 2049 and not_after(cert_der(b"500101000000Z")).year == 1950


def test_malformed_input_gives_none():
    der = cert_der(b"300615120000Z")
    for bad in (None, "", b"", "not a certificate", der[:40], b"\x30\x84\xff\xff\xff\xff",
                "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----", cert_der(b"3006151200+0100"),
                b"\x02\x01\x00"):
        assert not_after(bad) is None, bad


def test_chain_gives_the_first_certificate():
    chain = pem(cert_der(b"300615120000Z")) + pem(cert_der(b"400101000000Z", cn=b"ca"))
    assert not_after(chain).year == 2030


def _facts(value):
    snap = Snapshot(source="live")
    snap.add("Setting", [{"metadata": {"name": "ssl-certificates"}, "value": value},
                         {"metadata": {"name": "server-version"}, "value": "v1.6.1"}])
    return build_model(snap, merge_config({}))[1]


def test_ssl_certificates_setting_keeps_the_expiry_only():
    value = json.dumps({"ca": "", "publicCertificate": pem(cert_der(b"270101000000Z")), "privateKey": "KEY-SECRET"})
    facts = _facts(value)
    assert facts.ssl_certificate == {"set": True, "readable": True, "not_after": "2027-01-01T00:00:00Z"}
    assert "KEY-SECRET" not in json.dumps(facts.__dict__, default=str)
    assert _facts("").ssl_certificate == {
        "set": False, "readable": False, "not_after": ""}
    assert _facts(json.dumps({"publicCertificate": "garbage"})).ssl_certificate == {
        "set": True, "readable": False, "not_after": ""}
    assert build_model(Snapshot(source="live"), merge_config({}))[1].ssl_certificate is None  # settings not read
