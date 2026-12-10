"""Minimal X.509 reader in the standard library (0.13.0): the expiry date (notAfter) of a certificate,
PEM or DER; for a PEM chain, the first certificate. Nothing is verified and nothing else is read:
the tool only needs to warn about an expired or soon expiring certificate."""
import base64
import binascii
import datetime
import re
from typing import Optional, Tuple, Union

PEM_RE = re.compile(rb"-----BEGIN CERTIFICATE-----\s*(.+?)\s*-----END CERTIFICATE-----", re.S)
SEQUENCE, CONTEXT_0, UTC_TIME, GENERALIZED_TIME = 0x30, 0xA0, 0x17, 0x18


def _tlv(data: bytes, pos: int) -> Tuple[int, int, int]:
    """(tag, start of the value, end of the value) of the DER element at pos; ValueError when malformed."""
    if pos + 2 > len(data):
        raise ValueError("truncated")
    tag, length = data[pos], data[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or pos + n > len(data):
            raise ValueError("bad length")
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    if pos + length > len(data):
        raise ValueError("truncated")
    return tag, pos, pos + length


def _time(tag: int, raw: bytes) -> datetime.datetime:
    text = raw.decode("ascii")
    if not text.endswith("Z"):
        raise ValueError("not UTC")
    if tag == UTC_TIME:  # YYMMDDHHMMSSZ, 1950-2049 (RFC 5280)
        year = int(text[:2])
        text = ("19" if year >= 50 else "20") + text
    return datetime.datetime.strptime(text[:14], "%Y%m%d%H%M%S").replace(tzinfo=datetime.timezone.utc)


def _der(data: Union[str, bytes]) -> bytes:
    raw = data.encode("utf-8", "replace") if isinstance(data, str) else bytes(data)
    m = PEM_RE.search(raw)
    if m:
        return base64.b64decode(re.sub(rb"\s+", b"", m.group(1)), validate=True)
    return raw


def not_after(pem_or_der: Union[str, bytes, None]) -> Optional[datetime.datetime]:
    """The notAfter time (UTC) of an X.509 certificate, the first one of a PEM chain; None when the
    input is empty or not a readable certificate."""
    if not pem_or_der:
        return None
    try:
        data = _der(pem_or_der)
        tag, start, _ = _tlv(data, 0)  # Certificate
        if tag != SEQUENCE:
            return None
        tag, pos, end = _tlv(data, start)  # tbsCertificate
        if tag != SEQUENCE:
            return None
        tag, _, nxt = _tlv(data, pos)
        if tag == CONTEXT_0:  # explicit version
            pos = nxt
        for _ in range(3):  # serialNumber, signature, issuer
            pos = _tlv(data, pos)[2]
        tag, pos, _ = _tlv(data, pos)  # validity
        if tag != SEQUENCE:
            return None
        pos = _tlv(data, pos)[2]  # notBefore
        tag, vstart, vend = _tlv(data, pos)
        if tag not in (UTC_TIME, GENERALIZED_TIME):
            return None
        return _time(tag, data[vstart:vend])
    except (ValueError, IndexError, binascii.Error, UnicodeDecodeError):
        return None
