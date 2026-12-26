"""RFC 3161 trusted timestamps for SafeTap log seals.

A time-stamping authority (TSA) signs "this hash existed at this time". Neither
the operator nor an attacker can change that later, so a stamped log seal
proves that the log up to that row existed in that form at that time.

Default TSA: FreeTSA (free, RFC 3161). In Turkey, a legally recognised time
stamp (Law 5070 on Electronic Signatures) would come from an authorised
provider instead; the protocol is the same.
"""

from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone

TSA_URL = os.environ.get("SAFETAP_TSA_URL", "https://freetsa.org/tsr")

OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_SHA384 = "2.16.840.1.101.3.4.2.2"
OID_SHA512 = "2.16.840.1.101.3.4.2.3"
OID_SHA1 = "1.3.14.3.2.26"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"


# ------------------------------------------------------------- tiny DER helpers
def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _len(len(body)) + body


def _oid(dotted: str) -> bytes:
    parts = [int(x) for x in dotted.split(".")]
    out = bytes([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        enc = [p & 0x7F]
        p >>= 7
        while p:
            enc.append(0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(reversed(enc))
    return _tlv(0x06, out)


def _int(v: int) -> bytes:
    b = v.to_bytes(v.bit_length() // 8 + 1, "big")
    return _tlv(0x02, b)


def parse(data: bytes, pos: int = 0):
    """Return (tag, header_len, body_len, end) for the element at pos."""
    tag = data[pos]
    l = data[pos + 1]
    if l < 0x80:
        hl, bl = 2, l
    else:
        n = l & 0x7F
        hl, bl = 2 + n, int.from_bytes(data[pos + 2:pos + 2 + n], "big")
    return tag, hl, bl, pos + hl + bl


def children(data: bytes, pos: int) -> list[int]:
    """Start positions of the children of the constructed element at pos."""
    _, hl, bl, end = parse(data, pos)
    out, p = [], pos + hl
    while p < end:
        out.append(p)
        p = parse(data, p)[3]
    return out


def body(data: bytes, pos: int) -> bytes:
    _, hl, bl, _ = parse(data, pos)
    return data[pos + hl:pos + hl + bl]


def element(data: bytes, pos: int) -> bytes:
    return data[pos:parse(data, pos)[3]]


def oid_str(raw: bytes) -> str:
    first = raw[0]
    parts, v = [first // 40, first % 40], 0
    for b in raw[1:]:
        v = (v << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


# --------------------------------------------------------------------- request
def build_request(data: bytes, nonce: int | None = None) -> tuple[bytes, int]:
    nonce = nonce if nonce is not None else int.from_bytes(os.urandom(8), "big")
    imprint = _tlv(0x30, _tlv(0x30, _oid(OID_SHA256) + b"\x05\x00") + _tlv(0x04, hashlib.sha256(data).digest()))
    req = _tlv(0x30, _int(1) + imprint + _int(nonce) + b"\x01\x01\xff")   # certReq = TRUE
    return req, nonce


def request_timestamp(data: bytes, url: str | None = None, timeout: float = 10) -> bytes:
    import requests
    req, _ = build_request(data)
    r = requests.post(url or TSA_URL, data=req, timeout=timeout,
                      headers={"Content-Type": "application/timestamp-query"})
    r.raise_for_status()
    info = check_response(r.content, data, verify_signature=False)
    if not info["granted"]:
        raise RuntimeError(f"TSA refused the request (status {info['status']})")
    return r.content


# -------------------------------------------------------------------- response
def check_response(tsr: bytes, data: bytes, verify_signature: bool = True) -> dict:
    """Parse a TimeStampResp, check that it stamps sha256(data), and verify the TSA signature."""
    top = children(tsr, 0)
    status_info = children(tsr, top[0])
    status = int.from_bytes(body(tsr, status_info[0]), "big")
    out = {"status": status, "granted": status in (0, 1)}
    if not out["granted"] or len(top) < 2:
        return out

    token = top[1]                                  # ContentInfo
    signed_data = children(tsr, children(tsr, token)[1])[0]
    sd = children(tsr, signed_data)
    encap = sd[2]
    tst_der = body(tsr, children(tsr, children(tsr, encap)[1])[0])   # [0] EXPLICIT OCTET STRING
    tst = children(tst_der, 0)
    imprint = children(tst_der, tst[2])
    hashed = body(tst_der, imprint[1])
    gen_time = body(tst_der, tst[4]).decode()
    out.update(gen_time=_gtime(gen_time), imprint_ok=hashed == hashlib.sha256(data).digest())

    certs, signer_infos = [], None
    for p in sd[3:]:
        tag = tsr[p]
        if tag == 0xA0:
            certs = [element(tsr, c) for c in children(tsr, p)]
        elif tag == 0x31:
            signer_infos = children(tsr, p)
    out["tsa"] = "?"
    if not verify_signature:
        return out
    out["signature_ok"] = _verify_signer(tsr, signer_infos[0], certs, tst_der, out) if signer_infos and certs else False
    return out


def _gtime(s: str) -> str:
    s = s.rstrip("Z").split(".")[0]
    dt = datetime.strptime(s, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    return dt.astimezone().isoformat(timespec="seconds")


def _verify_signer(tsr: bytes, si: int, certs: list[bytes], tst_der: bytes, out: dict) -> bool:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

    algs = {OID_SHA256: hashes.SHA256, OID_SHA384: hashes.SHA384, OID_SHA512: hashes.SHA512, OID_SHA1: hashes.SHA1}
    parts = children(tsr, si)
    digest_oid = oid_str(body(tsr, children(tsr, parts[2])[0]))
    h = algs[digest_oid]
    signed_attrs = next(p for p in parts if tsr[p] == 0xA0)
    sig = body(tsr, parts[-1] if tsr[parts[-1]] == 0x04 else parts[-2])
    if tsr[parts[-1]] != 0x04:
        sig = body(tsr, [p for p in parts if tsr[p] == 0x04][-1])

    # messageDigest attribute must equal hash(TSTInfo)
    md = None
    for attr in children(tsr, signed_attrs):
        a = children(tsr, attr)
        if oid_str(body(tsr, a[0])) == OID_MESSAGE_DIGEST:
            md = body(tsr, children(tsr, a[1])[0])
    digest = hashes.Hash(h())
    digest.update(tst_der)
    if md != digest.finalize():
        return False

    to_verify = b"\x31" + element(tsr, signed_attrs)[1:]          # [0] IMPLICIT -> SET OF
    for der in certs:
        try:
            cert = x509.load_der_x509_certificate(der)
        except ValueError:
            continue
        key = cert.public_key()
        try:
            if isinstance(key, rsa.RSAPublicKey):
                key.verify(sig, to_verify, padding.PKCS1v15(), h())
            elif isinstance(key, ec.EllipticCurvePublicKey):
                key.verify(sig, to_verify, ec.ECDSA(h()))
            else:
                continue
            out["tsa"] = cert.subject.rfc4514_string()
            out["tsa_cert_sha256"] = cert.fingerprint(hashes.SHA256()).hex()[:16]
            return True
        except Exception:
            continue
    return False
