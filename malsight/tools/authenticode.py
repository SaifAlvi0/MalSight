"""
MalSight :: is a Windows program's digital signature genuine?

A signature block alone proves nothing: anyone can paste one in. This checks
it: the hash inside the signature must match the file, and the certificate
chain must lead to a root Microsoft trusts (the list ships with ``mscerts``;
nothing is looked up online, so a certificate revoked later is not noticed).
"""
from __future__ import annotations

import io
import warnings
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from malsight.core.logging_conf import get_logger

log = get_logger("malsight.authenticode")

VERIFIED = "verified"        # the file is exactly what a trusted publisher signed
BROKEN = "broken"            # a signature is there, but the file was changed after signing
UNPROVEN = "present"         # signed, but the chain could not be confirmed offline


@dataclass(frozen=True)
class SignatureCheck:
    status: str
    publisher: str = ""
    reason: str = ""


@lru_cache(maxsize=1)
def _trusted_roots():
    """Microsoft's trusted roots, read one certificate at a time.

    signify loads the whole list in one go and stops at the first certificate
    whose key type it does not know (post-quantum ML-DSA roots, 7 of 545 on
    27 Dec 2026). Everything after it was then missing, including DigiCert and
    Microsoft 2011, so most genuine signatures could not be confirmed.
    """
    import mscerts
    from asn1crypto import pem
    from signify.authenticode import TRUSTED_CERTIFICATE_STORE
    from signify.x509 import CertificateStore
    from signify.x509.certificates import Certificate

    roots = []
    for _, _, der in pem.unarmor(Path(mscerts.where(stl=False)).read_bytes(), multiple=True):
        try:
            roots.append(Certificate.from_der(der))
        except (KeyError, ValueError):
            continue
    return CertificateStore(roots, trusted=True, ctl=TRUSTED_CERTIFICATE_STORE.ctl)


def check(data: bytes) -> SignatureCheck:
    """Verdict on the signature of ``data``. Never raises: the signature is
    attacker-controlled input, and an unreadable one is simply not proven."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            from signify.authenticode import AuthenticodeVerificationResult, SignedPEFile

            signed = SignedPEFile(io.BytesIO(data))
            result, error = signed.explain_verify(trusted_certificate_store=_trusted_roots())
            if result == AuthenticodeVerificationResult.OK:
                return SignatureCheck(VERIFIED, _publisher(signed))
            if result == AuthenticodeVerificationResult.INVALID_DIGEST:
                return SignatureCheck(BROKEN, reason="the signed hash does not match the file")
            return SignatureCheck(UNPROVEN, reason=str(error or result.name)[:160])
    except Exception as exc:  # noqa: BLE001 - see the docstring
        log.debug("Signature could not be checked", extra={"error": str(exc)[:200]})
        return SignatureCheck(UNPROVEN, reason="the signature could not be read")


def _publisher(signed) -> str:
    try:
        info = next(iter(signed.signed_datas)).signer_info
        name = dict(info.program_name and {"program": info.program_name} or {})
        for certificate in next(iter(signed.signed_datas)).certificates:
            if certificate.serial_number == info.serial_number:
                parts = dict(p.strip().split("=", 1) for p in certificate.subject.dn.split(", ") if "=" in p)
                return (parts.get("O") or parts.get("CN") or "")[:120]
        return str(name.get("program", ""))[:120]
    except Exception:  # noqa: BLE001 - only used for display
        return ""
