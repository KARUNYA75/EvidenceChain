from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import certifi
import requests
from asn1crypto import cms, core, tsp
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID
from cryptography.x509.verification import (
    Criticality,
    ExtensionPolicy,
    PolicyBuilder,
    Store,
)

from .hashing import compare_hashes, sha256_bytes, utc_now_iso

TST_INFO_OID = "1.2.840.113549.1.9.16.1.4"


def validate_tsa_url(tsa_url: str) -> str:
    clean = (tsa_url or "").strip()
    if not clean:
        raise ValueError("No RFC 3161 TSA URL is configured.")
    parsed = urlparse(clean)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("TSA URL must use http:// or https:// scheme.")
    if not parsed.hostname:
        raise ValueError("TSA URL must include a valid hostname.")
    return clean


def build_timestamp_request(sha256_hex: str, *, cert_req: bool = True) -> tuple[bytes, str]:
    """Construct a genuine RFC 3161 ASN.1 DER TimeStampReq for a SHA-256 digest."""
    digest_clean = sha256_hex.strip().lower()
    digest_bytes = bytes.fromhex(digest_clean)
    if len(digest_bytes) != 32:
        raise ValueError("SHA-256 digest must be exactly 32 bytes (64 hex characters).")

    nonce_int = secrets.randbits(63) or 1
    tsq = tsp.TimeStampReq(
        {
            "version": "v1",
            "message_imprint": {
                "hash_algorithm": {"algorithm": "sha256"},
                "hashed_message": digest_bytes,
            },
            "nonce": nonce_int,
            "cert_req": cert_req,
        }
    )
    return tsq.dump(), str(nonce_int)


def request_timestamp(
    sha256_hex: str,
    tsa_url: str,
    *,
    timeout: int = 20,
) -> tuple[bytes, bytes, str]:
    """Send an RFC 3161 TimeStampReq over HTTP(S) to a real TSA and return (tsq, tsr, nonce)."""
    url = validate_tsa_url(tsa_url)
    tsq_bytes, nonce_str = build_timestamp_request(sha256_hex, cert_req=True)

    try:
        response = requests.post(
            url,
            data=tsq_bytes,
            headers={
                "Content-Type": "application/timestamp-query",
                "Accept": "application/timestamp-reply",
            },
            timeout=timeout,
        )
    except requests.exceptions.Timeout as exc:
        raise RuntimeError(f"TSA request to {url} timed out after {timeout}s: {exc}") from exc
    except requests.exceptions.RequestException as exc:
        raise RuntimeError(f"Failed to contact TSA at {url}: {exc}") from exc

    if response.status_code != 200:
        snippet = response.text[:240].strip() if response.text else ""
        detail = f" ({snippet})" if snippet else ""
        raise RuntimeError(
            f"TSA at {url} returned HTTP {response.status_code}{detail}."
        )

    tsr_bytes = response.content
    if not tsr_bytes:
        raise RuntimeError(f"TSA at {url} returned an empty response.")

    return tsq_bytes, tsr_bytes, nonce_str


def _hash_object_for_oid(digest_algo: str):
    mapping = {
        "sha1": (hashes.SHA1(), hashlib.sha1),
        "sha256": (hashes.SHA256(), hashlib.sha256),
        "sha384": (hashes.SHA384(), hashlib.sha384),
        "sha512": (hashes.SHA512(), hashlib.sha512),
    }
    return mapping.get(digest_algo.lower())


def _der_signed_attrs_for_verify(signed_attrs: cms.CMSAttributes) -> bytes:
    raw = signed_attrs.dump()
    if not raw or raw[0] != 0xA0:
        raise ValueError("Unexpected ASN.1 tag for CMS signedAttrs.")
    return b"\x31" + raw[1:]


def _find_signer_cert(
    signer_info: cms.SignerInfo,
    certs: list[tuple[asn1_x509.Certificate, x509.Certificate]],
) -> tuple[asn1_x509.Certificate, x509.Certificate] | None:
    sid = signer_info["sid"]
    if sid.name == "issuer_and_serial_number":
        target = sid.chosen
        target_serial = target["serial_number"].native
        target_issuer_der = target["issuer"].dump()
        for asn1_cert, crypto_cert in certs:
            if crypto_cert.serial_number != target_serial:
                continue
            if asn1_cert["tbs_certificate"]["issuer"].dump() == target_issuer_der:
                return asn1_cert, crypto_cert
        # Fallback: match serial + native issuer dict in case of minor string encoding differences.
        target_issuer_native = target["issuer"].native
        for asn1_cert, crypto_cert in certs:
            if (
                crypto_cert.serial_number == target_serial
                and asn1_cert["tbs_certificate"]["issuer"].native == target_issuer_native
            ):
                return asn1_cert, crypto_cert
    elif sid.name == "subject_key_identifier":
        ski_bytes = sid.chosen.native
        for asn1_cert, crypto_cert in certs:
            try:
                ext = crypto_cert.extensions.get_extension_for_class(
                    x509.SubjectKeyIdentifier
                )
                if ext.value.digest == ski_bytes:
                    return asn1_cert, crypto_cert
            except x509.ExtensionNotFound:
                continue
    return None


def _verify_cms_signature(
    signer_cert: x509.Certificate,
    signature_bytes: bytes,
    data_to_verify: bytes,
    digest_algo_name: str,
    sig_algo_name: str,
) -> None:
    pub_key = signer_cert.public_key()
    hash_pair = _hash_object_for_oid(digest_algo_name)
    if isinstance(pub_key, ed25519.Ed25519PublicKey):
        pub_key.verify(signature_bytes, data_to_verify)
        return

    if hash_pair is None:
        raise ValueError(f"Unsupported CMS digest algorithm: {digest_algo_name}")
    hash_alg, _ = hash_pair

    if isinstance(pub_key, rsa.RSAPublicKey):
        if "pss" in sig_algo_name.lower():
            pub_key.verify(
                signature_bytes,
                data_to_verify,
                padding.PSS(
                    mgf=padding.MGF1(hash_alg),
                    salt_length=padding.PSS.AUTO,
                ),
                hash_alg,
            )
        else:
            pub_key.verify(
                signature_bytes,
                data_to_verify,
                padding.PKCS1v15(),
                hash_alg,
            )
        return

    if isinstance(pub_key, ec.EllipticCurvePublicKey):
        pub_key.verify(
            signature_bytes,
            data_to_verify,
            ec.ECDSA(hash_alg),
        )
        return

    raise ValueError(f"Unsupported TSA signer public key type: {type(pub_key).__name__}")


def _load_ca_certs_from_pem(pem_bytes: bytes) -> list[x509.Certificate]:
    return x509.load_pem_x509_certificates(pem_bytes)


def _verify_ca_chain(
    signer_cert: x509.Certificate,
    all_certs: list[x509.Certificate],
    gen_time: datetime,
    *,
    ca_pem_bytes: bytes | None = None,
    ca_file_path: str | None = None,
    use_default_trust: bool = True,
) -> tuple[str, str, str | None]:
    """Verify the TSA signer certificate chain against a trusted CA store at gen_time."""
    trust_source: str | None = None
    ca_certs: list[x509.Certificate] = []

    if ca_pem_bytes:
        try:
            ca_certs = _load_ca_certs_from_pem(ca_pem_bytes)
            trust_source = "supplied_ca_pem"
        except Exception as exc:
            return "UNTRUSTED", f"Failed to parse supplied CA PEM: {exc}", "supplied_ca_pem"
    elif ca_file_path:
        ca_path = Path(ca_file_path)
        if not ca_path.exists():
            return (
                "NOT_CONFIGURED",
                f"Configured TSA CA file not found: {ca_file_path}",
                ca_file_path,
            )
        try:
            ca_certs = _load_ca_certs_from_pem(ca_path.read_bytes())
            trust_source = str(ca_path)
        except Exception as exc:
            return "UNTRUSTED", f"Failed to load TSA CA file '{ca_file_path}': {exc}", str(ca_path)
    elif use_default_trust:
        try:
            certifi_path = Path(certifi.where())
            ca_certs = _load_ca_certs_from_pem(certifi_path.read_bytes())
            trust_source = "certifi_mozilla_bundle"
        except Exception as exc:
            return "NOT_CONFIGURED", f"Could not load default CA trust bundle: {exc}", None
    else:
        return (
            "NOT_CONFIGURED",
            "No trusted CA certificate bundle provided for chain validation.",
            None,
        )

    if not ca_certs:
        return "NOT_CONFIGURED", "CA trust bundle contained no X.509 certificates.", trust_source

    intermediates = [c for c in all_certs if c != signer_cert]
    # Include signer_cert only if self-signed root is explicitly in ca_certs.
    try:
        ca_policy = ExtensionPolicy.permit_all().require_present(
            x509.BasicConstraints, Criticality.AGNOSTIC, None
        )
        verifier = (
            PolicyBuilder()
            .store(Store(ca_certs))
            .time(gen_time)
            .extension_policies(
                ca_policy=ca_policy,
                ee_policy=ExtensionPolicy.permit_all(),
            )
            .build_client_verifier()
        )
        verified = verifier.verify(signer_cert, intermediates)
        chain = getattr(verified, "chain", verified)
        # Ensure every intermediate/root certificate in the validated chain asserts BasicConstraints CA=True.
        for ca_cert in chain[1:]:
            try:
                bc = ca_cert.extensions.get_extension_for_class(x509.BasicConstraints)
                if not bc.value.ca:
                    return (
                        "UNTRUSTED",
                        f"CA certificate '{ca_cert.subject.rfc4514_string()}' does not have BasicConstraints CA=True.",
                        trust_source,
                    )
            except x509.ExtensionNotFound:
                return (
                    "UNTRUSTED",
                    f"CA certificate '{ca_cert.subject.rfc4514_string()}' lacks BasicConstraints extension.",
                    trust_source,
                )
        root_cn = chain[-1].subject.rfc4514_string() if chain else "unknown"
        return (
            "TRUSTED",
            f"Certificate chain validated against {trust_source} (root: {root_cn}).",
            trust_source,
        )
    except Exception as exc:
        return (
            "UNTRUSTED",
            f"Signer certificate chain could not be verified against {trust_source}: {exc}",
            trust_source,
        )


def verify_timestamp_response(
    tsr_bytes: bytes,
    expected_sha256_hex: str,
    *,
    expected_nonce: str | None = None,
    tsq_bytes: bytes | None = None,
    ca_pem_bytes: bytes | None = None,
    ca_file_path: str | None = None,
    use_default_trust: bool = True,
) -> dict[str, Any]:
    """Verify an RFC 3161 DER TimeStampResp cryptographically and honestly report CA trust."""
    errors: list[str] = []
    warnings: list[str] = []
    result: dict[str, Any] = {
        "valid": False,
        "crypto_valid": False,
        "status": "INVALID",
        "status_code": None,
        "status_detail": None,
        "imprint_matches": False,
        "imprint_algorithm": None,
        "imprint_hex": None,
        "nonce_checked": False,
        "nonce_matches": None,
        "gen_time": None,
        "serial_number": None,
        "policy_oid": None,
        "accuracy": None,
        "ordering": None,
        "signer_subject": None,
        "signer_issuer": None,
        "signer_cert_fingerprint": None,
        "signer_cert_not_before": None,
        "signer_cert_not_after": None,
        "cert_valid_at_gen_time": False,
        "has_timestamping_eku": False,
        "message_digest_matches": False,
        "cms_signature_valid": False,
        "digest_algorithm": None,
        "signature_algorithm": None,
        "ca_trust_status": "NOT_CONFIGURED",
        "ca_trust_detail": "",
        "ca_trust_source": None,
        "errors": errors,
        "warnings": warnings,
        "verified_at": utc_now_iso(),
    }

    try:
        resp = tsp.TimeStampResp.load(tsr_bytes)
    except Exception as exc:
        errors.append(f"Failed to parse DER TimeStampResp: {exc}")
        return result

    pki_status = resp["status"]
    status_name = str(pki_status["status"].native)
    status_code = int(core.Integer.load(pki_status["status"].dump()).native)
    result["status_code"] = status_code

    status_strings = pki_status["status_string"]
    if status_strings.native:
        result["status_detail"] = " | ".join(str(s) for s in status_strings.native)

    if status_name not in ("granted", "granted_with_mods"):
        result["status"] = status_name.upper()
        fail_info = pki_status["fail_info"].native
        fail_note = f" (fail_info: {fail_info})" if fail_info else ""
        errors.append(f"TSA did not grant timestamp: status={status_name}{fail_note}.")
        return result

    result["status"] = status_name.upper()

    token = resp["time_stamp_token"]
    if token.native is None:
        errors.append("TimeStampResp status is granted, but time_stamp_token is missing.")
        return result

    if token["content_type"].native != "signed_data":
        errors.append(f"Unexpected token content_type: {token['content_type'].native}.")
        return result

    signed_data = token["content"]
    encap_info = signed_data["encap_content_info"]
    if encap_info["content_type"].native != "tst_info":
        errors.append(
            f"Unexpected encapsulated content_type: {encap_info['content_type'].native}."
        )
        return result

    # Extract exact raw DER bytes of TSTInfo signed by the TSA.
    content_field = encap_info["content"]
    if isinstance(content_field, core.ParsableOctetString):
        tst_info_raw = bytes(content_field.contents)
    elif isinstance(content_field, core.OctetString):
        tst_info_raw = bytes(content_field.native)
    elif hasattr(content_field, "untag"):
        untagged = content_field.untag()
        tst_info_raw = bytes(untagged.contents) if hasattr(untagged, "contents") and untagged.tag == 4 else untagged.dump()
    else:
        tst_info_raw = content_field.dump()

    try:
        tst_info = tsp.TSTInfo.load(tst_info_raw)
    except Exception as exc:
        errors.append(f"Failed to parse TSTInfo: {exc}")
        return result

    # Extract core TSTInfo fields.
    imprint = tst_info["message_imprint"]
    imprint_alg = str(imprint["hash_algorithm"]["algorithm"].native)
    imprint_bytes = bytes(imprint["hashed_message"].native)
    imprint_hex = imprint_bytes.hex()
    result["imprint_algorithm"] = imprint_alg.upper()
    result["imprint_hex"] = imprint_hex

    if imprint_alg.lower() not in ("sha256", "2.16.840.1.101.3.4.2.1"):
        errors.append(f"Timestamp imprint algorithm is '{imprint_alg}', expected SHA-256.")
    elif compare_hashes(expected_sha256_hex, imprint_hex):
        result["imprint_matches"] = True
    else:
        errors.append(
            f"Timestamp imprint ({imprint_hex}) does not match evidence SHA-256 ({expected_sha256_hex})."
        )

    gen_time_dt = tst_info["gen_time"].native
    if gen_time_dt.tzinfo is None:
        gen_time_dt = gen_time_dt.replace(tzinfo=timezone.utc)
    else:
        gen_time_dt = gen_time_dt.astimezone(timezone.utc)
    result["gen_time"] = gen_time_dt.isoformat().replace("+00:00", "Z")
    result["serial_number"] = format(int(tst_info["serial_number"].native), "x")
    result["policy_oid"] = str(tst_info["policy"].dotted)
    if tst_info["accuracy"].native is not None:
        result["accuracy"] = tst_info["accuracy"].native
    result["ordering"] = bool(tst_info["ordering"].native)

    # Check nonce against explicit value or TSQ bytes.
    req_nonce: int | None = None
    if expected_nonce is not None and str(expected_nonce).strip():
        try:
            req_nonce = int(str(expected_nonce).strip())
        except ValueError:
            errors.append(f"Invalid expected nonce value: {expected_nonce}")
    elif tsq_bytes:
        try:
            tsq = tsp.TimeStampReq.load(tsq_bytes)
            if tsq["nonce"].native is not None:
                req_nonce = int(tsq["nonce"].native)
        except Exception as exc:
            warnings.append(f"Could not parse accompanying .tsq request for nonce check: {exc}")

    if req_nonce is not None:
        result["nonce_checked"] = True
        resp_nonce = tst_info["nonce"].native
        if resp_nonce is None:
            result["nonce_matches"] = False
            errors.append("TSA response omitted the requested nonce.")
        elif int(resp_nonce) == req_nonce:
            result["nonce_matches"] = True
        else:
            result["nonce_matches"] = False
            errors.append(
                f"Nonce mismatch: requested {req_nonce}, received {int(resp_nonce)}."
            )

    # Load embedded certificates.
    embedded_certs: list[tuple[asn1_x509.Certificate, x509.Certificate]] = []
    if signed_data["certificates"].native is not None:
        for cert_choice in signed_data["certificates"]:
            if cert_choice.name == "certificate":
                asn1_cert = cert_choice.chosen
                try:
                    crypto_cert = x509.load_der_x509_certificate(asn1_cert.dump())
                    embedded_certs.append((asn1_cert, crypto_cert))
                except Exception as exc:
                    warnings.append(f"Skipping unreadable embedded certificate: {exc}")

    signer_infos = signed_data["signer_infos"]
    if len(signer_infos) < 1:
        errors.append("CMS SignedData contains no SignerInfo entries.")
        return result

    signer_info = signer_infos[0]
    digest_algo_name = str(signer_info["digest_algorithm"]["algorithm"].native)
    sig_algo_name = str(signer_info["signature_algorithm"]["algorithm"].native)
    result["digest_algorithm"] = digest_algo_name.upper()
    result["signature_algorithm"] = sig_algo_name

    if digest_algo_name.lower() == "sha1":
        warnings.append("TSA CMS SignedData uses legacy SHA-1 digest algorithm.")

    matched = _find_signer_cert(signer_info, embedded_certs)
    if matched is None:
        errors.append("Could not locate the TSA signer certificate inside the timestamp token.")
        return result

    _asn1_signer, signer_cert = matched
    result["signer_subject"] = signer_cert.subject.rfc4514_string()
    result["signer_issuer"] = signer_cert.issuer.rfc4514_string()
    result["signer_cert_fingerprint"] = sha256_bytes(
        signer_cert.public_bytes(serialization.Encoding.DER)
    )
    not_before = signer_cert.not_valid_before_utc
    not_after = signer_cert.not_valid_after_utc
    result["signer_cert_not_before"] = not_before.isoformat().replace("+00:00", "Z")
    result["signer_cert_not_after"] = not_after.isoformat().replace("+00:00", "Z")

    if not_before <= gen_time_dt <= not_after:
        result["cert_valid_at_gen_time"] = True
    else:
        errors.append(
            f"TSA signer certificate was NOT valid at generation time {result['gen_time']} "
            f"(valid {result['signer_cert_not_before']} to {result['signer_cert_not_after']})."
        )

    try:
        eku = signer_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        if ExtendedKeyUsageOID.TIME_STAMPING in eku.value:
            result["has_timestamping_eku"] = True
        else:
            warnings.append("TSA signer certificate lacks the id-kp-timeStamping EKU extension.")
    except x509.ExtensionNotFound:
        warnings.append("TSA signer certificate has no Extended Key Usage extension.")

    # Verify CMS signedAttrs / messageDigest and cryptographic signature.
    signed_attrs = signer_info["signed_attrs"]
    signature_bytes = bytes(signer_info["signature"].native)
    hash_pair = _hash_object_for_oid(digest_algo_name)

    if signed_attrs.native is not None:
        msg_digest_val: bytes | None = None
        ct_val: str | None = None
        for attr in signed_attrs:
            attr_type = str(attr["type"].native)
            if attr_type == "message_digest":
                msg_digest_val = bytes(attr["values"][0].native)
            elif attr_type == "content_type":
                ct_val = str(attr["values"][0].native)

        if ct_val and ct_val not in ("tst_info", TST_INFO_OID):
            errors.append(f"CMS signed content_type attribute mismatch: {ct_val}.")

        if msg_digest_val is None:
            errors.append("CMS signedAttrs is missing the required messageDigest attribute.")
        elif hash_pair is None:
            errors.append(f"Unsupported CMS digest algorithm: {digest_algo_name}.")
        else:
            _, stdlib_hash = hash_pair
            computed_digest = stdlib_hash(tst_info_raw).digest()
            if hmac.compare_digest(computed_digest, msg_digest_val):
                result["message_digest_matches"] = True
            else:
                errors.append(
                    "CMS messageDigest attribute does not match the digest of TSTInfo."
                )

        try:
            data_to_verify = _der_signed_attrs_for_verify(signed_attrs)
            _verify_cms_signature(
                signer_cert,
                signature_bytes,
                data_to_verify,
                digest_algo_name,
                sig_algo_name,
            )
            result["cms_signature_valid"] = True
        except InvalidSignature:
            errors.append("Cryptographic CMS signature over signedAttrs is INVALID.")
        except Exception as exc:
            errors.append(f"CMS signature verification failed: {exc}")
    else:
        result["message_digest_matches"] = True
        try:
            _verify_cms_signature(
                signer_cert,
                signature_bytes,
                tst_info_raw,
                digest_algo_name,
                sig_algo_name,
            )
            result["cms_signature_valid"] = True
        except InvalidSignature:
            errors.append("Cryptographic CMS signature over TSTInfo is INVALID.")
        except Exception as exc:
            errors.append(f"CMS signature verification failed: {exc}")

    # CA chain validation (honest reporting).
    all_crypto_certs = [c for _, c in embedded_certs]
    trust_status, trust_detail, trust_source = _verify_ca_chain(
        signer_cert,
        all_crypto_certs,
        gen_time_dt,
        ca_pem_bytes=ca_pem_bytes,
        ca_file_path=ca_file_path,
        use_default_trust=use_default_trust,
    )
    if not result["cert_valid_at_gen_time"] and trust_status == "UNTRUSTED":
        trust_status = "EXPIRED"
    result["ca_trust_status"] = trust_status
    result["ca_trust_detail"] = trust_detail
    result["ca_trust_source"] = trust_source
    if trust_status != "TRUSTED":
        warnings.append(trust_detail)

    crypto_ok = (
        result["imprint_matches"]
        and result["message_digest_matches"]
        and result["cms_signature_valid"]
        and result["cert_valid_at_gen_time"]
        and (not result["nonce_checked"] or result["nonce_matches"] is True)
        and len(errors) == 0
    )
    result["crypto_valid"] = crypto_ok
    result["valid"] = crypto_ok
    return result
