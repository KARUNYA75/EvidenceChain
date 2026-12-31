from __future__ import annotations

import hashlib
import io
import json
import os
import sqlite3
import stat
import subprocess
import sys
import threading
import zipfile
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from asn1crypto import cms, core, tsp
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from PIL import Image
from pypdf import PdfReader
from reportlab.pdfgen import canvas

BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app  # noqa: E402
from app.services.custody import verify_evidence_chain  # noqa: E402


def _make_test_ca_and_tsa_cert():
    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Evidence CA"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Test Evidence Root CA"),
        ]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    tsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    tsa_name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test TSA"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Test RFC3161 Signer"),
        ]
    )
    tsa_cert = (
        x509.CertificateBuilder()
        .subject_name(tsa_name)
        .issuer_name(ca_name)
        .public_key(tsa_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=180))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(tsa_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return ca_cert, tsa_key, tsa_cert


def _build_real_tsr(tsq_bytes: bytes, tsa_key, tsa_cert, ca_cert, serial: int = 1001) -> bytes:
    tsq = tsp.TimeStampReq.load(tsq_bytes)
    gen_time = datetime.now(timezone.utc).replace(microsecond=0)
    tst_info_dict = {
        "version": "v1",
        "policy": "1.2.3.4.1",
        "message_imprint": tsq["message_imprint"],
        "serial_number": serial,
        "gen_time": gen_time,
        "ordering": False,
    }
    if tsq["nonce"].native is not None:
        tst_info_dict["nonce"] = tsq["nonce"].native
    tst_info_obj = tsp.TSTInfo(tst_info_dict)
    tst_info_der = tst_info_obj.dump()
    tst_digest = hashlib.sha256(tst_info_der).digest()

    signed_attrs = cms.CMSAttributes(
        [
            {"type": "content_type", "values": [cms.ContentType("tst_info")]},
            {"type": "message_digest", "values": [core.OctetString(tst_digest)]},
        ]
    )
    # RFC 5652 §5.4: replace [0] implicit tag (0xA0) with SET OF (0x31) when signing.
    attrs_to_sign = b"\x31" + signed_attrs.dump()[1:]
    sig_bytes = tsa_key.sign(attrs_to_sign, padding.PKCS1v15(), hashes.SHA256())

    asn1_tsa_cert = asn1_x509.Certificate.load(
        tsa_cert.public_bytes(serialization.Encoding.DER)
    )
    asn1_ca_cert = asn1_x509.Certificate.load(
        ca_cert.public_bytes(serialization.Encoding.DER)
    )

    signed_data = cms.SignedData(
        {
            "version": "v3",
            "digest_algorithms": [{"algorithm": "sha256"}],
            "encap_content_info": {
                "content_type": "tst_info",
                "content": tst_info_obj,
            },
            "certificates": [asn1_tsa_cert, asn1_ca_cert],
            "signer_infos": [
                {
                    "version": "v1",
                    "sid": cms.SignerIdentifier(
                        {
                            "issuer_and_serial_number": {
                                "issuer": asn1_tsa_cert["tbs_certificate"]["issuer"],
                                "serial_number": asn1_tsa_cert["tbs_certificate"]["serial_number"],
                            }
                        }
                    ),
                    "digest_algorithm": {"algorithm": "sha256"},
                    "signed_attrs": signed_attrs,
                    "signature_algorithm": {"algorithm": "rsassa_pkcs1v15"},
                    "signature": sig_bytes,
                }
            ],
        }
    )

    resp = tsp.TimeStampResp(
        {
            "status": {"status": "granted"},
            "time_stamp_token": {
                "content_type": "signed_data",
                "content": signed_data,
            },
        }
    )
    return resp.dump()


@pytest.fixture()
def local_tsa():
    ca_cert, tsa_key, tsa_cert = _make_test_ca_and_tsa_cert()
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    state = {"serial": 1000}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            tsq = self.rfile.read(length)
            state["serial"] += 1
            tsr = _build_real_tsr(tsq, tsa_key, tsa_cert, ca_cert, serial=state["serial"])
            self.send_response(200)
            self.send_header("Content-Type", "application/timestamp-reply")
            self.send_header("Content-Length", str(len(tsr)))
            self.end_headers()
            self.wfile.write(tsr)

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield {
            "url": f"http://127.0.0.1:{port}/tsr",
            "ca_pem": ca_pem,
            "tsa_key": tsa_key,
            "tsa_cert": tsa_cert,
        }
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture()
def app_ctx(tmp_path):
    data_dir = tmp_path / "data"
    app = create_app(
        {
            "TESTING": True,
            "DATA_DIR": data_dir,
            "DB_PATH": data_dir / "evidence_chain.db",
            "TSA_URL": "http://127.0.0.1:1/unused",
            "TSA_CA_FILE": None,
            "KEY_PASSPHRASE": None,
        }
    )
    return app, app.test_client(), data_dir


def _make_sample_png_with_exif() -> bytes:
    img = Image.new("RGB", (64, 48), color=(15, 39, 68))
    exif = img.getexif()
    exif[271] = "TestCameraCorp"
    exif[272] = "ForensicCam-X1"
    buf = io.BytesIO()
    img.save(buf, format="PNG", exif=exif)
    return buf.getvalue()


def _make_sample_pdf() -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf)
    c.setAuthor("Alice Examiner")
    c.setTitle("Case Evidence Document")
    c.drawString(72, 720, "Authentic evidence payload.")
    c.showPage()
    c.save()
    return buf.getvalue()


def test_dashboard_starts_empty(app_ctx):
    _app, client, _dir = app_ctx
    res = client.get("/api/dashboard")
    assert res.status_code == 200
    data = res.get_json()
    assert data["metrics"]["total_evidence"] == 0
    assert data["metrics"]["total_custody_events"] == 0
    assert data["recent_evidence"] == []
    assert data["system"]["custody_ledger"]["valid"] is True


def test_full_evidence_lifecycle_and_independent_verification(app_ctx, local_tsa, tmp_path):
    app, client, data_dir = app_ctx
    ca_file = tmp_path / "test_ca.pem"
    ca_file.write_bytes(local_tsa["ca_pem"])
    app.config["TSA_CA_FILE"] = str(ca_file)

    raw_bytes = b"Evidence Chain authentic forensic payload 2026.\nLine 2.\n"
    expected_sha = hashlib.sha256(raw_bytes).hexdigest()

    # 1. Upload evidence
    upload_res = client.post(
        "/api/evidence",
        data={
            "file": (io.BytesIO(raw_bytes), "evidence_log.txt"),
            "case_reference": "CASE-2026-001",
            "custodian": "Examiner A",
            "description": "Original server log snapshot",
            "client_last_modified": "2026-12-28T10:00:00.000Z",
        },
        content_type="multipart/form-data",
    )
    assert upload_res.status_code == 201
    ev = upload_res.get_json()
    ev_id = ev["id"]
    assert ev["sha256_hash"] == expected_sha
    assert ev["file_size"] == len(raw_bytes)
    assert ev["metadata"]["format_specific"]["text"]["line_count"] == 2

    # 2. Download original bytes verbatim
    dl_res = client.get(f"/api/evidence/{ev_id}/download")
    assert dl_res.status_code == 200
    assert dl_res.data == raw_bytes
    dl_res.close()

    # 3. Genuine RFC 3161 Timestamp against local test TSA
    ts_res = client.post(
        f"/api/evidence/{ev_id}/timestamp",
        json={"tsa_url": local_tsa["url"], "actor": "Examiner A"},
    )
    assert ts_res.status_code == 201, json.dumps(ts_res.get_json(), indent=2)
    ts = ts_res.get_json()
    assert ts["crypto_valid"] is True
    assert ts["ca_trust_status"] == "TRUSTED", json.dumps(ts, indent=2)
    assert ts["imprint_hash"] == expected_sha

    # 4. Generate Ed25519 signing key & export public key
    key_res = client.post("/api/keys/generate", json={"label": "Lab Key 1"})
    assert key_res.status_code == 201
    key_info = key_res.get_json()
    pubkey_pem = key_info["public_key_pem"]

    # 5. Sign evidence
    sig_res = client.post(
        f"/api/evidence/{ev_id}/sign",
        json={"signer_label": "Examiner A", "actor": "Examiner A"},
    )
    assert sig_res.status_code == 201
    sig = sig_res.get_json()
    assert sig["algorithm"] == "Ed25519"
    assert sig["key_fingerprint"] == key_info["fingerprint"]

    # 6. Verify signature with matching trusted key
    sig_ver_ok = client.post(
        f"/api/evidence/{ev_id}/signatures/{sig['id']}/verify",
        json={"trusted_public_key_pem": pubkey_pem},
    )
    assert sig_ver_ok.status_code == 200
    assert sig_ver_ok.get_json()["verification"]["valid"] is True
    assert sig_ver_ok.get_json()["verification"]["trusted_key_match"] is True

    # 7. Verify signature with WRONG trusted key -> MUST fail
    other_key = client.post("/api/keys/generate", json={"label": "Other Key"}).get_json()
    sig_ver_bad = client.post(
        f"/api/evidence/{ev_id}/signatures/{sig['id']}/verify",
        json={"trusted_public_key_pem": other_key["public_key_pem"]},
    )
    assert sig_ver_bad.status_code == 200
    assert sig_ver_bad.get_json()["verification"]["valid"] is False
    assert sig_ver_bad.get_json()["verification"]["trusted_key_match"] is False

    # 8. Download Evidence Bundle ZIP
    bundle_res = client.get(f"/api/evidence/{ev_id}/bundle")
    assert bundle_res.status_code == 200
    bundle_bytes = bundle_res.data
    assert bundle_res.headers.get("X-Bundle-SHA256") == hashlib.sha256(bundle_bytes).hexdigest()

    bundle_path = tmp_path / "bundle.zip"
    bundle_path.write_bytes(bundle_bytes)

    # 9. Verify bundle STATELESSLY on a fresh independent Flask app instance
    empty_dir = tmp_path / "fresh_data"
    verifier_app = create_app(
        {
            "TESTING": True,
            "DATA_DIR": empty_dir,
            "DB_PATH": empty_dir / "verifier.db",
        }
    )
    vclient = verifier_app.test_client()

    # With trusted anchors -> VERIFIED
    ver_full = vclient.post(
        "/api/verify/bundle",
        data={
            "bundle": (io.BytesIO(bundle_bytes), "bundle.zip"),
            "trusted_public_key_pem": pubkey_pem,
            "tsa_ca_cert": (io.BytesIO(local_tsa["ca_pem"]), "ca.pem"),
        },
        content_type="multipart/form-data",
    )
    assert ver_full.status_code == 200
    ver_data = ver_full.get_json()
    assert ver_data["verdict"] == "VERIFIED", ver_data
    assert ver_data["summary"]["failed"] == 0
    assert ver_data["summary"]["warnings"] == 0

    # Without external anchors -> VERIFIED_WITH_WARNINGS (honest reporting)
    ver_no_anchor = vclient.post(
        "/api/verify/bundle",
        data={"bundle": (io.BytesIO(bundle_bytes), "bundle.zip")},
        content_type="multipart/form-data",
    )
    assert ver_no_anchor.status_code == 200
    assert ver_no_anchor.get_json()["verdict"] == "VERIFIED_WITH_WARNINGS"

    # 10. Standalone CLI verifier verify_bundle.py
    pubkey_path = tmp_path / "trusted.pem"
    pubkey_path.write_text(pubkey_pem, encoding="utf-8")
    cli_proc = subprocess.run(
        [
            sys.executable,
            str(PROJECT_ROOT / "verify_bundle.py"),
            str(bundle_path),
            "--trusted-pubkey",
            str(pubkey_path),
            "--tsa-ca",
            str(ca_file),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert cli_proc.returncode == 0, cli_proc.stderr + cli_proc.stdout
    cli_json = json.loads(cli_proc.stdout)
    assert cli_json["verdict"] == "VERIFIED"

    # 11. Tamper with evidence inside bundle ZIP -> FAILED
    tampered_zip = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(bundle_bytes), "r") as zin, zipfile.ZipFile(
        tampered_zip, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for info in zin.infolist():
            content = zin.read(info.filename)
            if info.filename.startswith("evidence/"):
                content = content.replace(b"authentic", b"TAMPERED!")
            zout.writestr(info, content)

    bad_res = vclient.post(
        "/api/verify/bundle",
        data={"bundle": (io.BytesIO(tampered_zip.getvalue()), "tampered.zip")},
        content_type="multipart/form-data",
    )
    assert bad_res.status_code == 200
    assert bad_res.get_json()["verdict"] == "FAILED"

    # 12. Inject unexpected extra file inside ZIP -> FAILED
    extra_zip = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(bundle_bytes), "r") as zin, zipfile.ZipFile(
        extra_zip, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for info in zin.infolist():
            zout.writestr(info, zin.read(info.filename))
        zout.writestr("injected.txt", b"unexpected")

    extra_res = vclient.post(
        "/api/verify/bundle",
        data={"bundle": (io.BytesIO(extra_zip.getvalue()), "extra.zip")},
        content_type="multipart/form-data",
    )
    assert extra_res.status_code == 200
    assert extra_res.get_json()["verdict"] == "FAILED"

    # 13. Path traversal entry inside ZIP -> FAILED
    traversal_zip = io.BytesIO()
    with zipfile.ZipFile(traversal_zip, "w") as zout:
        zout.writestr("../escape.txt", b"bad")
    trav_res = vclient.post(
        "/api/verify/bundle",
        data={"bundle": (io.BytesIO(traversal_zip.getvalue()), "trav.zip")},
        content_type="multipart/form-data",
    )
    assert trav_res.status_code == 200
    assert trav_res.get_json()["verdict"] == "FAILED"

    # 14. Forensic Reports (PDF & JSON)
    json_rep = client.get(f"/api/evidence/{ev_id}/report.json")
    assert json_rep.status_code == 200
    rep_data = json_rep.get_json()
    assert rep_data["overall_verdict"] == "VERIFIED_INTACT"
    assert rep_data["live_integrity_check"]["status"] == "INTACT"

    pdf_rep = client.get(f"/api/evidence/{ev_id}/report.pdf")
    assert pdf_rep.status_code == 200
    assert pdf_rep.data.startswith(b"%PDF-")
    reader = PdfReader(io.BytesIO(pdf_rep.data))
    assert len(reader.pages) >= 1

    # 15. Suspect copy comparison (intact vs 1-byte tampered)
    cmp_ok = client.post(
        "/api/tampering/compare",
        data={
            "evidence_id": ev_id,
            "file": (io.BytesIO(raw_bytes), "copy_ok.txt"),
            "log_event": "true",
        },
        content_type="multipart/form-data",
    )
    assert cmp_ok.status_code == 200
    assert cmp_ok.get_json()["result"] == "INTACT"

    cmp_bad = client.post(
        "/api/tampering/compare",
        data={
            "evidence_id": ev_id,
            "file": (io.BytesIO(raw_bytes + b"!"), "copy_bad.txt"),
            "log_event": "true",
        },
        content_type="multipart/form-data",
    )
    assert cmp_bad.status_code == 200
    assert cmp_bad.get_json()["result"] == "TAMPERED"
    assert cmp_bad.get_json()["size_delta_bytes"] == 1

    # 16. Append-only SQLite triggers forbid UPDATE and DELETE on custody_events
    conn = sqlite3.connect(str(data_dir / "evidence_chain.db"))
    try:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE custody_events SET description = 'forged' WHERE seq = 1")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM custody_events WHERE seq = 1")
    finally:
        conn.close()

    # 17. Mutated custody log rejected by pure verifier
    custody_res = client.get(f"/api/evidence/{ev_id}/custody").get_json()
    assert custody_res["verification"]["valid"] is True
    mutated = json.loads(json.dumps(custody_res["events"]))
    mutated[0]["description"] = "Altered record"
    assert verify_evidence_chain(mutated)["valid"] is False

    # 18. Stored file tampering on disk detected + blocks new signing/timestamping
    uploads_dir = data_dir / "uploads"
    stored_files = list(uploads_dir.iterdir())
    assert len(stored_files) == 1
    os.chmod(stored_files[0], stat.S_IRUSR | stat.S_IWUSR)
    stored_files[0].write_bytes(raw_bytes + b"TAMPER")

    scan_res = client.post("/api/tampering/verify-all", json={"actor": "Auditor"})
    assert scan_res.status_code == 200
    assert scan_res.get_json()["tampered_count"] == 1

    refuse_sign = client.post(f"/api/evidence/{ev_id}/sign", json={})
    assert refuse_sign.status_code == 409
    refuse_ts = client.post(f"/api/evidence/{ev_id}/timestamp", json={"tsa_url": local_tsa["url"]})
    assert refuse_ts.status_code == 409

    # 19. Missing stored file detected cleanly
    stored_files[0].unlink()
    miss_res = client.post(f"/api/evidence/{ev_id}/verify", json={})
    assert miss_res.status_code == 200
    assert miss_res.get_json()["status"] == "MISSING"


def test_metadata_extraction_image_and_pdf(app_ctx):
    _app, client, _dir = app_ctx

    png_bytes = _make_sample_png_with_exif()
    img_res = client.post(
        "/api/evidence",
        data={"file": (io.BytesIO(png_bytes), "photo.png")},
        content_type="multipart/form-data",
    )
    assert img_res.status_code == 201
    img_meta = img_res.get_json()["metadata"]
    assert img_meta["file"]["mime_type_detected"] == "image/png"
    assert img_meta["format_specific"]["image"]["width_px"] == 64
    assert img_meta["format_specific"]["image"]["height_px"] == 48
    assert img_meta["format_specific"]["image"]["exif"]["Make"] == "TestCameraCorp"

    pdf_bytes = _make_sample_pdf()
    pdf_res = client.post(
        "/api/evidence",
        data={"file": (io.BytesIO(pdf_bytes), "report.pdf")},
        content_type="multipart/form-data",
    )
    assert pdf_res.status_code == 201
    pdf_meta = pdf_res.get_json()["metadata"]
    assert pdf_meta["file"]["mime_type_detected"] == "application/pdf"
    assert pdf_meta["format_specific"]["pdf"]["page_count"] == 1
    assert pdf_meta["format_specific"]["pdf"]["document_info"]["Author"] == "Alice Examiner"
