from __future__ import annotations

import io
import json
import sqlite3
import uuid
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from ..config import TOOLKIT_VERSION
from .custody import get_evidence_events, verify_evidence_chain
from .hashing import compare_hashes, human_file_size, sha256_file, utc_now_iso
from .signing import verify_signature_record
from .timestamping import verify_timestamp_response

NAVY = colors.HexColor("#0F2744")
NAVY_MID = colors.HexColor("#1D436D")
LIGHT_BLUE_BG = colors.HexColor("#EBF3FA")
ROW_ALT = colors.HexColor("#F6F9FC")
BORDER = colors.HexColor("#CBD8E6")
TEXT_DARK = colors.HexColor("#1B2838")
TEXT_MUTED = colors.HexColor("#52647A")
GREEN = colors.HexColor("#146C43")
AMBER = colors.HexColor("#9A6700")
RED = colors.HexColor("#B02A37")


def _xml_escape(value: Any) -> str:
    text = str(value if value is not None else "—")
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _wrap_hash(value: str | None, chunk: int = 32) -> str:
    if not value:
        return "—"
    s = str(value)
    return "<br/>".join(s[i : i + chunk] for i in range(0, len(s), chunk))


def build_forensic_report_data(
    conn: sqlite3.Connection,
    *,
    evidence_row: sqlite3.Row,
    uploads_dir: Path,
    timestamps_dir: Path,
    ca_file_path: str | None = None,
) -> dict[str, Any]:
    """Perform live re-verification and assemble structured forensic report data."""
    report_id = str(uuid.uuid4())
    generated_at = utc_now_iso()
    evidence_id = str(evidence_row["id"])

    evidence_path = (uploads_dir / evidence_row["stored_filename"]).resolve()
    if uploads_dir.resolve() not in evidence_path.parents or not evidence_path.exists():
        file_status = "MISSING"
        live_sha256 = None
        live_size = None
        hash_matches = False
    else:
        live_sha256, live_size = sha256_file(evidence_path)
        hash_matches = compare_hashes(evidence_row["sha256_hash"], live_sha256) and (
            int(evidence_row["file_size"]) == live_size
        )
        file_status = "INTACT" if hash_matches else "TAMPERED"

    try:
        metadata_obj = json.loads(evidence_row["metadata_json"])
    except (ValueError, TypeError):
        metadata_obj = {}

    custody_events = get_evidence_events(conn, evidence_id)
    custody_check = verify_evidence_chain(custody_events, expected_evidence_id=evidence_id)

    ts_rows = conn.execute(
        "SELECT * FROM timestamps WHERE evidence_id = ? ORDER BY requested_at ASC",
        (evidence_id,),
    ).fetchall()
    timestamps_report: list[dict[str, Any]] = []
    for ts in ts_rows:
        tsr_path = (timestamps_dir / ts["tsr_filename"]).resolve()
        tsq_path = (timestamps_dir / ts["tsq_filename"]).resolve()
        if timestamps_dir.resolve() in tsr_path.parents and tsr_path.exists():
            tsr_bytes = tsr_path.read_bytes()
            tsq_bytes = (
                tsq_path.read_bytes()
                if timestamps_dir.resolve() in tsq_path.parents and tsq_path.exists()
                else None
            )
            verification = verify_timestamp_response(
                tsr_bytes,
                evidence_row["sha256_hash"],
                expected_nonce=ts["nonce"],
                tsq_bytes=tsq_bytes,
                ca_file_path=ca_file_path,
                use_default_trust=True,
            )
        else:
            verification = {
                "valid": False,
                "crypto_valid": False,
                "ca_trust_status": "MISSING_FILE",
                "errors": [f"Stored TSR file '{ts['tsr_filename']}' is missing."],
                "warnings": [],
            }
        timestamps_report.append(
            {
                "id": ts["id"],
                "tsa_url": ts["tsa_url"],
                "requested_at": ts["requested_at"],
                "gen_time": verification.get("gen_time") or ts["gen_time"],
                "serial_number": verification.get("serial_number") or ts["serial_number"],
                "policy_oid": verification.get("policy_oid") or ts["policy_oid"],
                "signer_subject": verification.get("signer_subject") or ts["signer_subject"],
                "signer_issuer": verification.get("signer_issuer") or ts["signer_issuer"],
                "signer_cert_fingerprint": verification.get("signer_cert_fingerprint")
                or ts["signer_cert_fingerprint"],
                "verification": verification,
            }
        )

    sig_rows = conn.execute(
        "SELECT * FROM signatures WHERE evidence_id = ? ORDER BY signed_at ASC",
        (evidence_id,),
    ).fetchall()
    signatures_report: list[dict[str, Any]] = []
    for sig in sig_rows:
        sig_ver = verify_signature_record(
            signed_payload_json=sig["signed_payload_json"],
            signature_b64=sig["signature_b64"],
            public_key_pem=sig["public_key_pem"],
            expected_sha256=evidence_row["sha256_hash"],
            expected_key_fingerprint=sig["key_fingerprint"],
        )
        signatures_report.append(
            {
                "id": sig["id"],
                "algorithm": sig["algorithm"],
                "signer_label": sig["signer_label"],
                "key_fingerprint": sig["key_fingerprint"],
                "signed_at": sig["signed_at"],
                "custody_head_hash": sig["custody_head_hash"],
                "verification": sig_ver,
            }
        )

    all_ts_crypto_ok = all(t["verification"].get("crypto_valid") for t in timestamps_report)
    all_sig_ok = all(s["verification"].get("valid") for s in signatures_report)

    if file_status != "INTACT" or not custody_check["valid"] or not all_ts_crypto_ok or not all_sig_ok:
        overall_verdict = "INTEGRITY_ISSUE_DETECTED"
    elif (
        not timestamps_report
        or not signatures_report
        or any(t["verification"].get("ca_trust_status") != "TRUSTED" for t in timestamps_report)
    ):
        overall_verdict = "INTACT_WITH_NOTES"
    else:
        overall_verdict = "VERIFIED_INTACT"

    return {
        "report_id": report_id,
        "generated_at": generated_at,
        "toolkit": "Evidence Chain — Digital Evidence Integrity Toolkit",
        "toolkit_version": TOOLKIT_VERSION,
        "overall_verdict": overall_verdict,
        "evidence": {
            "id": evidence_id,
            "original_filename": evidence_row["original_filename"],
            "file_size": int(evidence_row["file_size"]),
            "file_size_human": human_file_size(int(evidence_row["file_size"])),
            "mime_type": evidence_row["mime_type"],
            "recorded_sha256": evidence_row["sha256_hash"],
            "case_reference": evidence_row["case_reference"],
            "custodian": evidence_row["custodian"],
            "description": evidence_row["description"],
            "uploaded_at": evidence_row["uploaded_at"],
            "client_last_modified": evidence_row["client_last_modified"],
        },
        "live_integrity_check": {
            "checked_at": generated_at,
            "status": file_status,
            "hash_matches": hash_matches,
            "live_sha256": live_sha256,
            "live_file_size": live_size,
        },
        "metadata": metadata_obj,
        "timestamps": timestamps_report,
        "signatures": signatures_report,
        "custody": {
            "verification": custody_check,
            "events": custody_events,
        },
        "notes": [
            "All cryptographic checks in this report were freshly executed at report generation time.",
            "Digital signature checks reflect verification against the recorded Ed25519 public key fingerprint; independently compare fingerprints for external trust.",
            "RFC 3161 CA trust status explicitly distinguishes CMS cryptographic validity from trusted root CA chain validation.",
        ],
    }


def _flatten_metadata(obj: dict[str, Any], prefix: str = "") -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    for key, val in obj.items():
        full_key = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(val, dict):
            rows.extend(_flatten_metadata(val, full_key))
        elif isinstance(val, list):
            preview = ", ".join(str(x) for x in val[:10])
            if len(val) > 10:
                preview += f" ... (+{len(val) - 10} more)"
            rows.append((full_key, preview))
        else:
            rows.append((full_key, "—" if val is None else str(val)))
    return rows


def render_forensic_report_pdf(report: dict[str, Any]) -> bytes:
    """Render a clean, professional white/navy/light-blue forensic PDF report."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=LETTER,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.7 * inch,
        bottomMargin=0.65 * inch,
        title=f"Forensic Integrity Report - {report['evidence']['original_filename']}",
        author="Evidence Chain",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ECTitle",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=17,
        textColor=NAVY,
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "ECSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        textColor=TEXT_MUTED,
        spaceAfter=10,
    )
    h2_style = ParagraphStyle(
        "ECH2",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=11.5,
        textColor=NAVY,
        spaceBefore=12,
        spaceAfter=5,
    )
    body_style = ParagraphStyle(
        "ECBody",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8.5,
        leading=11,
        textColor=TEXT_DARK,
    )
    mono_style = ParagraphStyle(
        "ECMono",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=7.2,
        leading=9.2,
        textColor=TEXT_DARK,
    )
    label_style = ParagraphStyle(
        "ECLabel",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=8.2,
        leading=10.5,
        textColor=NAVY,
    )
    hdr_cell_style = ParagraphStyle(
        "ECHdrCell",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=8,
        leading=10,
        textColor=colors.white,
    )

    def make_kv_table(rows_data: list[tuple[str, str]], mono_keys: set[str] | None = None) -> Table:
        mono_keys = mono_keys or set()
        table_rows = []
        for k, v in rows_data:
            val_style = mono_style if k in mono_keys else body_style
            table_rows.append([Paragraph(_xml_escape(k), label_style), Paragraph(v, val_style)])
        tbl = Table(table_rows, colWidths=[1.85 * inch, 5.45 * inch], repeatRows=0)
        tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (0, -1), LIGHT_BLUE_BG),
                    ("ROWBACKGROUNDS", (1, 0), (1, -1), [colors.white, ROW_ALT]),
                    ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        return tbl

    ev = report["evidence"]
    live = report["live_integrity_check"]
    verdict = report["overall_verdict"]
    verdict_color = (
        GREEN if verdict == "VERIFIED_INTACT" else AMBER if verdict == "INTACT_WITH_NOTES" else RED
    )

    story: list[Any] = [
        Paragraph("Evidence Chain — Forensic Integrity Report", title_style),
        Paragraph(
            f"Report ID: {_xml_escape(report['report_id'])} &nbsp;|&nbsp; "
            f"Generated (UTC): {_xml_escape(report['generated_at'])} &nbsp;|&nbsp; "
            f"Toolkit v{_xml_escape(report['toolkit_version'])}",
            subtitle_style,
        ),
        HRFlowable(width="100%", thickness=1.5, color=NAVY, spaceAfter=8),
    ]

    verdict_tbl = Table(
        [
            [
                Paragraph("OVERALL VERDICT", ParagraphStyle("VL", parent=hdr_cell_style, fontSize=7.5)),
                Paragraph(
                    f"<b>{_xml_escape(verdict.replace('_', ' '))}</b>",
                    ParagraphStyle("VV", parent=body_style, fontSize=10, textColor=verdict_color),
                ),
            ]
        ],
        colWidths=[1.85 * inch, 5.45 * inch],
    )
    verdict_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, 0), NAVY),
                ("BACKGROUND", (1, 0), (1, 0), LIGHT_BLUE_BG),
                ("GRID", (0, 0), (-1, -1), 0.6, NAVY),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(verdict_tbl)

    # 1. Evidence Identification
    story.append(Paragraph("1. Evidence Identification", h2_style))
    story.append(
        make_kv_table(
            [
                ("Evidence ID", _xml_escape(ev["id"])),
                ("Original Filename", _xml_escape(ev["original_filename"])),
                ("File Size", _xml_escape(f"{ev['file_size']} bytes ({ev['file_size_human']})")),
                ("Detected MIME Type", _xml_escape(ev["mime_type"])),
                ("Uploaded (UTC)", _xml_escape(ev["uploaded_at"])),
                ("Case Reference", _xml_escape(ev["case_reference"] or "—")),
                ("Custodian", _xml_escape(ev["custodian"] or "—")),
                ("Description", _xml_escape(ev["description"] or "—")),
                ("Recorded SHA-256", _wrap_hash(ev["recorded_sha256"])),
            ],
            mono_keys={"Evidence ID", "Recorded SHA-256"},
        )
    )

    # 2. Live Hash & Tampering Verification
    story.append(Paragraph("2. Live Hash Verification & Tampering Check", h2_style))
    story.append(
        make_kv_table(
            [
                ("Integrity Status", _xml_escape(live["status"])),
                ("Hash & Size Match", "YES — exact SHA-256 and byte-size match" if live["hash_matches"] else "NO — mismatch or missing file"),
                ("Recomputed SHA-256", _wrap_hash(live["live_sha256"])),
                ("Live File Size", _xml_escape(f"{live['live_file_size']} bytes" if live["live_file_size"] is not None else "Missing")),
                ("Checked (UTC)", _xml_escape(live["checked_at"])),
            ],
            mono_keys={"Recomputed SHA-256"},
        )
    )

    # 3. RFC 3161 Timestamping
    story.append(Paragraph("3. RFC 3161 Timestamp Tokens", h2_style))
    if not report["timestamps"]:
        story.append(Paragraph("No RFC 3161 timestamp tokens have been requested for this evidence.", body_style))
    else:
        for idx, ts in enumerate(report["timestamps"], start=1):
            ver = ts["verification"]
            story.append(
                make_kv_table(
                    [
                        (f"Timestamp #{idx} ID", _xml_escape(ts["id"])),
                        ("TSA Endpoint", _xml_escape(ts["tsa_url"])),
                        ("Token Time (UTC)", _xml_escape(ts["gen_time"] or "—")),
                        ("Serial Number (hex)", _xml_escape(ts["serial_number"] or "—")),
                        ("Policy OID", _xml_escape(ts["policy_oid"] or "—")),
                        ("Signer Subject", _xml_escape(ts["signer_subject"] or "—")),
                        ("Cert SHA-256", _wrap_hash(ts["signer_cert_fingerprint"])),
                        ("CMS Crypto Valid", "VALID" if ver.get("crypto_valid") else "INVALID"),
                        ("CA Trust Status", _xml_escape(f"{ver.get('ca_trust_status')} — {ver.get('ca_trust_detail', '')}")),
                    ],
                    mono_keys={f"Timestamp #{idx} ID", "Serial Number (hex)", "Policy OID", "Cert SHA-256"},
                )
            )
            story.append(Spacer(1, 5))

    # 4. Digital Signatures
    story.append(Paragraph("4. Digital Signatures (Ed25519)", h2_style))
    if not report["signatures"]:
        story.append(Paragraph("No digital signatures have been applied to this evidence.", body_style))
    else:
        for idx, sig in enumerate(report["signatures"], start=1):
            ver = sig["verification"]
            story.append(
                make_kv_table(
                    [
                        (f"Signature #{idx} ID", _xml_escape(sig["id"])),
                        ("Algorithm", _xml_escape(sig["algorithm"])),
                        ("Signer Label", _xml_escape(sig["signer_label"])),
                        ("Signed At (UTC)", _xml_escape(sig["signed_at"])),
                        ("Public Key SHA-256", _wrap_hash(sig["key_fingerprint"])),
                        ("Custody Head Hash", _wrap_hash(sig["custody_head_hash"])),
                        ("Verification Result", "VALID" if ver.get("valid") else f"INVALID — {'; '.join(ver.get('errors', []))}"),
                    ],
                    mono_keys={f"Signature #{idx} ID", "Public Key SHA-256", "Custody Head Hash"},
                )
            )
            story.append(Spacer(1, 5))

    # 5. Extracted File Metadata
    story.append(Paragraph("5. Extracted File Metadata", h2_style))
    meta_pairs = _flatten_metadata(report["metadata"])
    if not meta_pairs:
        story.append(Paragraph("No metadata recorded.", body_style))
    else:
        meta_rows = [[Paragraph("Property", hdr_cell_style), Paragraph("Value", hdr_cell_style)]]
        for k, v in meta_pairs[:80]:
            meta_rows.append(
                [Paragraph(_xml_escape(k), body_style), Paragraph(_xml_escape(v), body_style)]
            )
        if len(meta_pairs) > 80:
            meta_rows.append(
                [
                    Paragraph("...", body_style),
                    Paragraph(f"Truncated {len(meta_pairs) - 80} additional entries (full data in JSON report).", body_style),
                ]
            )
        meta_tbl = Table(meta_rows, colWidths=[2.65 * inch, 4.65 * inch], repeatRows=1)
        meta_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), NAVY_MID),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ROW_ALT]),
                    ("GRID", (0, 0), (-1, -1), 0.35, BORDER),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                    ("TOPPADDING", (0, 0), (-1, -1), 3.5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
                ]
            )
        )
        story.append(meta_tbl)

    # 6. Chain of Custody
    story.append(Paragraph("6. Chain of Custody (Append-Only Hash Ledger)", h2_style))
    cc_ver = report["custody"]["verification"]
    story.append(
        Paragraph(
            f"Ledger Integrity: <b>{'VALID' if cc_ver['valid'] else 'BROKEN'}</b> &nbsp;|&nbsp; "
            f"Events: {cc_ver['event_count']} &nbsp;|&nbsp; "
            f"Head Hash: <font name='Courier' size='7'>{_xml_escape(cc_ver['head_hash'] or '—')}</font>",
            body_style,
        )
    )
    story.append(Spacer(1, 4))
    events = report["custody"]["events"]
    if events:
        cc_rows = [
            [
                Paragraph("Seq", hdr_cell_style),
                Paragraph("Timestamp (UTC)", hdr_cell_style),
                Paragraph("Event Type", hdr_cell_style),
                Paragraph("Actor", hdr_cell_style),
                Paragraph("Description / Event Hash", hdr_cell_style),
            ]
        ]
        for ev_row in events:
            cc_rows.append(
                [
                    Paragraph(_xml_escape(ev_row["seq"]), body_style),
                    Paragraph(_xml_escape(str(ev_row["occurred_at"]).replace("T", " ").replace("Z", "")), body_style),
                    Paragraph(_xml_escape(ev_row["event_type"]), ParagraphStyle("ET", parent=body_style, fontSize=7.2, fontName="Helvetica-Bold")),
                    Paragraph(_xml_escape(ev_row["actor"]), body_style),
                    Paragraph(
                        f"{_xml_escape(ev_row['description'])}<br/>"
                        f"<font name='Courier' size='6.4' color='#52647A'>hash: {_xml_escape(ev_row['event_hash'])}</font>",
                        body_style,
                    ),
                ]
            )
        cc_tbl = Table(
            cc_rows,
            colWidths=[0.38 * inch, 1.25 * inch, 1.32 * inch, 0.9 * inch, 3.45 * inch],
            repeatRows=1,
        )
        cc_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ROW_ALT]),
                    ("GRID", (0, 0), (-1, -1), 0.35, BORDER),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 4),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                    ("TOPPADDING", (0, 0), (-1, -1), 3.5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
                ]
            )
        )
        story.append(cc_tbl)

    # 7. Verification Notes
    story.append(Paragraph("7. Methodological Notes", h2_style))
    for note in report["notes"]:
        story.append(Paragraph(f"&bull; {_xml_escape(note)}", body_style))

    def draw_footer(canvas, doc_obj):
        canvas.saveState()
        canvas.setStrokeColor(BORDER)
        canvas.setLineWidth(0.5)
        canvas.line(0.6 * inch, 0.48 * inch, LETTER[0] - 0.6 * inch, 0.48 * inch)
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(TEXT_MUTED)
        canvas.drawString(0.6 * inch, 0.32 * inch, f"Evidence Chain — Forensic Report ({report['report_id'][:8]})")
        canvas.drawRightString(LETTER[0] - 0.6 * inch, 0.32 * inch, f"Page {doc_obj.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=draw_footer, onLaterPages=draw_footer)
    return buffer.getvalue()
