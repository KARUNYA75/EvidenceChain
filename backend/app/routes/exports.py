from __future__ import annotations

import io
import json
from pathlib import Path

from flask import Blueprint, Response, current_app, jsonify, request, send_file, stream_with_context

from ..db import get_db
from ..services.bundle import create_evidence_bundle
from ..services.custody import append_event
from ..services.reporting import build_forensic_report_data, render_forensic_report_pdf

bp = Blueprint("exports", __name__)


@bp.get("/evidence/<evidence_id>/bundle")
def download_evidence_bundle(evidence_id: str):
    db = get_db()
    row = db.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
    if row is None:
        return jsonify({"error": "Evidence record not found."}), 404

    actor = (request.args.get("actor") or row["custodian"] or "Unspecified Examiner").strip()
    uploads_dir = Path(current_app.config["UPLOADS_DIR"]).resolve()
    timestamps_dir = Path(current_app.config["TIMESTAMPS_DIR"]).resolve()

    try:
        zip_path, download_name, bundle_sha256, bundle_size = create_evidence_bundle(
            db,
            evidence_row=row,
            uploads_dir=uploads_dir,
            timestamps_dir=timestamps_dir,
        )
    except FileNotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    except Exception as exc:
        return jsonify({"error": f"Failed to generate evidence bundle: {exc}"}), 500

    db.execute("BEGIN IMMEDIATE")
    append_event(
        db,
        evidence_id=evidence_id,
        event_type="BUNDLE_GENERATED",
        actor=actor,
        description=f"Downloadable evidence bundle '{download_name}' generated.",
        details={
            "bundle_filename": download_name,
            "bundle_sha256": bundle_sha256,
            "bundle_size": bundle_size,
        },
    )
    db.commit()

    def generate_and_cleanup():
        try:
            with open(zip_path, "rb") as fh:
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    yield chunk
        finally:
            try:
                zip_path.unlink(missing_ok=True)
            except OSError:
                pass

    response = Response(
        stream_with_context(generate_and_cleanup()),
        mimetype="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{download_name}"',
            "Content-Length": str(bundle_size),
            "X-Bundle-SHA256": bundle_sha256,
        },
    )
    return response


@bp.get("/evidence/<evidence_id>/report.json")
def download_report_json(evidence_id: str):
    db = get_db()
    row = db.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
    if row is None:
        return jsonify({"error": "Evidence record not found."}), 404

    actor = (request.args.get("actor") or row["custodian"] or "Unspecified Examiner").strip()
    uploads_dir = Path(current_app.config["UPLOADS_DIR"]).resolve()
    timestamps_dir = Path(current_app.config["TIMESTAMPS_DIR"]).resolve()

    report = build_forensic_report_data(
        db,
        evidence_row=row,
        uploads_dir=uploads_dir,
        timestamps_dir=timestamps_dir,
        ca_file_path=current_app.config.get("TSA_CA_FILE"),
    )

    db.execute("BEGIN IMMEDIATE")
    append_event(
        db,
        evidence_id=evidence_id,
        event_type="REPORT_GENERATED",
        actor=actor,
        description=f"Forensic JSON report ({report['report_id'][:8]}) generated.",
        details={
            "report_id": report["report_id"],
            "format": "json",
            "overall_verdict": report["overall_verdict"],
        },
        occurred_at=report["generated_at"],
    )
    db.commit()

    raw = json.dumps(report, indent=2, ensure_ascii=False).encode("utf-8")
    response = send_file(
        io.BytesIO(raw),
        as_attachment=True,
        download_name=f"forensic-report-{evidence_id[:8]}.json",
        mimetype="application/json",
    )
    response.headers["X-Report-ID"] = report["report_id"]
    return response


@bp.get("/evidence/<evidence_id>/report.pdf")
def download_report_pdf(evidence_id: str):
    db = get_db()
    row = db.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
    if row is None:
        return jsonify({"error": "Evidence record not found."}), 404

    actor = (request.args.get("actor") or row["custodian"] or "Unspecified Examiner").strip()
    uploads_dir = Path(current_app.config["UPLOADS_DIR"]).resolve()
    timestamps_dir = Path(current_app.config["TIMESTAMPS_DIR"]).resolve()

    report = build_forensic_report_data(
        db,
        evidence_row=row,
        uploads_dir=uploads_dir,
        timestamps_dir=timestamps_dir,
        ca_file_path=current_app.config.get("TSA_CA_FILE"),
    )
    pdf_bytes = render_forensic_report_pdf(report)

    db.execute("BEGIN IMMEDIATE")
    append_event(
        db,
        evidence_id=evidence_id,
        event_type="REPORT_GENERATED",
        actor=actor,
        description=f"Forensic PDF report ({report['report_id'][:8]}) generated.",
        details={
            "report_id": report["report_id"],
            "format": "pdf",
            "overall_verdict": report["overall_verdict"],
        },
        occurred_at=report["generated_at"],
    )
    db.commit()

    response = send_file(
        io.BytesIO(pdf_bytes),
        as_attachment=True,
        download_name=f"forensic-report-{evidence_id[:8]}.pdf",
        mimetype="application/pdf",
    )
    response.headers["X-Report-ID"] = report["report_id"]
    return response
