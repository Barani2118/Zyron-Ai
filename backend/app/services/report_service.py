"""Security and remediation report generation service (PDF and CSV from MySQL)."""

from __future__ import annotations

import csv
import io
import uuid
from pathlib import Path

from flask import current_app

from ..constants import REPORT_FORMATS, REPORT_TYPES
from ..extensions import db
from ..models.project import Project
from ..models.remediation import RemediationSuggestion
from ..models.report import Report
from ..models.scan import Scan
from ..models.vulnerability import Vulnerability
from ..security.authorization import record_audit_event, require_project_owner, require_report_owner
from ..security.input_validation import validate_choice
from ..utils.helpers import utcnow


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_minimal_valid_pdf(lines: list[str]) -> bytes:
    """
    Generate a standards-compliant multi-page PDF 1.4 document using built-in Helvetica font
    when ReportLab is not installed, ensuring real downloadable PDF reports everywhere.
    """
    page_height = 792
    margin_top = 740
    line_height = 15
    lines_per_page = 44

    pages_lines = [lines[i : i + lines_per_page] for i in range(0, max(1, len(lines)), lines_per_page)]
    objects: list[bytes] = []

    # 1: Catalog, 2: Pages, 3: Font
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")

    page_obj_ids = []
    next_id = 4
    page_entries = []
    for p_lines in pages_lines:
        page_id = next_id
        content_id = next_id + 1
        next_id += 2
        page_obj_ids.append(page_id)

        stream_cmds = ["BT", "/F1 10 Tf", "48 750 Td"]
        y = margin_top
        for idx, line in enumerate(p_lines):
            clean = _pdf_escape(line[:110])
            if idx == 0:
                stream_cmds.append(f"({clean}) Tj")
            else:
                stream_cmds.append(f"0 -{line_height} Td ({clean}) Tj")
            y -= line_height
        stream_cmds.append("ET")
        stream_bytes = ("\n".join(stream_cmds) + "\n").encode("latin-1", errors="replace")

        page_entries.append(
            f"{page_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 {page_height}] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>\nendobj\n".encode("ascii")
        )
        page_entries.append(
            f"{content_id} 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"endstream\nendobj\n"
        )

    kids = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects.append(f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {len(page_obj_ids)} >>\nendobj\n".encode("ascii"))
    objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")
    objects.extend(page_entries)

    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def _render_pdf_bytes(title: str, summary: dict, vulns: list[Vulnerability]) -> bytes:
    try:
        from reportlab.lib.pagesizes import letter
        from reportlab.pdfgen import canvas

        buf = io.BytesIO()
        c = canvas.Canvas(buf, pagesize=letter)
        y = 750
        c.setFont("Helvetica-Bold", 16)
        c.drawString(48, y, f"Zyron-AI Security Report: {title[:70]}")
        y -= 22
        c.setFont("Helvetica", 10)
        c.drawString(48, y, f"Generated: {utcnow().isoformat()} UTC | Total Findings: {summary['total_vulnerabilities']} | Fixed: {summary['fixed_count']}")
        y -= 20
        c.drawString(48, y, f"Severity Breakdown -> Critical: {summary['by_severity']['critical']} | High: {summary['by_severity']['high']} | Medium: {summary['by_severity']['medium']} | Low: {summary['by_severity']['low']}")
        y -= 24
        c.setFont("Helvetica-Bold", 11)
        c.drawString(48, y, "Findings Detail")
        y -= 16
        c.setFont("Helvetica", 9)
        for v in vulns:
            if y < 60:
                c.showPage()
                y = 750
                c.setFont("Helvetica", 9)
            line = f"[{v.severity.upper()}] {v.finding_code} | {v.scanner_name} | {v.title[:48]} | {v.file_path or '-'}:{v.line_number or '-'} | {v.status}"
            c.drawString(48, y, line[:105])
            y -= 14
        c.save()
        return buf.getvalue()
    except ImportError:
        lines = [
            f"ZYRON-AI SECURITY REPORT: {title}",
            f"Generated UTC: {utcnow().isoformat()}",
            f"Projects Included: {summary['project_count']} | Scans: {summary['scan_count']} | Vulnerabilities: {summary['total_vulnerabilities']}",
            f"Severity -> Critical: {summary['by_severity']['critical']}, High: {summary['by_severity']['high']}, Medium: {summary['by_severity']['medium']}, Low: {summary['by_severity']['low']}, Fixed: {summary['fixed_count']}",
            "-" * 90,
        ]
        for v in vulns:
            lines.append(
                f"[{v.severity.upper()}] {v.finding_code} ({v.scanner_name}) {v.title[:44]} @ {v.file_path or '-'}:{v.line_number or '-'} [{v.status}]"
            )
        if not vulns:
            lines.append("No vulnerabilities recorded for this report scope.")
        return _build_minimal_valid_pdf(lines)


def _render_csv_bytes(vulns: list[Vulnerability]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Finding Code",
        "Project",
        "Scan Code",
        "Title",
        "Severity",
        "Scanner",
        "File Path",
        "Line Number",
        "CWE",
        "CVE",
        "Status",
        "Detected At",
    ])
    for v in vulns:
        writer.writerow([
            v.finding_code,
            v.project.name if v.project else "",
            v.scan.scan_code if v.scan else "",
            v.title,
            v.severity,
            v.scanner_name,
            v.file_path or "",
            v.line_number or "",
            v.cwe_id or "",
            v.cve_id or "",
            v.status,
            v.detected_at.isoformat() if v.detected_at else "",
        ])
    return buf.getvalue().encode("utf-8")


def generate_report(
    user_id: int,
    report_type: str = "project_summary",
    file_format: str = "pdf",
    project_id: int | None = None,
) -> Report:
    """Build report from live MySQL data and save artifact to storage/reports/."""
    r_type = validate_choice(report_type or "project_summary", REPORT_TYPES, "report_type")
    r_fmt = validate_choice((file_format or "pdf").lower(), REPORT_FORMATS, "file_format")

    if project_id:
        project = require_project_owner(int(project_id), user_id)
        projects = [project]
    else:
        projects = Project.query.filter_by(owner_id=user_id).all()

    project_ids = [p.id for p in projects]
    if project_ids:
        vulns = Vulnerability.query.filter(Vulnerability.project_id.in_(project_ids)).order_by(Vulnerability.id.desc()).all()
        scans = Scan.query.filter(Scan.project_id.in_(project_ids)).all()
    else:
        vulns = []
        scans = []

    by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    by_scanner: dict[str, int] = {}
    fixed_count = 0
    for v in vulns:
        by_sev[v.severity] = by_sev.get(v.severity, 0) + 1
        by_scanner[v.scanner_name] = by_scanner.get(v.scanner_name, 0) + 1
        if v.status == "fixed":
            fixed_count += 1

    verified_count = (
        RemediationSuggestion.query.join(Vulnerability)
        .filter(Vulnerability.project_id.in_(project_ids), RemediationSuggestion.status == "verified_fixed")
        .count()
        if project_ids
        else 0
    )

    summary = {
        "project_count": len(projects),
        "scan_count": len(scans),
        "total_vulnerabilities": len(vulns),
        "fixed_count": fixed_count,
        "verified_remediations": verified_count,
        "by_severity": by_sev,
        "by_scanner": by_scanner,
    }

    scope_name = projects[0].name if project_id and projects else "All Projects"
    title = f"{r_type.replace('_', ' ').title()} - {scope_name}"

    reports_dir = Path(current_app.config["REPORTS_DIR"]) / str(user_id)
    reports_dir.mkdir(parents=True, exist_ok=True)
    file_path = reports_dir / f"zyron_report_{uuid.uuid4().hex[:10]}.{r_fmt}"

    payload_bytes = _render_csv_bytes(vulns) if r_fmt == "csv" else _render_pdf_bytes(title, summary, vulns)
    with open(file_path, "wb") as handle:
        handle.write(payload_bytes)

    report = Report(
        user_id=user_id,
        project_id=int(project_id) if project_id else None,
        report_type=r_type,
        title=title[:255],
        file_format=r_fmt,
        file_path=str(file_path),
        summary_data=summary,
    )
    db.session.add(report)
    db.session.flush()
    record_audit_event(user_id, "report.generate", "report", report.id, details={"format": r_fmt, "type": r_type})
    db.session.commit()
    return report


def list_reports(user_id: int) -> list[dict]:
    reports = Report.query.filter_by(user_id=user_id).order_by(Report.created_at.desc(), Report.id.desc()).all()
    return [r.to_dict() for r in reports]


def get_report_for_download(user_id: int, report_id: int) -> Report:
    return require_report_owner(report_id, user_id)
