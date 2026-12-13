"""Report Generation Engine supporting PDF, Excel (.xlsx), and CSV exports."""

import csv
from datetime import datetime, timezone
import io
from typing import List, Tuple

from fpdf import FPDF
from fpdf.enums import XPos, YPos
import openpyxl
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.models.alerts import Alert
from app.models.cve import CVE, VulnerabilitySource
from app.models.inventory import Technology
from app.models.matching import RiskAssessment, TechnologyCVEMatch


_FORMULA_PREFIXES = ("=", "+", "-", "@")
_CONTROL_START_CHARS = ("\t", "\r", "\n", "\x0b", "\x0c", "\x00")


def sanitize_spreadsheet_cell(value: object) -> object:
    """Prevent CSV/Excel formula injection (CWE-1236) across dangerous prefixes, whitespace, and control chars."""
    if value is None or isinstance(value, (int, float, bool)):
        return value
    s = str(value).replace("\x00", "")
    stripped = s.lstrip()
    if (s and s[0] in _CONTROL_START_CHARS) or (stripped and stripped[0] in _FORMULA_PREFIXES):
        return "'" + s
    return s


REPORT_TYPES = {
    "full_inventory": "Full Technology Inventory",
    "verified_inventory": "Verified-Version Inventory",
    "unknown_versions": "Unknown-Version Inventory Packages",
    "confirmed_affected": "Confirmed Affected Packages",
    "potential_matches": "Potential Vulnerability Matches",
    "kev_findings": "CISA KEV Findings",
    "high_priority": "Critical & High-Priority Vulnerabilities",
    "remediation_tracking": "Remediation & Investigation Tracking",
    "alert_history": "Security Alert History",
    "source_sync": "CVE Source Synchronization Status",
}


def _collect_report_rows(db: Session, report_type: str) -> Tuple[str, List[str], List[List[str]], str]:
    title = REPORT_TYPES.get(report_type)
    if not title:
        raise ValueError(f"Unsupported report_type '{report_type}'.")

    if report_type in ("full_inventory", "verified_inventory", "unknown_versions"):
        stmt = (
            select(Technology)
            .options(selectinload(Technology.category))
            .where(Technology.active_in_latest_import == True)  # noqa: E712
        )
        if report_type == "verified_inventory":
            stmt = stmt.where(Technology.version_status == "EXPLICIT_VERIFIED")
        elif report_type == "unknown_versions":
            stmt = stmt.where(Technology.version_status.in_(("UNKNOWN", "IMPORTED_NAME_ONLY")))
        rows = db.scalars(stmt.order_by(Technology.original_name)).all()
        headers = ["Package Name", "Normalized", "Version", "Version Status", "Category", "OS Clue", "Host"]
        data = [
            [
                t.original_name,
                t.normalized_name,
                t.installed_version,
                t.version_status,
                t.category.name if t.category else "Unknown",
                t.os_clue,
                t.host_identifier,
            ]
            for t in rows
        ]
        return title, headers, data, "Organizational Inventory Database (Internal)"

    if report_type in ("confirmed_affected", "potential_matches", "kev_findings", "high_priority"):
        stmt = (
            select(TechnologyCVEMatch, Technology, CVE, RiskAssessment)
            .join(Technology, TechnologyCVEMatch.technology_id == Technology.id)
            .join(CVE, TechnologyCVEMatch.cve_pk == CVE.id)
            .outerjoin(RiskAssessment, RiskAssessment.match_id == TechnologyCVEMatch.id)
        )
        if report_type == "confirmed_affected":
            stmt = stmt.where(TechnologyCVEMatch.match_classification == "CONFIRMED_AFFECTED")
        elif report_type == "potential_matches":
            stmt = stmt.where(TechnologyCVEMatch.match_classification == "POTENTIAL_MATCH")
        elif report_type == "kev_findings":
            stmt = stmt.where(CVE.is_kev == True)  # noqa: E712
        elif report_type == "high_priority":
            stmt = stmt.where(RiskAssessment.priority_level.in_(("P1", "P2")))

        rows = db.execute(stmt.order_by(RiskAssessment.risk_score.desc().nulls_last())).all()
        headers = ["CVE ID", "Package", "Version", "Classification", "Priority", "CVSS", "KEV", "Source", "Rationale"]
        data = [
            [
                c.cve_id,
                t.original_name,
                t.installed_version,
                m.match_classification,
                ra.priority_level if ra else "Informational",
                f"{c.cvss_score} (v{c.cvss_version})" if c.cvss_score is not None and c.cvss_version else (str(c.cvss_score) if c.cvss_score is not None else "N/A"),
                "Yes" if c.is_kev else "No",
                c.primary_source_name,
                m.rationale[:140],
            ]
            for m, t, c, ra in rows
        ]
        return title, headers, data, "NVD, CISA KEV, Ubuntu USN, Debian Tracker, OSV, Red Hat, GHSA, MSRC"

    if report_type in ("remediation_tracking", "alert_history"):
        rows = db.scalars(select(Alert).order_by(Alert.created_at.desc())).all()
        headers = ["Alert ID", "CVE ID", "Package", "Priority", "Classification", "Status", "Acknowledged By", "Created UTC"]
        data = [
            [
                a.alert_uid,
                a.cve_id,
                a.technology_name,
                a.priority_level,
                a.match_classification,
                a.status,
                a.acknowledged_by or "Unassigned",
                a.created_at.strftime("%Y-%m-%d %H:%M"),
            ]
            for a in rows
        ]
        return title, headers, data, "TechStack CVE Watch Alert & Investigation Store"

    # source_sync
    srcs = db.scalars(select(VulnerabilitySource).order_by(VulnerabilitySource.name)).all()
    headers = ["Source", "Enabled", "Interval (m)", "Status", "Records", "Failures", "Last Successful Sync"]
    data = [
        [
            s.display_name,
            "Yes" if s.enabled else "No",
            str(s.sync_interval_minutes),
            s.status,
            str(s.records_collected),
            str(s.consecutive_failures),
            s.last_successful_sync.strftime("%Y-%m-%d %H:%M UTC") if s.last_successful_sync else "Never",
        ]
        for s in srcs
    ]
    return title, headers, data, "Official External Vulnerability Feed Status"


def generate_report_bytes(db: Session, report_type: str, fmt: str) -> Tuple[bytes, str, str]:
    """Return (file_bytes, media_type, filename) for csv, xlsx, or pdf."""
    title, headers, rows, attribution = _collect_report_rows(db, report_type)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow([f"# Report: {title}", f"Generated: {generated_at}", f"Attribution: {attribution}"])
        w.writerow(headers)
        w.writerows([[sanitize_spreadsheet_cell(cell) for cell in r] for r in rows])
        return buf.getvalue().encode("utf-8"), "text/csv", f"{report_type}.csv"

    if fmt == "xlsx":
        wb = openpyxl.Workbook()
        ws = wb.active
        if ws is None:
            raise ValueError("Unable to initialize active worksheet for XLSX export.")
        ws.title = title[:31]
        ws.append([f"TechStack CVE Watch — {title}"])
        ws.append([f"Generated: {generated_at}", f"Sources: {attribution}"])
        ws.append([])
        ws.append(headers)
        for r in rows:
            ws.append([sanitize_spreadsheet_cell(cell) for cell in r])
        out = io.BytesIO()
        wb.save(out)
        return (
            out.getvalue(),
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            f"{report_type}.xlsx",
        )

    if fmt == "pdf":
        pdf = FPDF(orientation="L", unit="mm", format="A4")
        pdf.set_auto_page_break(auto=True, margin=12)
        pdf.add_page()
        pdf.set_font("Helvetica", "B", 14)
        pdf.cell(0, 8, f"TechStack CVE Watch - {title}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("Helvetica", "", 9)
        pdf.cell(0, 5, f"Generated: {generated_at} | Attribution: {attribution}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.cell(0, 5, f"Total rows: {len(rows)} (showing up to 250 rows in PDF summary)", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(3)

        col_w = max(22.0, 270.0 / max(1, len(headers)))
        pdf.set_font("Helvetica", "B", 8)
        for h in headers:
            pdf.cell(col_w, 7, h[:22], border=1)
        pdf.ln()

        pdf.set_font("Helvetica", "", 7)
        for r in rows[:250]:
            for cell in r:
                cleaned = " ".join(str(cell if cell is not None else "").replace("\r", " ").replace("\n", " ").split())
                safe_txt = cleaned.encode("latin-1", "replace").decode("latin-1")[:24]
                pdf.cell(col_w, 6, safe_txt, border=1)
            pdf.ln()

        raw_pdf = bytes(pdf.output())
        return raw_pdf, "application/pdf", f"{report_type}.pdf"

    raise ValueError("Unsupported format. Use csv, xlsx, or pdf.")

