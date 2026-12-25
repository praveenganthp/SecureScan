import csv
import html
import io
import json
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import (
    DiscoveredAsset,
    DiscoveredEndpoint,
    FindingEvidence,
    Project,
    RetestRecord,
    ScanConfiguration,
    ScanJob,
    ScanReport,
    StandardCoverageRecord,
    Vulnerability,
)
from app.models.enums import ReportFormat, Severity, ValidationStatus
from app.security.redaction import redact_text

MANDATORY_DISCLAIMER = (
    "This report represents the results of an automated security assessment within the configured testing scope. "
    "Automated assessment does not guarantee identification of every vulnerability and does not constitute independent "
    "certification, government audit clearance or formal penetration testing approval. Manual security validation by a "
    "qualified assessor may be required."
)


def _build_report_context(db: Session, scan: ScanJob) -> Dict[str, Any]:
    project = db.query(Project).filter(Project.id == scan.project_id).first()
    config = db.query(ScanConfiguration).filter(ScanConfiguration.id == scan.config_id).first()
    findings = (
        db.query(Vulnerability)
        .filter(Vulnerability.last_scan_id == scan.id)
        .order_by(Vulnerability.risk_score.desc())
        .all()
    )
    if not findings:
        findings = (
            db.query(Vulnerability)
            .filter(Vulnerability.project_id == scan.project_id)
            .order_by(Vulnerability.risk_score.desc())
            .all()
        )

    sev_counts = {s.value: 0 for s in Severity}
    confirmed_count = 0
    potential_count = 0
    evidence_map: Dict[str, List[FindingEvidence]] = {}
    retests_all: List[Dict[str, Any]] = []

    for f in findings:
        sev_counts[f.severity.value] = sev_counts.get(f.severity.value, 0) + 1
        if f.validation_status == ValidationStatus.CONFIRMED:
            confirmed_count += 1
        elif f.validation_status in (ValidationStatus.POTENTIAL, ValidationStatus.NEEDS_MANUAL_REVIEW):
            potential_count += 1
        evs = (
            db.query(FindingEvidence)
            .filter(FindingEvidence.vulnerability_id == f.id)
            .order_by(FindingEvidence.captured_at.desc())
            .limit(2)
            .all()
        )
        evidence_map[str(f.id)] = evs
        for rt in (
            db.query(RetestRecord)
            .filter(RetestRecord.vulnerability_id == f.id)
            .order_by(RetestRecord.tested_at.desc())
            .limit(3)
            .all()
        ):
            retests_all.append(
                {
                    "finding_key": f.finding_key,
                    "title": f.title,
                    "previous_status": rt.previous_status,
                    "new_status": rt.new_status,
                    "outcome": rt.outcome,
                    "tested_at": rt.tested_at.isoformat(),
                    "details": rt.details or "",
                }
            )

    endpoints = (
        db.query(DiscoveredEndpoint)
        .filter(DiscoveredEndpoint.scan_id == scan.id)
        .order_by(DiscoveredEndpoint.path.asc())
        .limit(60)
        .all()
    )
    assets = (
        db.query(DiscoveredAsset)
        .filter(DiscoveredAsset.scan_id == scan.id)
        .limit(40)
        .all()
    )
    standards = (
        db.query(StandardCoverageRecord)
        .filter(StandardCoverageRecord.scan_id == scan.id)
        .order_by(StandardCoverageRecord.standard_name.asc(), StandardCoverageRecord.requirement_id.asc())
        .all()
    )

    return {
        "project": project,
        "config": config,
        "scan": scan,
        "findings": findings,
        "evidence_map": evidence_map,
        "retests": retests_all,
        "endpoints": endpoints,
        "assets": assets,
        "standards": standards,
        "sev_counts": sev_counts,
        "confirmed_count": confirmed_count,
        "potential_count": potential_count,
        "generated_at": datetime.now(timezone.utc),
    }


def generate_report_file(
    db: Session,
    *,
    scan: ScanJob,
    report_format: ReportFormat,
    title: str | None,
    classification: str,
    generated_by_id: Any,
) -> ScanReport:
    settings = get_settings()
    out_dir = Path(settings.REPORTS_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)

    ctx = _build_report_context(db, scan)
    project: Project = ctx["project"]
    report_id_str = f"SS-RPT-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{secrets.token_hex(3).upper()}"
    final_title = title or f"{project.name} — Security Assessment Report"
    file_path = out_dir / f"{report_id_str}.{report_format.value}"

    if report_format == ReportFormat.PDF:
        _render_pdf(file_path, report_id_str, final_title, classification, ctx)
    elif report_format == ReportFormat.HTML:
        _render_html(file_path, report_id_str, final_title, classification, ctx)
    elif report_format == ReportFormat.CSV:
        _render_csv(file_path, ctx)
    elif report_format == ReportFormat.JSON:
        _render_json(file_path, report_id_str, final_title, classification, ctx)

    size_bytes = file_path.stat().st_size
    report = ScanReport(
        report_identifier=report_id_str,
        organization_id=scan.organization_id,
        project_id=scan.project_id,
        scan_id=scan.id,
        generated_by=generated_by_id,
        title=final_title,
        report_format=report_format,
        classification=classification,
        file_path=str(file_path),
        file_size_bytes=size_bytes,
        summary_snapshot={
            "risk_score": scan.risk_score,
            "severity_counts": ctx["sev_counts"],
            "total_findings": len(ctx["findings"]),
            "confirmed_findings": ctx["confirmed_count"],
            "potential_findings": ctx["potential_count"],
            "pages_crawled": scan.pages_crawled,
            "endpoints_tested": scan.endpoints_tested,
            "standards_evaluated": len(ctx["standards"]),
        },
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return report


def _render_pdf(
    file_path: Path,
    report_id: str,
    title: str,
    classification: str,
    ctx: Dict[str, Any],
) -> None:
    scan: ScanJob = ctx["scan"]
    project: Project = ctx["project"]
    config: ScanConfiguration = ctx["config"]
    findings: List[Vulnerability] = ctx["findings"]
    endpoints: List[DiscoveredEndpoint] = ctx["endpoints"]
    assets: List[DiscoveredAsset] = ctx["assets"]
    standards: List[StandardCoverageRecord] = ctx["standards"]
    retests: List[Dict[str, Any]] = ctx["retests"]
    sev_counts: Dict[str, int] = ctx["sev_counts"]

    doc = SimpleDocTemplate(
        str(file_path),
        pagesize=LETTER,
        leftMargin=0.7 * inch,
        rightMargin=0.7 * inch,
        topMargin=0.75 * inch,
        bottomMargin=0.75 * inch,
        title=title,
        author="SecureScan Platform",
    )

    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("SS_H1", parent=styles["Heading1"], fontSize=15, textColor=colors.HexColor("#142033"), spaceBefore=14, spaceAfter=8)
    h2 = ParagraphStyle("SS_H2", parent=styles["Heading2"], fontSize=11.5, textColor=colors.HexColor("#142033"), spaceBefore=10, spaceAfter=4)
    body = ParagraphStyle("SS_Body", parent=styles["Normal"], fontSize=9.3, leading=13.5, textColor=colors.HexColor("#1F2937"))
    mono = ParagraphStyle("SS_Mono", parent=styles["Code"], fontSize=8, leading=11, textColor=colors.HexColor("#111827"), backColor=colors.HexColor("#F3F4F6"))
    disclaimer_style = ParagraphStyle("SS_Disc", parent=styles["Normal"], fontSize=8.5, leading=12, textColor=colors.HexColor("#4B5563"))

    story: List[Any] = []

    # Cover Page
    story.append(Spacer(1, 0.55 * inch))
    story.append(Paragraph("<b>SECURESCAN</b> &nbsp;|&nbsp; FROSTLINE ENTERPRISE APPLICATION SECURITY", ParagraphStyle("Brand", fontSize=10, textColor=colors.HexColor("#3563D9"))))
    story.append(Spacer(1, 0.22 * inch))
    story.append(Paragraph(html.escape(title), ParagraphStyle("CoverTitle", fontSize=23, leading=28, textColor=colors.HexColor("#142033"))))
    story.append(Spacer(1, 0.18 * inch))
    story.append(Paragraph(f"Target Application: <b>{html.escape(scan.target_url)}</b>", body))
    story.append(Spacer(1, 0.3 * inch))

    cover_meta = [
        ["Report Identifier", report_id],
        ["Project Name", project.name],
        ["Environment", config.environment.value.upper() if config else "N/A"],
        ["Scan Profile", scan.scan_profile.value.upper()],
        ["Report Creation Date", ctx["generated_at"].strftime("%Y-%m-%d %H:%M UTC")],
        ["Assessment Period", f"{scan.started_at.strftime('%Y-%m-%d %H:%M UTC') if scan.started_at else 'N/A'} — {scan.completed_at.strftime('%Y-%m-%d %H:%M UTC') if scan.completed_at else 'In Progress'}"],
        ["Confidentiality", classification],
    ]
    t_meta = Table(cover_meta, colWidths=[2.1 * inch, 4.8 * inch])
    t_meta.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F4F8FC")),
        ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#142033")),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#DFE8F1")),
        ("PADDING", (0, 0), (-1, -1), 7),
    ]))
    story.append(t_meta)
    story.append(Spacer(1, 0.45 * inch))

    disc_table = Table([[Paragraph(f"<b>ASSESSMENT DISCLAIMER:</b> {html.escape(MANDATORY_DISCLAIMER)}", disclaimer_style)]], colWidths=[6.9 * inch])
    disc_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F4F8FC")),
        ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#B9D8F7")),
        ("PADDING", (0, 0), (-1, -1), 10),
    ]))
    story.append(disc_table)
    story.append(PageBreak())

    # 1. Executive Summary
    story.append(Paragraph("1. Executive Summary", h1))
    story.append(Paragraph(
        f"SecureScan conducted an automated security assessment of <b>{html.escape(project.name)}</b> "
        f"(<code>{html.escape(scan.target_url)}</code>) using the <b>{scan.scan_profile.value}</b> profile. "
        f"The calculated overall risk posture score is <b>{scan.risk_score}/100</b> based on {len(findings)} total finding(s) "
        f"({ctx['confirmed_count']} confirmed, {ctx['potential_count']} potential or requiring manual review).",
        body,
    ))

    # 2. Scope & Authentication Coverage
    story.append(Paragraph("2. Assessment Scope & Authentication Coverage", h1))
    cov_json = scan.discovery_coverage_json or {}
    scope_rows = [
        ["Approved Domains", ", ".join(config.approved_domains) if config else "N/A"],
        ["Included Patterns", ", ".join(config.include_patterns) or "All paths within approved domain"],
        ["Excluded Routes", ", ".join(config.exclude_patterns) or "Default safety exclusions"],
        ["Environment", config.environment.value if config else "N/A"],
        ["Authentication Status", "Verified" if scan.auth_verified else ("Not Verified" if scan.auth_verified is False else "No Authentication Configured")],
        ["Auth Coverage Detail", str(cov_json.get("auth_details") or "Recorded in scan session telemetry")],
    ]
    t_scope = Table(scope_rows, colWidths=[2.0 * inch, 4.9 * inch])
    t_scope.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F4F8FC")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#DFE8F1")),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("PADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(t_scope)

    # 3. Testing Methodology & Engine Versions
    story.append(Paragraph("3. Testing Methodology & Scanner Versions", h1))
    versions_str = ", ".join(f"{k}: {v}" for k, v in (scan.tool_versions or {}).items()) or "Recorded in scan metadata"
    story.append(Paragraph(
        f"Assessment combined headless browser discovery (Playwright), HTTP/TLS configuration inspection, API endpoint analysis, "
        f"and OWASP ZAP integration where enabled. Active scanning authorized: <b>{'Yes' if config and config.allow_active_scanning else 'No (Passive/Safe Only)'}</b>. "
        f"Engine versions: {html.escape(versions_str)}.",
        body,
    ))

    # 4. Discovery vs Tested Coverage & Asset/Endpoint Inventory
    story.append(Paragraph("4. Discovery Coverage, Tested Coverage & Inventories", h1))
    cov_rows = [
        ["Metric", "Count", "Notes"],
        ["Discovered Pages", str(scan.pages_discovered), "Unique normalized URLs identified in scope"],
        ["Queued / Visited Pages", f"{scan.pages_queued} / {scan.pages_visited}", "Pages queued vs. HTTP/browser navigation attempts"],
        ["Crawled Pages", str(scan.pages_crawled), f"Discovery coverage: {cov_json.get('crawl_coverage_pct', 'N/A')}%"],
        ["Tested Pages", str(scan.pages_tested), f"Security test coverage: {cov_json.get('test_coverage_pct', 'N/A')}%"],
        ["Failed / Skipped Pages", f"{scan.pages_failed} / {scan.pages_skipped}", "Errors, timeouts, or scope exclusions"],
        ["Discovered API Endpoints", str(scan.endpoints_discovered), f"SPA routes={cov_json.get('spa_routes', 0)}, WS={cov_json.get('websockets', 0)}, GraphQL={cov_json.get('graphql_operations', 0)}"],
        ["Tested API Endpoints", str(scan.endpoints_tested), "Evaluated for auth, CORS, methods, rate limits, errors"],
        ["Discovered Script/Page Assets", str(len(assets)), "External scripts and static resource references"],
    ]
    t_cov = Table(cov_rows, colWidths=[2.1 * inch, 1.2 * inch, 3.6 * inch])
    t_cov.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#142033")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#DFE8F1")),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("PADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(t_cov)

    if endpoints:
        story.append(Spacer(1, 0.1 * inch))
        story.append(Paragraph("<b>API Endpoint Inventory (Sample up to 25):</b>", body))
        ep_rows = [["Method", "Path", "Source", "Auth Req.", "Tested"]]
        for ep in endpoints[:25]:
            ep_rows.append([ep.http_method, ep.path[:45], ep.source, "Yes" if ep.auth_required else ("No" if ep.auth_required is False else "Unknown"), "Yes" if ep.tested else "No"])
        t_ep = Table(ep_rows, colWidths=[0.7 * inch, 2.7 * inch, 1.4 * inch, 1.0 * inch, 1.1 * inch])
        t_ep.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EDF3F9")),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#DFE8F1")),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("PADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(t_ep)

    if scan.limitations:
        story.append(Spacer(1, 0.1 * inch))
        story.append(Paragraph("<b>Recorded Testing Limitations:</b>", body))
        for lim in scan.limitations:
            story.append(Paragraph(f"• <b>{html.escape(str(lim.get('scanner')))}:</b> {html.escape(str(lim.get('reason')))} — <i>{html.escape(str(lim.get('impact')))}</i>", body))

    # 5. Vulnerability Distribution & Standards Mapping
    story.append(Paragraph("5. Vulnerability Summary & Standards Coverage Mapping", h1))
    sum_rows = [
        ["Severity", "Count"],
        ["Critical", str(sev_counts.get("critical", 0))],
        ["High", str(sev_counts.get("high", 0))],
        ["Medium", str(sev_counts.get("medium", 0))],
        ["Low", str(sev_counts.get("low", 0))],
        ["Informational", str(sev_counts.get("informational", 0))],
    ]
    t_sum = Table(sum_rows, colWidths=[3.0 * inch, 1.5 * inch])
    t_sum.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#142033")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#DFE8F1")),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("PADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(t_sum)

    if standards:
        story.append(Spacer(1, 0.14 * inch))
        story.append(Paragraph("<b>OWASP Standards Coverage Mapping (Automated Telemetry — Not Formal Compliance Certification):</b>", body))
        std_rows = [["Requirement", "Standard", "Status", "Result"]]
        for st in standards:
            std_rows.append([st.requirement_id, f"{st.standard_name} {st.standard_version}", st.execution_status, (st.result or "")[:45]])
        t_std = Table(std_rows, colWidths=[1.3 * inch, 2.0 * inch, 1.3 * inch, 2.3 * inch])
        t_std.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#142033")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#DFE8F1")),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("PADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(t_std)

    # 6. Detailed Findings
    story.append(PageBreak())
    story.append(Paragraph("6. Detailed Findings & Sanitized Evidence", h1))
    if not findings:
        story.append(Paragraph("No vulnerabilities were identified within the executed assessment scope.", body))
    else:
        for f in findings:
            story.append(Paragraph(f"{html.escape(f.finding_key)} — {html.escape(f.title)}", h2))
            meta_line = (
                f"<b>Severity:</b> {f.severity.value.upper()} &nbsp;|&nbsp; "
                f"<b>Confidence:</b> {f.confidence.value.upper()} &nbsp;|&nbsp; "
                f"<b>Status:</b> {f.validation_status.value} &nbsp;|&nbsp; "
                f"<b>Risk Score:</b> {f.risk_score}/100"
            )
            if f.cwe_id:
                meta_line += f" &nbsp;|&nbsp; <b>{html.escape(f.cwe_id)}</b>"
            if f.wstg_id:
                meta_line += f" &nbsp;|&nbsp; <b>{html.escape(f.wstg_id)}</b>"
            if f.asvs_id:
                meta_line += f" &nbsp;|&nbsp; <b>ASVS {html.escape(f.asvs_id)}</b>"
            story.append(Paragraph(meta_line, body))
            story.append(Paragraph(f"<b>Affected Location:</b> {html.escape(f.http_method or '')} {html.escape(f.affected_url)}", body))
            story.append(Paragraph(f"<b>Description:</b> {html.escape(f.description)}", body))
            story.append(Paragraph(f"<b>Impact:</b> {html.escape(f.impact)}", body))
            story.append(Paragraph(f"<b>Remediation:</b> {html.escape(f.remediation)}", body))
            evs = ctx["evidence_map"].get(str(f.id), [])
            for ev in evs[:1]:
                if ev.scanner_evidence:
                    story.append(Paragraph(f"<b>Evidence:</b> {html.escape(redact_text(ev.scanner_evidence)[:600])}", mono))
                if ev.sanitized_request:
                    story.append(Paragraph(f"<b>Sanitized Request:</b><br/>{html.escape(ev.sanitized_request[:500]).replace(chr(10), '<br/>')}", mono))
            if f.references_list:
                story.append(Paragraph(f"<b>References:</b> {', '.join(html.escape(r) for r in f.references_list[:4])}", body))
            story.append(Spacer(1, 0.14 * inch))

    # 7. Retest History & Recommendations
    story.append(Paragraph("7. Retest History & Security Recommendations", h1))
    if retests:
        rt_rows = [["Finding", "Transition", "Outcome", "Tested At"]]
        for rt in retests[:20]:
            rt_rows.append([rt["finding_key"], f"{rt['previous_status']} -> {rt['new_status']}", rt["outcome"], rt["tested_at"][:19]])
        t_rt = Table(rt_rows, colWidths=[1.1 * inch, 2.2 * inch, 1.3 * inch, 2.3 * inch])
        t_rt.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EDF3F9")),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#DFE8F1")),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("PADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(t_rt)
        story.append(Spacer(1, 0.1 * inch))

    story.append(Paragraph("• <b>Immediate Actions:</b> Remediate all Confirmed Critical and High findings, rotate any potentially exposed secrets, and enforce authentication and ownership checks on API endpoints.", body))
    story.append(Paragraph("• <b>Short-Term Actions:</b> Harden HTTP security headers (CSP, HSTS, X-Content-Type-Options), cookie attributes, and CORS origin allowlists.", body))
    story.append(Paragraph("• <b>Long-Term Improvements:</b> Integrate SAST, SCA, and scheduled DAST scans into CI/CD pipelines and verify fixes via SecureScan retesting.", body))

    # 8. Conclusion & Appendix
    story.append(Paragraph("8. Conclusion & Appendix", h1))
    story.append(Paragraph(
        f"This assessment evaluated {scan.pages_crawled} crawled pages ({scan.pages_tested} actively/passively tested) and {scan.endpoints_tested} API endpoints on {html.escape(scan.target_url)}. "
        "Automated findings labeled 'potential' or 'needs_manual_review' should undergo manual verification prior to final sign-off.",
        body,
    ))
    story.append(Paragraph(
        "<b>Risk Scoring Methodology:</b> Finding scores (0–100) combine technical severity weight (Critical=95, High=75, Medium=50, Low=25, Info=5), "
        "confidence factor (High=1.0, Medium=0.82, Low=0.58), exposure factor (External Web/API=1.05, Static/Internal=0.95), "
        "exploitability factor (PoC observed=1.05, standard=1.0), business context environment multiplier (Prod=1.10, Staging=1.00, Dev=0.85), "
        "and validation modifier. Scores are SecureScan prioritization metrics and are never fabricated CVSS scores.",
        body,
    ))
    story.append(Spacer(1, 0.1 * inch))
    story.append(Paragraph(f"<b>Disclaimer:</b> {html.escape(MANDATORY_DISCLAIMER)}", disclaimer_style))

    doc.build(story)


def _render_html(
    file_path: Path,
    report_id: str,
    title: str,
    classification: str,
    ctx: Dict[str, Any],
) -> None:
    scan: ScanJob = ctx["scan"]
    project: Project = ctx["project"]
    findings: List[Vulnerability] = ctx["findings"]
    standards: List[StandardCoverageRecord] = ctx["standards"]
    rows_html = []
    for f in findings:
        rows_html.append(
            f"""
            <article class="finding">
              <h3>{html.escape(f.finding_key)} — {html.escape(f.title)}</h3>
              <p class="meta">Severity: <strong>{f.severity.value.upper()}</strong> | Confidence: <strong>{f.confidence.value.upper()}</strong> | Status: <strong>{f.validation_status.value}</strong> | Risk Score: {f.risk_score}/100 | WSTG: {html.escape(f.wstg_id or 'N/A')} | ASVS: {html.escape(f.asvs_id or 'N/A')}</p>
              <p><strong>Affected URL:</strong> <code>{html.escape(f.http_method or '')} {html.escape(f.affected_url)}</code></p>
              <p><strong>Description:</strong> {html.escape(f.description)}</p>
              <p><strong>Impact:</strong> {html.escape(f.impact)}</p>
              <p><strong>Remediation:</strong> {html.escape(f.remediation)}</p>
            </article>
            """
        )
    std_rows_html = "".join(
        f"<tr><td><code>{html.escape(s.requirement_id)}</code></td><td>{html.escape(s.standard_name)} {html.escape(s.standard_version)}</td><td><strong>{html.escape(s.execution_status)}</strong></td><td>{html.escape(s.result or '')}</td></tr>"
        for s in standards
    )
    content = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>{html.escape(title)}</title>
<style>
  body {{ font-family: Inter, -apple-system, sans-serif; color: #142033; background: #F4F8FC; margin: 0; padding: 32px; }}
  .container {{ max-width: 1000px; margin: 0 auto; background: #fff; padding: 40px; border: 1px solid #DFE8F1; border-radius: 10px; }}
  .disclaimer {{ background: #EDF3F9; border: 1px solid #B9D8F7; padding: 14px; font-size: 13px; color: #475569; margin: 20px 0; border-radius: 8px; }}
  .finding {{ border-top: 1px solid #DFE8F1; padding-top: 16px; margin-top: 16px; }}
  code {{ background: #EDF3F9; padding: 2px 5px; border-radius: 4px; font-family: monospace; }}
  table {{ width: 100%; border-collapse: collapse; margin: 16px 0; }}
  th, td {{ border: 1px solid #DFE8F1; padding: 8px 10px; text-align: left; font-size: 13px; }}
  th {{ background: #F4F8FC; }}
</style>
</head>
<body>
<div class="container">
  <p style="color:#3563D9;font-weight:600;font-size:12px;letter-spacing:0.06em;">SECURESCAN FROSTLINE ASSESSMENT REPORT ({html.escape(classification)})</p>
  <h1>{html.escape(title)}</h1>
  <p><strong>Report ID:</strong> <code>{report_id}</code> | <strong>Project:</strong> {html.escape(project.name)} | <strong>Target:</strong> <code>{html.escape(scan.target_url)}</code></p>
  <div class="disclaimer"><strong>Disclaimer:</strong> {html.escape(MANDATORY_DISCLAIMER)}</div>
  <h2>Discovery vs. Tested Coverage</h2>
  <table>
    <tr><th>Discovered Pages</th><th>Crawled Pages</th><th>Tested Pages</th><th>Discovered APIs</th><th>Tested APIs</th><th>Risk Score</th></tr>
    <tr><td>{scan.pages_discovered}</td><td>{scan.pages_crawled}</td><td>{scan.pages_tested}</td><td>{scan.endpoints_discovered}</td><td>{scan.endpoints_tested}</td><td>{scan.risk_score}/100</td></tr>
  </table>
  <h2>Standards Coverage Mapping</h2>
  <table>
    <tr><th>Requirement</th><th>Standard</th><th>Execution Status</th><th>Result</th></tr>
    {std_rows_html or '<tr><td colspan="4">No standards coverage records generated for this scan.</td></tr>'}
  </table>
  <h2>Detailed Findings ({len(findings)})</h2>
  {''.join(rows_html) if rows_html else '<p>No vulnerabilities identified within configured scope.</p>'}
</div>
</body>
</html>"""
    file_path.write_text(content, encoding="utf-8")


def _render_csv(file_path: Path, ctx: Dict[str, Any]) -> None:
    findings: List[Vulnerability] = ctx["findings"]
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Finding ID", "Title", "Severity", "Confidence", "Validation Status", "Source",
        "Category", "CWE", "WSTG", "ASVS", "CVE", "Risk Score", "Affected URL", "Method", "Parameter",
        "Scanner", "First Discovered", "Last Observed", "Remediation",
    ])
    for f in findings:
        writer.writerow([
            f.finding_key, f.title, f.severity.value, f.confidence.value, f.validation_status.value,
            f.source_type.value, f.category, f.cwe_id or "", f.wstg_id or "", f.asvs_id or "", f.cve_id or "", f.risk_score,
            f.affected_url, f.http_method or "", f.parameter or "", f.scanner_name,
            f.first_discovered_at.isoformat(), f.last_observed_at.isoformat(), f.remediation,
        ])
    file_path.write_text(buf.getvalue(), encoding="utf-8")


def _render_json(
    file_path: Path,
    report_id: str,
    title: str,
    classification: str,
    ctx: Dict[str, Any],
) -> None:
    scan: ScanJob = ctx["scan"]
    project: Project = ctx["project"]
    findings: List[Vulnerability] = ctx["findings"]
    endpoints: List[DiscoveredEndpoint] = ctx["endpoints"]
    standards: List[StandardCoverageRecord] = ctx["standards"]
    payload = {
        "report_identifier": report_id,
        "title": title,
        "classification": classification,
        "generated_at": ctx["generated_at"].isoformat(),
        "disclaimer": MANDATORY_DISCLAIMER,
        "project": {"id": str(project.id), "name": project.name, "environment": project.environment.value},
        "scan": {
            "id": str(scan.id),
            "target_url": scan.target_url,
            "profile": scan.scan_profile.value,
            "status": scan.status.value,
            "auth_verified": scan.auth_verified,
            "risk_score": scan.risk_score,
            "coverage": {
                "pages_discovered": scan.pages_discovered,
                "pages_queued": scan.pages_queued,
                "pages_visited": scan.pages_visited,
                "pages_crawled": scan.pages_crawled,
                "pages_tested": scan.pages_tested,
                "pages_failed": scan.pages_failed,
                "pages_skipped": scan.pages_skipped,
                "endpoints_discovered": scan.endpoints_discovered,
                "endpoints_tested": scan.endpoints_tested,
                "details": scan.discovery_coverage_json,
            },
            "tool_versions": scan.tool_versions,
            "limitations": scan.limitations,
        },
        "summary": {
            "severity_counts": ctx["sev_counts"],
            "confirmed_findings": ctx["confirmed_count"],
            "potential_findings": ctx["potential_count"],
        },
        "endpoints_inventory": [
            {
                "http_method": ep.http_method,
                "path": ep.path,
                "source": ep.source,
                "auth_required": ep.auth_required,
                "tested": ep.tested,
            }
            for ep in endpoints
        ],
        "standards_coverage": [
            {
                "requirement_id": st.requirement_id,
                "standard_name": st.standard_name,
                "standard_version": st.standard_version,
                "execution_status": st.execution_status,
                "evidence": st.evidence,
                "result": st.result,
            }
            for st in standards
        ],
        "retest_history": ctx["retests"],
        "findings": [
            {
                "finding_key": f.finding_key,
                "title": f.title,
                "severity": f.severity.value,
                "confidence": f.confidence.value,
                "validation_status": f.validation_status.value,
                "source_type": f.source_type.value,
                "category": f.category,
                "cwe_id": f.cwe_id,
                "wstg_id": f.wstg_id,
                "asvs_id": f.asvs_id,
                "cve_id": f.cve_id,
                "risk_score": f.risk_score,
                "risk_breakdown": f.risk_breakdown_json,
                "affected_url": f.affected_url,
                "http_method": f.http_method,
                "parameter": f.parameter,
                "description": f.description,
                "impact": f.impact,
                "remediation": f.remediation,
                "scanner_name": f.scanner_name,
                "retest_status": f.retest_status,
            }
            for f in findings
        ],
    }
    file_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
