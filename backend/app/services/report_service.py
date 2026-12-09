"""Incident report generation (Markdown + PDF)."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.exceptions import BadRequestError, NotFoundError
from app.llm.context import clean
from app.models import Incident, LogEvent, Report
from app.services.incident_service import get_incident_or_404

MAX_EVIDENCE_ROWS = 15


def _md_inline(s: str | None) -> str:
    return (s or "").replace("|", "\\|").replace("\n", " ")


def build_markdown(db: Session, inc: Incident) -> str:
    now = datetime.now(timezone.utc)
    a = inc.analysis or {}
    L: list[str] = [
        f"# Incident Report {inc.public_id}: {inc.category}", "",
        f"- **Severity:** {inc.severity.value}", f"- **Status:** {inc.status.value}",
        f"- **Source:** {inc.source_ip or 'n/a'}", f"- **Dataset ID:** {inc.dataset_id}",
        f"- **Generated:** {now:%Y-%m-%d %H:%M:%S} UTC",
        f"- **Analysis mode:** {inc.analysis_mode.value.upper() if inc.analysis_mode else 'not analysed'}", "",
        "## Executive summary", "", a.get("summary") or inc.description, "",
        "## What happened", "", a.get("what_happened") or inc.description, "",
    ]
    if a:
        L += ["## Assessment", "", f"{a.get('attack_assessment', '')}", "", f"**Confidence:** {a.get('confidence', 'n/a')}", ""]
    L += ["## Detections (deterministic rule engine)", ""]
    for d in sorted(inc.detections, key=lambda x: x.window_start):
        L += [
            f"### {d.rule_name} - {d.severity.value}", "", d.reasoning, "",
            f"- Rule: `{d.rule_id}`; window {d.window_start:%Y-%m-%d %H:%M:%S} to {d.window_end:%H:%M:%S} UTC; {d.event_count} events",
            f"- Threshold: `{d.threshold}`", f"- Observed: `{d.observed}`",
            "- Severity calculation: " + " -> ".join(f"{s['severity']} ({s['reason']})" for s in d.severity_calculation),
            f"- MITRE hints: {', '.join(d.mitre_hints) or 'n/a'}", "",
        ]
        ids = d.evidence_event_ids
        shown = ids[:MAX_EVIDENCE_ROWS]
        evs = list(db.scalars(select(LogEvent).where(LogEvent.id.in_(shown)).order_by(LogEvent.timestamp, LogEvent.id)))
        L += ["| Event ID | Time (UTC) | Src IP | User | Type | Outcome | Message |", "|---|---|---|---|---|---|---|"]
        for e in evs:
            L.append(f"| {e.id} | {e.timestamp:%H:%M:%S} | {e.src_ip or ''} | {_md_inline(e.username)} | {_md_inline(e.event_type)} | {e.outcome.value} | {_md_inline(clean(e.message, 80))} |")
        if len(ids) > len(shown):
            L.append(f"\n_{len(ids) - len(shown)} further evidence events omitted; all IDs are stored with the detection._")
        L.append("")
    if a.get("key_evidence"):
        L += ["## Key evidence", ""] + [f"- {x}" for x in a["key_evidence"]] + [""]
    if a.get("false_positive_considerations"):
        L += ["## False-positive considerations", ""] + [f"- {x}" for x in a["false_positive_considerations"]] + [""]
    L += ["## Recommended response", ""]
    L += ([f"{i}. {x}" for i, x in enumerate(a.get("recommended_actions", []), 1)] or ["Run AI analysis to generate tailored recommendations."]) + [""]
    if inc.retrieved_sources:
        L += ["## Threat intelligence sources", ""] + [f"- {s['title']} / {s['section']} (`{s['source']}`, relevance {s['score']})" for s in inc.retrieved_sources] + [""]
    L += ["## Analyst notes", ""] + ([f"- {n.created_at:%Y-%m-%d %H:%M} UTC, {n.author}: {_md_inline(n.note)}" for n in inc.notes] or ["No notes recorded."]) + [""]
    L += ["## Status history", ""] + [f"- {h.changed_at:%Y-%m-%d %H:%M:%S} UTC: {h.from_status.value if h.from_status else '-'} -> {h.to_status.value}" for h in inc.status_history] + [""]
    return "\n".join(L)


def _markdown_to_pdf(md: str, path: Path) -> None:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    ss = getSampleStyleSheet()
    flow = []
    for line in md.splitlines():
        if not line.strip() or re.fullmatch(r"\|[-| ]+\|", line):
            flow.append(Spacer(1, 4)); continue
        text = escape(line)
        text = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", text)
        text = text.replace("`", "")
        if line.startswith("### "):
            flow.append(Paragraph(text[4:], ss["Heading3"]))
        elif line.startswith("## "):
            flow.append(Paragraph(text[3:], ss["Heading2"]))
        elif line.startswith("# "):
            flow.append(Paragraph(text[2:], ss["Title"]))
        elif line.startswith("|"):
            flow.append(Paragraph(text.replace("|", " | "), ss["Code"]))
        else:
            flow.append(Paragraph(text, ss["BodyText"]))
    SimpleDocTemplate(str(path), pagesize=A4, leftMargin=1.8 * cm, rightMargin=1.8 * cm,
                      title="Incident Report").build(flow)


def generate(db: Session, settings: Settings, incident_id: int, fmt: str) -> Report:
    if fmt not in ("md", "pdf"):
        raise BadRequestError("Format must be 'md' or 'pdf'.")
    inc = get_incident_or_404(db, incident_id)
    out_dir = Path(settings.reports_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    name = f"{inc.public_id}-{stamp}.{fmt}"
    md = build_markdown(db, inc)
    if fmt == "md":
        (out_dir / name).write_text(md, encoding="utf-8")
    else:
        _markdown_to_pdf(md, out_dir / name)
    rep = Report(incident_id=inc.id, format=fmt, content_path=name)
    db.add(rep)
    db.commit()
    return rep


def resolve_file(db: Session, settings: Settings, incident_id: int, report_id: int) -> tuple[Path, Report]:
    rep = db.scalar(select(Report).where(Report.id == report_id, Report.incident_id == incident_id))
    if rep is None:
        raise NotFoundError("Report not found.")
    base = Path(settings.reports_dir).resolve()
    path = (base / Path(rep.content_path).name).resolve()
    if base not in path.parents or not path.is_file():
        raise NotFoundError("Report file is no longer available.")
    return path, rep
