import io
from datetime import UTC, datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.api.schemas import IncidentDetail

DISCLAIMER = ("Findings are produced by configurable rules and statistical models. They indicate activity that was "
              "selected for review and are not proof of an attack.")
STYLES = getSampleStyleSheet()
BODY = ParagraphStyle("body", parent=STYLES["BodyText"], fontSize=9, leading=12.5)
SMALL = ParagraphStyle("small", parent=BODY, fontSize=7.5, leading=9.5, wordWrap="CJK")
HEAD = ParagraphStyle("head", parent=SMALL, fontName="Helvetica-Bold")
H2 = ParagraphStyle("h2", parent=STYLES["Heading2"], fontSize=12, spaceBefore=12, spaceAfter=4)


def _p(value: object, style=BODY, limit: int = 4000) -> Paragraph:
    # Report text comes from logs and users; escaping stops it from being read as markup.
    return Paragraph(escape(str(value) if value not in (None, "") else "-")[:limit].replace("\n", "<br/>"), style)


def _when(value: datetime | None) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC") if value else "-"


def _table(header: list[str], rows: list[list], widths: list[int]) -> Table:
    data = [[_p(h, HEAD) for h in header]] + [[_p(c, SMALL, 400) for c in row] for row in rows]
    table = Table(data, colWidths=[w * mm for w in widths], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#ececec")),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, colors.HexColor("#c8c8c8")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    return table


def _name(person) -> str:
    return person.full_name if person else "-"


def incident_pdf(incident: IncidentDetail, org_name: str, workspace_name: str, generated_by: str) -> bytes:
    i = incident
    label = f"INC-{i.number}"
    facts = [["Severity", i.severity], ["Status", i.status.replace("_", " ")], ["Assignee", _name(i.assignee)],
             ["Created", f"{_when(i.created_at)} by {_name(i.creator)}"], ["Closed", _when(i.resolved_at)],
             ["Organization", org_name], ["Workspace", workspace_name]]
    story = [Paragraph(f"{label}: {escape(i.title)}", STYLES["Heading1"]), _table(["Field", "Value"], facts, [35, 139]),
             Paragraph("Description", H2), _p(i.description, limit=10_000)]
    if i.resolution:
        story += [Paragraph("Resolution", H2), _p(i.resolution, limit=10_000)]
    if i.findings:
        story += [Paragraph(f"Findings ({len(i.findings)})", H2), _table(
            ["First seen", "Finding", "Severity", "Status", "Events"],
            [[_when(f.window_start), f"{f.title}\n{f.description}", f.severity, f.status.replace("_", " "),
              f.event_count] for f in i.findings], [30, 92, 18, 20, 14])]
    if i.events:
        story += [Paragraph(f"Attached events ({len(i.events)})", H2), _table(
            ["Time", "Category", "Outcome", "Source", "Account", "Detail"],
            [[_when(e.ts), e.category, e.outcome, e.src_ip, e.username, e.path or e.message or e.action]
             for e in i.events], [30, 24, 16, 28, 22, 54])]
    if i.notes:
        story.append(Paragraph("Investigation notes", H2))
        for n in i.notes:
            story += [_p(f"{_when(n.created_at)}, {_name(n.author)}", HEAD), _p(n.body, limit=10_000), Spacer(1, 4)]
    story += [Paragraph("History", H2), _table(
        ["Time", "Person", "Change", "From", "To"],
        [[_when(h.created_at), _name(h.actor), h.field.replace("_", " "), h.old_value, h.new_value]
         for h in i.history], [30, 32, 26, 34, 52]), Spacer(1, 10), _p(DISCLAIMER, SMALL)]

    def footer(canvas, doc) -> None:
        canvas.setFont("Helvetica", 7)
        canvas.drawString(18 * mm, 10 * mm, f"{label}, generated {_when(datetime.now(UTC))} by {generated_by}"[:120])
        canvas.drawRightString(192 * mm, 10 * mm, f"Page {doc.page}")

    buffer = io.BytesIO()
    SimpleDocTemplate(buffer, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm,
                      bottomMargin=18 * mm, title=f"{label} {i.title}", author="Sentinel").build(
        story, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()
