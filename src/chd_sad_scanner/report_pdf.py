"""
PDF report generator matching the exact structure of the client's reference
report ("Sarvatra Memory Analysis_Final.pdf"):

  Offline Memory Dump Analysis   - ONE cover page: engagement metadata
                                    (Engagement / Test Performed / Evidence
                                    File / Team / PCI SSA), filled in per
                                    engagement via CLI flags
  Executive Summary               - one simple table: data element,
                                    severity, confirmed count
  Findings:                       - a flat numbered list, ALL confirmed
                                    findings in order. Each entry is just:
                                    the finding name, where it was found
                                    (offset), the value, and a one-line
                                    description - no large raw-text block.
                                    An attached screenshot (via `attach`)
                                    still shows in full, since that's your
                                    own evidence, not an auto-generated
                                    wall of text.
  Observation:                    - ONE consolidated row per data element
                                    that had at least one confirmed finding,
                                    with its occurrence count and a
                                    plain-language observation
  Required Remediation:           - PCI SSF Control Objective 6 (Sensitive
                                    Data Retention) reference and guidance

Only findings with status == "true_finding" (confirmed in the `review`
step) are included.
"""
from __future__ import annotations

import datetime as _dt
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Image as RLImage, Table, TableStyle,
    PageBreak, KeepTogether,
)
from reportlab.lib.enums import TA_LEFT, TA_CENTER
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas as _canvas
from xml.sax.saxutils import escape

from .classifier import Finding
from .masking import apply_policy

SEVERITY_COLOR = {
    "CRITICAL": colors.HexColor("#B00020"),
    "HIGH": colors.HexColor("#E65100"),
    "MEDIUM": colors.HexColor("#F9A825"),
    "INFO": colors.HexColor("#1565C0"),
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "INFO": 3}

MAX_SNIPPET_CHARS = 600  # compact printed excerpt - enough to visually confirm it's genuine clear text, not a wall of text

# Plain-language, consolidated observation sentence per data element
# (category). One row per element in the Observation table - not per
# individual finding.
CATEGORY_OBSERVATIONS: dict[str, object] = {
    "Test PAN": lambda n: (
        f"The known test PAN supplied for this engagement was found in clear text in {n} "
        f"location(s) in the post-transaction memory image - direct evidence that it "
        f"persisted rather than being nullified once the transaction that used it had "
        f"completed."
    ),
    "Possible PAN": lambda n: (
        f"A PAN-shaped, Luhn-valid value was found in cleartext next to a PAN label across "
        f"{n} occurrence(s)."
    ),
    "PIN": lambda n: (
        f"A cleartext (decrypted) PIN value was found directly in memory/log content in {n} "
        f"occurrence(s). This is Sensitive Authentication Data that PCI DSS Requirement 3.2 "
        f"prohibits storing under any circumstance after authorisation."
    ),
    "PIN Block": lambda n: (
        f"PIN block (DE52) values were observed in {n} occurrence(s), present in "
        f"application log/memory text in encoded or encrypted form (hex or base64) - not as "
        f"a decrypted PIN. The finding is that the encrypted blob itself is retained in "
        f"plain application logs/memory outside the HSM boundary."
    ),
    "Track 1 Data": lambda n: (
        f"Full Track 1 data (PAN + cardholder name + expiry + discretionary data) found in "
        f"cleartext in {n} occurrence(s)."
    ),
    "Track 2 Data": lambda n: (
        f"Full Track 2 equivalent data (PAN + expiry + service code + discretionary data) "
        f"found in cleartext in {n} occurrence(s)."
    ),
    "Expiry Date": lambda n: (
        f"Cardholder data expiry date found in cleartext, next to an explicit label, in {n} "
        f"occurrence(s)."
    ),
    "CVV / CVC": lambda n: (
        f"A CVV/CVC value was found in cleartext, next to an explicit label, in {n} "
        f"occurrence(s). This is Sensitive Authentication Data that PCI DSS Requirement 3.2 "
        f"prohibits storing after authorisation under any circumstance."
    ),
    "Mobile Number": lambda n: (
        f"A labelled mobile number field (not a bare digit match) was found in cleartext in "
        f"{n} occurrence(s)."
    ),
    "Redaction Evidence": lambda n: (
        f"Evidence of an existing redaction/masking control was observed in {n} "
        f"occurrence(s) - a positive control, not counted as an exposure."
    ),
}


def _observation_text(category: str, count: int) -> str:
    fn = CATEGORY_OBSERVATIONS.get(category)
    if fn:
        return fn(count)
    return f"{count} occurrence(s) of this data element were found in cleartext in the reviewed extract."


def _fitted_image(path: str, max_w: float, max_h: float) -> RLImage | None:
    """Build an Image flowable pre-sized to its true aspect ratio, scaled to
    fit within (max_w, max_h)."""
    try:
        reader = ImageReader(path)
        iw, ih = reader.getSize()
    except Exception:
        return None
    if not iw or not ih:
        return None
    scale = min(max_w / iw, max_h / ih, 1.0)
    return RLImage(path, width=iw * scale, height=ih * scale)


def _styles():
    ss = getSampleStyleSheet()
    ss.add(ParagraphStyle(name="H1Report", parent=ss["Heading1"], fontSize=20, spaceAfter=14))
    ss.add(ParagraphStyle(name="H1Centered", parent=ss["Heading1"], fontSize=20, spaceAfter=14, alignment=TA_CENTER))
    ss.add(ParagraphStyle(name="H2Section", parent=ss["Heading1"], fontSize=16, spaceAfter=10))
    ss.add(ParagraphStyle(name="H3Finding", parent=ss["Heading3"], fontSize=11.5, spaceBefore=10, spaceAfter=2))
    ss.add(ParagraphStyle(name="CellBody", parent=ss["BodyText"], fontSize=10, leading=13))
    ss.add(ParagraphStyle(name="MetaLine", parent=ss["BodyText"], fontSize=9, leading=12, textColor=colors.HexColor("#333333")))
    ss.add(ParagraphStyle(name="DescLine", parent=ss["BodyText"], fontSize=8.5, leading=11, textColor=colors.HexColor("#666666")))
    ss.add(ParagraphStyle(name="Snippet", parent=ss["Code"], fontSize=8, leading=10.5,
                           textColor=colors.HexColor("#e8e8e8"), alignment=TA_LEFT))
    return ss


def _snippet_box(text: str, style: ParagraphStyle) -> Table:
    """A single-cell Table for the dark snippet excerpt, instead of a bare
    Paragraph with backColor/borderPadding. reportlab's Paragraph does not
    include borderPadding in its own reported height, which lets the next
    flowable get placed too early and visually overlap the padding/tail of
    the preceding text (the same class of bug previously seen with Image
    flowables). A Table cell correctly accounts for its own padding in the
    layout, so nothing after it can overlap."""
    t = Table([[Paragraph(text, style)]], colWidths=[16.6 * cm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#10203f")),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    return t


def _team_display(team) -> str:
    """team can be a list of names/roles, a comma-separated string, or blank.
    Rendered as a numbered list (1. Name  2. Name ...) when there's more than
    one entry."""
    if not team:
        return "-"
    items = team if isinstance(team, (list, tuple)) else [p.strip() for p in str(team).split(",") if p.strip()]
    items = [i for i in items if i]
    if not items:
        return "-"
    if len(items) == 1:
        return escape(items[0])
    return "<br/>".join(f"{i+1}. {escape(name)}" for i, name in enumerate(items))


class _NumberedCanvas(_canvas.Canvas):
    """Draws a footer (org / Confidential / Page X of Y) on every page.
    Total page count isn't known until the doc is fully laid out, so pages
    are buffered and the footer is stamped in on save()."""

    def __init__(self, *args, footer_left: str = "", **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []
        self._footer_left = footer_left

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_footer(total)
            super().showPage()
        super().save()

    def _draw_footer(self, total_pages: int):
        self.saveState()
        self.setFont("Helvetica", 8.5)
        self.setFillColor(colors.HexColor("#555555"))
        self.drawString(2 * cm, 1.2 * cm, self._footer_left or "")
        self.setFillColor(colors.HexColor("#C0392B"))
        self.drawCentredString(A4[0] / 2, 1.2 * cm, "Confidential")
        self.setFillColor(colors.HexColor("#555555"))
        self.drawRightString(A4[0] - 2 * cm, 1.2 * cm, f"Page {self.getPageNumber()} of {total_pages}")
        self.restoreState()


def build_report(
    out_path: str | Path,
    findings: list[Finding],
    report_title: str = "Offline Memory Dump Analysis",
    prepared_for: str = "",
    prepared_by: str = "",
    scope_note: str = "",
    unmasked: bool = False,
    footer_left: str = "",
    engagement: str = "",
    test_performed: str = "",
    evidence_file: str = "",
    team=None,
    pci_ssa: str = "",
) -> Path:
    out_path = Path(out_path)
    ss = _styles()
    doc = SimpleDocTemplate(
        str(out_path), pagesize=A4,
        topMargin=2 * cm, bottomMargin=2.2 * cm, leftMargin=2 * cm, rightMargin=2 * cm,
        title=report_title,
    )
    story = []
    confirmed = [f for f in findings if f.status == "true_finding"]

    # ---- Page 1: the ONLY cover page ------------------------------------
    story.append(Spacer(1, 1.2 * cm))
    story.append(Paragraph("Offline Memory Dump Analysis", ss["H1Centered"]))
    story.append(Spacer(1, 0.6 * cm))

    evidence_display = evidence_file or ", ".join(sorted({f.source_file for f in confirmed})) or "-"
    eng_rows = [
        ["Engagement", Paragraph(escape(engagement) if engagement else "-", ss["CellBody"])],
        ["Test Performed", Paragraph(escape(test_performed) if test_performed else "-", ss["CellBody"])],
        ["Evidence File", Paragraph(escape(evidence_display), ss["CellBody"])],
        ["Team", Paragraph(_team_display(team), ss["CellBody"])],
        ["PCI SSA", Paragraph(escape(pci_ssa) if pci_ssa else "-", ss["CellBody"])],
        ["Prepared For", Paragraph(escape(prepared_for) if prepared_for else "-", ss["CellBody"])],
        ["Report Date", Paragraph(_dt.date.today().isoformat(), ss["CellBody"])],
        ["Display Mode", Paragraph(
            "UNMASKED (internal remediation copy - do not distribute)" if unmasked else "Masked (PCI DSS Req. 3.3)",
            ss["CellBody"],
        )],
        ["Confirmed Findings", Paragraph(str(len(confirmed)), ss["CellBody"])],
    ]
    eng_table = Table(eng_rows, colWidths=[4.2 * cm, 10.8 * cm])
    eng_table.setStyle(TableStyle([
        ("FONTSIZE", (0, 0), (-1, -1), 10.5),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cccccc")),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.HexColor("#eeeeee"), colors.white]),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(eng_table)
    story.append(Spacer(1, 0.3 * cm))
    story.append(Paragraph(
        "Engagement, Test Performed, Evidence File, Team and PCI SSA are filled in per "
        "engagement - pass them via `report --engagement/--test-performed/--evidence-file/"
        "--team/--pci-ssa` (repeat --team for each member), or edit this page directly.",
        ParagraphStyle(name="FillNote", parent=ss["BodyText"], fontSize=8, textColor=colors.HexColor("#888888")),
    ))
    if unmasked:
        story.append(Spacer(1, 0.6 * cm))
        story.append(Paragraph(
            "<b>CONFIDENTIAL</b> - This copy displays cardholder data unmasked for authorised "
            "remediation purposes only. Sensitive Authentication Data (CVV/CVV2, PIN, PIN "
            "block, full track data) is always redacted regardless of this setting, per PCI "
            "DSS Requirement 3.2. Handle, store and transmit this document under the same "
            "controls as cardholder data itself.",
            ParagraphStyle(name="Warn", parent=ss["BodyText"], textColor=colors.HexColor("#B00020"), fontSize=9),
        ))
    story.append(PageBreak())

    # ---- Executive summary: one simple table ----------------------------
    story.append(Paragraph("Executive Summary", ss["H2Section"]))
    total_by_cat: dict[str, int] = {}
    sev_by_cat: dict[str, str] = {}
    for f in confirmed:
        total_by_cat[f.category] = total_by_cat.get(f.category, 0) + 1
        sev_by_cat[f.category] = f.severity

    if not confirmed:
        story.append(Paragraph(
            "No findings have been confirmed as true positives yet. Run the `review` command "
            "and mark at least one finding as a true finding before generating a final report.",
            ss["BodyText"],
        ))
    else:
        rows = [["Data Element", "Severity", "Confirmed findings"]]
        ordered = sorted(
            total_by_cat.items(), key=lambda kv: (SEVERITY_ORDER.get(sev_by_cat[kv[0]], 9), -kv[1])
        )
        for cat, cnt in ordered:
            rows.append([cat, sev_by_cat[cat], str(cnt)])
        rows.append(["Total", "", str(len(confirmed))])
        t2 = Table(rows, colWidths=[9 * cm, 3.5 * cm, 3.5 * cm])
        style = [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1b2a4a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 9.5),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTNAME", (0, -1), (-1, -1), "Helvetica-Bold"),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]
        for i, (cat, _cnt) in enumerate(ordered, start=1):
            sev_color = SEVERITY_COLOR.get(sev_by_cat[cat])
            if sev_color:
                style.append(("TEXTCOLOR", (1, i), (1, i), sev_color))
        t2.setStyle(TableStyle(style))
        story.append(t2)
    story.append(PageBreak())

    # ---- Findings: flat numbered list, compact per entry ----------------
    story.append(Paragraph("Findings:", ss["H2Section"]))
    if not confirmed:
        story.append(Paragraph("No confirmed findings to report.", ss["BodyText"]))
    else:
        for idx, finding in enumerate(confirmed, start=1):
            block = [Paragraph(f"{idx}. {escape(finding.category)}", ss["H3Finding"])]

            shown = apply_policy(finding.pci_class, finding.extracted_value, unmasked)
            block.append(Paragraph(
                f"Offset: {finding.offset}  |  Source: {escape(finding.source_file)}  |  Value: {escape(shown or '-')}",
                ss["MetaLine"],
            ))
            if finding.note:
                block.append(Paragraph(escape(finding.note), ss["DescLine"]))

            if finding.matched_line:
                # Printed snippet of exactly where the clear text was found -
                # masked/redacted the same way the Value line above is, so
                # the excerpt never shows more than the display policy
                # allows, but still lets you visually confirm it's genuine
                # readable text and not garbled/binary noise.
                snippet_text = finding.matched_line
                if finding.extracted_value and shown:
                    snippet_text = snippet_text.replace(finding.extracted_value, shown)
                truncated = len(snippet_text) > MAX_SNIPPET_CHARS
                snippet_text = snippet_text[:MAX_SNIPPET_CHARS]
                block.append(Spacer(1, 0.2 * cm))
                block.append(_snippet_box(
                    escape(snippet_text).replace("\n", "<br/>"), ss["Snippet"],
                ))
                if truncated:
                    block.append(Paragraph(
                        f"... ({len(finding.matched_line) - MAX_SNIPPET_CHARS} more characters in findings.json)",
                        ParagraphStyle(name="Trunc", parent=ss["BodyText"], fontSize=7, textColor=colors.grey),
                    ))

            if finding.evidence_image and Path(finding.evidence_image).exists():
                img = _fitted_image(str(Path(finding.evidence_image)), 16 * cm, 9.5 * cm)
                if img is not None:
                    block.append(Spacer(1, 0.15 * cm))
                    block.append(img)

            block.append(Spacer(1, 0.15 * cm))
            story.append(KeepTogether(block))
    story.append(PageBreak())

    # ---- Observation: ONE consolidated row per data element ------------
    story.append(Paragraph("Observation:", ss["H2Section"]))
    if not confirmed:
        story.append(Paragraph("No confirmed findings to summarise.", ss["BodyText"]))
    else:
        obs_rows = [["Sr. No.", "Data Element", "Count", "Observation"]]
        ordered_cats = sorted(
            total_by_cat.items(), key=lambda kv: (SEVERITY_ORDER.get(sev_by_cat[kv[0]], 9), -kv[1])
        )
        body_style = ParagraphStyle(name="ObsBody", parent=ss["BodyText"], fontSize=9, leading=12)
        for i, (cat, cnt) in enumerate(ordered_cats, start=1):
            obs_rows.append([
                str(i),
                Paragraph(escape(cat), body_style),
                str(cnt),
                Paragraph(escape(_observation_text(cat, cnt)), body_style),
            ])
        t3 = Table(obs_rows, colWidths=[1.4 * cm, 3.6 * cm, 1.5 * cm, 9.5 * cm])
        t3.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1b2a4a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, 0), 9.5),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(t3)

    # ---- Required Remediation / Objective reference (end of report) ----
    story.append(Spacer(1, 1 * cm))
    story.append(Paragraph("Required Remediation:", ss["H2Section"]))
    story.append(Paragraph(
        "According to PCI Software Security Framework (SSF) Control Objective 6 (Sensitive "
        "Data Retention), sensitive authentication data and cardholder data must not persist "
        "in application memory beyond the transaction's processing lifetime, and must be "
        "actively nullified - not merely dereferenced - once processing completes. Immutable "
        "objects such as Java <font name=\"Courier\">String</font> instances cannot fulfil "
        "this requirement by design, since their backing buffer cannot be actively wiped.",
        ss["BodyText"],
    ))
    story.append(Spacer(1, 0.3 * cm))
    story.append(Paragraph(
        "Implement the mechanism to ensure that sensitive data is held only in mutable "
        "buffers (e.g. <font name=\"Courier\">char[]</font>/<font name=\"Courier\">byte[]</font> "
        "cleared with <font name=\"Courier\">Arrays.fill()</font> immediately after use) and is "
        "never written to application logs or diagnostic/debug output in clear text.",
        ss["BodyText"],
    ))

    doc.build(
        story,
        canvasmaker=lambda *a, **kw: _NumberedCanvas(*a, footer_left=footer_left or prepared_by, **kw),
    )
    return out_path
