"""Direct-Transfer invoice PDFs (reportlab only, fully offline).

Built-in PDF base-14 fonts, no remote resources, no payment gateway
of any kind: the invoice carries bank-transfer placeholders and
50/50 payment terms. Every user-controlled value is HTML-escaped
before it reaches reportlab Paragraph markup.
"""
from __future__ import annotations

import html
from io import BytesIO
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.branding import BRAND_UPPER

_HEADER_BG = colors.HexColor("#1f3a5f")
_HEADER_FG = colors.white
_GRID_COLOR = colors.HexColor("#9aa7b8")

BANK_DETAILS_PLACEHOLDER = "To be shared on acceptance - contact sales"
UPI_ID_PLACEHOLDER = "To be shared on acceptance - contact sales"
GST_PLACEHOLDER = "GST invoice issued after payment is verified"
PAYMENT_TERMS = "50% Advance with this invoice, 50% After Report delivery"
PAYMENT_MODE = "Direct Bank Transfer only - no online gateway"


def safe_invoice_filename(invoice_id: str) -> str:
    """Build a traversal-safe download filename for an invoice."""
    raw = (invoice_id or "").strip()
    if not raw or "/" in raw or "\\" in raw or ".." in raw:
        raise ValueError(f"unsafe invoice id: {invoice_id!r}")
    safe = "".join(
        ch if ch.isascii() and (ch.isalnum() or ch in "-_") else "-"
        for ch in raw
    ).strip("-")
    if not safe:
        raise ValueError(f"unsafe invoice id: {invoice_id!r}")
    return f"kryomshield-invoice-{safe}.pdf"


def _text(value: Any) -> str:
    if value is None or value == "":
        return "-"
    return html.escape(str(value), quote=True)


def _money(amount: float) -> str:
    try:
        return f"{float(amount):,.0f}"
    except (TypeError, ValueError):
        return "-"


def format_inr(inr_low: float, inr_high: float) -> str:
    """Format an INR amount or range without currency glyph issues."""
    if float(inr_low) == float(inr_high):
        return f"INR {_money(inr_low)}"
    return f"INR {_money(inr_low)} - {_money(inr_high)}"


def format_usd(usd_low: float, usd_high: float) -> str:
    """Format a USD amount or range."""
    if float(usd_low) == float(usd_high):
        return f"USD {_money(usd_low)}"
    return f"USD {_money(usd_low)} - {_money(usd_high)}"


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    body = base["Normal"]
    return {
        "title": ParagraphStyle(
            "InvTitle", parent=base["Title"], fontName="Helvetica-Bold",
            fontSize=22, leading=26, alignment=TA_CENTER, spaceAfter=6,
        ),
        "subtitle": ParagraphStyle(
            "InvSubtitle", parent=body, fontName="Helvetica", fontSize=11,
            leading=14, alignment=TA_CENTER,
            textColor=colors.HexColor("#334155"), spaceAfter=12,
        ),
        "h1": ParagraphStyle(
            "InvH1", parent=base["Heading1"], fontName="Helvetica-Bold",
            fontSize=14, leading=17, textColor=_HEADER_BG,
            spaceBefore=14, spaceAfter=8,
        ),
        "body": ParagraphStyle(
            "InvBody", parent=body, fontName="Helvetica", fontSize=10,
            leading=14, spaceAfter=6,
        ),
        "cell": ParagraphStyle(
            "InvCell", parent=body, fontName="Helvetica", fontSize=9,
            leading=12,
        ),
        "cell_head": ParagraphStyle(
            "InvCellHead", parent=body, fontName="Helvetica-Bold",
            fontSize=9, leading=12, textColor=_HEADER_FG,
        ),
        "small": ParagraphStyle(
            "InvSmall", parent=body, fontName="Helvetica", fontSize=8,
            leading=11, textColor=colors.HexColor("#475569"), spaceAfter=4,
        ),
    }


def _kv_table(
    rows: list[list[str]], styles: dict[str, ParagraphStyle]
) -> Table:
    head = [
        Paragraph("Field", styles["cell_head"]),
        Paragraph("Value", styles["cell_head"]),
    ]
    body_rows = [
        [Paragraph(cell, styles["cell"]) for cell in row] for row in rows
    ]
    table = Table([head, *body_rows], colWidths=[55 * mm, 119 * mm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), _HEADER_BG),
        ("TEXTCOLOR", (0, 0), (-1, 0), _HEADER_FG),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.5, _GRID_COLOR),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]))
    return table


def _footer(canvas, doc) -> None:
    canvas.saveState()
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(colors.HexColor("#475569"))
    canvas.drawString(
        18 * mm, 12 * mm,
        f"{BRAND_UPPER} | {PAYMENT_MODE} | Page {doc.page}",
    )
    canvas.restoreState()


def generate_invoice_pdf(invoice: dict[str, Any]) -> bytes:
    """Render one invoice (with bank placeholders + terms) as PDF."""
    styles = _styles()
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
        topMargin=18 * mm, bottomMargin=18 * mm,
        title=f"Invoice {invoice.get('invoice_id', '')}",
        author=BRAND_UPPER,
    )
    number = str(invoice.get("invoice_id", ""))[:12].upper()
    story: list = [
        Paragraph(BRAND_UPPER, styles["title"]),
        Paragraph("Tax Invoice - Direct Bank Transfer", styles["subtitle"]),
        HRFlowable(width="100%", thickness=1, color=_HEADER_BG),
        Spacer(1, 8),
        Paragraph("Invoice", styles["h1"]),
        _kv_table([
            ["Invoice Number", _text(f"KS-{number}")],
            ["Date", _text(str(invoice.get("created_at", ""))[:19].replace("T", " "))],
            ["Status", _text(invoice.get("status", ""))],
            ["Company", _text(invoice.get("company", ""))],
            ["Contact", _text(invoice.get("contact_name", ""))],
            ["Contact Email", _text(invoice.get("contact_email", ""))],
            ["Plan", _text(invoice.get("plan_name", ""))],
            ["Amount (INR)", _text(format_inr(
                invoice.get("inr_low", 0), invoice.get("inr_high", 0)))],
            ["Amount (USD)", _text(format_usd(
                invoice.get("usd_low", 0), invoice.get("usd_high", 0)))],
        ], styles),
        Paragraph("Pay To (Direct Transfer)", styles["h1"]),
        _kv_table([
            ["Bank Details", _text(BANK_DETAILS_PLACEHOLDER)],
            ["UPI ID", _text(UPI_ID_PLACEHOLDER)],
            ["GST", _text(GST_PLACEHOLDER)],
            ["Payment Terms", _text(PAYMENT_TERMS)],
            ["Payment Mode", _text(PAYMENT_MODE)],
        ], styles),
        Spacer(1, 8),
        Paragraph(
            "After transferring, share the UTR number, receipt file name, "
            "amount paid, and date from your dashboard (Pay Invoice). "
            "Your plan activates only after our team verifies the payment.",
            styles["small"],
        ),
    ]
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buffer.getvalue()


__all__ = [
    "BANK_DETAILS_PLACEHOLDER", "GST_PLACEHOLDER", "PAYMENT_MODE",
    "PAYMENT_TERMS", "UPI_ID_PLACEHOLDER", "format_inr", "format_usd",
    "generate_invoice_pdf", "safe_invoice_filename",
]
